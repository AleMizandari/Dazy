//! Everything the proxy knows of its sites, built from the settings as one
//! value and swapped as a whole: hosts, origins, certificates, each site's
//! rules and content inspection. A change that touches only the `sites` of
//! the shared settings, or the shared files, is taken while running, with no
//! new process and nothing it holds in memory lost.

use crate::actions::{Policy, SiteMade};
use crate::balancer::{Balancer, Probe};
use crate::config::Config;
use crate::hostmap::HostMap;
use crate::proxy::{DashboardAccess, Site};
use crate::site::{MadeRules, SiteWaap, WaapOverride};
use crate::tls::{CertKey, CertStore};
use crate::waap::{SiteInspection, Waap};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use log::{info, warn};
use pingora::upstreams::peer::BasicPeer;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

pub struct Routes {
    pub sites: HostMap<Arc<Site>>,
    pub default_site: Option<Arc<Site>>,
    /// Every site, by name, in the settings' order.
    pub named: Vec<Arc<Site>>,
    /// Each host's site name, for the TLS handshake.
    pub hosts: HostMap<String>,
    /// The public listeners' certificates; `None` without any.
    pub certs: Option<Arc<CertStore>>,
    /// The dashboard's, on `dashboard_listen`.
    pub private_certs: Option<Arc<CertStore>>,
    /// The sites' settings made rules.
    pub made: Vec<SiteMade>,
    /// How each site's requests are inspected.
    pub inspections: HashMap<String, SiteInspection>,
}

pub type Live = Arc<ArcSwap<Routes>>;

/// The sites' certificates by host name. A name that matches none, or none
/// given, gets the default site's, or with `any_name` the first site's; with
/// neither the handshake is refused, so an address scanned by itself does not
/// tell which sites it serves.
fn certs<'a>(sites: impl Iterator<Item = &'a crate::config::SiteConfig>, any_name: bool) -> Result<Option<Arc<CertStore>>, String> {
    let mut by_host = HostMap::default();
    let mut fallback = None;
    let mut any = false;
    for site in sites {
        let Some(t) = &site.tls else { continue };
        // an automatic certificate the fleet has not obtained yet
        if t.auto && !(Path::new(&t.cert).exists() && Path::new(&t.key).exists()) {
            continue;
        }
        let ck = Arc::new(CertKey::load(&t.cert, &t.key)?);
        for host in &site.hosts {
            if !by_host.insert(host, ck.clone()) {
                return Err(format!("host {host} is configured more than once"));
            }
        }
        if site.default || (any_name && fallback.is_none()) {
            fallback = Some(ck);
        }
        any = true;
    }
    Ok(any.then(|| Arc::new(CertStore { by_host, fallback })))
}

impl Routes {
    /// Builds the sites of `cfg`, with the inspection of each when `waap` is given.
    pub fn build(cfg: &Config, waap: Option<&Waap>) -> Result<Self, String> {
        let mut sites = HostMap::default();
        let mut hosts = HostMap::default();
        let mut default_site = None;
        let mut named = Vec::new();
        for (i, sc) in cfg.sites.iter().enumerate() {
            let name = sc.name();
            let sni = sc.upstream_sni.clone().unwrap_or_else(|| sc.hosts[0].clone());
            let upstream = sc.upstream.over(&cfg.upstream);
            let mut peer = BasicPeer::new("0.0.0.0:1");
            peer.options.connection_timeout = Some(Duration::from_millis(upstream.connect_timeout_ms));
            if sc.upstream_tls {
                peer.sni = sni.clone();
            }
            let lb = Balancer::new(sc.load_balancing, &sc.upstreams, Probe { peer }).map_err(|e| format!("sites[{i}]: {e}"))?;
            let parse = |allow: &Option<Vec<String>>| allow.as_ref().map(|a| waf_shield::AllowList::parse(a)).transpose();
            let dashboard = sc.dashboard.as_ref().map(|d| Ok::<_, String>(DashboardAccess { public: parse(&d.public)?, private: parse(&d.private)? })).transpose()?;
            let site = Arc::new(Site {
                name: name.clone(),
                lb,
                upstream_tls: sc.upstream_tls,
                upstream_sni: sni,
                force_https: sc.force_https,
                api: sc.api.clone(),
                waap: sc.waap.as_ref().and_then(|w| w.settings().mode),
                paused: sc.paused,
                sensor: sc.bots.sensor.unwrap_or(true),
                upstream,
                cache: sc.cache.clone(),
                compression: sc.compression.clone(),
                dashboard,
            });
            for host in &sc.hosts {
                if !sites.insert(host, site.clone()) {
                    return Err(format!("host {host} is configured more than once"));
                }
                hosts.insert(host, name.clone());
            }
            if sc.default {
                default_site = Some(site.clone());
            }
            named.push(site);
        }
        // a dashboard reached only privately shows its certificate only there
        let certs_public = certs(cfg.sites.iter().filter(|s| s.dashboard.as_ref().is_none_or(|d| d.public.is_some())), false)?;
        // the dashboard's own listener serves it alone, also by its address
        let private_certs = certs(cfg.sites.iter().filter(|s| s.dashboard.as_ref().is_some_and(|d| d.private.is_some())), true)?;
        let made = cfg
            .sites
            .iter()
            .filter(|s| s.dashboard.is_none())
            .map(|s| Ok(SiteMade { name: s.name(), made: MadeRules::of(&s.access, &s.bots)? }))
            .collect::<Result<Vec<_>, String>>()?;
        let site_waap: Vec<(String, SiteWaap)> = cfg.sites.iter().map(|s| (s.name(), s.waap.as_ref().map(WaapOverride::settings).unwrap_or_default())).collect();
        let inspections = match waap {
            Some(waap) => waap.inspections(&site_waap)?,
            None if cfg.waap.is_none() && cfg.sites.iter().any(|s| s.waap.is_some() && s.dashboard.is_none()) => return Err("a site sets `waap`, but there is no `waap` section with a model".into()),
            None => HashMap::new(),
        };
        Ok(Self { sites, default_site, named, hosts, certs: certs_public, private_certs, made, inspections })
    }
}

/// Every site's origins are checked from here, each at its own interval: one
/// task for them all, however many sites there are.
pub struct HealthChecks(pub Live);

#[async_trait]
impl BackgroundService for HealthChecks {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        // by the balancer each site has now, so a replaced site starts afresh
        let mut due: HashMap<usize, (Instant, tokio::task::JoinHandle<()>)> = HashMap::new();
        loop {
            let routes = self.0.load_full();
            let now = Instant::now();
            let current: Vec<usize> = routes.named.iter().map(|s| Arc::as_ptr(&s.lb) as usize).collect();
            due.retain(|key, _| current.contains(key));
            for site in &routes.named {
                let key = Arc::as_ptr(&site.lb) as usize;
                let interval = Duration::from_secs(site.upstream.health_check_interval_secs.max(1));
                if due.get(&key).is_some_and(|(at, running)| now < *at || !running.is_finished()) {
                    continue;
                }
                let lb = site.lb.clone();
                due.insert(key, (now + interval, tokio::spawn(async move { lb.check().await })));
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                _ = shutdown.changed() => return,
            }
        }
    }
}

fn modified(path: &str) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// When the rules file, the shared settings and the shared files last changed,
/// then each certificate and key file the sites name.
pub fn watched(rules: Option<&str>, cfg: Option<&Config>) -> Vec<Option<SystemTime>> {
    let shared = cfg.and_then(|c| c.shared.as_ref());
    let fixed = [rules, shared.map(|s| s.config.as_str()), shared.map(|s| s.files.as_str())];
    fixed.into_iter().map(|p| p.and_then(modified)).chain(certificate_files(cfg).map(modified)).collect()
}

/// The certificate and key files the sites and the dashboard name: what
/// certbot and the like renew in place.
pub fn certificate_files(cfg: Option<&Config>) -> impl Iterator<Item = &str> {
    let sites = cfg.into_iter().flat_map(|c| c.sites.iter().filter_map(|s| s.tls.as_ref()));
    let dashboard = cfg.and_then(|c| c.dashboard.as_ref()).map(|d| &d.tls);
    sites.chain(dashboard).flat_map(|tls| [tls.cert.as_str(), tls.key.as_str()]).filter(|path| !path.is_empty() && !path.starts_with("file:"))
}

/// What the proxy reads while it runs: the rules file, the shared settings and
/// the shared files. A change of the sites (or of a certificate) is taken here;
/// one of anything else the shared settings hold needs a new process, which
/// the agent starts.
pub struct Reloader {
    pub config: String,
    pub rules: Option<String>,
    pub interval: Duration,
    pub routes: Live,
    pub policy: Arc<ArcSwap<Policy>>,
    pub waap: Option<&'static Waap>,
    pub sensor_enabled: bool,
    /// The settings this process started with, but for their sites.
    pub fixed: serde_yaml::Mapping,
    /// `watched` as the process read its settings: a version written while it
    /// was starting is one it does not run yet.
    pub seen: Vec<Option<SystemTime>>,
    /// This server's own settings file as the process read it.
    pub local: String,
}

impl Reloader {
    /// The settings as they are now, if only their sites differ from the ones this process runs.
    fn load(&self) -> Result<Option<Config>, String> {
        let cfg = Config::load(&self.config)?;
        let shared = cfg.shared.as_ref().ok_or("the shared settings are gone")?;
        let text = std::fs::read_to_string(&shared.config).map_err(|e| format!("{}: {e}", shared.config))?;
        Ok((without_sites(&text)? == self.fixed).then_some(cfg))
    }

    /// The settings this process runs, to take renewed certificates from: an
    /// edit of the settings file waits for `dazy reload`.
    fn running(&self) -> Result<Option<Config>, String> {
        let running = Config::load_text(&self.config, &self.local, None)?;
        if running.shared.is_some() {
            return self.load();
        }
        Ok(Some(running))
    }

    fn reload(&self, sites_too: bool, certificates: bool) -> Result<(), String> {
        let cfg = match (sites_too, certificates) {
            (true, _) => {
                let Some(cfg) = self.load()? else {
                    info!("the shared settings changed beyond the sites: the agent starts a new process for them");
                    return Ok(());
                };
                Some(cfg)
            }
            // the sites as they run, with what their certificate files hold now
            (false, true) => self.running()?,
            (false, false) => None,
        };
        let routes = cfg.as_ref().map(|cfg| Routes::build(cfg, self.waap)).transpose()?;
        let current = self.routes.load_full();
        let policy = Policy::load(self.rules.as_deref(), &routes.as_ref().unwrap_or(&current).made)?;
        if policy.uses_challenge() && !self.sensor_enabled {
            warn!("rules use the challenge action but the sensor is off: those requests are refused");
        }
        if let Some(routes) = routes {
            if let Some(waap) = self.waap {
                waap.set_sites(routes.inspections.clone());
            }
            info!("sites and certificates reloaded: {}", routes.named.len());
            self.routes.store(Arc::new(routes));
        }
        info!("rules reloaded: {} active", policy.len());
        self.policy.store(Arc::new(policy));
        Ok(())
    }
}

#[async_trait]
impl BackgroundService for Reloader {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut seen = self.seen.clone();
        loop {
            tokio::select! {
                _ = tokio::time::sleep(self.interval) => {}
                _ = shutdown.changed() => return,
            }
            // a settings file being edited still names the certificates that run
            let cfg = Config::load(&self.config).ok().or_else(|| Config::load_text(&self.config, &self.local, None).ok());
            let now = watched(self.rules.as_deref(), cfg.as_ref());
            if now == seen {
                continue;
            }
            // remembered either way: a broken file is reported once, not every tick
            let sites_too = now[1..3] != seen[1..3];
            let certificates = now.len() != seen.len() || now[3..] != seen[3..];
            let rules = now[0] != seen[0];
            seen = now;
            if !rules && !sites_too && !certificates {
                continue;
            }
            if let Err(e) = self.reload(sites_too, certificates) {
                warn!("not reloaded, keeping what runs: {e}");
            }
        }
    }
}

/// The shared settings but for their sites, to tell what a change touched.
pub fn without_sites(text: &str) -> Result<serde_yaml::Mapping, String> {
    let mut doc: serde_yaml::Mapping = serde_yaml::from_str::<Option<serde_yaml::Mapping>>(text).map_err(|e| e.to_string())?.unwrap_or_default();
    doc.remove("sites");
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(sites: &str) -> Config {
        serde_yaml::from_str(&format!("listeners: {{ http: [\"127.0.0.1:1\"] }}\nsites:\n{sites}")).unwrap()
    }

    /// A self-signed certificate for `host`, written to files in `dir`.
    fn cert_files(dir: &std::path::Path, host: &str) -> (String, String) {
        use boring::{asn1::Asn1Time, ec, hash::MessageDigest, nid::Nid, pkey::PKey, x509};
        let key = PKey::from_ec_key(ec::EcKey::generate(&ec::EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap()).unwrap();
        let mut name = x509::X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", host).unwrap();
        let name = name.build();
        let mut cert = x509::X509::builder().unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        let (c, k) = (dir.join(format!("{host}.crt")), dir.join(format!("{host}.key")));
        std::fs::write(&c, cert.build().to_pem().unwrap()).unwrap();
        std::fs::write(&k, key.private_key_to_pem_pkcs8().unwrap()).unwrap();
        (c.display().to_string(), k.display().to_string())
    }

    #[test]
    fn renewed_certificate_files_are_watched() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = cert_files(dir.path(), "shop.test");
        let cfg = config(&format!(
            "  - {{ hosts: [shop.test], upstreams: [\"127.0.0.1:2\"], tls: {{ cert: {cert}, key: {key} }} }}\n  - {{ hosts: [auto.test], upstreams: [\"127.0.0.1:2\"], tls: {{ auto: true }} }}\n"
        ));
        assert_eq!(certificate_files(Some(&cfg)).collect::<Vec<_>>(), [cert.as_str(), key.as_str()]);
        let before = watched(None, Some(&cfg));
        std::thread::sleep(Duration::from_millis(20));
        let (renewed, _) = cert_files(dir.path(), "shop.test");
        assert_eq!(renewed, cert);
        assert_ne!(watched(None, Some(&cfg)), before, "a renewal is seen");
    }

    #[test]
    fn a_name_no_site_has_gets_a_certificate_only_from_the_default_site() {
        let dir = tempfile::tempdir().unwrap();
        let site = |host: &str, default: bool| {
            let (cert, key) = cert_files(dir.path(), host);
            format!("  - {{ hosts: [{host}], upstreams: [\"127.0.0.1:1\"], default: {default}, tls: {{ cert: \"{cert}\", key: \"{key}\" }} }}\n")
        };
        let plain = Routes::build(&config(&(site("a.test", false) + &site("b.test", false))), None).unwrap();
        let certs = plain.certs.unwrap();
        assert!(certs.fallback.is_none(), "an address scanned by itself must not name a site");
        assert!(certs.by_host.get("b.test").is_some());
        let with_default = Routes::build(&config(&(site("a.test", false) + &site("b.test", true))), None).unwrap();
        let (fallback, b) = (with_default.certs.as_ref().unwrap().fallback.clone().unwrap(), with_default.certs.as_ref().unwrap().by_host.get("b.test").unwrap().clone());
        assert!(Arc::ptr_eq(&fallback, &b));
    }

    #[test]
    fn a_site_waits_without_https_until_its_automatic_certificate_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = (dir.path().join("auto-a.test.crt").display().to_string(), dir.path().join("auto-a.test.key").display().to_string());
        let site = format!("  - {{ hosts: [a.test], upstreams: [\"127.0.0.1:1\"], tls: {{ auto: true, cert: \"{cert}\", key: \"{key}\" }} }}\n");
        assert!(Routes::build(&config(&site), None).unwrap().certs.is_none());
        let (made_cert, made_key) = cert_files(dir.path(), "a.test");
        std::fs::rename(made_cert, &cert).unwrap();
        std::fs::rename(made_key, &key).unwrap();
        assert!(Routes::build(&config(&site), None).unwrap().certs.unwrap().by_host.get("a.test").is_some());
    }

    #[test]
    fn sites_are_built_whole_and_a_clash_refuses_all_of_them() {
        let cfg = config("  - { hosts: [a.test, \"*.a.test\"], upstreams: [\"127.0.0.1:1\"], default: true, bots: { spoofed: block } }\n  - { name: b, hosts: [b.test], upstreams: [\"127.0.0.1:2\"] }\n");
        let routes = Routes::build(&cfg, None).unwrap();
        assert_eq!(routes.named.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["a.test", "b"]);
        assert_eq!(routes.sites.get("x.a.test").unwrap().name, "a.test");
        assert_eq!(routes.hosts.get("b.test").map(String::as_str), Some("b"));
        assert_eq!(routes.default_site.as_ref().unwrap().name, "a.test");
        assert_eq!(routes.made.iter().map(|m| m.made.last.len()).sum::<usize>(), 1);
        let clash = config("  - { hosts: [a.test], upstreams: [\"127.0.0.1:1\"] }\n  - { hosts: [a.test], upstreams: [\"127.0.0.1:2\"] }\n");
        assert!(Routes::build(&clash, None).err().unwrap().contains("more than once"));
    }

    #[test]
    fn only_the_sites_may_change_while_running() {
        let a = "shield: { allow: [] }\nsites:\n  - { hosts: [a.test], upstreams: [\"127.0.0.1:1\"] }\n";
        let more = "shield: { allow: [] }\nsites:\n  - { hosts: [a.test], upstreams: [\"127.0.0.1:1\"] }\n  - { hosts: [b.test], upstreams: [\"127.0.0.1:2\"] }\n";
        assert_eq!(without_sites(a).unwrap(), without_sites(more).unwrap());
        assert_ne!(without_sites(a).unwrap(), without_sites("shield: null\nsites: []\n").unwrap());
    }
}
