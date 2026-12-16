mod actions;
mod admin;
mod balancer;
mod config;
mod filter;
mod firewall;
mod fleet;
mod h2_capture;
mod handshakes;
mod inject;
mod hostmap;
mod logger;
mod proxy;
mod services;
mod site;
mod systemd;
mod tls;
mod uploads;
mod waap;

use clap::Parser;
use config::Config;
use hostmap::HostMap;
use log::{info, warn};
use pingora::apps::HttpServerOptions;
use pingora::lb::health_check::TcpHealthCheck;
use pingora::listeners::tls::TlsSettings;
use pingora::listeners::{ListenerConfig, TcpSocketOptions};
use pingora::protocols::l4::stream::L4BufferSettings;
use pingora::services::listening::Service;
use pingora::server::configuration::{Opt, ServerConf};
use pingora::server::Server;
use pingora::services::background::background_service;
use std::sync::Arc;
use std::time::Duration;
use waf_security::{bot, ipintel};

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Parser)]
#[command(about = "Agentic WAF reverse proxy")]
struct Cli {
    #[arg(short, long, default_value = "config/waf.yaml")]
    config: String,
    /// Validate the configuration and exit
    #[arg(short, long)]
    test: bool,
    /// Run in the background
    #[arg(short, long)]
    daemon: bool,
    /// Take over listening sockets from a running instance (zero-downtime upgrade)
    #[arg(short, long)]
    upgrade: bool,
    /// Look up these IPs through the ip_intel pipeline, print the results and exit
    #[arg(long, value_name = "IP", num_args = 1..)]
    check_ip: Vec<std::net::IpAddr>,
    /// Check the configuration, rules and certificates without opening anything, and exit
    #[arg(long)]
    check: bool,
    /// Print what every shared setting and every part of a rule can be, as JSON, and exit
    #[arg(long)]
    schema: bool,
    /// With --check: these shared settings instead of the ones the config names
    #[arg(long, requires = "check", requires = "shared_files")]
    shared_config: Option<String>,
    #[arg(long, requires = "check")]
    shared_files: Option<String>,
    /// With --check: these rules instead of the ones the config names
    #[arg(long, requires = "check")]
    rules: Option<String>,
}

/// Every connection costs a file descriptor (two when proxied), so lift the soft limit to the hard one.
fn raise_fd_limit() {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: plain syscalls on a valid, initialized struct
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) != 0 {
            return;
        }
        let mut target = lim.rlim_max;
        // macOS rejects values above OPEN_MAX (10240) even when the hard limit is "unlimited"
        if cfg!(target_os = "macos") {
            target = target.min(10240);
        }
        if target > lim.rlim_cur {
            lim.rlim_cur = target;
            if libc::setrlimit(libc::RLIMIT_NOFILE, &lim) != 0 {
                warn!("could not raise open file limit: {}", std::io::Error::last_os_error());
                return;
            }
        }
        info!("open file limit: {}", lim.rlim_cur);
    }
}

fn server_conf(cfg: &Config) -> ServerConf {
    let s = &cfg.server;
    let threads = match s.threads {
        0 => std::thread::available_parallelism().map_or(1, |n| n.get()),
        n => n,
    };
    let mut conf = ServerConf::default();
    conf.threads = threads;
    conf.work_stealing = s.work_stealing;
    conf.listener_tasks_per_fd = match s.listener_tasks_per_fd {
        0 => threads,
        n => n,
    };
    conf.upstream_keepalive_pool_size = s.upstream_keepalive_pool_size;
    conf.grace_period_seconds = Some(s.grace_period_seconds);
    conf.graceful_shutdown_timeout_seconds = Some(s.graceful_shutdown_timeout_seconds);
    conf.error_log = s.error_log.clone();
    conf.user = s.user.clone();
    conf.group = s.group.clone();
    if let Some(pid_file) = &s.pid_file {
        conf.pid_file = pid_file.clone();
    }
    if let Some(upgrade_sock) = &s.upgrade_sock {
        conf.upgrade_sock = upgrade_sock.clone();
    }
    conf
}

/// Runs the same queue -> Redis -> provider path the proxy uses, for the given IPs.
fn check_ips(cfg: &Config, ips: &[std::net::IpAddr]) -> Result<(), String> {
    let ip_cfg = cfg.ip_intel.as_ref().ok_or("ip_intel is not configured")?;
    let (intel, worker) = ipintel::IpIntel::new(ip_cfg)?;
    let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    rt.block_on(async {
        let (_stop, shutdown) = tokio::sync::watch::channel(false);
        tokio::spawn(async move { worker.run(shutdown).await });
        let started = std::time::Instant::now();
        let mut pending: Vec<_> = ips.to_vec();
        while !pending.is_empty() && started.elapsed() < Duration::from_secs(15) {
            pending.retain(|ip| match intel.lookup(*ip) {
                Some(info) => {
                    let browser = bot::combine(bot::BROWSER, &info);
                    let mismatch = bot::combine(bot::TLS_MISMATCH, &info);
                    println!(
                        "{ip}: {} network, country={} asn={} threat={} -> real browser {}/{}, browser with foreign TLS {}/{} ({} ms)",
                        bot::IpKind::of(&info).name(),
                        info.country().unwrap_or("-"),
                        info.asn,
                        info.threat,
                        browser.score,
                        browser.class,
                        mismatch.score,
                        mismatch.class,
                        started.elapsed().as_millis()
                    );
                    false
                }
                None => true,
            });
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        for ip in pending {
            println!("{ip}: no result (private address, lookup failed, or timed out)");
        }
    });
    Ok(())
}

/// HTTP/2 limits against the attacks of the protocol itself: rapid reset
/// (CVE-2023-44487) and made-you-reset (CVE-2025-8671) floods, oversized
/// header lists, and clients that read responses too slowly.
/// The read buffer every accepted connection gets, zeroed. Pingora's own is
/// 64 KB: from 16 KB up the allocator zeroes by giving the pages back to the
/// kernel, which stops every core to flush its page tables, once per
/// connection. A connection flood then costs more in that than in anything else.
fn read_buffer() -> L4BufferSettings {
    L4BufferSettings::default().read(14 * 1024)
}

fn h2_limits() -> pingora::protocols::http::v2::server::H2Options {
    let mut options = pingora::protocols::http::v2::server::default_h2_options();
    options
        .max_concurrent_streams(100)
        .max_pending_accept_reset_streams(20)
        .max_local_error_reset_streams(Some(100))
        .max_header_list_size(64 * 1024)
        .max_send_buffer_size(128 * 1024);
    options
}

/// What a site is called in logs and in the learned state: its first host name.
fn site_name(site: &config::SiteConfig) -> String {
    site.name()
}

/// Each site's settings, made rules.
fn made_rules(cfg: &Config) -> Result<Vec<actions::SiteMade>, String> {
    cfg.sites
        .iter()
        .filter(|s| s.dashboard.is_none())
        .map(|s| Ok(actions::SiteMade { name: site_name(s), made: site::MadeRules::of(&s.access, &s.bots)? }))
        .collect()
}

/// Any of a site's hosts names it.
fn site_hosts(cfg: &Config) -> HostMap<String> {
    let mut hosts = HostMap::default();
    for sc in &cfg.sites {
        for host in &sc.hosts {
            hosts.insert(host, site_name(sc));
        }
    }
    hosts
}

fn check(cli: &Cli) -> Result<(), String> {
    let shared = cli.shared_config.clone().map(|config| config::SharedConfig { config, files: cli.shared_files.clone().unwrap_or_default() });
    let cfg = Config::load_with(&cli.config, shared.as_ref())?;
    let sensor = cfg.sensor.as_ref().map(waf_security::sensor::Sensor::new).transpose()?;
    let path = cli.rules.as_deref().or(cfg.rules.as_ref().map(|r| r.path.as_str()));
    let policy = actions::Policy::load(path, &made_rules(&cfg)?)?;
    if policy.uses_challenge() && sensor.is_none() {
        return Err(format!("{}: the challenge action needs the `sensor` section in the config", path.unwrap_or("sites")));
    }
    let mut certs = HostMap::default();
    // a dashboard reached only privately shows its certificate only there
    for site in cfg.sites.iter().filter(|s| s.dashboard.as_ref().is_none_or(|d| d.public.is_some())) {
        let Some(t) = &site.tls else { continue };
        let ck = Arc::new(tls::CertKey::load(&t.cert, &t.key)?);
        for host in &site.hosts {
            if !certs.insert(host, ck.clone()) {
                return Err(format!("host {host} is configured more than once"));
            }
        }
    }
    if let Some(shield) = cfg.shield.clone() {
        waf_shield::Shield::new(shield, std::time::Instant::now()).map_err(|e| format!("shield: {e}"))?;
    }
    println!("ok");
    Ok(())
}

/// For the dashboard: the shared settings as a JSON Schema, and the rule language.
fn schema() -> serde_json::Value {
    let mut settings = serde_json::to_value(schemars::schema_for!(Config)).expect("a schema is JSON");
    if let Some(properties) = settings["properties"].as_object_mut() {
        properties.retain(|name, _| !config::LOCAL.contains(&name.as_str()));
    }
    if let Some(required) = settings["required"].as_array_mut() {
        required.retain(|name| !name.as_str().is_some_and(|n| config::LOCAL.contains(&n)));
    }
    let mut used = std::collections::BTreeSet::new();
    let mut todo = vec![settings["properties"].clone()];
    while let Some(part) = todo.pop() {
        for name in refs(&part) {
            if used.insert(name.clone()) {
                todo.push(settings["$defs"][&name].clone());
            }
        }
    }
    if let Some(defs) = settings["$defs"].as_object_mut() {
        defs.retain(|name, _| used.contains(name));
    }
    let fields: Vec<_> = waf_rules::fields().map(|(name, kind, doc)| serde_json::json!({ "name": name, "kind": kind, "doc": doc })).collect();
    let functions: Vec<_> = waf_rules::FUNCTIONS.iter().map(|(name, call, doc)| serde_json::json!({ "name": name, "call": call, "doc": doc })).collect();
    let operators: Vec<_> = waf_rules::OPERATORS.iter().map(|(words, kinds, doc)| serde_json::json!({ "words": words, "kinds": kinds, "doc": doc })).collect();
    serde_json::json!({
        "settings": settings,
        "local": config::LOCAL,
        "rules": {
            "file": waf_rules::file_schema(),
            "fields": fields,
            "functions": functions,
            "operators": operators,
            "actions": actions::catalogue(),
        },
    })
}

fn refs(value: &serde_json::Value) -> Vec<String> {
    match value {
        serde_json::Value::Object(map) => map
            .iter()
            .flat_map(|(key, v)| match (key.as_str(), v.as_str().and_then(|r| r.strip_prefix("#/$defs/"))) {
                ("$ref", Some(name)) => vec![name.to_string()],
                _ => refs(v),
            })
            .collect(),
        serde_json::Value::Array(items) => items.iter().flat_map(refs).collect(),
        _ => Vec::new(),
    }
}

fn run(cli: Cli) -> Result<(), String> {
    if cli.schema {
        println!("{}", serde_json::to_string_pretty(&schema()).expect("JSON"));
        return Ok(());
    }
    if cli.check {
        return check(&cli);
    }
    let cfg = Config::load(&cli.config)?;
    // before the first ClientHello, every one of which is looked up in it
    if let Some(path) = &cfg.ja4_database {
        waf_security::ja4db::install(waf_security::ja4db::Ja4Db::with_file(path)?);
    }
    if !cli.check_ip.is_empty() {
        return check_ips(&cfg, &cli.check_ip);
    }
    let ip_intel = cfg.ip_intel.as_ref().map(ipintel::IpIntel::new).transpose()?;
    let sensor = cfg.sensor.as_ref().map(waf_security::sensor::Sensor::new).transpose()?.map(Arc::new);
    let site_waap: Vec<(String, site::SiteWaap)> = cfg.sites.iter().map(|s| (site_name(s), s.waap.as_ref().map(site::WaapOverride::settings).unwrap_or_default())).collect();
    // Lives as long as the process: requests keep inspections that borrow it
    let waap: Option<&'static waap::Waap> = cfg.waap.as_ref().map(|w| waap::Waap::load(w, &site_waap)).transpose()?.map(|w| &*Box::leak(Box::new(w)));
    let shield = cfg
        .shield
        .clone()
        .map(|c| waf_shield::Shield::new(c, std::time::Instant::now()))
        .transpose()
        .map_err(|e| format!("shield: {e}"))?
        .map(Arc::new);
    if shield.is_some() {
        info!("shield: on");
    }
    let behaviour = cfg.behaviour.as_ref().map(|c| Arc::new(waf_security::behaviour::Behaviour::new(c)));
    // Lives as long as the process: requests keep the bot they name
    let verified_bots: Option<&'static waf_security::verified_bots::VerifiedBots> =
        cfg.verified_bots.as_ref().map(waf_security::verified_bots::VerifiedBots::new).transpose()?.map(|b| &*Box::leak(Box::new(b)));
    if behaviour.is_some() {
        info!("behaviour: on");
    }
    if let Some(waap) = &waap {
        let learning = if waap.learns() { "on" } else { "off" };
        info!("content inspection: {:?} mode, learning {learning}, model \"{}\"", waap.mode, waap.model_version());
    }
    if waap.is_none() && cfg.sites.iter().any(|s| s.waap.is_some()) {
        return Err("a site sets `waap`, but there is no `waap` section with a model".into());
    }
    // Opened once and kept for the life of the process, as Pingora's cache wants
    let cache = match &cfg.cache {
        Some(cc) => {
            let store_config = cc.store();
            let store: &'static waf_cache::Store = Box::leak(Box::new(waf_cache::Store::open(&store_config)?));
            let lock: &'static pingora_cache::lock::CacheKeyLockImpl =
                Box::leak(Box::new(pingora_cache::lock::CacheLock::new(Duration::from_secs(cc.lock_timeout_secs))));
            let ((_, _), (disk_objects, disk_bytes)) = store.usage();
            info!(
                "cache: {} MB memory, disk {}",
                cc.memory_mb,
                match &cc.disk {
                    Some(d) => format!("{} GB at {} ({disk_objects} objects, {} MB, found again)", d.size_gb, d.path, disk_bytes >> 20),
                    None => "off".into(),
                }
            );
            let development: &'static waf_cache::DevelopmentMode = Box::leak(Box::default());
            Some(proxy::Cache { store, lock, max_object: store_config.max_object(), development })
        }
        None => None,
    };
    // Loaded before the server starts so a bad rule fails -t instead of going live
    let made = Arc::new(made_rules(&cfg)?);
    let loaded = cfg.rules.as_ref().and_then(|rc| services::modified(&rc.path));
    let policy = actions::Policy::load(cfg.rules.as_ref().map(|rc| rc.path.as_str()), &made)?;
    if policy.uses_challenge() && sensor.is_none() {
        return Err(format!("{}: the challenge action needs the `sensor` section in the config", cfg.rules.as_ref().map_or("sites", |rc| rc.path.as_str())));
    }
    info!("rules: {} active", policy.len());
    let policy = Arc::new(arc_swap::ArcSwap::from_pointee(policy));

    // Certificates are loaded before the server is created so config errors surface with -t
    let mut certs = HostMap::default();
    let mut fallback_cert = None;
    // a dashboard reached only privately shows its certificate only there
    for site in cfg.sites.iter().filter(|s| s.dashboard.as_ref().is_none_or(|d| d.public.is_some())) {
        let Some(t) = &site.tls else { continue };
        let ck = Arc::new(tls::CertKey::load(&t.cert, &t.key)?);
        for host in &site.hosts {
            if !certs.insert(host, ck.clone()) {
                return Err(format!("host {host} is configured more than once"));
            }
        }
        if site.default || fallback_cert.is_none() {
            fallback_cert = Some(ck);
        }
    }
    let cert_store = fallback_cert.map(|fallback| {
        Arc::new(tls::CertStore {
            by_host: certs,
            fallback,
        })
    });

    let opt = Opt {
        upgrade: cli.upgrade,
        daemon: cli.daemon,
        nocapture: false,
        test: cli.test,
        conf: None,
    };
    let mut server = Server::new_with_opt_and_conf(opt, server_conf(&cfg));
    server.bootstrap();

    let mut sites = HostMap::default();
    let mut default_site = None;
    let mut named_sites = Vec::new();
    for (i, sc) in cfg.sites.iter().enumerate() {
        let sni = sc.upstream_sni.clone().unwrap_or_else(|| sc.hosts[0].clone());
        let mut check = if sc.upstream_tls {
            TcpHealthCheck::new_tls(&sni)
        } else {
            TcpHealthCheck::new()
        };
        let upstream = sc.upstream.over(&cfg.upstream);
        check.peer_template.options.connection_timeout = Some(Duration::from_millis(upstream.connect_timeout_ms));
        let health = balancer::HealthCheck {
            check,
            interval: Duration::from_secs(upstream.health_check_interval_secs.max(1)),
        };
        let name = format!("health-check-{i}");
        let lb = balancer::Balancer::start(sc.load_balancing, &sc.upstreams, health, &name, &mut server)
            .map_err(|e| format!("sites[{i}]: {e}"))?;

        let site = Arc::new(proxy::Site {
            name: site_name(sc),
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
            dashboard: sc
                .dashboard
                .as_ref()
                .map(|d| {
                    let parse = |allow: &Option<Vec<String>>| allow.as_ref().map(|a| waf_shield::AllowList::parse(a)).transpose();
                    Ok::<_, String>(proxy::DashboardAccess { public: parse(&d.public)?, private: parse(&d.private)? })
                })
                .transpose()?,
        });
        for host in &sc.hosts {
            // duplicates among TLS sites were rejected above; this catches the plain-HTTP ones
            if !sites.insert(host, site.clone()) {
                return Err(format!("host {host} is configured more than once"));
            }
        }
        named_sites.push((site.name.clone(), site.clone()));
        if sc.default {
            default_site = Some(site);
        }
    }

    if let Some(shield) = &shield {
        server.add_service(background_service("shield", services::ShieldTicker { shield: shield.clone(), sites: cfg.sites.iter().map(site_name).collect() }));
    }
    match (&cfg.firewall, &shield) {
        (Some(fc), Some(shield)) => {
            fc.validate()?;
            let mut ports: Vec<u16> = cfg
                .listeners
                .http
                .iter()
                .chain(&cfg.listeners.https)
                .map(|addr| addr.rsplit_once(':').and_then(|(_, port)| port.parse().ok()).ok_or_else(|| format!("listener {addr}: no port")))
                .collect::<Result<_, String>>()?;
            ports.sort_unstable();
            ports.dedup();
            server.add_service(background_service("firewall", firewall::Firewall { cfg: fc.clone(), shield: shield.clone(), ports }));
        }
        (Some(_), None) => return Err("firewall: needs the shield, whose bans it applies".into()),
        (None, _) => {}
    }
    let l = &cfg.limits;
    let uploads = Arc::new(uploads::Uploads::new(uploads::Caps {
        per_ip: l.uploads_per_ip,
        total: l.uploads_total,
        hold_per_ip: l.body_hold_per_ip_bytes,
        hold_total: l.body_hold_total_bytes,
    }));
    if l.client_read_timeout_secs > 0 {
        let watch = services::UploadWatch { uploads: uploads.clone(), shield: shield.clone(), idle: Duration::from_secs(l.client_read_timeout_secs) };
        server.add_service(background_service("uploads", watch));
    }
    let stats = match &cfg.stats {
        Some(sc) => {
            sc.validate()?;
            let stats = Arc::new(waf_stats::Stats::new(sc.clone()));
            info!("stats: on{}", sc.file.as_ref().map(|f| format!(", written to {f}")).unwrap_or_default());
            let sites = cfg.sites.iter().map(site_name).collect();
            server.add_service(background_service("stats", services::StatsWriter { stats: stats.clone(), shield: shield.clone(), sites }));
            Some(stats)
        }
        None => None,
    };
    let events = match &cfg.events {
        Some(ec) => {
            ec.validate()?;
            let events = Arc::new(waf_events::Events::start(ec.clone()).map_err(|e| format!("events: {}: {e}", ec.dir))?);
            let kept = if ec.sample > 1 { format!(", one in {} ordinary requests kept", ec.sample) } else { String::new() };
            info!("events: written to {}, at most {} MB{kept}", ec.dir, ec.max_bytes >> 20);
            server.add_service(background_service("events", services::EventsWatch { events: events.clone() }));
            Some(events)
        }
        None => None,
    };
    if let Some(waap) = waap.as_ref().filter(|w| w.learns()) {
        server.add_service(background_service("waap-learning", services::WaapLearning(waap)));
    }

    if let Some(bots) = verified_bots {
        server.add_service(background_service("verified-bots", services::VerifiedBotsLists(bots)));
    }
    let ip_intel = ip_intel.map(|(intel, worker)| {
        server.add_service(background_service("ip-intel", services::IpIntelService(worker)));
        intel
    });
    let fleet = match &cfg.fleet {
        Some(fc) => {
            let fleet = fleet::load(fc, shield.clone(), ip_intel.clone())?;
            server.add_service(background_service("fleet", fleet::FleetService { fleet: fleet.clone(), listen: fc.listen }));
            Some(fleet)
        }
        None => None,
    };

    if let Some(rc) = cfg.rules.as_ref().filter(|rc| rc.reload_secs > 0) {
        let reloader = services::RulesReloader {
            path: rc.path.clone(),
            interval: Duration::from_secs(rc.reload_secs),
            policy: policy.clone(),
            made: made.clone(),
            loaded,
            sensor_enabled: sensor.is_some(),
        };
        server.add_service(background_service("rules-reload", reloader));
    }

    let waf = proxy::WafProxy {
        sites,
        default_site,
        limits: cfg.limits.clone(),
        upstream: cfg.upstream.clone(),
        access_log: cfg.server.access_log,
        ip_intel,
        policy,
        sensor,
        shield: shield.clone(),
        behaviour,
        verified_bots,
        waap,
        limiter: Arc::new(waf_ratelimit::RateLimiter::new(cfg.rate_limit.max_keys)),
        cache: cache.as_ref().map(|c| proxy::Cache { store: c.store, lock: c.lock, max_object: c.max_object, development: c.development }),
        private_listen: cfg.dashboard_listen.as_ref().and_then(|l| l.parse().ok()),
        stats: stats.clone(),
        events,
        uploads,
    };
    let limits = &cfg.limits;
    let mut server_options = HttpServerOptions::default();
    server_options.keepalive_request_limit =
        (limits.keepalive_requests > 0).then_some(limits.keepalive_requests);
    server_options.h2_idle_timeout = Some(Duration::from_secs(limits.h2_idle_timeout_secs));
    let mut http = pingora::proxy::http_proxy(&server.configuration, waf);
    http.server_options = Some(server_options);
    http.h2_options = Some(h2_limits());
    let first_request = (limits.header_timeout_secs > 0).then(|| Duration::from_secs(limits.header_timeout_secs));
    let handshake_timeout = (limits.handshake_timeout_secs > 0).then(|| Duration::from_secs(limits.handshake_timeout_secs));
    let handshakes = Arc::new(handshakes::Handshakes::new(handshake_timeout, limits.handshakes_max, shield.clone()));
    let blocked = cfg.blocked_ips.iter().map(|ip| ip.to_canonical()).collect();
    let admission = Arc::new(filter::Admission { blocked, shield: shield.clone(), stats: stats.clone() });
    let app = h2_capture::FingerprintApp { app: Arc::new(http), shield: shield.clone(), admission: admission.clone(), handshakes: handshakes.clone(), first_request };
    let mut service = Service::new("waf-proxy".to_string(), app);
    if !cfg.listeners.https.is_empty() {
        let gate = handshakes::Gate { handshakes: handshakes.clone(), admission, shield: shield.clone(), stats: stats.clone() };
        service.endpoints().set_pre_tls_callback(Arc::new(gate));
        server.add_service(background_service("handshakes", services::HandshakeWatch { handshakes, stats: stats.clone() }));
    }

    let mut sock_opt = TcpSocketOptions::default();
    sock_opt.so_reuseport = Some(cfg.listeners.reuseport);
    sock_opt.tcp_fastopen = cfg.listeners.tcp_fastopen;

    for addr in &cfg.listeners.http {
        service.endpoints().add_listener(ListenerConfig::tcp(addr).tcp_socket_options(sock_opt.clone()).l4_buffer(read_buffer()));
    }
    let guard = Arc::new(tls::HandshakeGuard { shield: shield.clone(), sites: site_hosts(&cfg), stats: stats.clone() });
    for addr in &cfg.listeners.https {
        let store = cert_store.clone().expect("validated: https requires a certificate");
        let mut settings = TlsSettings::with_callbacks(Box::new(tls::SniResolver(store)))
            .map_err(|e| format!("tls setup: {e}"))?;
        settings.enable_h2();
        let guard = guard.clone();
        settings.set_select_certificate_callback(move |hello| guard.on_client_hello(hello));
        service.endpoints().add_listener(ListenerConfig::tcp(addr).tcp_socket_options(sock_opt.clone()).tls(settings).l4_buffer(read_buffer()));
    }

    // the dashboard alone, privately: its own listener and certificate
    let private_listen = cfg.dashboard_listen.as_ref().map(|l| l.parse::<std::net::SocketAddr>()).transpose().map_err(|e| format!("dashboard_listen: {e}"))?;
    let private_sites: Vec<_> = cfg.sites.iter().filter(|s| s.dashboard.as_ref().is_some_and(|d| d.private.is_some())).collect();
    if let (Some(listen), Some(first)) = (private_listen, private_sites.first()) {
        let mut by_host = HostMap::default();
        let mut fallback = None;
        for site in &private_sites {
            let t = site.tls.as_ref().expect("the dashboard has a certificate");
            let ck = Arc::new(tls::CertKey::load(&t.cert, &t.key)?);
            by_host.insert(&site.hosts[0], ck.clone());
            fallback.get_or_insert(ck);
        }
        let store = Arc::new(tls::CertStore { by_host, fallback: fallback.expect("one site at least") });
        let mut settings = TlsSettings::with_callbacks(Box::new(tls::SniResolver(store))).map_err(|e| format!("tls setup: {e}"))?;
        settings.enable_h2();
        let guard = guard.clone();
        settings.set_select_certificate_callback(move |hello| guard.on_client_hello(hello));
        service.endpoints().add_listener(ListenerConfig::tcp(listen.to_string()).tcp_socket_options(sock_opt.clone()).tls(settings).l4_buffer(read_buffer()));
        info!("the dashboard: privately at {listen}, as {}", first.hosts[0]);
    }

    info!(
        "starting: {} threads, http {:?}, https {:?}, {} site(s)",
        server.configuration.threads,
        cfg.listeners.http,
        cfg.listeners.https,
        cfg.sites.len()
    );
    let listening = server.add_service(service);
    if let Some(ac) = &cfg.admin {
        let token = std::env::var(&ac.token_env).unwrap_or_default();
        if token.len() < 16 {
            return Err(format!("admin: set a token of at least 16 characters in the environment variable {}", ac.token_env));
        }
        let app = admin::Admin {
            token,
            started: std::time::Instant::now(),
            fleet,
            cache: cache.as_ref().map(|c| admin::CacheAdmin { store: c.store, development: c.development, sites: site_hosts(&cfg) }),
            shield: shield.clone(),
            sites: named_sites,
        };
        let mut admin = Service::new("admin".to_string(), pingora::apps::http_app::HttpServer::new_app(app));
        admin.add_tcp(&ac.listen);
        info!("admin: listening on {}", ac.listen);
        server.add_service(admin);
    }
    // ready is said once the listeners are bound
    server.add_service(background_service("systemd", systemd::Notifier)).add_dependency(&listening);
    server.run_forever();
}

fn main() {
    logger::init();
    let cli = Cli::parse();
    raise_fd_limit();
    if let Err(e) = run(cli) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_shared_setting_and_rule_part_is_described() {
        let schema = schema();
        let settings = &schema["settings"];
        let sections: Vec<&String> = settings["properties"].as_object().unwrap().keys().collect();
        assert!(sections.iter().all(|s| !config::LOCAL.contains(&s.as_str())), "{sections:?}");
        assert!(sections.iter().any(|s| *s == "sites") && sections.iter().any(|s| *s == "shield"));
        let mut parts = vec![(String::new(), settings.clone())];
        parts.extend(settings["$defs"].as_object().unwrap().iter().map(|(name, def)| (name.clone(), def.clone())));
        let undescribed: Vec<String> = parts
            .iter()
            .flat_map(|(name, part)| {
                part["properties"].as_object().into_iter().flatten().filter(|(_, p)| p["description"].as_str().is_none_or(str::is_empty)).map(move |(key, _)| format!("{name}.{key}"))
            })
            .collect();
        assert!(undescribed.is_empty(), "settings without a doc comment: {undescribed:?}");
        let rules = &schema["rules"];
        assert_eq!(rules["fields"].as_array().unwrap().len(), waf_rules::field_names().count());
        let actions: Vec<&str> = rules["actions"].as_array().unwrap().iter().map(|a| a["name"].as_str().unwrap()).collect();
        assert_eq!(actions, ["block", "allow", "log", "rate_limit", "challenge", "cache"]);
    }
}
