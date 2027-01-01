use serde::Deserialize;
use waf_security::ipintel::IpIntelConfig;
use waf_security::sensor::SensorConfig;
use std::net::IpAddr;

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub server: ServerSection,
    pub listeners: Listeners,
    /// Timeouts and sizes for clients' connections and requests.
    #[serde(default)]
    pub limits: Limits,
    /// Timeouts and health checks towards the origins.
    #[serde(default)]
    pub upstream: UpstreamDefaults,
    /// Source IPs dropped right after accept(), before TLS or HTTP parsing.
    #[serde(default)]
    pub blocked_ips: Vec<IpAddr>,
    /// IP reputation lookups. Omit the section to turn them off.
    #[serde(default)]
    pub ip_intel: Option<IpIntelConfig>,
    /// A file of JA4 fingerprints and what they are, in the format of
    /// crates/security/data/ja4.txt; its entries win over the built-in list.
    #[serde(default)]
    pub ja4_database: Option<String>,
    /// Browser sensor: a script added to HTML pages that reports from inside the
    /// browser. Omit the section to turn it off.
    #[serde(default)]
    pub sensor: Option<SensorConfig>,
    /// Content inspection: looks for attacks (SQL injection, XSS, ...) in what
    /// requests contain. Omit the section to turn it off.
    #[serde(default)]
    pub waap: Option<crate::waap::WaapConfig>,
    /// DDoS shield: connection and request rates, bans, attack detection. On
    /// with its defaults when the section is left out; `shield: null` turns it off.
    #[serde(default = "default_shield")]
    pub shield: Option<waf_shield::ShieldConfig>,
    /// How each client behaves over many requests (scanning, scraping). On
    /// with its defaults when the section is left out; `behaviour: null`
    /// turns it off.
    #[serde(default = "default_behaviour")]
    pub behaviour: Option<waf_security::behaviour::BehaviourConfig>,
    /// Bots that name themselves, and whether each request really comes from
    /// the one it names. On with its defaults when the section is left out;
    /// `verified_bots: null` turns it off.
    #[serde(default = "default_verified_bots")]
    pub verified_bots: Option<waf_security::verified_bots::VerifiedBotsConfig>,
    /// Memory for the rules' `rate_limit` counters.
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
    /// Rule engine. Omit the section to run without rules.
    #[serde(default)]
    pub rules: Option<RulesConfig>,
    /// Response cache, memory in front of disk. On with its defaults when the
    /// section is left out; `cache: null` turns it off.
    #[serde(default = "default_cache")]
    pub cache: Option<CacheConfig>,
    /// A listener for operating the proxy (purging the cache). Off unless set.
    #[serde(default)]
    pub admin: Option<AdminConfig>,
    /// Working with the other Dazy servers of a fleet: shared bans and IP
    /// lookups. Written by `dazy fleet`; off unless set.
    #[serde(default)]
    pub fleet: Option<crate::fleet::FleetConfig>,
    /// Traffic counters per site: requests, visitors, what the WAF did, by
    /// country, path, client and more. Off unless set.
    #[serde(default)]
    pub stats: Option<waf_stats::StatsConfig>,
    /// The event log: a record of each request as it ended, written to files
    /// by a thread of its own so that no request waits for the disk. Off
    /// unless set.
    #[serde(default)]
    pub events: Option<waf_events::EventsConfig>,
    /// The shield's bans applied in the kernel's firewall (nftables), so that
    /// banned clients' packets are dropped before any connection is made.
    /// Needs the `nft` command and CAP_NET_ADMIN. Off unless set.
    #[serde(default)]
    pub firewall: Option<crate::firewall::FirewallConfig>,
    /// The fleet's shared settings, kept by `dazy agent`: every key not in
    /// [`LOCAL`] comes from there. Off unless set.
    #[serde(default)]
    pub shared: Option<SharedConfig>,
    /// The dashboard and its API: where they are reached, and by whom.
    #[serde(default)]
    pub dashboard: Option<DashboardConfig>,
    /// Where this server's agent serves the dashboard in private mode, e.g.
    /// an address on a private network or VPN: `"10.0.0.5:8443"`.
    #[serde(default)]
    pub dashboard_listen: Option<String>,
    /// A folder whose `.well-known/acme-challenge/` files the proxy answers
    /// with itself, for every host, ahead of the HTTPS redirect: where
    /// `certbot certonly --webroot -w FOLDER` writes them, so that
    /// certificates renew for the dashboard's host as for the sites'.
    #[serde(default)]
    pub acme_webroot: Option<String>,
    /// Where `tls: { auto: true }` certificates come from.
    #[serde(default)]
    pub acme: Option<AcmeConfig>,
    /// The sites protected, each with its hosts and origins.
    pub sites: Vec<SiteConfig>,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DashboardMode {
    /// Every server's proxy serves it at `host`, behind the shield, as a site.
    Public,
    /// Only each server's agent serves it, at its own `dashboard_listen`.
    Private,
}

#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DashboardConfig {
    /// Public, through the proxies, or private, on each server's own address.
    pub mode: DashboardMode,
    /// The name it is reached at; passkeys belong to it.
    pub host: String,
    /// Its certificate and key, usually `file:NAME` shared files.
    pub tls: TlsConfig,
    /// Only these addresses and networks may reach it; empty: anyone.
    #[serde(default)]
    pub allow: Vec<String>,
    /// While a change of how it is reached waits to be confirmed: the way
    /// before, which works too until then.
    #[serde(default)]
    pub before: Option<Box<DashboardConfig>>,
    /// When that change was made (seconds since 1970); unconfirmed for two
    /// minutes, it is undone. The agent reads it.
    #[serde(default)]
    #[allow(dead_code)]
    pub since: Option<u64>,
}

impl DashboardConfig {
    /// This way and, while a change waits, the one before.
    pub fn ways(&self) -> Vec<&DashboardConfig> {
        std::iter::once(self).chain(self.before.as_deref()).collect()
    }
}

/// Settings that belong to one server: everything else may be shared by the fleet.
pub const LOCAL: [&str; 13] = ["server", "listeners", "rules", "cache", "admin", "fleet", "stats", "events", "firewall", "ja4_database", "shared", "dashboard_listen", "acme_webroot"];

#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SharedConfig {
    pub config: String,
    /// Where `file:NAME` in the shared settings points.
    pub files: String,
}

/// Sizes and the disk folder of the response cache.
#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct CacheConfig {
    pub memory_mb: u64,
    /// Larger objects stay on disk only.
    pub max_memory_object_mb: u64,
    /// The disk tier: a folder and its size. `disk: null` keeps the cache in
    /// memory only.
    pub disk: Option<DiskCacheConfig>,
    /// While one request fetches a missing object, others for it wait this
    /// long for it before going to the origin themselves, seconds.
    pub lock_timeout_secs: u64,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self { memory_mb: 512, max_memory_object_mb: 8, disk: Some(DiskCacheConfig::default()), lock_timeout_secs: 10 }
    }
}

#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct DiskCacheConfig {
    pub path: String,
    pub size_gb: u64,
    /// Larger objects are not cached at all.
    pub max_object_mb: u64,
}

impl Default for DiskCacheConfig {
    fn default() -> Self {
        Self { path: "cache".into(), size_gb: 10, max_object_mb: 512 }
    }
}

impl CacheConfig {
    pub fn store(&self) -> waf_cache::StoreConfig {
        const MB: u64 = 1 << 20;
        waf_cache::StoreConfig {
            memory_bytes: usize::try_from(self.memory_mb * MB).unwrap_or(usize::MAX),
            max_memory_object: usize::try_from(self.max_memory_object_mb * MB).unwrap_or(usize::MAX),
            disk: self.disk.as_ref().map(|d| d.path.clone().into()),
            disk_bytes: self.disk.as_ref().map_or(0, |d| d.size_gb << 30),
            max_disk_object: self.disk.as_ref().map_or(0, |d| d.max_object_mb * MB),
        }
    }
}

/// The admin listener. Every request must carry the token, in
/// `Authorization: Bearer <token>`; the token is read from the environment,
/// never from this file.
#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    /// Where it listens: keep it on a private address.
    pub listen: String,
    /// The environment variable holding the token.
    #[serde(default = "default_admin_token_env")]
    pub token_env: String,
}

fn default_admin_token_env() -> String {
    "WAF_ADMIN_TOKEN".into()
}

#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RulesConfig {
    /// YAML file with the rules.
    pub path: String,
    /// How often to check the file for changes and reload it. 0 = never.
    #[serde(default = "default_rules_reload_secs")]
    pub reload_secs: u64,
}

#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimitConfig {
    /// Counters held in memory, across all `rate_limit` rules. The least recently
    /// used are dropped beyond this.
    pub max_keys: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self { max_keys: 1_000_000 }
    }
}

fn default_rules_reload_secs() -> u64 {
    2
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ServerSection {
    /// Worker threads. 0 = one per CPU core.
    pub threads: usize,
    pub work_stealing: bool,
    /// Parallel accept() tasks per listening socket. 0 = same as `threads`.
    pub listener_tasks_per_fd: usize,
    /// Idle upstream connections kept for reuse.
    pub upstream_keepalive_pool_size: usize,
    pub grace_period_seconds: u64,
    pub graceful_shutdown_timeout_seconds: u64,
    pub pid_file: Option<String>,
    /// Where a new instance takes the listening sockets over from this one.
    pub upgrade_sock: Option<String>,
    /// Where the shield keeps the usual load it has learned, so that a reload
    /// or restart goes on from it instead of learning it again.
    pub shield_state: Option<String>,
    pub error_log: Option<String>,
    /// Drop privileges to this user/group after binding (daemon mode only).
    pub user: Option<String>,
    pub group: Option<String>,
    /// Per-request log line. Costly under load; keep off in production.
    pub access_log: bool,
}

impl Default for ServerSection {
    fn default() -> Self {
        Self {
            threads: 0,
            work_stealing: true,
            listener_tasks_per_fd: 0,
            upstream_keepalive_pool_size: 4096,
            grace_period_seconds: 10,
            graceful_shutdown_timeout_seconds: 10,
            pid_file: None,
            upgrade_sock: None,
            shield_state: None,
            error_log: None,
            user: None,
            group: None,
            access_log: false,
        }
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Listeners {
    #[serde(default)]
    pub http: Vec<String>,
    #[serde(default)]
    pub https: Vec<String>,
    #[serde(default = "yes")]
    pub reuseport: bool,
    /// TCP Fast Open queue length; unset = disabled.
    #[serde(default)]
    pub tcp_fastopen: Option<usize>,
}

#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Max wait for the next chunk of request data from a client.
    pub client_read_timeout_secs: u64,
    /// Max wait for a client to take the next chunk of a response.
    pub client_write_timeout_secs: u64,
    /// Idle keep-alive connections are closed after this long.
    pub keepalive_timeout_secs: u64,
    /// Requests served per connection before it is closed. 0 = unlimited.
    pub keepalive_requests: u32,
    /// Idle HTTP/2 connections are closed after this long.
    pub h2_idle_timeout_secs: u64,
    /// A new TLS connection must send its first request within this long, and
    /// on HTTP/1 every later request header must arrive within this long of
    /// its first byte, or the connection is closed. 0 = no limit.
    pub header_timeout_secs: u64,
    /// A TLS handshake must be done within this long of the connection being
    /// accepted, or the connection is reset. 0 = Pingora's minute.
    pub handshake_timeout_secs: u64,
    /// TLS handshakes that may be under way at once; one more, and the one
    /// waiting longest is reset to make room. 0 = any number.
    pub handshakes_max: usize,
    /// When the proxy is at three quarters of `shield.connections.max_open`,
    /// idle connections are kept only this long; above nine tenths, not at all.
    pub keepalive_under_pressure_secs: u64,
    /// 0 = unlimited.
    pub max_request_body_bytes: u64,
    /// A request body must arrive at this many bytes a second on average,
    /// after `body_grace_secs` to get going: a body of N bytes may take the
    /// grace plus N / rate seconds. 0 = no minimum.
    pub body_min_rate: u64,
    /// Seconds a body gets before `body_min_rate` applies.
    pub body_grace_secs: u64,
    /// Requests whose body is still arriving, per address (an IPv6 /64) and
    /// in all. Each holds a connection to the origin. 0 = unlimited.
    pub uploads_per_ip: usize,
    /// The same, per network (`shield.ipv4_prefix` / `ipv6_prefix`, a /24
    /// and a /48 by default): one IPv6 /48 holds thousands of /64s.
    pub uploads_per_network: usize,
    /// The same, for all addresses together.
    pub uploads_total: usize,
    /// Bytes of request bodies held in memory until content inspection has
    /// read them, per address and in all. 0 = unlimited.
    pub body_hold_per_ip_bytes: usize,
    /// The same, per network.
    pub body_hold_per_network_bytes: usize,
    /// The same, for all addresses together.
    pub body_hold_total_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            client_read_timeout_secs: 15,
            client_write_timeout_secs: 30,
            keepalive_timeout_secs: 60,
            keepalive_requests: 10_000,
            h2_idle_timeout_secs: 120,
            header_timeout_secs: 15,
            handshake_timeout_secs: 10,
            handshakes_max: 20_000,
            keepalive_under_pressure_secs: 5,
            max_request_body_bytes: 0,
            body_min_rate: 500,
            body_grace_secs: 20,
            uploads_per_ip: 64,
            uploads_per_network: 256,
            uploads_total: 4096,
            body_hold_per_ip_bytes: 16 << 20,
            body_hold_per_network_bytes: 64 << 20,
            body_hold_total_bytes: 512 << 20,
        }
    }
}

#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct UpstreamDefaults {
    /// How long connecting to an origin may take; also for the health check.
    pub connect_timeout_ms: u64,
    /// Max wait for the origin's next chunk of a response.
    pub read_timeout_secs: u64,
    /// Max wait for the origin to take the next chunk of a request.
    pub write_timeout_secs: u64,
    /// Idle connections to origins are kept this long for reuse.
    pub idle_timeout_secs: u64,
    /// Extra connection attempts (on another backend) when connecting fails.
    pub connect_retries: u8,
    /// Seconds between checks that each origin takes connections.
    pub health_check_interval_secs: u64,
    /// Send the client's bot score and JA3 / JA4 / HTTP/2 fingerprints to the backend as request headers.
    pub forward_fingerprints: bool,
}

impl Default for UpstreamDefaults {
    fn default() -> Self {
        Self {
            connect_timeout_ms: 2000,
            read_timeout_secs: 60,
            write_timeout_secs: 60,
            idle_timeout_secs: 60,
            connect_retries: 1,
            health_check_interval_secs: 2,
            forward_fingerprints: true,
        }
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SiteConfig {
    /// What the site is called in the rules file, the stats and the event
    /// log. Its first host when left out.
    #[serde(default)]
    pub name: Option<String>,
    /// Exact names or `*.example.com` wildcards.
    pub hosts: Vec<String>,
    /// Backends: `"host:port"`, or `{ addr: "host:port", weight: 3 }`.
    pub upstreams: Vec<UpstreamConfig>,
    /// How requests are spread over the upstreams.
    #[serde(default)]
    pub load_balancing: LoadBalancing,
    /// Connect to the upstreams over TLS.
    #[serde(default)]
    pub upstream_tls: bool,
    /// SNI / Host verification name for TLS upstreams. Defaults to the first host.
    #[serde(default)]
    pub upstream_sni: Option<String>,
    /// Redirect plain-HTTP requests to HTTPS.
    #[serde(default)]
    pub force_https: bool,
    /// Which requests are API calls, made by programs rather than people in browsers:
    /// `true` for the whole site, or a list of path prefixes like `["/api/", "/graphql"]`.
    #[serde(default)]
    pub api: ApiScope,
    /// Content inspection for this site, where it differs from the `waap`
    /// section: `off`, `detect` or `prevent`, or the settings that differ.
    #[serde(default)]
    pub waap: Option<crate::site::WaapOverride>,
    /// Protection paused: requests go to the origin without rules, bot checks
    /// or content inspection. The shield still turns floods away.
    #[serde(default)]
    pub paused: bool,
    /// Addresses always let in past the rules, or always refused.
    #[serde(default)]
    pub access: crate::site::Access,
    /// What is done to kinds of client: bots, addresses, countries.
    #[serde(default)]
    pub bots: crate::site::Bots,
    /// Where the origins' timeouts and checks differ from the `upstream` section.
    #[serde(default)]
    pub upstream: crate::site::SiteUpstream,
    /// Serve requests whose Host matches no site.
    #[serde(default)]
    pub default: bool,
    /// How this site's responses are cached (when the `cache` section is on).
    #[serde(default)]
    pub cache: waf_cache::SiteCache,
    /// How this site's responses are compressed for visitors.
    #[serde(default)]
    pub compression: waf_cache::Compression,
    /// The site's certificate and key, for HTTPS.
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    /// The dashboard's own site, and who may reach it which way: made from
    /// the `dashboard` section, never written.
    #[serde(skip)]
    #[schemars(skip)]
    pub dashboard: Option<DashboardSite>,
}

/// Who may reach the dashboard on the public listeners, and on this server's
/// `dashboard_listen`; `None`: not that way. An empty list lets anyone.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DashboardSite {
    pub public: Option<Vec<String>>,
    pub private: Option<Vec<String>>,
}

/// Who may come when either list may: an empty list lets anyone.
fn either(a: Option<Vec<String>>, b: &[String]) -> Option<Vec<String>> {
    match a {
        None => Some(b.to_vec()),
        Some(a) if a.is_empty() || b.is_empty() => Some(Vec::new()),
        Some(mut a) => {
            a.extend(b.iter().filter(|n| !a.contains(n)).cloned().collect::<Vec<_>>());
            Some(a)
        }
    }
}

#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(untagged)]
pub enum ApiScope {
    Site(bool),
    Paths(Vec<String>),
}

impl Default for ApiScope {
    fn default() -> Self {
        Self::Site(false)
    }
}

impl SiteConfig {
    /// Its name, or its first host.
    pub fn name(&self) -> String {
        self.name.clone().or_else(|| self.hosts.first().cloned()).unwrap_or_else(|| "default".into())
    }
}

impl ApiScope {
    pub fn covers(&self, path: &str) -> bool {
        match self {
            Self::Site(all) => *all,
            Self::Paths(prefixes) => prefixes.iter().any(|p| path.starts_with(p.as_str())),
        }
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum UpstreamConfig {
    Addr(String),
    Weighted(WeightedUpstream),
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WeightedUpstream {
    /// `host:port`.
    pub addr: String,
    /// Share of traffic relative to the other upstreams. 0 = configured but idle.
    #[serde(default = "one")]
    pub weight: usize,
}

impl UpstreamConfig {
    pub fn addr(&self) -> &str {
        match self {
            Self::Addr(addr) => addr,
            Self::Weighted(w) => &w.addr,
        }
    }

    pub fn weight(&self) -> usize {
        match self {
            Self::Addr(_) => 1,
            Self::Weighted(w) => w.weight,
        }
    }
}

#[derive(Debug, Deserialize, Clone, Copy, Default, PartialEq, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalancing {
    /// Take turns.
    #[default]
    RoundRobin,
    Random,
    /// The same client IP always goes to the same backend.
    IpHash,
}

fn one() -> usize {
    1
}

/// Where each server's agent serves the API.
pub const DASHBOARD_API: &str = "127.0.0.1:7702";
/// The cookie of a signed-in dashboard user (`waf_api::access::COOKIE`).
pub const DASHBOARD_SESSION: &str = "__Host-dazy_session";

#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// A certificate the fleet obtains and renews itself, from the authorities
    /// of the `acme` section, for every name of the site: no `cert` or `key`.
    #[serde(default)]
    pub auto: bool,
    /// PEM file: leaf certificate followed by any intermediates.
    #[serde(default)]
    pub cert: String,
    /// PEM file: the certificate's private key.
    #[serde(default)]
    pub key: String,
}

/// Where the fleet's automatic certificates come from.
#[derive(Debug, Deserialize, Clone, Default, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    /// Given to the authorities, for their notices about the certificates.
    #[serde(default)]
    pub email: Option<String>,
    /// Asked in turn until one issues; Let's Encrypt when empty.
    #[serde(default)]
    pub authorities: Vec<AcmeAuthority>,
}

#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcmeAuthority {
    /// `letsencrypt`, `letsencrypt-staging`, `zerossl`, `google`, or the
    /// https address of an ACME directory.
    pub directory: String,
    /// The external account binding ZeroSSL and Google ask for.
    #[serde(default)]
    pub eab: Option<AcmeEab>,
}

#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcmeEab {
    /// The key's identifier, as the authority gives it.
    pub kid: String,
    /// `file:NAME`: the shared file holding the HMAC key, base64url as the
    /// authority gives it. A file, so that reading the settings does not show it.
    pub hmac: String,
}

impl AcmeConfig {
    fn validate(&self) -> Result<(), String> {
        if let Some(email) = self.email.as_ref().filter(|e| !e.contains('@') || e.contains(char::is_whitespace)) {
            return Err(format!("acme: \"{email}\" is not an email address"));
        }
        for authority in &self.authorities {
            let named = ["letsencrypt", "letsencrypt-staging", "zerossl", "google"].contains(&authority.directory.as_str());
            if !named && !authority.directory.starts_with("https://") {
                return Err(format!("acme: authority \"{}\" is not a known name or an https address", authority.directory));
            }
            if let Some(eab) = &authority.eab {
                if eab.kid.is_empty() || eab.hmac.strip_prefix("file:").is_none_or(str::is_empty) {
                    return Err(format!("acme: {}: eab needs a kid, and its hmac as a shared file: file:NAME", authority.directory));
                }
            }
        }
        Ok(())
    }
}

/// Where this server's agent puts the answers to the authorities' challenges.
pub const AGENT_ACME: &str = "/var/lib/dazy/acme";

/// Where a server of a fleet keeps what it learned and the bots' lists, as
/// the starter configuration has them.
const FLEET_LEARNED: &str = "/var/lib/dazy/waap-learning.json";
const FLEET_BOT_LISTS: &str = "/var/lib/dazy/bot-lists.json";

/// The shared files an automatic certificate is kept in, named after the
/// site's first name.
pub fn auto_files(host: &str) -> [String; 2] {
    [format!("auto-{host}.crt"), format!("auto-{host}.key")]
}

fn yes() -> bool {
    true
}

impl Config {
    pub fn load(path: &str) -> Result<Self, String> {
        Self::load_with(path, None)
    }

    /// Loads `path`, with the shared settings from `shared` instead of where it says.
    pub fn load_with(path: &str, shared: Option<&SharedConfig>) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
        Self::load_text(path, &raw, shared)
    }

    /// The settings `raw` holds, as if read from `path`.
    pub fn load_text(path: &str, raw: &str, shared: Option<&SharedConfig>) -> Result<Self, String> {
        let mut doc = mapping(path, raw)?;
        let named = match doc.get("shared") {
            Some(value) => Some(serde_yaml::from_value::<SharedConfig>(value.clone()).map_err(|e| format!("{path}: shared: {e}"))?),
            None => None,
        };
        let shared = shared.cloned().or(named);
        let mut from_fleet = Vec::new();
        if let Some(shared) = &shared {
            for (key, value) in read_mapping(&shared.config)? {
                let name = key.as_str().unwrap_or_default().to_string();
                from_fleet.push(name.clone());
                if LOCAL.contains(&name.as_str()) {
                    return Err(format!("{}: `{name}` belongs to each server, not to the fleet", shared.config));
                }
                if doc.contains_key(&key) {
                    return Err(format!("`{name}` is set in both {path} and {}", shared.config));
                }
                doc.insert(key, value);
            }
            if shared.files.is_empty() {
                return Err(format!("{path}: shared.files is empty"));
            }
        }
        let mut cfg: Config = serde_yaml::from_value(serde_yaml::Value::Mapping(doc)).map_err(|e| format!("parse {path}: {e}"))?;
        cfg.shared = shared;
        cfg.keep_written_files(&from_fleet);
        cfg.resolve_files()?;
        cfg.add_dashboard();
        cfg.validate()?;
        Ok(cfg)
    }

    /// Its API is on this server, at the agent, which nothing reaches but
    /// the proxy: the proxy serves it as one more site, without the rules or
    /// content inspection so that no rule can keep the fleet's owners out of
    /// it, on the public listeners or on `dashboard_listen` alone. While a
    /// change of way waits, both ways work; two of one host make one site.
    fn add_dashboard(&mut self) {
        let Some(dashboard) = &self.dashboard else { return };
        let mut hosts: Vec<(&DashboardConfig, DashboardSite)> = Vec::new();
        for way in dashboard.ways() {
            let at = match hosts.iter().position(|(w, _)| w.host == way.host) {
                Some(at) => at,
                None => {
                    hosts.push((way, DashboardSite::default()));
                    hosts.len() - 1
                }
            };
            let reach = &mut hosts[at].1;
            match way.mode {
                DashboardMode::Public => reach.public = either(reach.public.take(), &way.allow),
                DashboardMode::Private if self.dashboard_listen.is_some() => reach.private = either(reach.private.take(), &way.allow),
                DashboardMode::Private => {}
            }
        }
        let sites: Vec<_> = hosts.into_iter().filter(|(_, reach)| *reach != DashboardSite::default()).map(|(way, reach)| (way.host.clone(), way.tls.clone(), reach)).collect();
        for (host, tls, reach) in sites {
            self.sites.push(SiteConfig {
                name: None,
                hosts: vec![host],
                upstreams: vec![UpstreamConfig::Addr(DASHBOARD_API.into())],
                load_balancing: LoadBalancing::default(),
                upstream_tls: false,
                upstream_sni: None,
                force_https: true,
                api: ApiScope::Paths(vec!["/api/".into()]),
                waap: Some(crate::site::WaapOverride::Mode(crate::waap::Mode::Off)),
                paused: false,
                access: Default::default(),
                bots: Default::default(),
                upstream: Default::default(),
                default: false,
                cache: waf_cache::SiteCache { enabled: false, ..Default::default() },
                compression: Default::default(),
                tls: Some(tls),
                dashboard: Some(reach),
            });
        }
    }

    /// The files the proxy writes and the fleet's settings name are kept at
    /// fixed places: whoever may change the settings could otherwise have
    /// every server write over its own users, sessions or certificates. A path
    /// there only says that the file is kept; one in this server's own
    /// settings is root's to choose.
    fn keep_written_files(&mut self, from_fleet: &[String]) {
        static SAID: std::sync::Mutex<std::collections::BTreeSet<String>> = std::sync::Mutex::new(std::collections::BTreeSet::new());
        let learned = self.waap.as_mut().map(|w| ("waap", "learning.state_file", &mut w.learning.state_file, FLEET_LEARNED));
        let lists = self.verified_bots.as_mut().map(|v| ("verified_bots", "lists_file", &mut v.lists_file, FLEET_BOT_LISTS));
        for (section, key, path, kept) in learned.into_iter().chain(lists).filter(|(section, ..)| from_fleet.iter().any(|s| s == section)) {
            if let Some(path) = path.as_mut().filter(|path| *path != kept) {
                // the settings are read again every few seconds: said once
                if SAID.lock().unwrap_or_else(|e| e.into_inner()).insert(path.clone()) {
                    log::warn!("{section}.{key}: the fleet's settings do not choose where a server writes; kept in {kept}, not {path}");
                }
                *path = kept.into();
            }
        }
    }

    fn resolve_files(&mut self) -> Result<(), String> {
        let files = self.shared.as_ref().map(|s| s.files.clone());
        let mut way = self.dashboard.as_mut();
        while let Some(w) = way {
            resolve_tls(&mut w.tls, std::slice::from_ref(&w.host), files.as_deref()).map_err(|e| format!("dashboard: {e}"))?;
            way = w.before.as_deref_mut();
        }
        for (i, site) in self.sites.iter_mut().enumerate() {
            if let Some(tls) = &mut site.tls {
                resolve_tls(tls, &site.hosts, files.as_deref()).map_err(|e| format!("sites[{i}]: {e}"))?;
            }
        }
        Ok(())
    }

    /// The folders challenge answers are read from: `acme_webroot`'s, and the
    /// agent's on a server of a fleet.
    pub fn acme_dirs(&self) -> Vec<std::path::PathBuf> {
        let webroot = self.acme_webroot.iter().map(|w| std::path::Path::new(w).join(".well-known/acme-challenge"));
        webroot.chain(self.shared.is_some().then(|| AGENT_ACME.into())).collect()
    }

    fn validate(&self) -> Result<(), String> {
        if self.listeners.http.is_empty() && self.listeners.https.is_empty() {
            return Err("no listeners configured".into());
        }
        if self.sites.is_empty() {
            return Err("no sites configured".into());
        }
        for (i, site) in self.sites.iter().enumerate() {
            if site.hosts.is_empty() {
                return Err(format!("sites[{i}]: no hosts"));
            }
            if site.upstreams.is_empty() {
                return Err(format!("sites[{i}]: no upstreams"));
            }
            site.compression.validate().map_err(|e| format!("sites[{i}]: {e}"))?;
            crate::site::MadeRules::of(&site.access, &site.bots).map_err(|e| format!("sites[{i}]: {e}"))?;
            if site.name.as_ref().is_some_and(|n| n.is_empty() || n.contains(char::is_whitespace)) {
                return Err(format!("sites[{i}]: a name is one word"));
            }
            if let ApiScope::Paths(prefixes) = &site.api {
                if let Some(bad) = prefixes.iter().find(|p| !p.starts_with('/')) {
                    return Err(format!("sites[{i}]: api path '{bad}' must start with '/'"));
                }
            }
        }
        if let Some(acme) = &self.acme {
            acme.validate()?;
        }
        if let Some(listen) = &self.dashboard_listen {
            listen.parse::<std::net::SocketAddr>().map_err(|e| format!("dashboard_listen {listen}: {e}"))?;
        }
        if let Some(dashboard) = &self.dashboard {
            if dashboard.ways().iter().any(|w| w.mode == DashboardMode::Private) && self.dashboard_listen.is_none() {
                log::info!("the dashboard is private, and this server has no dashboard_listen: it is not served here");
            }
            for way in dashboard.ways() {
                if way.host.is_empty() || way.host.contains(['/', ':', ' ']) {
                    return Err(format!("dashboard.host \"{}\" is not a host name", way.host));
                }
                waf_shield::AllowList::parse(&way.allow).map_err(|e| format!("dashboard: {e}"))?;
            }
        }
        let mut names = std::collections::HashSet::new();
        if let Some(name) = self.sites.iter().map(SiteConfig::name).find(|n| !names.insert(n.clone())) {
            return Err(format!("two sites are called {name}"));
        }
        if self.sites.iter().filter(|s| s.default).count() > 1 {
            return Err("more than one site marked `default`".into());
        }
        Ok(())
    }
}

fn read_mapping(path: &str) -> Result<serde_yaml::Mapping, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    mapping(path, &raw)
}

fn mapping(path: &str, raw: &str) -> Result<serde_yaml::Mapping, String> {
    match serde_yaml::from_str(raw).map_err(|e| format!("parse {path}: {e}"))? {
        serde_yaml::Value::Mapping(map) => Ok(map),
        serde_yaml::Value::Null => Ok(Default::default()),
        _ => Err(format!("{path}: not a mapping of settings")),
    }
}

fn resolve_tls(tls: &mut TlsConfig, hosts: &[String], files: Option<&str>) -> Result<(), String> {
    if !tls.auto {
        if tls.cert.is_empty() || tls.key.is_empty() {
            return Err("tls needs a cert and a key, or `auto: true`".into());
        }
        tls.cert = resolve_file(&tls.cert, files)?;
        tls.key = resolve_file(&tls.key, files)?;
        return Ok(());
    }
    if !tls.cert.is_empty() || !tls.key.is_empty() {
        return Err("tls is `auto` or a cert and a key, not both".into());
    }
    let files = files.ok_or("an automatic certificate is kept by the fleet: this server is in none")?;
    if let Some(host) = hosts.iter().find(|h| h.is_empty() || !h.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.".contains(&b)) || h.starts_with('.')) {
        return Err(format!("{host}: an automatic certificate is for plain lowercase names, not wildcards or addresses"));
    }
    let [cert, key] = auto_files(&hosts[0]);
    tls.cert = format!("{files}/{cert}");
    tls.key = format!("{files}/{key}");
    Ok(())
}

/// `file:NAME`, a file the fleet shares, as a path in `files`.
fn resolve_file(path: &str, files: Option<&str>) -> Result<String, String> {
    let Some(name) = path.strip_prefix("file:") else { return Ok(path.to_string()) };
    let files = files.ok_or_else(|| format!("{path}: shared files need the `shared` section"))?;
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) || name.starts_with('.') {
        return Err(format!("{path}: a shared file's name is letters, digits, '.', '_' and '-'"));
    }
    Ok(format!("{files}/{name}"))
}

fn default_shield() -> Option<waf_shield::ShieldConfig> {
    Some(waf_shield::ShieldConfig::default())
}

fn default_behaviour() -> Option<waf_security::behaviour::BehaviourConfig> {
    Some(Default::default())
}

fn default_verified_bots() -> Option<waf_security::verified_bots::VerifiedBotsConfig> {
    Some(Default::default())
}

fn default_cache() -> Option<CacheConfig> {
    Some(CacheConfig::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_example_config_parses() {
        let text = include_str!("../../../config/waf.example.yaml");
        let cfg: Config = serde_yaml::from_str(text).unwrap();
        let cache = cfg.cache.unwrap();
        assert_eq!((cache.memory_mb, cache.disk.unwrap().size_gb), (512, 10));
        // left out, the cache is on with its defaults; `null` turns it off
        let minimal = "listeners: { http: [\"127.0.0.1:80\"] }\nsites: []\n";
        assert!(serde_yaml::from_str::<Config>(minimal).unwrap().cache.is_some());
        assert!(serde_yaml::from_str::<Config>(&format!("{minimal}cache: null\n")).unwrap().cache.is_none());
    }

    #[test]
    fn the_starter_config_listens_on_443_before_any_certificate() {
        let text = include_str!("../../dazy/files/waf.yaml");
        let cfg: Config = serde_yaml::from_str(text).unwrap();
        assert_eq!(cfg.listeners.https, ["0.0.0.0:443"]);
        assert!(cfg.sites.iter().all(|s| s.tls.is_none()));
        cfg.validate().unwrap();
    }

    #[test]
    fn shared_settings_are_merged_and_kept_apart() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, text).unwrap();
            path.to_str().unwrap().to_string()
        };
        let shared = write("shared.yaml", "limits: { keepalive_requests: 7 }\nsites:\n  - hosts: [a.test]\n    upstreams: [\"127.0.0.1:1\"]\n    tls: { cert: \"file:a.pem\", key: \"file:a.key\" }\n");
        let local = write("waf.yaml", &format!("listeners: {{ https: [\"127.0.0.1:443\"] }}\nshared: {{ config: {shared}, files: /x }}\n"));
        let cfg = Config::load(&local).unwrap();
        assert_eq!(cfg.limits.keepalive_requests, 7);
        assert_eq!(cfg.sites[0].tls.as_ref().unwrap().key, "/x/a.key");

        let both = write("both.yaml", &format!("listeners: {{ http: [\"127.0.0.1:80\"] }}\nlimits: {{}}\nshared: {{ config: {shared}, files: /x }}\n"));
        assert!(Config::load(&both).unwrap_err().contains("set in both"));
        let sneaky = write("sneaky.yaml", "listeners: { http: [\"0.0.0.0:1\"] }\nsites: []\n");
        let over = SharedConfig { config: sneaky, files: "/x".into() };
        assert!(Config::load_with(&local, Some(&over)).unwrap_err().contains("belongs to each server"));
        assert!(resolve_file("file:../etc/shadow", Some("/x")).is_err());
        assert!(resolve_file("file:a.key", None).is_err());
    }

    #[test]
    fn the_fleets_settings_do_not_choose_where_a_server_writes() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, text).unwrap();
            path.to_str().unwrap().to_string()
        };
        let site = "sites: [ { hosts: [a.test], upstreams: [\"127.0.0.1:1\"] } ]\n";
        let waap = |path: &str| format!("waap: {{ model: m, learning: {{ state_file: {path} }} }}\n");
        let bots = |path: &str| format!("verified_bots: {{ lists_file: {path} }}\n");
        let load = |fleet: &str, own: &str| {
            let shared = write("shared.yaml", &format!("{site}{fleet}"));
            let cfg = Config::load(&write("waf.yaml", &format!("listeners: {{ http: [\"127.0.0.1:80\"] }}\nshared: {{ config: {shared}, files: /x }}\n{own}"))).unwrap();
            (cfg.waap.and_then(|w| w.learning.state_file), cfg.verified_bots.and_then(|v| v.lists_file))
        };
        let kept = (Some(FLEET_LEARNED.to_string()), Some(FLEET_BOT_LISTS.to_string()));
        for path in ["/var/lib/dazy/control/log.json", "/var/lib/dazy/shared/../control/snapshot.json", "log.json"] {
            assert_eq!(load(&(waap(path) + &bots(path)), ""), kept, "{path}");
        }
        assert_eq!(load("waap: { model: m }\n", ""), (None, None), "nothing is kept unasked");
        let own = "/srv/own.json".to_string();
        assert_eq!(load("", &(waap(&own) + &bots(&own))), (Some(own.clone()), Some(own)), "a server's own settings still choose");

        let starter: Config = serde_yaml::from_str(include_str!("../../dazy/files/waf.yaml")).unwrap();
        assert_eq!((starter.waap.unwrap().learning.state_file, starter.verified_bots.unwrap().lists_file), kept);
    }

    #[test]
    fn an_automatic_certificate_is_kept_in_the_fleets_files() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, text).unwrap();
            path.to_str().unwrap().to_string()
        };
        let load = |tls: &str, extra: &str| {
            let shared = write("shared.yaml", &format!("{extra}sites:\n  - hosts: [a.test, www.a.test]\n    upstreams: [\"127.0.0.1:1\"]\n    tls: {tls}\n"));
            Config::load(&write("waf.yaml", &format!("listeners: {{ https: [\"127.0.0.1:443\"] }}\nshared: {{ config: {shared}, files: /x }}\n")))
        };
        let cfg = load("{ auto: true }", "acme: { email: a@a.test, authorities: [ { directory: letsencrypt }, { directory: zerossl, eab: { kid: k, hmac: \"file:acme-eab-zerossl.key\" } } ] }\n").unwrap();
        let tls = cfg.sites[0].tls.as_ref().unwrap();
        assert_eq!((tls.cert.as_str(), tls.key.as_str()), ("/x/auto-a.test.crt", "/x/auto-a.test.key"));
        assert_eq!(cfg.acme_dirs(), [std::path::PathBuf::from(AGENT_ACME)]);
        assert!(load("{ auto: true, cert: file:a.pem }", "").unwrap_err().contains("not both"));
        assert!(load("{ cert: file:a.pem }", "").unwrap_err().contains("a cert and a key"));
        assert!(load("{ auto: true }", "acme: { authorities: [ { directory: \"http://x\" } ] }\n").unwrap_err().contains("https address"));
        assert!(load("{ auto: true }", "acme: { authorities: [ { directory: zerossl, eab: { kid: k, hmac: aGVsbG8 } } ] }\n").unwrap_err().contains("shared file"));
        let wildcard = write("w.yaml", "sites:\n  - hosts: [\"*.a.test\"]\n    upstreams: [\"127.0.0.1:1\"]\n    tls: { auto: true }\n");
        let local = write("wl.yaml", &format!("listeners: {{ https: [\"127.0.0.1:443\"] }}\nshared: {{ config: {wildcard}, files: /x }}\n"));
        assert!(Config::load(&local).unwrap_err().contains("wildcards"));
    }

    #[test]
    fn the_dashboard_is_a_site_of_its_own_in_public_mode_only() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, text: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, text).unwrap();
            path.to_str().unwrap().to_string()
        };
        let site = "sites:\n  - hosts: [a.test]\n    upstreams: [\"127.0.0.1:1\"]\n";
        let way = |mode: &str, host: &str| format!("mode: {mode}\n  host: {host}\n  tls: {{ cert: \"file:d.pem\", key: \"file:d.key\" }}\n  allow: [\"10.0.0.0/8\"]\n");
        let local = |shared: &str| write("waf.yaml", &format!("listeners: {{ http: [\"127.0.0.1:80\"] }}\ndashboard_listen: \"10.0.0.5:8443\"\nshared: {{ config: {shared}, files: /x }}\n"));

        let public = write("public.yaml", &format!("{site}dashboard:\n  {}", way("public", "dash.test")));
        let cfg = Config::load(&local(&public)).unwrap();
        let dash = cfg.sites.iter().find(|s| s.hosts == ["dash.test"]).expect("the dashboard's site");
        assert_eq!(dash.dashboard, Some(DashboardSite { public: Some(vec!["10.0.0.0/8".into()]), private: None }));
        assert_eq!(dash.tls.as_ref().unwrap().cert, "/x/d.pem");
        assert!(matches!(&dash.upstreams[0], UpstreamConfig::Addr(a) if a == DASHBOARD_API));
        assert!(matches!(dash.waap, Some(crate::site::WaapOverride::Mode(crate::waap::Mode::Off))));

        let private = write("private.yaml", &format!("{site}dashboard:\n  {}", way("private", "dash.test")));
        let cfg = Config::load(&local(&private)).unwrap();
        let dash = cfg.sites.iter().find(|s| s.hosts == ["dash.test"]).expect("served on dashboard_listen");
        assert_eq!(dash.dashboard, Some(DashboardSite { public: None, private: Some(vec!["10.0.0.0/8".into()]) }));
        let elsewhere = write("elsewhere.yaml", &format!("listeners: {{ http: [\"127.0.0.1:80\"] }}\nshared: {{ config: {private}, files: /x }}\n"));
        assert_eq!(Config::load(&elsewhere).unwrap().sites.len(), 1, "a server without dashboard_listen does not serve it privately");

        let switching = write("switching.yaml", &format!("{site}dashboard:\n  {}  since: 5\n  before:\n    {}", way("private", "dash.test"), way("public", "old.test").replace("\n  ", "\n    ")));
        let cfg = Config::load(&local(&switching)).unwrap();
        assert!(cfg.sites.iter().any(|s| s.hosts == ["old.test"]), "the way before still works until the switch is confirmed");

        let same_host = write("same.yaml", &format!("{site}dashboard:\n  {}  since: 5\n  before:\n    {}", way("private", "dash.test"), way("public", "dash.test").replace("\n  ", "\n    ").replace("10.0.0.0/8", "192.0.2.0/24")));
        let cfg = Config::load(&local(&same_host)).unwrap();
        let dash: Vec<_> = cfg.sites.iter().filter(|s| s.hosts == ["dash.test"]).collect();
        assert_eq!(dash.len(), 1, "one host, one site");
        assert_eq!(dash[0].dashboard, Some(DashboardSite { public: Some(vec!["192.0.2.0/24".into()]), private: Some(vec!["10.0.0.0/8".into()]) }));
        assert_eq!(either(Some(vec!["a".into()]), &[]), Some(vec![]), "anyone, either way");
    }

    #[test]
    fn api_scope() {
        let scope = |yaml| serde_yaml::from_str::<ApiScope>(yaml).unwrap();
        assert!(scope("true").covers("/anything"));
        assert!(!scope("false").covers("/api/x"));
        assert!(!ApiScope::default().covers("/api/x"));
        let paths = scope(r#"["/api/", "/graphql"]"#);
        assert!(paths.covers("/api/v1/users") && paths.covers("/graphql"));
        assert!(!paths.covers("/") && !paths.covers("/apiary") && !paths.covers("/docs/api/"));
        // read in the normal form, as the proxy reads them: path parameters as the origin does
        let normal = |raw| paths.covers(&waf_rules::normal::path(raw));
        assert!(normal("/api;jsessionid=1/v1") && normal("/public/..;/api/x") && normal("/graphql;x"));
        assert!(!normal("/apiary;x/") && !normal("/api;/../docs"));
    }
}
