use serde::Deserialize;
use std::net::IpAddr;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub server: ServerSection,
    pub listeners: Listeners,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub upstream: UpstreamDefaults,
    /// Source IPs dropped right after accept(), before TLS or HTTP parsing.
    #[serde(default)]
    pub blocked_ips: Vec<IpAddr>,
    /// IP reputation lookups. Omit the section to turn them off.
    #[serde(default)]
    pub ip_intel: Option<IpIntelConfig>,
    /// Rule engine. Omit the section to run without rules.
    #[serde(default)]
    pub rules: Option<RulesConfig>,
    pub sites: Vec<SiteConfig>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct RulesConfig {
    /// YAML file with the rules.
    pub path: String,
    /// How often to check the file for changes and reload it. 0 = never.
    #[serde(default = "default_rules_reload_secs")]
    pub reload_secs: u64,
}

fn default_rules_reload_secs() -> u64 {
    2
}

#[derive(Debug, Deserialize)]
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
            error_log: None,
            user: None,
            group: None,
            access_log: false,
        }
    }
}

#[derive(Debug, Deserialize)]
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

#[derive(Debug, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Max wait for the next chunk of request data from a client.
    pub client_read_timeout_secs: u64,
    pub client_write_timeout_secs: u64,
    /// Idle keep-alive connections are closed after this long.
    pub keepalive_timeout_secs: u64,
    /// Requests served per connection before it is closed. 0 = unlimited.
    pub keepalive_requests: u32,
    pub h2_idle_timeout_secs: u64,
    /// 0 = unlimited.
    pub max_request_body_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            client_read_timeout_secs: 15,
            client_write_timeout_secs: 30,
            keepalive_timeout_secs: 60,
            keepalive_requests: 10_000,
            h2_idle_timeout_secs: 120,
            max_request_body_bytes: 0,
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct UpstreamDefaults {
    pub connect_timeout_ms: u64,
    pub read_timeout_secs: u64,
    pub write_timeout_secs: u64,
    pub idle_timeout_secs: u64,
    /// Extra connection attempts (on another backend) when connecting fails.
    pub connect_retries: u8,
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

/// The provider API key is read from the `IPGEO_API_KEY` environment variable.
#[derive(Debug, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct IpIntelConfig {
    /// Shared cache across proxy nodes and restarts. Unset = memory only.
    pub redis_url: Option<String>,
    /// IPs held in process memory.
    pub cache_entries: usize,
    /// How long memory trusts an answer before re-checking Redis.
    pub ram_ttl_secs: u64,
    /// How long an answer is reused before the provider is asked again.
    pub redis_ttl_secs: u64,
    /// IPs waiting for a lookup; beyond this they are skipped and retried later.
    pub queue_size: usize,
    /// IPs per provider request.
    pub batch_size: usize,
    /// How long a batch waits to fill up.
    pub batch_linger_ms: u64,
    /// Hard cap on provider lookups, to bound cost during an attack.
    pub max_lookups_per_minute: usize,
}

impl Default for IpIntelConfig {
    fn default() -> Self {
        Self {
            redis_url: None,
            cache_entries: 500_000,
            ram_ttl_secs: 3600,
            redis_ttl_secs: 7 * 24 * 3600,
            queue_size: 10_000,
            batch_size: 100,
            batch_linger_ms: 50,
            max_lookups_per_minute: 600,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteConfig {
    /// Exact names or `*.example.com` wildcards.
    pub hosts: Vec<String>,
    /// `host:port` backends, load-balanced round-robin.
    pub upstreams: Vec<String>,
    #[serde(default)]
    pub upstream_tls: bool,
    /// SNI / Host verification name for TLS upstreams. Defaults to the first host.
    #[serde(default)]
    pub upstream_sni: Option<String>,
    /// Redirect plain-HTTP requests to HTTPS.
    #[serde(default)]
    pub force_https: bool,
    /// Serve requests whose Host matches no site.
    #[serde(default)]
    pub default: bool,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// PEM file: leaf certificate followed by any intermediates.
    pub cert: String,
    pub key: String,
}

fn yes() -> bool {
    true
}

impl Config {
    pub fn load(path: &str) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
        let cfg: Config = serde_yaml::from_str(&raw).map_err(|e| format!("parse {path}: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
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
        }
        if self.sites.iter().filter(|s| s.default).count() > 1 {
            return Err("more than one site marked `default`".into());
        }
        if !self.listeners.https.is_empty() && self.sites.iter().all(|s| s.tls.is_none()) {
            return Err("https listeners configured but no site has a `tls` certificate".into());
        }
        Ok(())
    }
}
