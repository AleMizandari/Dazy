//! IP reputation from ipgeolocation.io, kept out of the request path.
//!
//! Requests only ever read the in-process cache. Unknown IPs go on a queue; a single
//! background worker drains it in batches, asks Redis and the other servers of the
//! fleet first (one may already know) and the provider last, then tells them the
//! answer.

use log::{info, warn};
use quick_cache::sync::Cache;
use redis::aio::ConnectionManager;
use serde::Deserialize;
use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

const API_URL: &str = "https://api.ipgeolocation.io/v3/ipgeo-bulk";
const API_FIELDS: &str = "location.country_code2,asn.as_number,asn.type,security,time_zone.offset,time_zone.dst_savings";
const API_KEY_ENV: &str = "IPGEO_API_KEY";
/// The provider API key is read from the `IPGEO_API_KEY` environment variable.
#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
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

/// Bump when the stored format changes.
const REDIS_PREFIX: &str = "waf:ip:2:";
/// How long an IP waits before it may be queued again if its lookup got lost.
const PENDING_TTL: Duration = Duration::from_secs(60);
const REDIS_TIMEOUT: Duration = Duration::from_secs(1);

pub mod flag {
    pub const TOR: u16 = 1 << 0;
    pub const PROXY: u16 = 1 << 1;
    pub const RESIDENTIAL_PROXY: u16 = 1 << 2;
    pub const VPN: u16 = 1 << 3;
    pub const RELAY: u16 = 1 << 4;
    pub const ATTACKER: u16 = 1 << 5;
    pub const BOT: u16 = 1 << 6;
    pub const GOOD_BOT: u16 = 1 << 7;
    pub const SPAM: u16 = 1 << 8;
    /// Cloud or hosting network: servers live here, people mostly do not.
    pub const DATACENTER: u16 = 1 << 9;
    pub const CORPORATE_GATEWAY: u16 = 1 << 10;
}

/// Marks an unknown time zone.
const NO_TZ: i16 = i16::MIN;

/// What we keep per IP: a dozen bytes, `Copy`, cheap to hold millions of.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct IpInfo {
    pub flags: u16,
    /// Provider's 0-100 risk score.
    pub threat: u8,
    /// ISO country code, or zeros if unknown.
    pub country: [u8; 2],
    pub asn: u32,
    /// Standard-time offset from UTC where the address is, in minutes.
    pub(crate) tz_offset: i16,
    /// Extra minutes while daylight saving is in force there.
    pub(crate) tz_dst: u8,
}

impl Default for IpInfo {
    fn default() -> Self {
        Self {
            flags: 0,
            threat: 0,
            country: [0, 0],
            asn: 0,
            tz_offset: NO_TZ,
            tz_dst: 0,
        }
    }
}

impl IpInfo {
    /// UTC offsets, in minutes, a clock at this address may show: standard time and
    /// daylight saving time. Both, so a cached answer stays right across the change.
    pub fn tz_offsets(&self) -> Option<[i16; 2]> {
        (self.tz_offset != NO_TZ).then(|| [self.tz_offset, self.tz_offset + self.tz_dst as i16])
    }

    pub fn with_tz(mut self, offset_minutes: i16, dst_minutes: u8) -> Self {
        self.tz_offset = offset_minutes;
        self.tz_dst = dst_minutes;
        self
    }

    pub fn has(&self, flag: u16) -> bool {
        self.flags & flag != 0
    }

    pub fn country(&self) -> Option<&str> {
        std::str::from_utf8(&self.country).ok().filter(|c| c.bytes().all(|b| b.is_ascii_uppercase()))
    }

    /// As Redis and other servers keep it: `flags:threat:country:asn:tz:dst`,
    /// e.g. `221:95:DE:60729:60:60`.
    pub fn encode(&self) -> String {
        format!(
            "{:x}:{}:{}:{}:{}:{}",
            self.flags,
            self.threat,
            self.country().unwrap_or("-"),
            self.asn,
            self.tz_offset,
            self.tz_dst
        )
    }

    pub fn decode(s: &str) -> Option<Self> {
        let mut parts = s.split(':');
        let flags = u16::from_str_radix(parts.next()?, 16).ok()?;
        let threat = parts.next()?.parse().ok()?;
        let country = match parts.next()?.as_bytes() {
            [a, b] => [*a, *b],
            _ => [0, 0],
        };
        let asn = parts.next()?.parse().ok()?;
        let tz_offset = parts.next()?.parse().ok()?;
        let tz_dst = parts.next()?.parse().ok()?;
        Some(Self { flags, threat, country, asn, tz_offset, tz_dst })
    }
}

#[derive(Deserialize, Default, schemars::JsonSchema)]
#[serde(default)]
struct ApiItem {
    location: ApiLocation,
    asn: ApiAsn,
    /// Missing when the provider rejected this entry.
    security: Option<ApiSecurity>,
    time_zone: Option<ApiTimeZone>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct ApiTimeZone {
    /// Hours from UTC in standard time; fractional for half-hour zones.
    offset: f32,
    #[serde(default)]
    dst_savings: f32,
}

#[derive(Deserialize, Default, schemars::JsonSchema)]
#[serde(default)]
struct ApiLocation {
    country_code2: String,
}

#[derive(Deserialize, Default, schemars::JsonSchema)]
#[serde(default)]
struct ApiAsn {
    as_number: String,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize, Default, schemars::JsonSchema)]
#[serde(default)]
struct ApiSecurity {
    threat_score: f32,
    is_tor: bool,
    is_proxy: bool,
    is_residential_proxy: bool,
    is_vpn: bool,
    is_relay: bool,
    is_known_attacker: bool,
    is_bot: bool,
    is_known_good_bot: bool,
    is_spam: bool,
    is_cloud_provider: bool,
    is_corporate_gateway: bool,
}

impl ApiItem {
    fn into_info(self) -> Option<IpInfo> {
        let sec = self.security?;
        let hosting = self.asn.kind.eq_ignore_ascii_case("HOSTING");
        let flags = [
            (sec.is_tor, flag::TOR),
            (sec.is_proxy, flag::PROXY),
            (sec.is_residential_proxy, flag::RESIDENTIAL_PROXY),
            (sec.is_vpn, flag::VPN),
            (sec.is_relay, flag::RELAY),
            (sec.is_known_attacker, flag::ATTACKER),
            (sec.is_bot, flag::BOT),
            (sec.is_known_good_bot, flag::GOOD_BOT),
            (sec.is_spam, flag::SPAM),
            (sec.is_cloud_provider || hosting, flag::DATACENTER),
            (sec.is_corporate_gateway, flag::CORPORATE_GATEWAY),
        ];
        Some(IpInfo {
            flags: flags.iter().filter(|f| f.0).fold(0, |acc, f| acc | f.1),
            threat: sec.threat_score.clamp(0.0, 100.0) as u8,
            country: match self.location.country_code2.as_bytes() {
                [a, b] => [a.to_ascii_uppercase(), b.to_ascii_uppercase()],
                _ => [0, 0],
            },
            asn: self.asn.as_number.trim_start_matches("AS").parse().unwrap_or(0),
            tz_offset: self.time_zone.as_ref().map_or(NO_TZ, |tz| (tz.offset * 60.0).round() as i16),
            tz_dst: self.time_zone.as_ref().map_or(0, |tz| (tz.dst_savings * 60.0).round().clamp(0.0, 255.0) as u8),
        })
    }
}

/// The address reputation is tracked under, or `None` for addresses not worth a lookup.
/// IPv6 is tracked per /64: one subscriber owns the whole block and can rotate through it.
fn cache_key(ip: IpAddr) -> Option<IpAddr> {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            let cgnat = a == 100 && b & 0xc0 == 64;
            let public = !(v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || v4.is_broadcast() || cgnat);
            public.then_some(IpAddr::V4(v4))
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            // global unicast is 2000::/3
            (first & 0xe000 == 0x2000).then(|| IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (!0u128 << 64))))
        }
    }
}

#[derive(Clone, Copy)]
struct Entry {
    /// `None` while the first lookup is still in flight.
    info: Option<IpInfo>,
    expires: Instant,
}

pub type Answers<'a> = Pin<Box<dyn Future<Output = Vec<(IpAddr, IpInfo)>> + Send + 'a>>;

/// Other servers that look addresses up too.
pub trait Peers: Send + Sync {
    /// What they already know of these addresses; whatever comes back in time.
    fn ask(&self, ips: Vec<IpAddr>) -> Answers<'_>;
    fn tell(&self, found: &[(IpAddr, IpInfo)]);
}

/// Request-path handle: a cache read, and at worst a non-blocking queue push.
pub struct IpIntel {
    cache: Cache<IpAddr, Entry>,
    queue: mpsc::Sender<IpAddr>,
    ttl: Duration,
    peers: OnceLock<Arc<dyn Peers>>,
}

impl IpIntel {
    /// Returns the handle for the proxy and the worker to register as a background service.
    pub fn new(cfg: &IpIntelConfig) -> Result<(Arc<Self>, Worker), String> {
        let api_key = std::env::var(API_KEY_ENV)
            .ok()
            .filter(|k| !k.trim().is_empty())
            .ok_or_else(|| format!("ip_intel is configured but {API_KEY_ENV} is not set"))?;
        let redis = match &cfg.redis_url {
            Some(url) => Some(redis::Client::open(url.as_str()).map_err(|e| format!("ip_intel.redis_url: {e}"))?),
            None => None,
        };
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| format!("http client: {e}"))?;

        let (queue, rx) = mpsc::channel(cfg.queue_size.max(1));
        let intel = Arc::new(Self {
            cache: Cache::new(cfg.cache_entries.max(1)),
            queue,
            ttl: Duration::from_secs(cfg.ram_ttl_secs),
            peers: OnceLock::new(),
        });
        let worker = Worker {
            intel: intel.clone(),
            rx: Mutex::new(Some(rx)),
            cfg: cfg.clone(),
            api_key: api_key.trim().to_string(),
            http,
            redis,
        };
        Ok((intel, worker))
    }

    /// Never blocks. `None` means "not known yet" — the answer will be there for a later request.
    pub fn lookup(&self, ip: IpAddr) -> Option<IpInfo> {
        let key = cache_key(ip)?;
        let now = Instant::now();
        let cached = self.cache.get(&key);
        if let Some(entry) = cached {
            if entry.expires > now {
                return entry.info;
            }
        }
        // Unknown or stale: queue a lookup, and keep serving the old answer meanwhile
        let stale = cached.and_then(|e| e.info);
        if self.queue.try_send(key).is_ok() {
            self.cache.insert(key, Entry { info: stale, expires: now + PENDING_TTL });
        }
        stale
    }

    fn store(&self, key: IpAddr, info: IpInfo) {
        self.cache.insert(key, Entry { info: Some(info), expires: Instant::now() + self.ttl });
    }

    /// The answer held for an address, without asking for one.
    pub fn known(&self, ip: IpAddr) -> Option<IpInfo> {
        let entry = self.cache.get(&cache_key(ip)?)?;
        (entry.expires > Instant::now()).then_some(entry.info).flatten()
    }

    /// An answer another server found.
    pub fn learn(&self, ip: IpAddr, info: IpInfo) {
        if let Some(key) = cache_key(ip) {
            self.store(key, info);
        }
    }

    /// Asked before the provider; set once.
    pub fn share_with(&self, peers: Arc<dyn Peers>) {
        let _ = self.peers.set(peers);
    }
}

pub struct Worker {
    intel: Arc<IpIntel>,
    rx: Mutex<Option<mpsc::Receiver<IpAddr>>>,
    cfg: IpIntelConfig,
    api_key: String,
    http: reqwest::Client,
    redis: Option<redis::Client>,
}

/// Caps provider spend: a flood of new IPs must not turn into a flood of paid lookups.
struct Budget {
    per_minute: usize,
    window_start: Instant,
    used: usize,
}

impl Budget {
    fn take(&mut self, wanted: usize) -> usize {
        if self.window_start.elapsed() >= Duration::from_secs(60) {
            self.window_start = Instant::now();
            self.used = 0;
        }
        let granted = wanted.min(self.per_minute - self.used.min(self.per_minute));
        self.used += granted;
        granted
    }
}

fn redis_key(ip: &IpAddr) -> String {
    format!("{REDIS_PREFIX}{ip}")
}

impl Worker {
    pub async fn run(&self, mut shutdown: watch::Receiver<bool>) {
        let Some(mut rx) = self.rx.lock().unwrap().take() else {
            return;
        };
        let linger = Duration::from_millis(self.cfg.batch_linger_ms);
        let batch_size = self.cfg.batch_size.clamp(1, 1000);
        let mut budget = Budget {
            per_minute: self.cfg.max_lookups_per_minute,
            window_start: Instant::now(),
            used: 0,
        };
        let mut redis: Option<ConnectionManager> = None;
        let mut redis_retry_at = Instant::now();
        let mut api_retry_at = Instant::now();

        loop {
            let first = tokio::select! {
                ip = rx.recv() => match ip {
                    Some(ip) => ip,
                    None => return,
                },
                _ = shutdown.changed() => return,
            };
            // Give the batch a moment to fill
            let mut batch = HashSet::from([first]);
            let deadline = tokio::time::Instant::now() + linger;
            while batch.len() < batch_size {
                match tokio::time::timeout_at(deadline, rx.recv()).await {
                    Ok(Some(ip)) => batch.insert(ip),
                    _ => break,
                };
            }
            let mut unknown: Vec<IpAddr> = batch.into_iter().collect();

            if let Some(client) = &self.redis {
                if redis.is_none() && Instant::now() >= redis_retry_at {
                    match timeout(REDIS_TIMEOUT * 2, ConnectionManager::new(client.clone())).await {
                        Ok(Ok(conn)) => {
                            info!("ip intel: connected to redis");
                            redis = Some(conn);
                        }
                        Ok(Err(e)) => warn!("ip intel: redis unavailable, using memory only: {e}"),
                        Err(_) => warn!("ip intel: redis connect timed out, using memory only"),
                    }
                    redis_retry_at = Instant::now() + Duration::from_secs(30);
                }
            }

            if let Some(conn) = &mut redis {
                let keys: Vec<String> = unknown.iter().map(redis_key).collect();
                let cmd = redis::cmd("MGET").arg(&keys).to_owned();
                let found: Option<Vec<Option<String>>> =
                    timeout(REDIS_TIMEOUT, cmd.query_async(conn)).await.ok().and_then(|r| r.ok());
                if let Some(found) = found.filter(|f| f.len() == unknown.len()) {
                    let mut misses = Vec::new();
                    for (ip, value) in unknown.iter().zip(found) {
                        match value.as_deref().and_then(IpInfo::decode) {
                            Some(info) => self.intel.store(*ip, info),
                            None => misses.push(*ip),
                        }
                    }
                    unknown = misses;
                }
            }

            if let (Some(peers), false) = (self.intel.peers.get(), unknown.is_empty()) {
                let mut found = HashSet::new();
                for (ip, info) in peers.ask(unknown.clone()).await {
                    self.intel.learn(ip, info);
                    found.insert(ip);
                }
                unknown.retain(|ip| !found.contains(ip));
            }

            // Whatever the budget does not cover stays pending and is retried later
            unknown.truncate(budget.take(unknown.len()));
            if unknown.is_empty() || Instant::now() < api_retry_at {
                continue;
            }
            let fresh = match self.fetch(&unknown).await {
                Ok(fresh) => fresh,
                Err(e) => {
                    warn!("ip intel: provider lookup failed for {} address(es): {e}", unknown.len());
                    api_retry_at = Instant::now() + Duration::from_secs(30);
                    continue;
                }
            };

            let mut pipe = redis::pipe();
            for (ip, info) in &fresh {
                self.intel.store(*ip, *info);
                pipe.cmd("SET").arg(redis_key(ip)).arg(info.encode()).arg("EX").arg(self.cfg.redis_ttl_secs).ignore();
            }
            if let Some(peers) = self.intel.peers.get() {
                peers.tell(&fresh);
            }
            if let (Some(conn), false) = (&mut redis, fresh.is_empty()) {
                let saved = timeout(REDIS_TIMEOUT, pipe.query_async::<()>(conn)).await;
                if !matches!(saved, Ok(Ok(()))) {
                    warn!("ip intel: could not save {} result(s) to redis", fresh.len());
                }
            }
        }
    }

    /// One bulk request for the whole batch. Entries the provider rejects are simply absent.
    async fn fetch(&self, ips: &[IpAddr]) -> Result<Vec<(IpAddr, IpInfo)>, String> {
        let body = serde_json::json!({ "ips": ips.iter().map(|ip| ip.to_string()).collect::<Vec<_>>() });
        let resp = self
            .http
            .post(API_URL)
            .query(&[("apiKey", self.api_key.as_str()), ("include", "security"), ("fields", API_FIELDS)])
            .json(&body)
            .send()
            .await
            // the URL carries the API key; keep it out of the logs
            .map_err(|e| e.without_url().to_string())?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| e.without_url().to_string())?;
        if !status.is_success() {
            let snippet: String = text.chars().take(200).collect();
            return Err(format!("HTTP {status}: {snippet}"));
        }
        let items: Vec<ApiItem> = serde_json::from_str(&text).map_err(|e| format!("bad response: {e}"))?;
        if items.len() != ips.len() {
            return Err(format!("asked for {} addresses, got {} results", ips.len(), items.len()));
        }
        // Results come back in request order
        Ok(ips.iter().zip(items).filter_map(|(ip, item)| Some((*ip, item.into_info()?))).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redis_format_round_trip() {
        let info = IpInfo {
            flags: flag::TOR | flag::ATTACKER | flag::DATACENTER,
            threat: 95,
            country: *b"DE",
            asn: 60729,
            tz_offset: 60,
            tz_dst: 60,
        };
        assert_eq!(info.encode(), "221:95:DE:60729:60:60");
        assert_eq!(info.tz_offsets(), Some([60, 120]));
        assert_eq!(IpInfo::default().tz_offsets(), None);
        assert_eq!(IpInfo::decode(&info.encode()), Some(info));

        let unknown_country = IpInfo::default();
        assert_eq!(IpInfo::decode(&unknown_country.encode()), Some(unknown_country));
        assert_eq!(IpInfo::decode("garbage"), None);
    }

    #[test]
    fn provider_response() {
        // Shape of a real v3/ipgeo-bulk reply: one hit, one rejected entry
        let json = r#"[
            {"ip":"66.249.66.1","location":{"country_code2":"US"},"asn":{"as_number":"AS15169","type":"HOSTING"},
             "security":{"threat_score":15,"is_tor":false,"is_bot":true,"is_known_good_bot":true,"is_cloud_provider":true,"bot_type":"search_engine"},
             "time_zone":{"offset":-8,"dst_savings":1}},
            {"message":"Provided domain or service name 'x' doesn't resolve to any IP address."}
        ]"#;
        let items: Vec<ApiItem> = serde_json::from_str(json).unwrap();
        let infos: Vec<_> = items.into_iter().map(ApiItem::into_info).collect();
        assert_eq!(
            infos[0],
            Some(IpInfo {
                flags: flag::BOT | flag::GOOD_BOT | flag::DATACENTER,
                threat: 15,
                country: *b"US",
                asn: 15169,
                tz_offset: -480,
                tz_dst: 60,
            })
        );
        assert_eq!(infos[1], None);
    }

    #[test]
    fn which_addresses_get_looked_up() {
        let key = |s: &str| cache_key(s.parse().unwrap()).map(|ip| ip.to_string());
        assert_eq!(key("8.8.8.8").as_deref(), Some("8.8.8.8"));
        assert_eq!(key("::ffff:8.8.8.8").as_deref(), Some("8.8.8.8"));
        // one entry per IPv6 /64
        assert_eq!(key("2001:db8:1:2:aaaa:bbbb:cccc:dddd").as_deref(), Some("2001:db8:1:2::"));
        for local in ["127.0.0.1", "10.1.2.3", "192.168.1.1", "100.64.0.1", "169.254.1.1", "::1", "fe80::1", "fd00::1"] {
            assert_eq!(key(local), None, "{local}");
        }
    }

    #[test]
    fn budget_caps_lookups_per_minute() {
        let mut budget = Budget { per_minute: 10, window_start: Instant::now(), used: 0 };
        assert_eq!(budget.take(7), 7);
        assert_eq!(budget.take(7), 3);
        assert_eq!(budget.take(7), 0);
    }
}
