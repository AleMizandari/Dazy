//! DDoS shield: the first, cheapest decision about a connection or a request, taken
//! before rate-limit rules, bot checks and content inspection spend anything on it.
//!
//! Two layers, both answered from memory in a few hundred nanoseconds:
//! - connections ([`Shield::check_connection`]), at accept time and before TLS: new
//!   connections per address and per network, bans, an optional global accept cap;
//! - requests ([`Shield::check`]), once per request before anything else: requests per
//!   address and per network, strikes that turn into growing bans, and attack mode.
//!
//! Attack mode is adaptive, per site and for all sites together: a site is under attack
//! when its current rate is far above its own baseline and above an absolute floor (or
//! above an absolute ceiling). While it is, limits tighten, clients that have not proven
//! themselves are challenged, and the values that carry the surge (one TLS fingerprint,
//! one path, ...) are throttled by themselves: how a botnet rotating through thousands of
//! addresses is recognised.
//!
//! State is bounded (`quick_cache` evicts what is used least), updates are atomic
//! compare-and-swap on per-client words, and counters shared by every request are
//! striped by thread. Time is always passed in, never read, so all of it is testable.
//! [`Shield::tick`] must be called about once a second: it rolls windows, moves the
//! baselines, decides attacks and sweeps expired bans.

mod bucket;
mod config;
mod detect;
mod heavy;
mod net;
pub use net::{AllowList, Prefixes};

pub use config::{
    AttackConfig, BanConfig, CapacityConfig, ConnectionConfig, HandshakeConfig, HeavyHitterConfig, Rate, RequestConfig,
    ShieldConfig,
};
pub use heavy::Dimension;

use arc_swap::ArcSwap;
use bucket::{Bucket, Strikes};
use detect::{Change, Detector, Thresholds};
use heavy::{Analysis, Flag, Label, Sample, Tracker};
use quick_cache::sync::Cache;
use std::cell::Cell;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Why a connection or request was not simply allowed. `as_str` is meant for logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    /// The address is banned.
    Banned,
    /// Its network is banned: whoever in it has not proven itself is challenged.
    NetworkBanned,
    /// Too many new connections from the address.
    ConnectionRate,
    /// Too many new connections from its network.
    NetworkConnectionRate,
    /// Too many new connections overall.
    GlobalConnectionRate,
    /// The address holds too many open connections.
    TooManyConnections,
    /// Too many requests from the address.
    IpRate,
    /// Too many requests from its network.
    NetworkRate,
    /// The site is under attack and the client has not proven itself.
    Attack,
    /// All sites together are under attack and the client has not proven itself.
    GlobalAttack,
    /// During an attack, this value carries a disproportionate part of the surge.
    AttackIp,
    AttackNetwork,
    AttackJa4,
    AttackUserAgent,
    AttackPath,
    /// Too many handshakes with a fingerprint known not to be a browser.
    HandshakeRate,
    /// Too many requests from the address that the cache could not answer.
    CacheMissRate,
    /// The path is being cache-busted and the client has not proven itself.
    CacheBusting,
    /// The address sent a request body too slowly, or stopped sending it.
    SlowBody,
    /// The address opened a connection and did not finish its TLS handshake.
    Handshake,
    /// During a flood, the address opened a connection and sent no request on it.
    EmptyConnection,
    /// The address tried to send more request bodies at once, or have more of
    /// them held, than one address may.
    Uploads,
    /// The address keeps asking for the sensor's own paths in ways its script never does.
    SensorMisuse,
}

impl Reason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Banned => "banned",
            Self::NetworkBanned => "net-banned",
            Self::ConnectionRate => "conn-rate",
            Self::NetworkConnectionRate => "net-conn-rate",
            Self::GlobalConnectionRate => "global-conn-rate",
            Self::TooManyConnections => "too-many-connections",
            Self::IpRate => "ip-rate",
            Self::NetworkRate => "net-rate",
            Self::Attack => "attack",
            Self::GlobalAttack => "global-attack",
            Self::AttackIp => "attack-ip",
            Self::AttackNetwork => "attack-net",
            Self::AttackJa4 => "attack-ja4",
            Self::AttackUserAgent => "attack-ua",
            Self::AttackPath => "attack-path",
            Self::HandshakeRate => "handshake-rate",
            Self::CacheMissRate => "cache-miss-rate",
            Self::CacheBusting => "cache-busting",
            Self::SlowBody => "slow-body",
            Self::Handshake => "handshake",
            Self::EmptyConnection => "empty-connection",
            Self::Uploads => "uploads",
            Self::SensorMisuse => "sensor-misuse",
        }
    }

    fn of(dim: Dimension) -> Self {
        match dim {
            Dimension::Ip => Self::AttackIp,
            Dimension::Network => Self::AttackNetwork,
            Dimension::Ja4 => Self::AttackJa4,
            Dimension::UserAgent => Self::AttackUserAgent,
            Dimension::Path => Self::AttackPath,
        }
    }
}

/// What to do with a connection or request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Go on to the next layer.
    Allow,
    /// Serve the browser challenge instead, unless the client passes it.
    Challenge { reason: Reason },
    /// Refuse with 429 and `Retry-After`.
    Throttle { retry_after: Duration, reason: Reason },
    /// Close the connection without an answer.
    Drop { reason: Reason },
}

impl Decision {
    pub fn reason(&self) -> Option<Reason> {
        match self {
            Self::Allow => None,
            Self::Challenge { reason } | Self::Throttle { reason, .. } | Self::Drop { reason } => Some(*reason),
        }
    }

    pub fn is_allow(&self) -> bool {
        matches!(self, Self::Allow)
    }

    /// At accept time there is nothing to send a 429 on.
    fn dropped(self) -> Self {
        match self {
            Self::Throttle { reason, .. } => Self::Drop { reason },
            d => d,
        }
    }
}

/// Addresses whose requests a rule lets past the shield, tracked for their one limit.
const EXCEPTED_TRACKED: usize = 50_000;

/// What the shield needs to know about a request.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    pub ip: IpAddr,
    /// The configured site the request is for (its name, not the raw Host header, which
    /// clients can fill with anything).
    pub site: &'a str,
    pub method: &'a str,
    /// Path without the query string; a query is cut off here if present.
    pub path: &'a str,
    /// JA4 fingerprint of the TLS client hello, if the connection is TLS.
    pub ja4: Option<&'a str>,
    pub user_agent: Option<&'a str>,
    /// The client carries a valid challenge pass, or is known good otherwise (a verified
    /// crawler). Never challenged and never throttled as a heavy hitter; per-address
    /// limits still apply.
    pub verified: bool,
    /// A page a browser asks for, where a person can be shown the challenge.
    /// What cannot be shown it runs out of patience sooner when it carries
    /// what the flood is throttled by (`attack.flagged_cost`).
    pub page: bool,
    /// For a path the site declares as an API. Its programs can never pass the
    /// challenge, so an attack alone does not refuse them: the tightened limits,
    /// the heavy hitters' throttling and bans hold for them as for anyone.
    pub api: bool,
    /// A rule lets it past the shield: no limit, ban or attack holds for it, and it
    /// counts towards none, save for `requests.excepted_per_ip`.
    pub excepted: bool,
}

/// A TLS handshake, as far as the shield cares, when its ClientHello arrives.
#[derive(Debug, Clone, Copy)]
pub struct Handshake<'a> {
    /// The configured site the SNI names, if any.
    pub site: Option<&'a str>,
    pub ja4: &'a str,
    /// A stack people's browsers use: never judged here.
    pub browser: bool,
    /// A stack known not to be a browser: a library, a tool, a bot.
    pub tool: bool,
}

/// A request that missed the cache, for `Shield::check_miss`.
#[derive(Debug, Clone, Copy)]
pub struct Miss<'a> {
    pub ip: IpAddr,
    pub site: &'a str,
    /// Without the query string.
    pub path: &'a str,
    pub has_query: bool,
    /// As in `Request::verified`.
    pub verified: bool,
}

/// Misses with a query string on one path, counted in windows of seconds.
#[derive(Default)]
struct PathMisses {
    /// The second the window started, plus one (0: never).
    window_start: AtomicU32,
    count: AtomicU32,
    guarded_until: AtomicU32,
}

impl PathMisses {
    /// Counts one more and says how many the window holds now.
    fn count(&self, now_s: u32, window_s: u32) -> u32 {
        let start = self.window_start.load(Relaxed);
        if now_s.wrapping_sub(start) >= window_s && self.window_start.compare_exchange(start, now_s, Relaxed, Relaxed).is_ok() {
            self.count.store(0, Relaxed);
        }
        self.count.fetch_add(1, Relaxed) + 1
    }
}

/// Attack state and rates of one site, or of all of them.
#[derive(Debug, Clone)]
pub struct ScopeStatus {
    pub under_attack: bool,
    pub attack_since: Option<Instant>,
    /// Current rate (requests per second, averaged over `attack.fast_secs`).
    pub rate: f64,
    /// Normal rate (averaged over `attack.baseline_secs`; frozen during an attack).
    pub baseline: f64,
    /// Rate above which the scope goes under attack.
    pub threshold: f64,
    /// Values being throttled.
    pub throttled: Vec<HeavyHitter>,
}

/// Changes kept for a firewall that has not taken them; past this, it misses
/// some, and the shield still refuses them itself.
const MAX_BAN_CHANGES: usize = 100_000;

/// A ban imposed or lifted, as a firewall is told of it. Bans of clients only:
/// an IPv4 address (prefix 32) or an IPv6 /64.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BanChange {
    /// Banned for `secs`.
    Imposed { addr: IpAddr, prefix: u8, secs: u64 },
    Lifted { addr: IpAddr, prefix: u8 },
}

/// A ban as other servers are told of it: an address, or a network at this
/// shield's prefix length, for `secs` more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharedBan {
    pub addr: IpAddr,
    pub network: bool,
    pub secs: u32,
}

/// A value seen often in the last heavy-hitter window.
#[derive(Debug, Clone, PartialEq)]
pub struct HeavyHitter {
    pub dimension: Dimension,
    /// The value, cut to 39 bytes; an address or `network/prefix` for those dimensions.
    pub value: String,
    /// Estimated requests per second (a lower bound).
    pub rate: f64,
    /// Share of the scope's sampled requests.
    pub share: f64,
    /// Being throttled during the current attack.
    pub throttled: bool,
}

/// What the shield holds about one client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClientStatus {
    /// On the allow list: never limited.
    pub allowed: bool,
    /// Strikes within the current strike window.
    pub strikes: u32,
    /// Time left on the address's ban.
    pub banned_for: Option<Duration>,
    /// Bans the address received within `bans.memory_secs`, the current one included.
    pub bans: u32,
    /// Time left on its network's ban.
    pub network_banned_for: Option<Duration>,
    /// Connections it holds open, as counted by [`Shield::open_connection`].
    pub open_connections: u32,
}

/// Holds one slot of the open-connection counts (the address's, its network's
/// and everyone's); dropping it frees them.
pub struct ConnectionGuard(Option<(Arc<Entry>, Arc<Entry>, Arc<AtomicU32>)>);

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        if let Some((client, network, all)) = &self.0 {
            client.open.fetch_sub(1, Relaxed);
            network.open.fetch_sub(1, Relaxed);
            all.fetch_sub(1, Relaxed);
        }
    }
}

/// Takes one of at most `max` slots (0: no limit).
fn take_slot(open: &AtomicU32, max: u32) -> bool {
    if open.fetch_add(1, Relaxed) >= max && max > 0 {
        open.fetch_sub(1, Relaxed);
        return false;
    }
    true
}

/// Everything kept per address and per network.
#[derive(Default)]
struct Entry {
    conn: Bucket,
    req: Bucket,
    /// Requests the cache should have answered and did not.
    miss: Bucket,
    strikes: Strikes,
    /// Refusals during an attack that the client may still take without a strike.
    unproven: Bucket,
    open: AtomicU32,
}

#[derive(Debug, Clone, Copy)]
struct Ban {
    until_ms: u64,
    /// Bans before this one, within the memory period.
    level: u32,
    why: Why,
}

/// Why an address or network is banned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// Strikes: it kept going over a limit, the last time this one.
    Strikes(Reason),
    /// During an attack it kept being refused without proving itself.
    Unproven,
    /// Another server of the fleet banned it: the one of this id.
    Fleet(u64),
    /// Someone banned it by hand.
    Manual,
}

/// A ban in force, as [`Shield::bans`] lists it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BanInfo {
    pub addr: IpAddr,
    pub prefix: u8,
    pub network: bool,
    pub why: Why,
    pub left: Duration,
    /// Bans before this one, within the memory period.
    pub level: u32,
}

/// An address, or a network (`true`) at the configured prefix length.
type BanKey = (u128, bool);

const FILTER_WORDS: usize = 1024;

/// One bit per hashed ban key (64 Ki bits): a clear bit spares the ban table lookup,
/// which is what almost every request and connection gets. Bits are set when a ban is
/// imposed and cleared only by the sweep, both under `Shield::ban_lock`, so a ban in the
/// table always has its bit set.
struct BanFilter(Box<[AtomicU64]>);

impl BanFilter {
    fn new() -> Self {
        Self((0..FILTER_WORDS).map(|_| AtomicU64::new(0)).collect())
    }

    fn bit(key: BanKey) -> (usize, u64) {
        let h = (key.0 as u64 ^ (key.0 >> 64) as u64 ^ key.1 as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let i = (h >> 48) as usize;
        (i / 64, 1 << (i % 64))
    }

    fn may_contain(&self, key: BanKey) -> bool {
        let (word, bit) = Self::bit(key);
        self.0[word].load(Relaxed) & bit != 0
    }

    fn set(&self, key: BanKey) {
        let (word, bit) = Self::bit(key);
        self.0[word].fetch_or(bit, Relaxed);
    }

    fn rebuild(&self, keys: impl Iterator<Item = BanKey>) {
        let mut words = vec![0u64; FILTER_WORDS];
        for key in keys {
            let (word, bit) = Self::bit(key);
            words[word] |= bit;
        }
        for (w, new) in self.0.iter().zip(words) {
            w.store(new, Relaxed);
        }
    }
}

const HIT_STRIPES: usize = 16;

#[repr(align(128))]
#[derive(Default)]
struct Padded(AtomicU64);

/// A counter every request increments: one cache line per stripe, so threads do not
/// fight over it.
#[derive(Default)]
struct Striped([Padded; HIT_STRIPES]);

impl Striped {
    fn add(&self) {
        self.0[stripe() % HIT_STRIPES].0.fetch_add(1, Relaxed);
    }

    fn take(&self) -> u64 {
        self.0.iter().map(|p| p.0.swap(0, Relaxed)).sum()
    }
}

static NEXT_THREAD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static LOCAL: (usize, Cell<u64>) = {
        let i = NEXT_THREAD.fetch_add(1, Relaxed);
        (i, Cell::new((i as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1))
    };
}

fn stripe() -> usize {
    LOCAL.with(|l| l.0)
}

/// Thread-local xorshift: sampling and probabilistic admission must not share state.
fn random() -> u32 {
    LOCAL.with(|l| {
        let mut x = l.1.get();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        l.1.set(x);
        (x >> 32) as u32
    })
}

/// What attack detection has learned of the usual load, in requests (and new
/// connections) per second.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct Baselines {
    pub all: f64,
    pub connections: f64,
    pub sites: HashMap<String, f64>,
}

/// One site, or all of them.
struct Scope {
    hits: Striped,
    attacking: AtomicBool,
    since_ms: AtomicU64,
    fast: AtomicU64,
    baseline: AtomicU64,
    threshold: AtomicU64,
    /// One request in this many is counted by the heavy-hitter tracker; 0 = none.
    sample_every: AtomicU32,
    tracker: Tracker,
    flags: ArcSwap<Vec<Flag>>,
    /// Only `tick` and status reads take it.
    state: Mutex<ScopeState>,
}

struct ScopeState {
    detector: Detector,
    analysis: Analysis,
    window_start_ms: u64,
}

impl Scope {
    fn new(now_ms: u64, sample_every: u32) -> Self {
        Self {
            hits: Striped::default(),
            attacking: AtomicBool::new(false),
            since_ms: AtomicU64::new(0),
            fast: AtomicU64::new(0),
            baseline: AtomicU64::new(0),
            threshold: AtomicU64::new(0),
            sample_every: AtomicU32::new(sample_every),
            tracker: Tracker::default(),
            flags: ArcSwap::from_pointee(Vec::new()),
            state: Mutex::new(ScopeState {
                detector: Detector::default(),
                analysis: Analysis::default(),
                window_start_ms: now_ms,
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, ScopeState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

struct Clock {
    last_ms: u64,
    last_sweep_ms: u64,
}

/// The shield. Share one per process (`Arc<Shield>`); every method takes `&self`.
pub struct Shield {
    cfg: ShieldConfig,
    allow: AllowList,
    prefixes: Prefixes,
    site_thresholds: Thresholds,
    global_thresholds: Thresholds,
    connection_thresholds: Thresholds,
    epoch: Instant,
    clients: Cache<u128, Arc<Entry>>,
    networks: Cache<u128, Arc<Entry>>,
    bans: Cache<BanKey, Ban>,
    ban_filter: BanFilter,
    /// Connections open now, from everyone not on the allow list.
    open: Arc<AtomicU32>,
    /// Serialises changes to `bans` with the sweep that rebuilds `ban_filter`.
    ban_lock: Mutex<()>,
    /// Bans imposed and lifted since they were last taken, for a firewall to
    /// follow; `None` until one asks.
    ban_changes: Mutex<Option<Vec<BanChange>>>,
    /// Bans this shield imposed itself since they were last taken, for other
    /// servers; `None` until one asks.
    shared_bans: Mutex<Option<Vec<SharedBan>>>,
    accepts: Bucket,
    global: Scope,
    /// New connections from everyone: a flood of them, or of handshakes,
    /// needs no requests to cost the proxy.
    connections: Scope,
    /// When the ban table was last cleared of expired bans to make room.
    bans_purged_ms: AtomicU64,
    sites: ArcSwap<HashMap<Box<str>, Arc<Scope>>>,
    adding_site: Mutex<()>,
    any_attack: AtomicBool,
    /// Sites' usual loads from before a restart, taken as each site is first seen.
    resumed_sites: Mutex<HashMap<Box<str>, f64>>,
    /// Misses with a query string per site and path, for cache busting.
    paths: Cache<u64, Arc<PathMisses>>,
    /// Handshakes per TLS fingerprint known not to be a browser.
    fingerprints: Cache<u64, Arc<Bucket>>,
    /// Requests let past the shield by a rule, per address.
    excepted: Cache<u128, Arc<Bucket>>,
    /// Randomly seeded, so clients cannot make their values collide on purpose.
    hasher: RandomState,
    clock: Mutex<Clock>,
}

impl std::fmt::Debug for Shield {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shield")
            .field("clients", &self.clients.len())
            .field("networks", &self.networks.len())
            .field("bans", &self.bans.len())
            .finish_non_exhaustive()
    }
}

impl Shield {
    /// `now` is the start of the shield's clock; every later `now` must not be earlier.
    pub fn new(cfg: ShieldConfig, now: Instant) -> Result<Self, String> {
        cfg.validate()?;
        let calm_sample = if cfg.heavy_hitters.enabled { cfg.heavy_hitters.calm_sample } else { 0 };
        let cap = &cfg.capacity;
        Ok(Self {
            allow: AllowList::parse(&cfg.allow)?,
            prefixes: cfg.prefixes(),
            site_thresholds: Thresholds::site(&cfg.attack),
            global_thresholds: Thresholds::global(&cfg.attack),
            connection_thresholds: Thresholds::connections(&cfg.attack),
            epoch: now,
            clients: Cache::new(cap.clients),
            networks: Cache::new(cap.networks),
            bans: Cache::new(cap.bans),
            ban_filter: BanFilter::new(),
            open: Arc::default(),
            ban_lock: Mutex::new(()),
            ban_changes: Mutex::new(None),
            shared_bans: Mutex::new(None),
            accepts: Bucket::default(),
            global: Scope::new(0, calm_sample),
            connections: Scope::new(0, 0),
            bans_purged_ms: AtomicU64::new(0),
            sites: ArcSwap::from_pointee(HashMap::new()),
            adding_site: Mutex::new(()),
            any_attack: AtomicBool::new(false),
            resumed_sites: Mutex::default(),
            paths: Cache::new(cap.paths),
            fingerprints: Cache::new(cap.fingerprints.max(1)),
            excepted: Cache::new(EXCEPTED_TRACKED),
            hasher: RandomState::new(),
            clock: Mutex::new(Clock {
                last_ms: 0,
                last_sweep_ms: 0,
            }),
            cfg,
        })
    }

    pub fn config(&self) -> &ShieldConfig {
        &self.cfg
    }

    fn ms(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.epoch).as_millis() as u64
    }

    /// For `ConnectionFilter::should_accept`: `false` means close the socket now.
    pub fn should_accept(&self, ip: IpAddr, now: Instant) -> bool {
        self.check_connection(ip, now).is_allow()
    }

    /// A new connection, right after accept. Returns `Allow` or `Drop`.
    pub fn check_connection(&self, ip: IpAddr, now: Instant) -> Decision {
        let now_ms = self.ms(now);
        let addr = net::canonical(ip);
        if self.allow.contains(addr) {
            return Decision::Allow;
        }
        let net = self.prefixes.network(addr);
        let addr = net::client(addr);
        // A banned network's connections are taken: its people are let in
        // through the challenge, which needs one (see `check`)
        let banned = self.banned(addr, net, now_ms);
        if banned == Some(Reason::Banned) {
            return Decision::Drop { reason: Reason::Banned };
        }
        let f = if self.any_attack.load(Relaxed) { self.cfg.attack.tighten_factor } else { 1.0 };
        let c = &self.cfg.connections;
        let client = self.client(addr);
        if client.conn.take(now_ms, c.per_ip.per_sec / f, c.per_ip.burst / f, 1.0).is_err() {
            return self.refuse(&client, (addr, false), now_ms, Duration::ZERO, Reason::ConnectionRate).dropped();
        }
        let network = self.network(net);
        if network.conn.take(now_ms, c.per_network.per_sec / f, c.per_network.burst / f, 1.0).is_err() {
            // banned already: what it may open together still holds
            if banned.is_some() {
                return Decision::Drop { reason: Reason::NetworkConnectionRate };
            }
            return self
                .refuse(&network, (net, true), now_ms, Duration::ZERO, Reason::NetworkConnectionRate)
                .dropped();
        }
        if let Some(g) = &c.global {
            if self.accepts.take(now_ms, g.per_sec, g.burst, 1.0).is_err() {
                return Decision::Drop {
                    reason: Reason::GlobalConnectionRate,
                };
            }
        }
        self.connections.hits.add();
        Decision::Allow
    }

    /// A connection closed without a request on it. Browsers open one ahead
    /// of time now and then, so this counts only during an attack: then it
    /// is a strike, and an address that floods handshakes is banned after a
    /// few, whichever browser's TLS stack it copies.
    pub fn empty_connection(&self, ip: IpAddr, now: Instant) -> Decision {
        if !self.any_attack.load(Relaxed) {
            return Decision::Allow;
        }
        self.strike(ip, Reason::EmptyConnection, now)
    }

    /// A TLS handshake for a name that is not served here, or for none. Now and
    /// then it is a strike like any that comes to nothing. In a flood of
    /// connections each one also costs patience, however many come in a second.
    pub fn nameless_handshake(&self, ip: IpAddr, now: Instant) -> Decision {
        let addr = net::canonical(ip);
        if self.connections.attacking.load(Relaxed) && !self.allow.contains(addr) {
            let addr = net::client(addr);
            let refusal = Decision::Drop { reason: Reason::Handshake };
            let decision = self.unproven(&self.client(addr), addr, self.ms(now), refusal, self.cfg.attack.flagged_cost);
            if decision != refusal {
                return decision;
            }
        }
        self.strike(ip, Reason::Handshake, now)
    }

    /// Counts a connection as open for as long as the guard lives; `None` when the
    /// address already holds `connections.max_open_per_ip`. Pingora has no hook on
    /// connection close, so this belongs around the per-connection handler.
    pub fn open_connection(&self, ip: IpAddr) -> Option<ConnectionGuard> {
        let addr = net::canonical(ip);
        let c = &self.cfg.connections;
        if self.allow.contains(addr) || (c.max_open_per_ip == 0 && c.max_open_per_network == 0 && c.max_open == 0) {
            return Some(ConnectionGuard(None));
        }
        if !take_slot(&self.open, c.max_open) {
            return None;
        }
        let network = self.network(self.prefixes.network(addr));
        if !take_slot(&network.open, c.max_open_per_network) {
            self.open.fetch_sub(1, Relaxed);
            return None;
        }
        let client = self.client(net::client(addr));
        if !take_slot(&client.open, c.max_open_per_ip) {
            network.open.fetch_sub(1, Relaxed);
            self.open.fetch_sub(1, Relaxed);
            return None;
        }
        Some(ConnectionGuard(Some((client, network, self.open.clone()))))
    }

    /// How full the proxy is with open connections: 0 when few or uncapped, 1 at
    /// `connections.max_open`. An atomic load.
    pub fn connection_pressure(&self) -> f32 {
        match self.cfg.connections.max_open {
            0 => 0.0,
            max => self.open.load(Relaxed) as f32 / max as f32,
        }
    }

    /// A request, before anything else looks at it.
    pub fn check(&self, req: &Request, now: Instant) -> Decision {
        let now_ms = self.ms(now);
        let addr = net::canonical(req.ip);
        if self.allow.contains(addr) {
            return Decision::Allow;
        }
        let net = self.prefixes.network(addr);
        let addr = net::client(addr);
        if req.excepted {
            let rate = &self.cfg.requests.excepted_per_ip;
            let fresh = || Ok::<_, std::convert::Infallible>(Arc::<Bucket>::default());
            let Ok(bucket) = self.excepted.get_or_insert_with(&addr, fresh);
            return match bucket.take(now_ms, rate.per_sec, rate.burst, 1.0) {
                Ok(_) => Decision::Allow,
                Err(retry_after) => Decision::Throttle { retry_after, reason: Reason::IpRate },
            };
        }

        let sites = self.sites.load();
        let added;
        let site = match sites.get(req.site) {
            Some(s) => Some(&**s),
            None => {
                added = self.add_site(req.site, now_ms);
                added.as_deref()
            }
        };
        // Banned clients are turned away for next to nothing, whatever the
        // attack state: they are not load, and must not keep an attack going.
        let banned = self.banned(addr, net, now_ms);
        if banned == Some(Reason::Banned) {
            return Decision::Drop { reason: Reason::Banned };
        }
        let site_attack = site.is_some_and(|s| s.attacking.load(Relaxed));
        let global_attack = self.global.attacking.load(Relaxed);
        let attack = site_attack || global_attack;
        // Limits tighten during an attack for whoever has not proven itself.
        // A client that has keeps the ordinary ones: an office behind one
        // address, all of it verified, would be banned by the tighter ones.
        let f = if attack && !req.verified { self.cfg.attack.tighten_factor } else { 1.0 };
        let r = &self.cfg.requests;
        let cost = match req.method {
            "GET" | "HEAD" | "OPTIONS" => 1.0,
            _ => r.unsafe_method_cost as f64,
        };
        let client = self.client(addr);
        if let Err(wait) = client.req.take(now_ms, r.per_ip.per_sec / f, r.per_ip.burst / f, cost) {
            if attack && !req.verified {
                let throttle = Decision::Throttle { retry_after: wait, reason: Reason::IpRate };
                return self.unproven(&client, addr, now_ms, throttle, 1.0);
            }
            return self.refuse(&client, (addr, false), now_ms, wait, Reason::IpRate);
        }
        // What one address sends over its own limit is dealt with above, and
        // is no sign of an attack: one address could otherwise put a site
        // under attack for everyone. All that is within it counts as load.
        self.global.hits.add();
        if let Some(s) = site {
            s.hits.add();
        }
        self.sample(req, addr, net, site);
        // A banned network is an office, a carrier's shared address range, a
        // hosting block: the flood came from it, and so do people. Each address
        // in it keeps its own limits and bans, above; beyond that, whoever has
        // not proven itself is asked to, and whoever has goes on.
        if banned == Some(Reason::NetworkBanned) {
            if !req.verified {
                // the challenge page is an answer too, and the network's limit
                // still holds for them all together
                let network = self.network(net);
                if let Err(retry_after) = network.req.take(now_ms, r.per_network.per_sec / f, r.per_network.burst / f, cost) {
                    return Decision::Throttle { retry_after, reason: Reason::NetworkRate };
                }
                return self.unproven(&client, addr, now_ms, Decision::Challenge { reason: Reason::NetworkBanned }, 1.0);
            }
        } else {
            let network = self.network(net);
            if let Err(wait) = network.req.take(now_ms, r.per_network.per_sec / f, r.per_network.burst / f, cost) {
                return self.refuse(&network, (net, true), now_ms, wait, Reason::NetworkRate);
            }
        }
        if !attack || req.verified {
            return Decision::Allow;
        }

        let scopes = [site.filter(|_| site_attack), global_attack.then_some(&self.global)];
        for scope in scopes.into_iter().flatten() {
            let flags = scope.flags.load();
            for flag in flags.iter() {
                if self.key(flag.dim, req, addr, net) == flag.key && random() > flag.admit {
                    let throttle = Decision::Throttle {
                        retry_after: Duration::from_secs_f64(self.cfg.heavy_hitters.window_secs),
                        reason: Reason::of(flag.dim),
                    };
                    let cost = if req.page { 1.0 } else { self.cfg.attack.flagged_cost };
                    return self.unproven(&client, addr, now_ms, throttle, cost);
                }
            }
        }
        if !self.cfg.attack.challenge || req.api {
            return Decision::Allow;
        }
        let challenge = Decision::Challenge {
            reason: if site_attack { Reason::Attack } else { Reason::GlobalAttack },
        };
        self.unproven(&client, addr, now_ms, challenge, 1.0)
    }

    /// What a client that has not proven itself is told during an attack. One
    /// that goes on being told, more often than someone who means to pass the
    /// check, is banned at once: a botnet moves on to new addresses within
    /// seconds, before strikes would add up, and a ban drops its packets in
    /// the kernel, where answering each request costs a response.
    fn unproven(&self, client: &Entry, addr: u128, now_ms: u64, refusal: Decision, cost: f64) -> Decision {
        let patience = self.cfg.attack.patience;
        if client.unproven.take(now_ms, patience.per_sec, patience.burst, cost).is_ok() {
            return refusal;
        }
        self.impose((addr, false), now_ms, None, Why::Unproven);
        self.share((addr, false), now_ms);
        Decision::Drop { reason: Reason::Banned }
    }

    /// A TLS handshake, when its ClientHello arrives. `Drop` means abort it: the
    /// client gets no key exchange, and the connection closes.
    pub fn check_handshake(&self, h: &Handshake, now: Instant) -> Decision {
        if h.browser || h.ja4.is_empty() {
            return Decision::Allow;
        }
        let now_ms = self.ms(now);
        let attack = self.any_attack.load(Relaxed);
        let key = self.hasher.hash_one(h.ja4);
        if let (Some(rate), true) = (&self.cfg.handshakes.per_tool_fingerprint, h.tool) {
            let f = if attack { self.cfg.attack.tighten_factor } else { 1.0 };
            let fresh = || Ok::<_, std::convert::Infallible>(Arc::<Bucket>::default());
            let Ok(bucket) = self.fingerprints.get_or_insert_with(&key, fresh);
            if bucket.take(now_ms, rate.per_sec / f, rate.burst / f, 1.0).is_err() {
                return Decision::Drop { reason: Reason::HandshakeRate };
            }
        }
        if !attack {
            return Decision::Allow;
        }
        // what the requests showed to carry the surge, cut off before it costs a key exchange
        let site = h.site.and_then(|name| self.sites.load().get(name).cloned()).filter(|s| s.attacking.load(Relaxed));
        let global = self.global.attacking.load(Relaxed).then_some(&self.global);
        for scope in [site.as_deref(), global].into_iter().flatten() {
            let flags = scope.flags.load();
            if flags.iter().any(|flag| flag.dim == Dimension::Ja4 && flag.key == key && random() > flag.admit) {
                return Decision::Drop { reason: Reason::AttackJa4 };
            }
        }
        Decision::Allow
    }

    /// A request the cache should have answered (a cached file, or something
    /// a rule caches) went to the origin instead. Allowed, throttled (one
    /// address missing too often, with strikes towards a ban), or challenged
    /// (the path is being busted from many addresses).
    pub fn check_miss(&self, miss: &Miss, now: Instant) -> Decision {
        let now_ms = self.ms(now);
        let addr = net::canonical(miss.ip);
        let m = &self.cfg.cache_misses;
        if !m.enabled || self.allow.contains(addr) {
            return Decision::Allow;
        }
        let addr = net::client(addr);
        let client = self.client(addr);
        if let Err(wait) = client.miss.take(now_ms, m.per_ip.per_sec, m.per_ip.burst, 1.0) {
            return self.refuse(&client, (addr, false), now_ms, wait, Reason::CacheMissRate);
        }
        let key = self.hasher.hash_one((miss.site, miss.path));
        let fresh = || Ok::<_, std::convert::Infallible>(Arc::<PathMisses>::default());
        let path = match self.paths.get_or_insert_with(&key, fresh) {
            Ok(p) => p,
            Err(never) => match never {},
        };
        let now_s = (now_ms / 1000) as u32 + 1;
        if miss.has_query && path.count(now_s, m.window_secs) >= m.path_misses {
            path.guarded_until.store(now_s + m.guard_secs, Relaxed);
        }
        if !miss.verified && now_s < path.guarded_until.load(Relaxed) {
            return Decision::Challenge { reason: Reason::CacheBusting };
        }
        Decision::Allow
    }

    /// A strike against an address for something the proxy caught it at, such
    /// as holding a request body back: enough of them within the strike window
    /// and it is banned, like an address that keeps going over its rates.
    /// `Drop` when this one made the ban.
    pub fn strike(&self, ip: IpAddr, reason: Reason, now: Instant) -> Decision {
        let addr = net::canonical(ip);
        if self.allow.contains(addr) {
            return Decision::Allow;
        }
        let addr = net::client(addr);
        self.refuse(&self.client(addr), (addr, false), self.ms(now), Duration::ZERO, reason)
    }

    fn client(&self, addr: u128) -> Arc<Entry> {
        let fresh = || Ok::<_, std::convert::Infallible>(Arc::default());
        match self.clients.get_or_insert_with(&addr, fresh) {
            Ok(e) => e,
            Err(never) => match never {},
        }
    }

    fn network(&self, net: u128) -> Arc<Entry> {
        let fresh = || Ok::<_, std::convert::Infallible>(Arc::default());
        match self.networks.get_or_insert_with(&net, fresh) {
            Ok(e) => e,
            Err(never) => match never {},
        }
    }

    fn add_site(&self, name: &str, now_ms: u64) -> Option<Arc<Scope>> {
        let _adding = self.adding_site.lock().unwrap_or_else(|e| e.into_inner());
        let sites = self.sites.load();
        if let Some(s) = sites.get(name) {
            return Some(s.clone());
        }
        if sites.len() >= self.cfg.capacity.sites {
            return None;
        }
        let calm_sample = if self.cfg.heavy_hitters.enabled { self.cfg.heavy_hitters.calm_sample } else { 0 };
        let scope = Arc::new(Scope::new(now_ms, calm_sample));
        if let Some(baseline) = self.resumed_sites.lock().unwrap_or_else(|e| e.into_inner()).remove(name) {
            scope.state().detector.resume(baseline);
        }
        let mut next = HashMap::clone(&sites);
        next.insert(name.into(), scope.clone());
        self.sites.store(Arc::new(next));
        Some(scope)
    }

    fn banned(&self, addr: u128, net: u128, now_ms: u64) -> Option<Reason> {
        let active = |key: BanKey| {
            self.ban_filter.may_contain(key) && self.bans.get(&key).is_some_and(|b| now_ms < b.until_ms)
        };
        if active((addr, false)) {
            Some(Reason::Banned)
        } else if active((net, true)) {
            Some(Reason::NetworkBanned)
        } else {
            None
        }
    }

    /// A refusal for going over a rate: a strike, and a ban once there are enough.
    fn refuse(&self, entry: &Entry, key: BanKey, now_ms: u64, retry_after: Duration, reason: Reason) -> Decision {
        let b = &self.cfg.bans;
        if !key.1 || b.ban_networks {
            let now_s = (now_ms / 1000) as u32;
            if entry.strikes.strike(now_s, b.strike_window_secs).is_some_and(|n| n >= b.strikes) {
                entry.strikes.clear();
                self.impose(key, now_ms, None, Why::Strikes(reason));
                self.share(key, now_ms);
                let reason = if key.1 { Reason::NetworkBanned } else { Reason::Banned };
                return Decision::Drop { reason };
            }
        }
        Decision::Throttle { retry_after, reason }
    }

    /// Bans `key`, for `duration` or else for the base time doubled per earlier offence.
    fn impose(&self, key: BanKey, now_ms: u64, duration: Option<Duration>, why: Why) {
        let _lock = self.ban_lock.lock().unwrap_or_else(|e| e.into_inner());
        let b = &self.cfg.bans;
        let level = match self.bans.get(&key) {
            Some(prev) if now_ms < prev.until_ms + b.memory_secs * 1000 => prev.level + 1,
            _ => 0,
        };
        // A full table makes room by evicting whatever it uses least, which
        // can be a ban in force; expired ones, kept only as a record of
        // earlier offences, go first. At most once a second: in a flood of
        // live bans there is nothing to gain from more.
        let purged = self.bans_purged_ms.load(Relaxed);
        if self.bans.len() >= self.cfg.capacity.bans * 9 / 10 && now_ms >= purged + 1000 {
            self.bans_purged_ms.store(now_ms, Relaxed);
            self.bans.retain(|_, b| now_ms < b.until_ms);
        }
        let ms = match duration {
            Some(d) => d.as_millis() as u64,
            None => (b.base_secs * 1000).saturating_mul(1 << level.min(32)).min(b.max_secs * 1000),
        };
        self.bans.insert(
            key,
            Ban {
                until_ms: now_ms + ms,
                level,
                why,
            },
        );
        self.ban_filter.set(key);
        // Only a banned address is the firewall's to drop: a banned network
        // is still served, through the challenge
        if !key.1 {
            let (addr, prefix) = self.ban_target(key);
            self.ban_changed(BanChange::Imposed { addr, prefix, secs: ms.div_ceil(1000) });
        }
    }

    fn ban_target(&self, (addr, network): BanKey) -> (IpAddr, u8) {
        let prefix = match (network, net::is_v4(addr)) {
            (true, _) => self.prefixes.prefix_len(addr),
            (false, true) => 32,
            // an IPv6 client is its /64
            (false, false) => 64,
        };
        (net::to_ip(addr), prefix)
    }

    fn share(&self, key: BanKey, now_ms: u64) {
        let Some(ban) = self.bans.get(&key) else { return };
        let mut shared = self.shared_bans.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(shared) = shared.as_mut().filter(|s| s.len() < MAX_BAN_CHANGES) {
            shared.push(self.shared(key, ban, now_ms));
        }
    }

    fn shared(&self, (addr, network): BanKey, ban: Ban, now_ms: u64) -> SharedBan {
        let secs = (ban.until_ms.saturating_sub(now_ms)).div_ceil(1000);
        SharedBan { addr: net::to_ip(addr), network, secs: secs.min(u32::MAX as u64) as u32 }
    }

    fn ban_changed(&self, change: BanChange) {
        let mut changes = self.ban_changes.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(changes) = changes.as_mut().filter(|c| c.len() < MAX_BAN_CHANGES) {
            changes.push(change);
        }
    }

    /// The bans imposed and lifted since the last call, oldest first. The first
    /// call starts the record: nothing is kept for nobody.
    pub fn take_ban_changes(&self) -> Vec<BanChange> {
        let mut changes = self.ban_changes.lock().unwrap_or_else(|e| e.into_inner());
        changes.replace(Vec::new()).unwrap_or_default()
    }

    /// The bans imposed here, not by other servers, since the last call. The
    /// first call starts the record.
    pub fn take_shared_bans(&self) -> Vec<SharedBan> {
        let mut shared = self.shared_bans.lock().unwrap_or_else(|e| e.into_inner());
        shared.replace(Vec::new()).unwrap_or_default()
    }

    /// Every ban in force, for a server that has just connected.
    pub fn active_bans(&self, now: Instant) -> Vec<SharedBan> {
        let now_ms = self.ms(now);
        self.bans.iter().filter(|(_, ban)| now_ms < ban.until_ms).map(|(key, ban)| self.shared(key, ban, now_ms)).collect()
    }

    /// A ban another server imposed. Never one of the allow list, never longer
    /// than this shield's longest, and never shortening a ban already here.
    /// Returns whether it was imposed.
    pub fn impose_shared(&self, ban: SharedBan, now: Instant, from: u64) -> bool {
        let addr = net::canonical(ban.addr);
        if self.allow.contains(addr) || ban.secs == 0 || (ban.network && !self.cfg.bans.ban_networks) {
            return false;
        }
        let key = self.key_of(addr, ban.network);
        let now_ms = self.ms(now);
        let ms = u64::from(ban.secs).min(self.cfg.bans.max_secs) * 1000;
        if self.bans.get(&key).is_some_and(|held| held.until_ms >= now_ms + ms) {
            return false;
        }
        self.impose(key, now_ms, Some(Duration::from_millis(ms)), Why::Fleet(from));
        true
    }

    /// How many bans are in force, and `limit` of them after the first `skip`,
    /// longest left first. Never holds more than `skip + limit` of them.
    pub fn bans(&self, skip: usize, limit: usize, now: Instant) -> (usize, Vec<BanInfo>) {
        let now_ms = self.ms(now);
        let wanted = if limit == 0 { 0 } else { skip.saturating_add(limit) };
        let mut total = 0;
        // the one ending soonest on top, to make way for one that lasts longer
        let mut longest = BinaryHeap::new();
        for (key, ban) in self.bans.iter().filter(|(_, ban)| now_ms < ban.until_ms) {
            total += 1;
            let entry = Reverse((ban.until_ms, key));
            if longest.len() < wanted {
                longest.push(entry);
            } else if longest.peek().is_some_and(|soonest| entry < *soonest) {
                longest.pop();
                longest.push(entry);
            }
        }
        let page = longest
            .into_sorted_vec()
            .into_iter()
            .skip(skip)
            .filter_map(|Reverse((until_ms, key))| {
                let ban = self.bans.peek(&key)?;
                let (addr, prefix) = self.ban_target(key);
                Some(BanInfo { addr, prefix, network: key.1, why: ban.why, left: Duration::from_millis(until_ms - now_ms), level: ban.level })
            })
            .collect();
        (total, page)
    }

    /// Whether `ban` takes in `ip`, at this shield's network size.
    pub fn covers(&self, ban: SharedBan, ip: IpAddr) -> bool {
        self.key_of(net::canonical(ban.addr), ban.network) == self.key_of(net::canonical(ip), ban.network)
    }

    fn key_of(&self, addr: u128, network: bool) -> BanKey {
        if network {
            (self.prefixes.network(addr), true)
        } else {
            (net::client(addr), false)
        }
    }

    /// Bans an address, or its whole network. `None` escalates like an automatic ban.
    pub fn ban(&self, ip: IpAddr, network: bool, duration: Option<Duration>, now: Instant) {
        let key = self.key_of(net::canonical(ip), network);
        let now_ms = self.ms(now);
        self.impose(key, now_ms, duration, Why::Manual);
        self.share(key, now_ms);
    }

    /// Lifts a ban and forgets the offences behind it.
    pub fn unban(&self, ip: IpAddr, network: bool) {
        let key = self.key_of(net::canonical(ip), network);
        {
            let _lock = self.ban_lock.lock().unwrap_or_else(|e| e.into_inner());
            self.bans.remove(&key);
        }
        if !network {
            let (addr, prefix) = self.ban_target(key);
            self.ban_changed(BanChange::Lifted { addr, prefix });
        }
        let entry = if network { self.networks.peek(&key.0) } else { self.clients.peek(&key.0) };
        if let Some(e) = entry {
            e.strikes.clear();
        }
    }

    /// Hash of the request's value in one heavy-hitter dimension.
    fn key(&self, dim: Dimension, req: &Request, addr: u128, net: u128) -> u64 {
        match dim {
            Dimension::Ip => self.hasher.hash_one(addr),
            Dimension::Network => self.hasher.hash_one(net),
            // Plain HTTP has no fingerprint, and every such client would share the
            // empty one: it stands for the client itself instead, so throttling it
            // can never reach anybody else.
            Dimension::Ja4 => match req.ja4.filter(|ja4| !ja4.is_empty()) {
                Some(ja4) => self.hasher.hash_one(ja4),
                None => self.hasher.hash_one((Dimension::Ja4 as u8, addr)),
            },
            Dimension::UserAgent => self.hasher.hash_one(req.user_agent.unwrap_or("")),
            // a site's own: every site has a `/`, and a flood on one's is not the others'
            Dimension::Path => self.hasher.hash_one((req.site, path_only(req.path))),
        }
    }

    /// Counts a sample of requests by value, for the heavy-hitter windows.
    fn sample(&self, req: &Request, addr: u128, net: u128, site: Option<&Scope>) {
        let r = random();
        let picked = |scope: &Scope| match scope.sample_every.load(Relaxed) {
            0 => None,
            n => r.is_multiple_of(n).then_some(n),
        };
        let global = picked(&self.global);
        let site = site.and_then(|s| Some((s, picked(s)?)));
        if global.is_none() && site.is_none() {
            return;
        }
        let text = |s: Option<&str>| Label::new(s.filter(|s| !s.is_empty()).unwrap_or("-").as_bytes());
        let path = path_only(req.path);
        let mut sample: Sample = [
            (self.key(Dimension::Ip, req, addr, net), Label::new(&addr.to_be_bytes())),
            (self.key(Dimension::Network, req, addr, net), Label::new(&net.to_be_bytes())),
            (self.key(Dimension::Ja4, req, addr, net), text(req.ja4)),
            (self.key(Dimension::UserAgent, req, addr, net), text(req.user_agent)),
            (self.key(Dimension::Path, req, addr, net), text(Some(path))),
        ];
        let slots = self.cfg.heavy_hitters.slots;
        let stripe = stripe();
        if let Some((scope, n)) = site {
            scope.tracker.record(stripe, slots, &sample, n as u64);
        }
        if let Some(n) = global {
            sample[Dimension::Path as usize].1 = Label::joined(req.site.as_bytes(), path.as_bytes());
            self.global.tracker.record(stripe, slots, &sample, n as u64);
        }
    }

    /// The usual loads attack detection has learned, to carry over a restart.
    pub fn baselines(&self) -> Baselines {
        let baseline = |scope: &Scope| scope.state().detector.baseline;
        Baselines {
            all: baseline(&self.global),
            connections: baseline(&self.connections),
            sites: self.sites.load().iter().map(|(name, scope)| (name.to_string(), baseline(scope))).collect(),
        }
    }

    /// Takes the usual loads learned before a restart instead of learning them
    /// again: a flood in the first minute would otherwise be taken for one.
    pub fn resume(&self, baselines: Baselines) {
        self.global.state().detector.resume(baselines.all);
        self.connections.state().detector.resume(baselines.connections);
        let mut resumed = self.resumed_sites.lock().unwrap_or_else(|e| e.into_inner());
        for (name, baseline) in baselines.sites.into_iter().take(self.cfg.capacity.sites) {
            match self.sites.load().get(name.as_str()) {
                Some(scope) => scope.state().detector.resume(baseline),
                None => {
                    resumed.insert(name.into(), baseline);
                }
            }
        }
    }

    /// Housekeeping, about once a second from one background task: rates, baselines,
    /// attack state, heavy-hitter windows, expired bans.
    pub fn tick(&self, now: Instant) {
        let now_ms = self.ms(now);
        let mut clock = self.clock.lock().unwrap_or_else(|e| e.into_inner());
        if now_ms <= clock.last_ms {
            return;
        }
        let dt = (now_ms - clock.last_ms) as f64 / 1000.0;
        clock.last_ms = now_ms;

        let mut any = self.tick_scope(&self.global, &self.global_thresholds, dt, now_ms);
        any |= self.measure(&self.connections, &self.connection_thresholds, dt, now_ms).0;
        for scope in self.sites.load().values() {
            any |= self.tick_scope(scope, &self.site_thresholds, dt, now_ms);
        }
        self.any_attack.store(any, Relaxed);

        // Expired bans are ignored on lookup; this only frees their memory, keeping them
        // as long as they still count as a previous offence
        if now_ms - clock.last_sweep_ms >= 60_000 {
            clock.last_sweep_ms = now_ms;
            let memory_ms = self.cfg.bans.memory_secs * 1000;
            let _lock = self.ban_lock.lock().unwrap_or_else(|e| e.into_inner());
            self.bans.retain(|_, b| now_ms < b.until_ms + memory_ms);
            self.ban_filter.rebuild(self.bans.iter().map(|(key, _)| key));
        }
    }

    /// Moves the scope's rates and attack state on; returns whether it is under attack.
    fn measure<'a>(&self, scope: &'a Scope, th: &Thresholds, dt: f64, now_ms: u64) -> (bool, Change, MutexGuard<'a, ScopeState>) {
        let count = scope.hits.take();
        let mut st = scope.state();
        let change = st.detector.update(count, dt, now_ms, th);
        let d = &st.detector;
        let attacking = d.attack_since.is_some();
        scope.attacking.store(attacking, Relaxed);
        scope.since_ms.store(d.attack_since.unwrap_or(0), Relaxed);
        scope.fast.store(d.fast.to_bits(), Relaxed);
        scope.baseline.store(d.baseline.to_bits(), Relaxed);
        scope.threshold.store(d.threshold(th).to_bits(), Relaxed);
        (attacking, change, st)
    }

    /// Returns whether the scope is under attack.
    fn tick_scope(&self, scope: &Scope, th: &Thresholds, dt: f64, now_ms: u64) -> bool {
        let (attacking, change, mut st) = self.measure(scope, th, dt, now_ms);
        let d = &st.detector;
        let hh = &self.cfg.heavy_hitters;
        if !hh.enabled {
            return attacking;
        }
        let elevated = d.elevated(th);
        scope
            .sample_every
            .store(if elevated { hh.attack_sample } else { hh.calm_sample }, Relaxed);
        let elapsed = now_ms.saturating_sub(st.window_start_ms);
        // A new attack does not wait for the window to end before its heavy hitters are named
        let started = change == Change::Started && elapsed >= 1000;
        if elapsed as f64 >= hh.window_secs * 1000.0 || started {
            let flags = st.analysis.roll(&scope.tracker, hh, elapsed as f64 / 1000.0, !elevated, attacking);
            st.window_start_ms = now_ms;
            if attacking || !scope.flags.load().is_empty() {
                scope.flags.store(Arc::new(flags));
            }
        }
        if change == Change::Ended {
            scope.flags.store(Arc::new(Vec::new()));
        }
        attacking
    }

    fn scope<T>(&self, site: Option<&str>, f: impl FnOnce(&Scope) -> T) -> Option<T> {
        match site {
            None => Some(f(&self.global)),
            Some(name) => self.sites.load().get(name).map(|s| f(s)),
        }
    }

    /// Whether a site (`None`: all sites together) is under attack. Two atomic loads.
    pub fn under_attack(&self, site: Option<&str>) -> bool {
        self.scope(site, |s| s.attacking.load(Relaxed)).unwrap_or(false)
    }

    /// Rates and attack state of a site (`None`: all together), as of the last tick.
    /// `None` for a site the shield has not seen.
    pub fn status(&self, site: Option<&str>) -> Option<ScopeStatus> {
        self.scope(site, |s| self.status_of(s))
    }

    /// New connections per second and whether they are a flood, as of the last tick.
    pub fn connection_status(&self) -> ScopeStatus {
        self.status_of(&self.connections)
    }

    fn status_of(&self, s: &Scope) -> ScopeStatus {
        let since = s.since_ms.load(Relaxed);
        let under_attack = s.attacking.load(Relaxed);
        ScopeStatus {
            under_attack,
            attack_since: under_attack.then(|| self.epoch + Duration::from_millis(since)),
            rate: f64::from_bits(s.fast.load(Relaxed)),
            baseline: f64::from_bits(s.baseline.load(Relaxed)),
            threshold: f64::from_bits(s.threshold.load(Relaxed)),
            throttled: s
                .flags
                .load()
                .iter()
                .map(|f| HeavyHitter {
                    dimension: f.dim,
                    value: self.describe(f.dim, &f.label),
                    rate: f.rate,
                    share: f.share,
                    throttled: true,
                })
                .collect(),
        }
    }

    /// The largest values per dimension in the last heavy-hitter window.
    pub fn heavy_hitters(&self, site: Option<&str>) -> Vec<HeavyHitter> {
        self.scope(site, |s| {
            let flags = s.flags.load();
            let st = s.state();
            st.analysis
                .last
                .iter()
                .map(|t| HeavyHitter {
                    dimension: t.dim,
                    value: self.describe(t.dim, &t.label),
                    rate: t.rate,
                    share: t.share,
                    throttled: flags.iter().any(|f| f.dim == t.dim && f.key == t.key),
                })
                .collect()
        })
        .unwrap_or_default()
    }

    fn describe(&self, dim: Dimension, label: &Label) -> String {
        let addr = || {
            let mut b = [0; 16];
            b.copy_from_slice(&label.as_bytes()[..16]);
            u128::from_be_bytes(b)
        };
        match dim {
            Dimension::Ip => net::to_ip(addr()).to_string(),
            Dimension::Network => {
                let a = addr();
                format!("{}/{}", net::to_ip(a), self.prefixes.prefix_len(a))
            }
            _ => String::from_utf8_lossy(label.as_bytes()).into_owned(),
        }
    }

    /// Strikes and bans of one client. Does not create any state.
    pub fn client_status(&self, ip: IpAddr, now: Instant) -> ClientStatus {
        let now_ms = self.ms(now);
        let addr = net::canonical(ip);
        if self.allow.contains(addr) {
            return ClientStatus {
                allowed: true,
                ..ClientStatus::default()
            };
        }
        let left = |b: Option<Ban>| {
            b.filter(|b| now_ms < b.until_ms)
                .map(|b| Duration::from_millis(b.until_ms - now_ms))
        };
        let network = self.prefixes.network(addr);
        let addr = net::client(addr);
        let ban = self.bans.peek(&(addr, false));
        let memory_ms = self.cfg.bans.memory_secs * 1000;
        let client = self.clients.peek(&addr);
        ClientStatus {
            allowed: false,
            strikes: client.as_ref().map_or(0, |c| {
                c.strikes.count((now_ms / 1000) as u32, self.cfg.bans.strike_window_secs)
            }),
            banned_for: left(ban),
            bans: ban.filter(|b| now_ms < b.until_ms + memory_ms).map_or(0, |b| b.level + 1),
            network_banned_for: left(self.bans.peek(&(network, true))),
            open_connections: client.map_or(0, |c| c.open.load(Relaxed)),
        }
    }

    /// Entries held, for metrics: (addresses, networks, bans).
    pub fn tracked(&self) -> (usize, usize, usize) {
        (self.clients.len(), self.networks.len(), self.bans.len())
    }
}

fn path_only(path: &str) -> &str {
    path.split_once('?').map_or(path, |(p, _)| p)
}

#[cfg(test)]
mod tests;
