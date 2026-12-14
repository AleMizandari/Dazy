//! Traffic counters: what each request was, who sent it and what the WAF did
//! with it, per site, second by second and minute by minute.
//!
//! A request is counted where it ends, on the thread that served it, into that
//! thread's shard; once a second [`Stats::tick`] empties the shards into the
//! history. Memory is fixed whatever the traffic: each breakdown keeps its
//! largest values and counts the rest as "other", and the history holds a set
//! number of minutes.
//!
//! [`Stats::snapshot`] is how the counters are read: a file for now, an API later.

use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::Write as _;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

type Map<V> = HashMap<Box<str>, V, ahash::RandomState>;

#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct StatsConfig {
    /// Where what the counters hold is written every second, as JSON.
    pub file: Option<String>,
    /// Minutes of history kept.
    pub minutes: usize,
    /// Values kept per breakdown for each finished minute; the rest count as "other".
    pub top: usize,
}

impl Default for StatsConfig {
    fn default() -> Self {
        Self { file: None, minutes: 60, top: 100 }
    }
}

impl StatsConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=1440).contains(&self.minutes) {
            return Err("stats: `minutes` must be between 1 and 1440".into());
        }
        if !(1..=10_000).contains(&self.top) {
            return Err("stats: `top` must be between 1 and 10000".into());
        }
        Ok(())
    }
}

/// What requests are broken down by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dim {
    Host,
    /// With ids, numbers and hashes as `{id}`.
    Path,
    Method,
    Status,
    Protocol,
    Country,
    Asn,
    Ip,
    Ja4,
    /// The TLS client, as the JA4 database knows it.
    Client,
    UserAgent,
    /// Person or program: human, likely-human, likely-automated, automated, verified-bot.
    Visitor,
    /// The bot score's class.
    Bot,
    /// The bot the User-Agent names, and its category.
    BotName,
    BotCategory,
    /// What the WAF did.
    Action,
    /// Why the shield stepped in.
    Shield,
    Rule,
    /// What content inspection found.
    Attack,
    /// What the client's behaviour across requests gave away.
    Behaviour,
    /// What the browser sensor concluded.
    Sensor,
    Cache,
    /// Why connections and handshakes were refused.
    Refused,
}

const DIMS: usize = 23;

impl Dim {
    pub const ALL: [Dim; DIMS] = [
        Dim::Host,
        Dim::Path,
        Dim::Method,
        Dim::Status,
        Dim::Protocol,
        Dim::Country,
        Dim::Asn,
        Dim::Ip,
        Dim::Ja4,
        Dim::Client,
        Dim::UserAgent,
        Dim::Visitor,
        Dim::Bot,
        Dim::BotName,
        Dim::BotCategory,
        Dim::Action,
        Dim::Shield,
        Dim::Rule,
        Dim::Attack,
        Dim::Behaviour,
        Dim::Sensor,
        Dim::Cache,
        Dim::Refused,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Dim::Host => "host",
            Dim::Path => "path",
            Dim::Method => "method",
            Dim::Status => "status",
            Dim::Protocol => "protocol",
            Dim::Country => "country",
            Dim::Asn => "asn",
            Dim::Ip => "ip",
            Dim::Ja4 => "ja4",
            Dim::Client => "client",
            Dim::UserAgent => "user_agent",
            Dim::Visitor => "visitor",
            Dim::Bot => "bot",
            Dim::BotName => "bot_name",
            Dim::BotCategory => "bot_category",
            Dim::Action => "action",
            Dim::Shield => "shield",
            Dim::Rule => "rule",
            Dim::Attack => "attack",
            Dim::Behaviour => "behaviour",
            Dim::Sensor => "sensor",
            Dim::Cache => "cache",
            Dim::Refused => "refused",
        }
    }
}

/// One request as it ended. Empty strings, and a zero ASN, are left out of
/// their breakdown.
#[derive(Debug, Default)]
pub struct Request<'a> {
    /// A configured site's name, or "" when the host matched none.
    pub site: &'a str,
    pub host: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub status: u16,
    pub protocol: &'a str,
    /// Response body bytes sent.
    pub bytes: u64,
    /// A page someone navigates to.
    pub page: bool,
    pub ip: Option<IpAddr>,
    pub country: &'a str,
    pub asn: u32,
    pub ja4: &'a str,
    pub client: &'a str,
    pub user_agent: &'a str,
    pub visitor: &'a str,
    pub bot: &'a str,
    pub bot_name: &'a str,
    pub bot_category: &'a str,
    pub action: &'a str,
    pub shield: &'a str,
    /// Ids of the rules matched, comma-separated.
    pub rules: &'a str,
    pub attacks: &'a [String],
    pub behaviour: &'a str,
    pub sensor: &'a str,
    pub cache: &'a str,
    /// From the request's start to its end.
    pub took: Option<Duration>,
    /// From the request to the origin to its response headers.
    pub origin: Option<Duration>,
}

/// Values a breakdown holds in a shard, a second, or the minute under way,
/// before the lightest are let go. It may hold twice this between trims.
const LIVE: usize = 1000;
/// Seconds of history kept.
const SECONDS: usize = 120;
/// The windows a snapshot sums up, in minutes: the minute under way and the
/// finished ones before it.
const WINDOWS: [usize; 3] = [1, 10, 60];
/// Where requests for no configured site, and refused connections, are counted.
pub const NO_SITE: &str = "(none)";
pub const NETWORK: &str = "(network)";
const OTHER: &str = "(other)";

/// A breakdown: counts by value, the largest kept.
#[derive(Debug, Clone, Default)]
struct Top {
    counts: Map<u64>,
    /// What the values let go of counted.
    other: u64,
}

impl Top {
    fn add(&mut self, key: &str, n: u64, keep: usize) {
        match self.counts.get_mut(key) {
            Some(count) => *count += n,
            None => {
                self.counts.insert(key.into(), n);
                // trimming down to half: its cost is spread over the next `keep` new values
                if self.counts.len() > 2 * keep {
                    self.trim(keep);
                }
            }
        }
    }

    fn merge(&mut self, from: Top, keep: usize) {
        self.other += from.other;
        for (key, n) in from.counts {
            match self.counts.get_mut(&key) {
                Some(count) => *count += n,
                None => {
                    self.counts.insert(key, n);
                }
            }
        }
        if self.counts.len() > 2 * keep {
            self.trim(keep);
        }
    }

    /// Keeps the `keep` largest values.
    fn trim(&mut self, keep: usize) {
        if self.counts.len() <= keep {
            return;
        }
        let mut all: Vec<(Box<str>, u64)> = self.counts.drain().collect();
        all.select_nth_unstable_by(keep, |a, b| b.1.cmp(&a.1));
        self.other += all.drain(keep..).map(|(_, n)| n).sum::<u64>();
        self.counts.extend(all);
    }

    /// The `n` largest, largest first, then "other" if anything was let go.
    fn largest(&self, n: usize) -> Vec<Count> {
        let mut all: Vec<(&str, u64)> = self.counts.iter().map(|(k, v)| (k.as_ref(), *v)).collect();
        all.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        let rest: u64 = all.iter().skip(n).map(|(_, c)| c).sum::<u64>() + self.other;
        let mut out: Vec<Count> = all.into_iter().take(n).map(|(value, count)| Count { value: value.to_string(), count }).collect();
        if rest > 0 {
            out.push(Count { value: OTHER.to_string(), count: rest });
        }
        out
    }
}

const HLL_BITS: u32 = 12;
const HLL_REGISTERS: usize = 1 << HLL_BITS;

/// Distinct values counted in 4 KB, within about 2%: HyperLogLog.
#[derive(Debug, Clone, Default)]
struct Distinct(Option<Box<[u8; HLL_REGISTERS]>>);

impl Distinct {
    fn add(&mut self, hash: u64) {
        let registers = self.0.get_or_insert_with(|| Box::new([0; HLL_REGISTERS]));
        let i = (hash >> (64 - HLL_BITS)) as usize;
        // the bit set below caps the run of zeros at what the hash has left
        let rank = ((hash << HLL_BITS) | (1 << (HLL_BITS - 1))).leading_zeros() as u8 + 1;
        registers[i] = registers[i].max(rank);
    }

    fn merge(&mut self, other: &Distinct) {
        let Some(theirs) = &other.0 else { return };
        let ours = self.0.get_or_insert_with(|| Box::new([0; HLL_REGISTERS]));
        for (a, b) in ours.iter_mut().zip(theirs.iter()) {
            *a = (*a).max(*b);
        }
    }

    fn estimate(&self) -> u64 {
        let Some(registers) = &self.0 else { return 0 };
        let m = HLL_REGISTERS as f64;
        let sum: f64 = registers.iter().map(|&r| (-(r as f64)).exp2()).sum();
        let zeros = registers.iter().filter(|&&r| r == 0).count();
        let raw = 0.7213 / (1.0 + 1.079 / m) * m * m / sum;
        // few values: counting the empty registers is the closer estimate
        if raw <= 2.5 * m && zeros > 0 {
            (m * (m / zeros as f64).ln()).round() as u64
        } else {
            raw.round() as u64
        }
    }
}

/// Upper bounds of the time buckets, in microseconds.
const BOUNDS_US: [u64; 18] = [
    100, 250, 500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000, 2_500_000, 5_000_000, 10_000_000, 30_000_000, 60_000_000,
];

/// Times, by bucket.
#[derive(Debug, Clone, Copy, Default)]
struct Times([u64; BOUNDS_US.len() + 1]);

impl Times {
    fn add(&mut self, took: Duration) {
        let us = took.as_micros().min(u64::MAX as u128) as u64;
        self.0[BOUNDS_US.partition_point(|&bound| bound < us)] += 1;
    }

    fn merge(&mut self, other: &Times) {
        for (a, b) in self.0.iter_mut().zip(other.0) {
            *a += b;
        }
    }

    /// The bound, in milliseconds, of the bucket the `q` quantile falls in.
    fn quantile(&self, q: f64) -> Option<f64> {
        let total: u64 = self.0.iter().sum();
        if total == 0 {
            return None;
        }
        let rank = ((q * total as f64).ceil() as u64).max(1);
        let mut seen = 0;
        for (i, n) in self.0.iter().enumerate() {
            seen += n;
            if seen >= rank {
                let bound = BOUNDS_US.get(i).copied().unwrap_or(BOUNDS_US[BOUNDS_US.len() - 1]);
                return Some(bound as f64 / 1000.0);
            }
        }
        None
    }

    fn summary(&self) -> Quantiles {
        Quantiles { p50: self.quantile(0.5), p95: self.quantile(0.95), p99: self.quantile(0.99) }
    }
}

/// One site's counts over some time.
#[derive(Debug, Clone, Default)]
struct Tally {
    requests: u64,
    bytes: u64,
    pages: u64,
    handshakes: u64,
    /// Connections and handshakes refused.
    refused: u64,
    dims: [Top; DIMS],
    ips: Distinct,
    took: Times,
    origin: Times,
}

impl Tally {
    fn add(&mut self, dim: Dim, key: &str) {
        if !key.is_empty() {
            self.dims[dim as usize].add(key, 1, LIVE);
        }
    }

    fn merge(&mut self, from: Tally, keep: usize) {
        self.requests += from.requests;
        self.bytes += from.bytes;
        self.pages += from.pages;
        self.handshakes += from.handshakes;
        self.refused += from.refused;
        self.ips.merge(&from.ips);
        self.took.merge(&from.took);
        self.origin.merge(&from.origin);
        for (ours, theirs) in self.dims.iter_mut().zip(from.dims) {
            ours.merge(theirs, keep);
        }
    }

    fn trim(&mut self, keep: usize) {
        for top in &mut self.dims {
            top.trim(keep);
        }
    }

    fn summary(&self, minutes: usize, largest: usize) -> Summary {
        Summary {
            minutes,
            requests: self.requests,
            bytes: self.bytes,
            pages: self.pages,
            unique_ips: self.ips.estimate(),
            handshakes: self.handshakes,
            refused: self.refused,
            took_ms: self.took.summary(),
            origin_ms: self.origin.summary(),
            top: Dim::ALL
                .iter()
                .filter(|dim| !self.dims[**dim as usize].counts.is_empty())
                .map(|&dim| (dim.name(), self.dims[dim as usize].largest(largest)))
                .collect(),
        }
    }
}

/// A second of one site's traffic, as the live view shows it.
#[derive(Debug, Clone, Serialize)]
pub struct Second {
    pub at: u64,
    pub requests: u64,
    pub bytes: u64,
    pub handshakes: u64,
    pub refused: u64,
    pub actions: BTreeMap<String, u64>,
    pub visitors: BTreeMap<String, u64>,
}

impl Second {
    fn of(at: u64, t: &Tally) -> Self {
        let counts = |dim: Dim| t.dims[dim as usize].largest(12).into_iter().map(|c| (c.value, c.count)).collect();
        Self {
            at,
            requests: t.requests,
            bytes: t.bytes,
            handshakes: t.handshakes,
            refused: t.refused,
            actions: counts(Dim::Action),
            visitors: counts(Dim::Visitor),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Count {
    pub value: String,
    pub count: u64,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Quantiles {
    pub p50: Option<f64>,
    pub p95: Option<f64>,
    pub p99: Option<f64>,
}

/// A site's counts over a window.
#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    /// The minute under way and the finished ones before it.
    pub minutes: usize,
    pub requests: u64,
    pub bytes: u64,
    pub pages: u64,
    pub unique_ips: u64,
    pub handshakes: u64,
    pub refused: u64,
    pub took_ms: Quantiles,
    pub origin_ms: Quantiles,
    /// The largest values of each breakdown, then "(other)".
    pub top: BTreeMap<&'static str, Vec<Count>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SiteSnapshot {
    pub site: String,
    /// The last seconds, oldest first.
    pub seconds: Vec<Second>,
    pub windows: Vec<Summary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    /// Unix time of the last tick.
    pub at: u64,
    pub sites: Vec<SiteSnapshot>,
}

struct Minute {
    at: u64,
    tally: Tally,
}

struct SiteHistory {
    seconds: VecDeque<Second>,
    /// The minute under way.
    current: Minute,
    finished: VecDeque<Minute>,
    /// The finished minutes each window covers, summed; redone as a minute ends.
    spans: Vec<Tally>,
}

impl SiteHistory {
    fn new(minute: u64) -> Self {
        Self { seconds: VecDeque::new(), current: Minute { at: minute, tally: Tally::default() }, finished: VecDeque::new(), spans: Vec::new() }
    }

    fn second(&mut self, now: u64, tally: Tally, cfg: &StatsConfig) {
        let minute = now / 60;
        if minute != self.current.at {
            let mut done = std::mem::replace(&mut self.current, Minute { at: minute, tally: Tally::default() });
            done.tally.trim(cfg.top);
            self.finished.push_back(done);
            // minutes left idle are not there: what is too old goes by time
            self.finished.retain(|m| m.at + cfg.minutes as u64 > minute);
            self.spans = WINDOWS
                .iter()
                .map(|&n| {
                    let mut span = Tally::default();
                    for m in self.finished.iter().filter(|m| m.at + n as u64 > minute) {
                        span.merge(m.tally.clone(), cfg.top);
                    }
                    span.trim(cfg.top);
                    span
                })
                .collect();
        }
        self.seconds.push_back(Second::of(now, &tally));
        if self.seconds.len() > SECONDS {
            self.seconds.pop_front();
        }
        self.current.tally.merge(tally, LIVE);
    }
}

pub struct Stats {
    cfg: StatsConfig,
    shards: Box<[Mutex<Map<Tally>>]>,
    history: Mutex<History>,
    /// The same for every shard, so their counts of distinct addresses merge.
    hasher: ahash::RandomState,
}

#[derive(Default)]
struct History {
    at: u64,
    sites: Map<SiteHistory>,
}

impl std::fmt::Debug for Stats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stats").field("cfg", &self.cfg).finish_non_exhaustive()
    }
}

thread_local! {
    static SHARD: Cell<usize> = const { Cell::new(usize::MAX) };
}
static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Writes `args` into `buf`, as far as it fits.
fn format<'b>(buf: &'b mut [u8], args: std::fmt::Arguments) -> &'b str {
    let mut cursor = std::io::Cursor::new(&mut buf[..]);
    let _ = cursor.write_fmt(args);
    let n = cursor.position() as usize;
    utf8_prefix(&buf[..n])
}

fn utf8_prefix(bytes: &[u8]) -> &str {
    match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => std::str::from_utf8(&bytes[..e.valid_up_to()]).unwrap_or(""),
    }
}

/// `s` cut to at most `max` bytes, on a character boundary.
fn cut(s: &str, max: usize) -> &str {
    utf8_prefix(&s.as_bytes()[..s.len().min(max)])
}

/// A path segment that names one object among many: a number, an id, a hash.
fn is_id(segment: &str) -> bool {
    let b = segment.as_bytes();
    !b.is_empty()
        && (b.iter().all(u8::is_ascii_digit)
            || (b.len() >= 16 && b.iter().all(|c| c.is_ascii_hexdigit() || *c == b'-'))
            || (b.len() >= 24 && b.iter().any(u8::is_ascii_digit) && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_')))
}

/// The path with its ids as `{id}`, so `/product/123` and `/product/456`
/// count together; cut to fit `buf`.
pub fn shape<'b>(path: &str, buf: &'b mut [u8; 128]) -> &'b str {
    let mut n = 0;
    for (i, segment) in path.split('/').enumerate() {
        let segment = if is_id(segment) { "{id}" } else { segment };
        let slash: &[u8] = if i > 0 { b"/" } else { b"" };
        for &byte in slash.iter().chain(segment.as_bytes()) {
            if n == buf.len() {
                return utf8_prefix(&buf[..n]);
            }
            buf[n] = byte;
            n += 1;
        }
    }
    utf8_prefix(&buf[..n])
}

impl Stats {
    pub fn new(cfg: StatsConfig) -> Self {
        let threads = std::thread::available_parallelism().map_or(8, |n| n.get());
        Self {
            cfg,
            shards: (0..threads * 2).map(|_| Mutex::default()).collect(),
            history: Mutex::default(),
            hasher: ahash::RandomState::new(),
        }
    }

    pub fn config(&self) -> &StatsConfig {
        &self.cfg
    }

    /// This thread's shard, and the site's counts in it.
    fn with_site(&self, site: &str, f: impl FnOnce(&mut Tally)) {
        let i = SHARD.with(|shard| {
            if shard.get() == usize::MAX {
                shard.set(NEXT_SHARD.fetch_add(1, Relaxed));
            }
            shard.get()
        });
        let mut shard = lock(&self.shards[i % self.shards.len()]);
        let site = if site.is_empty() { NO_SITE } else { site };
        match shard.get_mut(site) {
            Some(tally) => f(tally),
            None => f(shard.entry(site.into()).or_default()),
        }
    }

    pub fn record(&self, r: &Request) {
        let mut number = [0u8; 64];
        let mut path = [0u8; 128];
        self.with_site(r.site, |t| {
            t.requests += 1;
            t.bytes += r.bytes;
            t.pages += u64::from(r.page);
            t.add(Dim::Host, cut(r.host, 128));
            t.add(Dim::Path, shape(r.path, &mut path));
            t.add(Dim::Method, cut(r.method, 16));
            t.add(Dim::Status, format(&mut number, format_args!("{}", r.status)));
            t.add(Dim::Protocol, r.protocol);
            t.add(Dim::Country, r.country);
            if r.asn != 0 {
                t.add(Dim::Asn, format(&mut number, format_args!("AS{}", r.asn)));
            }
            if let Some(ip) = r.ip {
                t.add(Dim::Ip, format(&mut number, format_args!("{ip}")));
                t.ips.add(self.hasher.hash_one(ip));
            }
            t.add(Dim::Ja4, cut(r.ja4, 64));
            t.add(Dim::Client, r.client);
            t.add(Dim::UserAgent, cut(r.user_agent, 160));
            t.add(Dim::Visitor, r.visitor);
            t.add(Dim::Bot, r.bot);
            t.add(Dim::BotName, r.bot_name);
            t.add(Dim::BotCategory, r.bot_category);
            t.add(Dim::Action, r.action);
            t.add(Dim::Shield, r.shield);
            for rule in r.rules.split(',') {
                t.add(Dim::Rule, rule);
            }
            for attack in r.attacks {
                t.add(Dim::Attack, attack);
            }
            t.add(Dim::Behaviour, r.behaviour);
            t.add(Dim::Sensor, r.sensor);
            t.add(Dim::Cache, r.cache);
            if let Some(took) = r.took {
                t.took.add(took);
            }
            if let Some(origin) = r.origin {
                t.origin.add(origin);
            }
        });
    }

    /// A TLS ClientHello for `site` ("" for none), and why it was refused, if it was.
    pub fn handshake(&self, site: &str, refused: Option<&str>) {
        self.with_site(site, |t| {
            t.handshakes += 1;
            if let Some(reason) = refused {
                t.refused += 1;
                t.add(Dim::Refused, reason);
            }
        });
    }

    /// A connection refused right after it was accepted, before its site was known.
    pub fn connection_refused(&self, reason: &str) {
        self.with_site(NETWORK, |t| {
            t.refused += 1;
            t.add(Dim::Refused, reason);
        });
    }

    /// Closes a second: what the shards counted goes into the history. `now`
    /// is Unix time; call it once a second.
    pub fn tick(&self, now: u64) {
        let mut fresh: Map<Tally> = Map::default();
        for shard in self.shards.iter() {
            let taken = std::mem::take(&mut *lock(shard));
            for (site, tally) in taken {
                match fresh.get_mut(&site) {
                    Some(sum) => sum.merge(tally, LIVE),
                    None => {
                        fresh.insert(site, tally);
                    }
                }
            }
        }
        let mut history = lock(&self.history);
        history.at = now;
        // a site that went quiet still gets its second: the live view shows the gap
        for (site, h) in history.sites.iter_mut() {
            h.second(now, fresh.remove(site).unwrap_or_default(), &self.cfg);
        }
        for (site, tally) in fresh {
            let mut h = SiteHistory::new(now / 60);
            h.second(now, tally, &self.cfg);
            history.sites.insert(site, h);
        }
    }

    /// What the counters hold, as of the last tick: the last seconds, and the
    /// windows summed up with the `largest` values of each breakdown.
    pub fn snapshot(&self, largest: usize) -> Snapshot {
        let history = lock(&self.history);
        let mut sites: Vec<SiteSnapshot> = history
            .sites
            .iter()
            .map(|(site, h)| SiteSnapshot {
                site: site.to_string(),
                seconds: h.seconds.iter().cloned().collect(),
                windows: WINDOWS
                    .iter()
                    .enumerate()
                    .filter(|(_, &n)| n <= self.cfg.minutes)
                    .map(|(i, &n)| {
                        let mut sum = h.current.tally.clone();
                        if let Some(span) = h.spans.get(i) {
                            sum.merge(span.clone(), LIVE);
                        }
                        sum.summary(n, largest)
                    })
                    .collect(),
            })
            .collect();
        sites.sort_by(|a, b| a.site.cmp(&b.site));
        Snapshot { at: history.at, sites }
    }
}

#[cfg(test)]
mod tests;
