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

pub mod hours;
pub mod report;
pub use report::{Report, Totals, View};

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
    /// Where each hour is written once it is over, for the last days' analytics.
    /// Without it only the last hour is known.
    pub dir: Option<String>,
    /// Days of hours kept on disk.
    pub days: u32,
    /// Disk the hours may take together; the oldest are removed first.
    pub max_bytes: u64,
}

impl Default for StatsConfig {
    fn default() -> Self {
        Self { file: None, minutes: 60, top: 100, dir: None, days: 14, max_bytes: 2 << 30 }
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
        if !(1..=90).contains(&self.days) {
            return Err("stats: `days` must be between 1 and 90".into());
        }
        if self.max_bytes < 64 << 20 {
            return Err("stats: `max_bytes` must be at least 64 MiB".into());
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
    /// What became of content inspection: inspected, or why not (fully).
    Inspection,
    /// Where in the request content inspection found an attack.
    FoundIn,
    /// The bot score, in bands.
    Score,
    /// Addresses and paths of the requests the WAF or the rules refused.
    AttackIp,
    AttackPath,
    /// Addresses, networks and TLS fingerprints of what the shield held back.
    ShieldIp,
    ShieldAsn,
    ShieldJa4,
    /// The TLS clients and networks of automated visitors.
    AutoClient,
    AutoAsn,
    /// Paths the cache missed, and paths it served.
    MissPath,
    HitPath,
}

const DIMS: usize = 35;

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
        Dim::Inspection,
        Dim::FoundIn,
        Dim::Score,
        Dim::AttackIp,
        Dim::AttackPath,
        Dim::ShieldIp,
        Dim::ShieldAsn,
        Dim::ShieldJa4,
        Dim::AutoClient,
        Dim::AutoAsn,
        Dim::MissPath,
        Dim::HitPath,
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
            Dim::Inspection => "inspection",
            Dim::FoundIn => "found_in",
            Dim::Score => "score",
            Dim::AttackIp => "attack_ip",
            Dim::AttackPath => "attack_path",
            Dim::ShieldIp => "shield_ip",
            Dim::ShieldAsn => "shield_asn",
            Dim::ShieldJa4 => "shield_ja4",
            Dim::AutoClient => "auto_client",
            Dim::AutoAsn => "auto_asn",
            Dim::MissPath => "miss_path",
            Dim::HitPath => "hit_path",
        }
    }

    pub fn named(name: &str) -> Option<Dim> {
        Dim::ALL.into_iter().find(|d| d.name() == name)
    }
}

/// What the charts count, request by request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Anything the WAF, the rules, a challenge or the shield stopped or held back.
    Mitigated,
    /// Refused by content inspection.
    Waf,
    /// Refused by a rule, a rate limit among them.
    Rules,
    /// Matched a rule and went on: rules that only log.
    Logged,
    /// Throttled or dropped by the shield.
    Shield,
    /// Shown a challenge.
    Challenged,
    Human,
    Automated,
    Verified,
    /// Served from the cache, sent on to the origin through it, or neither.
    Cached,
    Uncached,
    Dynamic,
}

pub const KINDS: usize = 12;

impl Kind {
    pub const ALL: [Kind; KINDS] = [
        Kind::Mitigated,
        Kind::Waf,
        Kind::Rules,
        Kind::Logged,
        Kind::Shield,
        Kind::Challenged,
        Kind::Human,
        Kind::Automated,
        Kind::Verified,
        Kind::Cached,
        Kind::Uncached,
        Kind::Dynamic,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Kind::Mitigated => "mitigated",
            Kind::Waf => "waf",
            Kind::Rules => "rules",
            Kind::Logged => "logged",
            Kind::Shield => "shield",
            Kind::Challenged => "challenged",
            Kind::Human => "human",
            Kind::Automated => "automated",
            Kind::Verified => "verified",
            Kind::Cached => "cached",
            Kind::Uncached => "uncached",
            Kind::Dynamic => "dynamic",
        }
    }
}

/// What the WAF did, as far as the charts go: whether it stopped the request, and how.
fn action_kinds(action: &str) -> &'static [Kind] {
    match action {
        "waf-blocked" | "waf-over-time" | "waf-too-large" | "waf-unreadable" | "waf-busy" => &[Kind::Mitigated, Kind::Waf],
        "blocked" | "rate-limited" => &[Kind::Mitigated, Kind::Rules],
        "shield-throttled" | "shield-dropped" => &[Kind::Mitigated, Kind::Shield],
        "challenge" => &[Kind::Mitigated, Kind::Challenged],
        "challenge-denied" | "challenge-refused" | "challenge-throttled" | "upload-limit" | "body-stalled" | "body-too-slow" => &[Kind::Mitigated],
        _ => &[],
    }
}

fn visitor_kind(visitor: &str) -> Option<Kind> {
    match visitor {
        "human" | "likely-human" => Some(Kind::Human),
        "automated" | "likely-automated" => Some(Kind::Automated),
        "verified-bot" => Some(Kind::Verified),
        _ => None,
    }
}

fn cache_kind(cache: &str) -> Option<Kind> {
    match cache {
        "hit" | "stale" | "revalidated" => Some(Kind::Cached),
        "miss" | "expired" => Some(Kind::Uncached),
        "dynamic" | "bypass" => Some(Kind::Dynamic),
        _ => None,
    }
}

/// The bot score's band, as the charts show it.
fn score_band(score: u8) -> &'static str {
    match score {
        0..=9 => "1-9",
        10..=29 => "10-29",
        30..=69 => "30-69",
        _ => "70-99",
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
    /// What became of content inspection: "inspected", or why not (fully).
    pub inspection: &'a str,
    /// Where content inspection found what it found.
    pub found_in: &'a str,
    pub bot_score: Option<u8>,
}

/// Values a breakdown holds in a shard, a second, or the minute under way,
/// before the lightest are let go. It may hold twice this between trims.
const LIVE: usize = 1000;
/// Seconds of history kept.
const SECONDS: usize = 120;
/// The windows a snapshot sums up, in minutes: the minute under way and the
/// finished ones before it.
const WINDOWS: [usize; 3] = [1, 10, 60];
/// How far back a report goes: the last two minutes second by second, the
/// last hour minute by minute, the last day, the last week.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Range {
    Live,
    Hour,
    Day,
    Week,
}

impl Range {
    pub fn named(name: &str) -> Option<Range> {
        match name {
            "live" => Some(Range::Live),
            "hour" => Some(Range::Hour),
            "day" => Some(Range::Day),
            "week" => Some(Range::Week),
            _ => None,
        }
    }
}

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

    /// The `q` quantile, in milliseconds: where it falls in its bucket, taking
    /// the times in a bucket as spread evenly over it.
    fn quantile(&self, q: f64) -> Option<f64> {
        let total: u64 = self.0.iter().sum();
        if total == 0 {
            return None;
        }
        let rank = ((q * total as f64).ceil() as u64).max(1);
        let mut seen = 0;
        for (i, &n) in self.0.iter().enumerate() {
            if seen + n >= rank {
                let last = BOUNDS_US[BOUNDS_US.len() - 1];
                let (low, high) = match i {
                    0 => (0, BOUNDS_US[0]),
                    _ if i < BOUNDS_US.len() => (BOUNDS_US[i - 1], BOUNDS_US[i]),
                    // beyond the last bound nothing is known but that it is beyond
                    _ => (last, last),
                };
                let within = (rank - seen) as f64 / n as f64;
                let us = low as f64 + (high - low) as f64 * within;
                return Some((us / 10.0).round() / 100.0);
            }
            seen += n;
        }
        None
    }

    fn summary(&self) -> Quantiles {
        Quantiles { p50: self.quantile(0.5), p95: self.quantile(0.95), p99: self.quantile(0.99) }
    }
}

/// One site's counts over some time.
#[derive(Debug, Clone)]
struct Tally {
    requests: u64,
    bytes: u64,
    pages: u64,
    handshakes: u64,
    /// Connections and handshakes refused.
    refused: u64,
    /// Response bytes served from the cache.
    cached_bytes: u64,
    kinds: [u64; KINDS],
    dims: [Top; DIMS],
    ips: Distinct,
    took: Times,
    origin: Times,
    /// The whole request's time, for what the cache served and for what went to the origin.
    took_cached: Times,
    took_sent: Times,
}

impl Default for Tally {
    fn default() -> Self {
        Self {
            requests: 0,
            bytes: 0,
            pages: 0,
            handshakes: 0,
            refused: 0,
            cached_bytes: 0,
            kinds: [0; KINDS],
            dims: std::array::from_fn(|_| Top::default()),
            ips: Distinct::default(),
            took: Times::default(),
            origin: Times::default(),
            took_cached: Times::default(),
            took_sent: Times::default(),
        }
    }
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
        self.cached_bytes += from.cached_bytes;
        for (a, b) in self.kinds.iter_mut().zip(from.kinds) {
            *a += b;
        }
        self.ips.merge(&from.ips);
        self.took.merge(&from.took);
        self.origin.merge(&from.origin);
        self.took_cached.merge(&from.took_cached);
        self.took_sent.merge(&from.took_sent);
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
            kinds: Kind::ALL.iter().map(|k| (k.name(), self.kinds[*k as usize])).collect(),
            top: Dim::ALL
                .iter()
                .filter(|dim| !self.dims[**dim as usize].counts.is_empty())
                .map(|&dim| (dim.name(), self.dims[dim as usize].largest(largest)))
                .collect(),
        }
    }
}

/// A stretch of time on a chart: what was counted in it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Point {
    /// Unix time of its start.
    pub at: u64,
    pub requests: u64,
    pub bytes: u64,
    /// By [`Kind`], in its order.
    pub kinds: [u64; KINDS],
    /// The seconds in it with the most requests, largest first: a peak is
    /// one second's, and would be lost in a longer stretch's total.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub busiest: Vec<(u64, u64)>,
}

/// Seconds a point keeps: all of a minute's, so that servers' add up exactly
/// there, and closely in longer stretches.
const BUSIEST: usize = 60;

/// Adds requests by second to `busiest`, and keeps the largest.
fn add_seconds(busiest: &mut Vec<(u64, u64)>, seconds: &[(u64, u64)]) {
    if seconds.is_empty() {
        return;
    }
    let mut all: BTreeMap<u64, u64> = busiest.drain(..).collect();
    for (at, requests) in seconds {
        *all.entry(*at).or_default() += requests;
    }
    busiest.extend(all);
    busiest.sort_unstable_by_key(|(at, requests)| (std::cmp::Reverse(*requests), *at));
    busiest.truncate(BUSIEST);
}

/// `count` over `secs` seconds: what falls in the one `i` from the last.
fn share(count: u64, secs: u64, i: u64) -> u64 {
    count / secs + u64::from(i < count % secs)
}

impl Point {
    /// The second with the most requests, as far as it is known: at least the
    /// average over the point's `step` seconds.
    pub(crate) fn peak(&self, step: u64) -> (u64, u64) {
        let average = self.requests / step.max(1);
        self.busiest.first().copied().filter(|(_, requests)| *requests >= average).unwrap_or((self.at, average))
    }

    fn add(&mut self, other: &Point) {
        self.requests += other.requests;
        self.bytes += other.bytes;
        for (a, b) in self.kinds.iter_mut().zip(other.kinds) {
            *a += b;
        }
        add_seconds(&mut self.busiest, &other.busiest);
    }
}

/// A second of one site's traffic, as the live view shows it.
#[derive(Debug, Clone, Serialize)]
pub struct Second {
    pub at: u64,
    /// Seconds it covers up to `at`: more than one when a tick came late.
    pub secs: u64,
    pub requests: u64,
    pub bytes: u64,
    pub handshakes: u64,
    pub refused: u64,
    pub kinds: [u64; KINDS],
    pub actions: BTreeMap<String, u64>,
    pub visitors: BTreeMap<String, u64>,
}

impl Second {
    /// A point for each second covered, the counts spread evenly.
    fn points(&self) -> impl Iterator<Item = Point> + '_ {
        (0..self.secs).rev().map(|i| Point {
            at: self.at - i,
            requests: share(self.requests, self.secs, i),
            bytes: share(self.bytes, self.secs, i),
            kinds: self.kinds.map(|n| share(n, self.secs, i)),
            busiest: Vec::new(),
        })
    }

    fn of(at: u64, secs: u64, t: &Tally) -> Self {
        let counts = |dim: Dim| t.dims[dim as usize].largest(12).into_iter().map(|c| (c.value, c.count)).collect();
        Self {
            at,
            secs,
            requests: t.requests,
            bytes: t.bytes,
            handshakes: t.handshakes,
            refused: t.refused,
            kinds: t.kinds,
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
    pub kinds: BTreeMap<&'static str, u64>,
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

#[derive(Default)]
struct Minute {
    at: u64,
    tally: Tally,
    busiest: Vec<(u64, u64)>,
}

impl Minute {
    fn point(&self) -> Point {
        let t = &self.tally;
        Point { at: self.at * 60, requests: t.requests, bytes: t.bytes, kinds: t.kinds, busiest: self.busiest.clone() }
    }
}

struct SiteHistory {
    seconds: VecDeque<Second>,
    /// The minute under way.
    current: Minute,
    finished: VecDeque<Minute>,
    /// The finished minutes each window covers, summed; redone as a minute ends.
    spans: Vec<Tally>,
    /// The last hour's minutes, as a chart shows them.
    points: VecDeque<Point>,
    /// The finished minutes of the hour under way, summed, and their points:
    /// written to disk once the hour is over.
    hour: Hour,
}

/// An hour of one site's traffic.
#[derive(Default)]
struct Hour {
    at: u64,
    tally: Tally,
    points: Vec<Point>,
}

/// An hour that is over, to be written to disk.
pub struct HourDone {
    /// Unix time of its start.
    pub at: u64,
    pub site: Box<str>,
    pub report: Report,
}

impl SiteHistory {
    fn new(minute: u64) -> Self {
        Self {
            seconds: VecDeque::new(),
            current: Minute { at: minute, ..Minute::default() },
            finished: VecDeque::new(),
            spans: Vec::new(),
            points: VecDeque::new(),
            hour: Hour { at: minute / 60, ..Hour::default() },
        }
    }

    /// Takes the finished minute into its hour, and hands each hour over once
    /// the minute under way, `now`, is past it.
    fn close(&mut self, minute: &Minute, now: u64, cfg: &StatsConfig, site: &str, done: &mut Vec<HourDone>) {
        let point = minute.point();
        self.points.push_back(point.clone());
        while self.points.front().is_some_and(|p| p.at + 3600 <= minute.at * 60) {
            self.points.pop_front();
        }
        self.hand_over(minute.at / 60, cfg, site, done);
        self.hour.tally.merge(minute.tally.clone(), cfg.top);
        self.hour.points.push(point);
        self.hand_over(now / 60, cfg, site, done);
    }

    fn hand_over(&mut self, hour: u64, cfg: &StatsConfig, site: &str, done: &mut Vec<HourDone>) {
        if hour == self.hour.at {
            return;
        }
        let over = std::mem::replace(&mut self.hour, Hour { at: hour, ..Hour::default() });
        if cfg.dir.is_some() && (over.tally.requests > 0 || over.tally.handshakes > 0 || over.tally.refused > 0) {
            let mut tally = over.tally;
            tally.trim(cfg.top);
            let at = over.at * 3600;
            done.push(HourDone { at, site: site.into(), report: Report::of(&tally, over.points, at, at + 3600, 60, cfg.top) });
        }
    }

    /// Hands the hour under way over as it stands, the minute under way with it.
    fn hand_over_now(&mut self, cfg: &StatsConfig, site: &str, done: &mut Vec<HourDone>) {
        self.hand_over(self.current.at / 60, cfg, site, done);
        let at = self.current.at;
        let minute = std::mem::replace(&mut self.current, Minute { at, ..Minute::default() });
        self.hour.tally.merge(minute.tally.clone(), cfg.top);
        self.hour.points.push(minute.point());
        self.hand_over(u64::MAX, cfg, site, done);
    }

    fn second(&mut self, now: u64, tally: Tally, cfg: &StatsConfig, site: &str, hours: &mut Vec<HourDone>) {
        let minute = now / 60;
        if minute != self.current.at {
            let mut done = std::mem::replace(&mut self.current, Minute { at: minute, ..Minute::default() });
            self.close(&done, minute, cfg, site, hours);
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
        let secs = self.seconds.back().map_or(1, |last| now.saturating_sub(last.at).clamp(1, SECONDS as u64));
        let second = Second::of(now, secs, &tally);
        if second.requests > 0 {
            let seconds: Vec<(u64, u64)> = second.points().map(|p| (p.at, p.requests)).collect();
            add_seconds(&mut self.current.busiest, &seconds);
        }
        self.seconds.push_back(second);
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
    /// The same for every shard and every server, so their counts of distinct addresses merge.
    hasher: ahash::RandomState,
}

#[derive(Default)]
struct History {
    at: u64,
    sites: Map<SiteHistory>,
    /// Hours that are over and not yet written.
    hours: Vec<HourDone>,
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

/// What a User-Agent comes down to, for counting: "Chrome 131 · macOS", a
/// bot's or a program's own name, cut to fit `buf`.
pub fn browser<'b>(ua: &str, buf: &'b mut [u8; 64]) -> &'b str {
    if ua.is_empty() {
        return "";
    }
    let has = |s: &str| ua.contains(s);
    let major = |marker: &str| ua.find(marker).map(|i| ua[i + marker.len()..].split(|c: char| !c.is_ascii_digit()).next().unwrap_or(""));
    // a bot says so in a token of its own
    let lower = ua.to_ascii_lowercase();
    if ["bot", "spider", "crawler"].iter().any(|w| lower.contains(w)) {
        if let Some(token) = ua.split([' ', ';', '(', ')', ',']).find(|t| ["bot", "spider", "crawler"].iter().any(|w| t.to_ascii_lowercase().contains(w))) {
            return format(buf, format_args!("{}", token.split('/').next().unwrap_or(token)));
        }
    }
    let os = if has("iPhone") || has("iPad") || has("iPod") {
        "iOS"
    } else if has("Android") {
        "Android"
    } else if has("Windows") {
        "Windows"
    } else if has("CrOS") {
        "ChromeOS"
    } else if has("Macintosh") || has("Mac OS X") {
        "macOS"
    } else if has("Linux") || has("X11") {
        "Linux"
    } else {
        ""
    };
    let found = [
        ("Edg/", "Edge"),
        ("EdgA/", "Edge"),
        ("OPR/", "Opera"),
        ("SamsungBrowser/", "Samsung Internet"),
        ("YaBrowser/", "Yandex"),
        ("Firefox/", "Firefox"),
        ("FxiOS/", "Firefox"),
        ("HeadlessChrome/", "Headless Chrome"),
        ("CriOS/", "Chrome"),
        ("Chrome/", "Chrome"),
    ]
    .iter()
    .find_map(|(marker, name)| major(marker).map(|v| (*name, v)))
    .or_else(|| (has("Safari/") && has("Version/")).then(|| ("Safari", major("Version/").unwrap_or(""))));
    match found {
        Some((name, version)) if !os.is_empty() => format(buf, format_args!("{name} {version} · {os}")),
        Some((name, version)) => format(buf, format_args!("{name} {version}")),
        None if ua.starts_with("Mozilla/") => format(buf, format_args!("Other browser{}{os}", if os.is_empty() { "" } else { " · " })),
        // a program: its name and version, as far as the version's second part
        None => {
            let token = ua.split([' ', ';', '(']).next().unwrap_or(ua);
            let (name, version) = token.split_once('/').unwrap_or((token, ""));
            let version: Vec<&str> = version.split('.').take(2).collect();
            match version.join(".") {
                v if v.is_empty() => format(buf, format_args!("{name}")),
                v => format(buf, format_args!("{name}/{v}")),
            }
        }
    }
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
            // the same on every server, so that their counts of distinct addresses add up
            hasher: ahash::RandomState::with_seeds(0x6461_7a79, 0x7374_6174, 0x6869_6c6c, 0x6164_6472),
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
        let mut agent = [0u8; 64];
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
            t.add(Dim::UserAgent, browser(r.user_agent, &mut agent));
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
            t.add(Dim::Inspection, r.inspection);
            if !r.attacks.is_empty() {
                t.add(Dim::FoundIn, r.found_in);
            }
            if let Some(score) = r.bot_score {
                t.add(Dim::Score, score_band(score));
            }
            let kinds = action_kinds(r.action);
            for kind in kinds {
                t.kinds[*kind as usize] += 1;
            }
            if !r.rules.is_empty() && r.action == "passed" {
                t.kinds[Kind::Logged as usize] += 1;
            }
            if kinds.contains(&Kind::Waf) || kinds.contains(&Kind::Rules) {
                if let Some(ip) = r.ip {
                    t.add(Dim::AttackIp, format(&mut number, format_args!("{ip}")));
                }
                t.add(Dim::AttackPath, shape(r.path, &mut path));
            }
            if kinds.contains(&Kind::Shield) || !r.shield.is_empty() {
                if let Some(ip) = r.ip {
                    t.add(Dim::ShieldIp, format(&mut number, format_args!("{ip}")));
                }
                if r.asn != 0 {
                    t.add(Dim::ShieldAsn, format(&mut number, format_args!("AS{}", r.asn)));
                }
                t.add(Dim::ShieldJa4, cut(r.ja4, 64));
            }
            let visitor = visitor_kind(r.visitor);
            if let Some(kind) = visitor {
                t.kinds[kind as usize] += 1;
            }
            if visitor == Some(Kind::Automated) {
                t.add(Dim::AutoClient, r.client);
                if r.asn != 0 {
                    t.add(Dim::AutoAsn, format(&mut number, format_args!("AS{}", r.asn)));
                }
            }
            let cache = cache_kind(r.cache);
            if let Some(kind) = cache {
                t.kinds[kind as usize] += 1;
            }
            match cache {
                Some(Kind::Cached) => {
                    t.cached_bytes += r.bytes;
                    t.add(Dim::HitPath, shape(r.path, &mut path));
                }
                Some(Kind::Uncached) => t.add(Dim::MissPath, shape(r.path, &mut path)),
                _ => {}
            }
            if let Some(took) = r.took {
                t.took.add(took);
                match cache {
                    Some(Kind::Cached) => t.took_cached.add(took),
                    _ if r.origin.is_some() => t.took_sent.add(took),
                    _ => {}
                }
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
        let history = &mut *history;
        history.at = now;
        // a site that went quiet still gets its second: the live view shows the gap
        for (site, h) in history.sites.iter_mut() {
            h.second(now, fresh.remove(site).unwrap_or_default(), &self.cfg, site, &mut history.hours);
        }
        for (site, tally) in fresh {
            let mut h = SiteHistory::new(now / 60);
            h.second(now, tally, &self.cfg, &site, &mut history.hours);
            history.sites.insert(site, h);
        }
    }

    /// For a proxy that is stopping: the hours under way are handed over as
    /// they stand, to be written with [`Stats::take_hours`]. The next instance
    /// adds the rest of the hour to them.
    pub fn finish(&self, now: u64) {
        self.tick(now);
        let mut history = lock(&self.history);
        let history = &mut *history;
        for (site, h) in history.sites.iter_mut() {
            h.hand_over_now(&self.cfg, site, &mut history.hours);
        }
    }

    /// The hours that are over, for [`hours::write`].
    pub fn take_hours(&self) -> Vec<HourDone> {
        std::mem::take(&mut lock(&self.history).hours)
    }

    /// A site's traffic, or every site's, over `range`, as of the last tick.
    /// What is longer ago than the hour under way is read from disk.
    pub fn report(&self, site: Option<&str>, range: Range) -> Report {
        let keep = self.cfg.top;
        let mut report = Report::default();
        let now;
        {
            let history = lock(&self.history);
            now = history.at;
            let minute = now / 60;
            let of_site = |name: &str| site.is_none_or(|s| s == name);
            let mut sites: BTreeMap<String, Totals> = BTreeMap::new();
            for (name, h) in history.sites.iter().filter(|(name, _)| of_site(name)) {
                let mut tally = h.current.tally.clone();
                let (points, from, step): (Vec<Point>, u64, u64) = match range {
                    Range::Live => {
                        if let Some(last) = h.finished.back().filter(|m| m.at + 1 == minute) {
                            tally.merge(last.tally.clone(), LIVE);
                        }
                        let from = now.saturating_sub(SECONDS as u64 - 1);
                        let points = h.seconds.iter().flat_map(Second::points).filter(|p| p.at >= from).collect();
                        (points, from, 1)
                    }
                    Range::Hour => {
                        for m in h.finished.iter().filter(|m| m.at + 60 > minute) {
                            tally.merge(m.tally.clone(), LIVE);
                        }
                        let mut points: Vec<Point> = h.points.iter().filter(|p| p.at / 60 + 60 > minute).cloned().collect();
                        points.push(h.current.point());
                        (points, (minute + 1).saturating_sub(60) * 60, 60)
                    }
                    Range::Day | Range::Week => {
                        // the hour under way; the hours before it are on disk
                        tally.merge(h.hour.tally.clone(), LIVE);
                        let mut points = h.hour.points.clone();
                        points.push(h.current.point());
                        (points, (minute / 60) * 3600, 60)
                    }
                };
                tally.trim(keep);
                let part = Report::of(&tally, points, from, now + 1, step, keep);
                if site.is_none() && name.as_ref() != NETWORK {
                    sites.insert(name.to_string(), part.totals());
                }
                report.merge(part, keep);
            }
            report.sites = sites;
            report.step = match range {
                Range::Live => 1,
                _ => 60,
            };
        }
        if let Range::Day | Range::Week = range {
            let hours = if range == Range::Day { 24 } else { 168 };
            let this_hour = now / 3600 * 3600;
            let from = this_hour - (hours - 1) * 3600;
            // with what an instance stopped within this hour wrote of it
            let mut past = hours::read(&self.cfg, site, from, this_hour + 3600);
            past.sites.clear();
            report.merge(past, keep);
            report.from = from;
            let totals = hours::totals(&self.cfg, from - hours * 3600, from);
            let key = site.unwrap_or(hours::ALL);
            report.previous = totals.get(key).cloned();
            if site.is_none() {
                for (name, t) in hours::totals(&self.cfg, from, this_hour + 3600) {
                    if name != hours::ALL && name != NETWORK {
                        report.sites.entry(name).or_default().add(&t);
                    }
                }
            }
            report.coarser(if range == Range::Day { 600 } else { 3600 });
        }
        report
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
