//! The event log: one record for each request as it ended, with what the WAF
//! knew of it and did with it, written to files on disk.
//!
//! The request's thread does no more than copy the record's bytes into a
//! buffer of its own ([`Events::record`]): nothing is formatted, nothing
//! allocated, no lock is shared with another thread. A full buffer is handed
//! to one writer thread over a bounded queue; when the writer cannot keep up
//! the buffer is let go and counted, and the request never waits. The writer
//! compresses the buffers and appends them to files, begins a new file at a
//! set size and removes the oldest ones at a set total, so memory and disk are
//! fixed whatever the traffic.
//!
//! Requests the WAF acted on are always kept; of the ordinary ones, one in
//! [`EventsConfig::sample`], each standing for that many (its `weight`).
//!
//! [`Reader`] is how the files are read: the `waf-events` command for now, an
//! API later.

use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

pub mod query;

#[cfg(test)]
mod tests;

#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct EventsConfig {
    /// The folder the files are written to. Made if it is not there.
    pub dir: String,
    /// Disk the files may take together; the oldest are removed first.
    pub max_bytes: u64,
    /// The size at which a file is closed and the next one begun.
    pub file_bytes: u64,
    /// One in this many ordinary requests is kept (1: all of them). Requests
    /// the WAF acted on are always kept.
    pub sample: u32,
    /// What the shield refuses in a flood is kept as one event a window for
    /// each network (IPv4 /24, IPv6 /48), action and reason, standing for the
    /// others it counts (its weight): a flood would otherwise push out every
    /// other event. Seconds; 0 keeps every one.
    pub flood_window_secs: u64,
    /// This server's name in its events. The host's name when empty.
    pub node: String,
}

impl Default for EventsConfig {
    fn default() -> Self {
        Self { dir: "/var/lib/waf/events".into(), max_bytes: 1 << 30, file_bytes: 64 << 20, sample: 1, flood_window_secs: 10, node: String::new() }
    }
}

impl EventsConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.dir.is_empty() {
            return Err("events: `dir` must be set".into());
        }
        if self.file_bytes < 1 << 20 {
            return Err("events: `file_bytes` must be at least 1 MiB".into());
        }
        if self.max_bytes < self.file_bytes * 2 {
            return Err("events: `max_bytes` must be at least twice `file_bytes`".into());
        }
        if self.sample == 0 {
            return Err("events: `sample` must be at least 1".into());
        }
        if self.flood_window_secs > 3600 {
            return Err("events: `flood_window_secs` must be at most 3600".into());
        }
        if self.node.len() > MAX_NODE || self.node.bytes().any(|b| b.is_ascii_control()) {
            return Err(format!("events: `node` must be at most {MAX_NODE} bytes, without control characters"));
        }
        Ok(())
    }
}

/// One request as it ended. Empty strings stand for "nothing".
#[derive(Debug, Default)]
pub struct Event<'a> {
    /// A configured site's name, or "" when the host matched none.
    pub site: &'a str,
    pub host: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub status: u16,
    pub tls: bool,
    pub http2: bool,
    /// A page someone navigates to.
    pub page: bool,
    /// Request body bytes received, and response body bytes sent.
    pub received: u64,
    pub sent: u64,
    pub ip: Option<IpAddr>,
    pub country: &'a str,
    pub asn: u32,
    /// The address's risk, 0 to 100.
    pub threat: u8,
    pub ja3: &'a str,
    pub ja4: &'a str,
    pub h2: &'a str,
    /// The TLS client, as the JA4 database knows it.
    pub client: &'a str,
    pub user_agent: &'a str,
    pub referer: &'a str,
    /// Person or program: human, likely-human, likely-automated, automated, verified-bot.
    pub visitor: &'a str,
    pub bot_score: Option<u8>,
    pub bot: &'a str,
    /// The bot the User-Agent names, and its category; empty when it names none.
    pub bot_name: &'a str,
    pub bot_category: &'a str,
    /// The layers behind the bot score.
    pub signals: &'a str,
    /// What the WAF did; "passed" for nothing.
    pub action: &'a str,
    /// Why the shield stepped in.
    pub shield: &'a str,
    /// Ids of the rules matched, comma-separated.
    pub rules: &'a str,
    /// What content inspection found, how sure it is (0 to 100), and where.
    pub attacks: &'a [String],
    pub waf_score: u8,
    pub waf_location: &'a str,
    pub waf_param: &'a str,
    pub behaviour: &'a str,
    /// What the browser sensor concluded, and from what.
    pub sensor: &'a str,
    pub sensor_findings: &'a str,
    pub cache: &'a str,
    /// The id printed on a challenge page.
    pub challenge: &'a str,
    pub error: &'a str,
    /// From the request's start to its end.
    pub took: Option<Duration>,
    /// From the request to the origin to its response headers.
    pub origin: Option<Duration>,
    /// The query string as sent. Values of parameters that by their names hold
    /// credentials are not kept (see `SECRET_NAMES`).
    pub query: &'a str,
    pub content_type: &'a str,
    pub accept: &'a str,
    pub accept_language: &'a str,
    pub accept_encoding: &'a str,
    /// Sec-Fetch-Site, -Mode and -Dest.
    pub fetch: [&'a str; 3],
    /// The names of the request's headers, in the order sent.
    pub headers: Option<&'a dyn Names>,
    /// The Cookie header. Only the cookies' names are kept.
    pub cookie: &'a str,
    /// What content inspection scored: the keywords, and the value they were
    /// found in.
    pub waf_keywords: &'a [String],
    pub waf_value: &'a str,
    /// The response's Content-Type.
    pub response_type: &'a str,
}

/// A list of names the record takes one at a time, so that the caller need
/// not put them together first.
pub trait Names {
    fn each(&self, take: &mut dyn FnMut(&str));
}

impl<const N: usize> Names for [&str; N] {
    fn each(&self, take: &mut dyn FnMut(&str)) {
        self.iter().for_each(|name| take(name));
    }
}

impl std::fmt::Debug for dyn Names + '_ {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Names")
    }
}

impl Event<'_> {
    /// Nothing about the request stood out: one of the many that are sampled.
    fn ordinary(&self) -> bool {
        self.action == "passed" && self.shield.is_empty() && self.rules.is_empty() && self.attacks.is_empty() && self.behaviour.is_empty() && self.error.is_empty()
    }
}

/// An event as read back from a file.
#[derive(Debug, Default, Clone, PartialEq, Serialize)]
pub struct Record {
    /// Milliseconds since 1970.
    pub time: u64,
    pub node: String,
    /// The requests this record stands for: 1, or the sampling rate.
    pub weight: u32,
    pub site: String,
    pub host: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub tls: bool,
    pub http2: bool,
    pub page: bool,
    pub received: u64,
    pub sent: u64,
    pub ip: Option<IpAddr>,
    pub country: String,
    pub asn: u32,
    pub threat: u8,
    pub ja3: String,
    pub ja4: String,
    pub h2: String,
    pub client: String,
    pub user_agent: String,
    pub referer: String,
    pub visitor: String,
    pub bot_score: Option<u8>,
    pub bot: String,
    pub bot_name: String,
    pub bot_category: String,
    pub signals: String,
    pub action: String,
    pub shield: String,
    pub rules: String,
    pub attacks: String,
    pub waf_score: u8,
    pub waf_location: String,
    pub waf_param: String,
    pub behaviour: String,
    pub sensor: String,
    pub sensor_findings: String,
    pub cache: String,
    pub challenge: String,
    pub error: String,
    /// Microseconds.
    pub took_us: Option<u32>,
    pub origin_us: Option<u32>,
    pub query: String,
    pub content_type: String,
    pub accept: String,
    pub accept_language: String,
    pub accept_encoding: String,
    pub fetch: String,
    pub headers: String,
    pub cookies: String,
    pub waf_keywords: String,
    pub waf_value: String,
    pub response_type: String,
}

/// A file begins with this, the format's version, and the node's name.
const MAGIC: &[u8; 5] = b"WAFEV";
const VERSION: u8 = 1;
const MAX_NODE: usize = 64;
/// A thread's buffer is handed over once it holds this much.
const BLOCK: usize = 64 << 10;
/// More than a record can take: the fixed part and every string at its limit.
const MAX_RECORD: usize = 9 << 10;
/// Buffers waiting for the writer; beyond these they are let go.
const QUEUE: usize = 256;
/// A buffer with something in it is written after this long at the latest.
const SWEEP: Duration = Duration::from_secs(1);
const EXTENSION: &str = "wev";

const TLS: u8 = 1;
const HTTP2: u8 = 2;
const PAGE: u8 = 4;
const HAS_IP: u8 = 8;
/// No bot score, and no duration.
const NO_SCORE: u8 = u8::MAX;
const NO_TIME: u32 = u32::MAX;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// `s` cut to at most `max` bytes, on a character boundary.
fn cut(s: &str, max: usize) -> &str {
    let mut n = s.len().min(max);
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    &s[..n]
}

/// A string of at most `max` bytes (under 32768), its length before it in one
/// byte or two.
fn put(buf: &mut Vec<u8>, s: &str, max: usize) {
    let s = cut(s, max);
    match s.len() {
        n @ 0..=127 => buf.push(n as u8),
        n => buf.extend_from_slice(&[0x80 | (n >> 8) as u8, n as u8]),
    }
    buf.extend_from_slice(s.as_bytes());
}

/// A string put together in place from `parts`, each after the first preceded
/// by `between`, up to `max` bytes (under 32768).
fn put_joined(buf: &mut Vec<u8>, max: usize, between: &str, parts: impl FnOnce(&mut dyn FnMut(&str))) {
    let start = buf.len();
    buf.extend_from_slice(&[0x80, 0]);
    parts(&mut |part| {
        let used = buf.len() - start - 2;
        let between = if used > 0 { between } else { "" };
        if used + between.len() < max {
            buf.extend_from_slice(between.as_bytes());
            buf.extend_from_slice(cut(part, max - used - between.len()).as_bytes());
        }
    });
    let n = buf.len() - start - 2;
    buf[start] |= (n >> 8) as u8;
    buf[start + 1] = n as u8;
}

/// Parameter names whose values are credentials more often than not.
const SECRET_NAMES: [&[u8]; 13] = [b"pass", b"pwd", b"secret", b"token", b"key", b"auth", b"session", b"sid", b"sig", b"code", b"otp", b"card", b"cvv"];

fn secret(name: &str) -> bool {
    let name = name.as_bytes();
    SECRET_NAMES.iter().any(|s| name.windows(s.len()).any(|w| w.eq_ignore_ascii_case(s)))
}

/// The query string, with `*` for the value of every parameter whose name says
/// it is a credential.
fn put_query(buf: &mut Vec<u8>, query: &str, max: usize) {
    put_joined(buf, max, "&", |take| {
        for part in query.split('&') {
            match part.split_once('=') {
                Some((name, _)) if secret(name) => {
                    // name and mask as one part: cut together or not at all
                    let mut masked = [0u8; 130];
                    let name = cut(name, 128).as_bytes();
                    masked[..name.len()].copy_from_slice(name);
                    masked[name.len()..name.len() + 2].copy_from_slice(b"=*");
                    take(std::str::from_utf8(&masked[..name.len() + 2]).unwrap_or(""));
                }
                _ => take(part),
            }
        }
    });
}

fn micros(d: Option<Duration>) -> u32 {
    d.map_or(NO_TIME, |d| d.as_micros().min(u128::from(NO_TIME - 1)) as u32)
}

/// The record as it lies in a buffer: its length, the numbers, the strings.
/// Fields are only ever added at the end, so an older reader skips what it
/// does not know and a newer one finds what is missing empty.
fn encode(buf: &mut Vec<u8>, e: &Event, time: u64, weight: u32) {
    let start = buf.len();
    buf.extend_from_slice(&[0, 0]);
    buf.extend_from_slice(&time.to_le_bytes());
    buf.extend_from_slice(&weight.to_le_bytes());
    buf.extend_from_slice(&e.status.to_le_bytes());
    let flag = |set: bool, bit: u8| if set { bit } else { 0 };
    let flags = flag(e.tls, TLS) | flag(e.http2, HTTP2) | flag(e.page, PAGE) | flag(e.ip.is_some(), HAS_IP);
    buf.extend_from_slice(&[flags, e.bot_score.map_or(NO_SCORE, |s| s.min(NO_SCORE - 1)), e.waf_score, e.threat]);
    buf.extend_from_slice(&e.asn.to_le_bytes());
    buf.extend_from_slice(&e.received.to_le_bytes());
    buf.extend_from_slice(&e.sent.to_le_bytes());
    buf.extend_from_slice(&micros(e.took).to_le_bytes());
    buf.extend_from_slice(&micros(e.origin).to_le_bytes());
    let ip = match e.ip {
        Some(IpAddr::V4(a)) => a.to_ipv6_mapped(),
        Some(IpAddr::V6(a)) => a,
        None => Ipv6Addr::UNSPECIFIED,
    };
    buf.extend_from_slice(&ip.octets());
    put(buf, e.site, 64);
    put(buf, e.host, 128);
    put(buf, e.method, 16);
    put(buf, e.path, 1024);
    put(buf, e.country, 2);
    put(buf, e.ja3, 32);
    put(buf, e.ja4, 40);
    put(buf, e.h2, 128);
    put(buf, e.client, 64);
    put(buf, e.user_agent, 512);
    put(buf, e.referer, 512);
    put(buf, e.visitor, 24);
    put(buf, e.bot, 40);
    put(buf, e.signals, 128);
    put(buf, e.action, 32);
    put(buf, e.shield, 32);
    put(buf, e.rules, 256);
    let mut attacks = [0u8; 256];
    put(buf, join(e.attacks, &mut attacks), 256);
    put(buf, e.waf_location, 32);
    put(buf, e.waf_param, 128);
    put(buf, e.behaviour, 128);
    put(buf, e.sensor, 32);
    put(buf, e.sensor_findings, 256);
    put(buf, e.cache, 16);
    put(buf, e.challenge, 32);
    put(buf, e.error, 256);
    put_query(buf, e.query, 1024);
    put(buf, e.content_type, 128);
    put(buf, e.accept, 128);
    put(buf, e.accept_language, 64);
    put(buf, e.accept_encoding, 64);
    put_joined(buf, 64, "/", |take| {
        if e.fetch.iter().any(|part| !part.is_empty()) {
            e.fetch.iter().for_each(|part| take(if part.is_empty() { "-" } else { cut(part, 20) }));
        }
    });
    put_joined(buf, 512, ",", |take| {
        if let Some(names) = e.headers {
            names.each(take);
        }
    });
    put_joined(buf, 256, ",", |take| {
        let names = e.cookie.split(';').filter_map(|pair| pair.split('=').next()).map(str::trim);
        names.filter(|n| !n.is_empty()).for_each(take);
    });
    put_joined(buf, 512, " ", |take| e.waf_keywords.iter().for_each(|k| take(k)));
    put(buf, e.waf_value, 512);
    put(buf, e.response_type, 64);
    put(buf, e.bot_name, 40);
    put(buf, e.bot_category, 24);
    let len = (buf.len() - start - 2) as u16;
    buf[start..start + 2].copy_from_slice(&len.to_le_bytes());
}

/// The strings with commas between them, as far as they fit `buf`.
fn join<'b>(parts: &[String], buf: &'b mut [u8; 256]) -> &'b str {
    let mut n = 0;
    for (i, part) in parts.iter().enumerate() {
        let comma = usize::from(i > 0);
        let part = cut(part, buf.len() - (n + comma).min(buf.len()));
        if part.is_empty() {
            break;
        }
        if comma == 1 {
            buf[n] = b',';
            n += 1;
        }
        buf[n..n + part.len()].copy_from_slice(part.as_bytes());
        n += part.len();
    }
    std::str::from_utf8(&buf[..n]).unwrap_or("")
}

/// Reads a record's fields in the order they were written; past the record's
/// end everything is zero or empty.
struct Fields<'b>(&'b [u8]);

impl Fields<'_> {
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        if self.0.len() >= N {
            out.copy_from_slice(&self.0[..N]);
            self.0 = &self.0[N..];
        } else {
            self.0 = &[];
        }
        out
    }

    fn string(&mut self) -> String {
        let [first] = self.bytes::<1>();
        let n = if first & 0x80 == 0 { usize::from(first) } else { usize::from(first & 0x7f) << 8 | usize::from(self.bytes::<1>()[0]) };
        let (s, rest) = self.0.split_at(n.min(self.0.len()));
        self.0 = rest;
        String::from_utf8_lossy(s).into_owned()
    }
}

fn decode(body: &[u8], node: &str) -> Record {
    let mut f = Fields(body);
    let time = u64::from_le_bytes(f.bytes());
    let weight = u32::from_le_bytes(f.bytes());
    let status = u16::from_le_bytes(f.bytes());
    let [flags, bot_score, waf_score, threat] = f.bytes();
    let asn = u32::from_le_bytes(f.bytes());
    let received = u64::from_le_bytes(f.bytes());
    let sent = u64::from_le_bytes(f.bytes());
    let took = u32::from_le_bytes(f.bytes());
    let origin = u32::from_le_bytes(f.bytes());
    let ip = Ipv6Addr::from(f.bytes::<16>());
    Record {
        time,
        node: node.to_string(),
        weight,
        status,
        tls: flags & TLS != 0,
        http2: flags & HTTP2 != 0,
        page: flags & PAGE != 0,
        bot_score: (bot_score != NO_SCORE).then_some(bot_score),
        waf_score,
        threat,
        asn,
        received,
        sent,
        took_us: (took != NO_TIME).then_some(took),
        origin_us: (origin != NO_TIME).then_some(origin),
        ip: (flags & HAS_IP != 0).then(|| IpAddr::V6(ip).to_canonical()),
        site: f.string(),
        host: f.string(),
        method: f.string(),
        path: f.string(),
        country: f.string(),
        ja3: f.string(),
        ja4: f.string(),
        h2: f.string(),
        client: f.string(),
        user_agent: f.string(),
        referer: f.string(),
        visitor: f.string(),
        bot: f.string(),
        signals: f.string(),
        action: f.string(),
        shield: f.string(),
        rules: f.string(),
        attacks: f.string(),
        waf_location: f.string(),
        waf_param: f.string(),
        behaviour: f.string(),
        sensor: f.string(),
        sensor_findings: f.string(),
        cache: f.string(),
        challenge: f.string(),
        error: f.string(),
        query: f.string(),
        content_type: f.string(),
        accept: f.string(),
        accept_language: f.string(),
        accept_encoding: f.string(),
        fetch: f.string(),
        headers: f.string(),
        cookies: f.string(),
        waf_keywords: f.string(),
        waf_value: f.string(),
        response_type: f.string(),
        bot_name: f.string(),
        bot_category: f.string(),
    }
}

/// A buffer of records on its way to the writer.
struct Block {
    bytes: Vec<u8>,
    records: u32,
}

fn empty_buffer() -> Vec<u8> {
    Vec::with_capacity(BLOCK + MAX_RECORD)
}

/// One thread's buffer, and its count of ordinary requests for sampling.
struct Shard {
    buf: Vec<u8>,
    records: u32,
    ordinary: u32,
    /// Left out by sampling since the buffer was last handed over.
    sampled_out: u32,
}

impl Shard {
    /// What the buffer holds, leaving `spare` in its place.
    fn hand_over(&mut self, shared: &Shared) -> Block {
        shared.sampled_out.fetch_add(u64::from(std::mem::take(&mut self.sampled_out)), Relaxed);
        let block = Block { bytes: std::mem::replace(&mut self.buf, shared.spare()), records: std::mem::take(&mut self.records) };
        shared.recorded.fetch_add(u64::from(block.records), Relaxed);
        block
    }
}

enum Message {
    Block(Block),
    /// Write everything held, then answer.
    Flush(SyncSender<()>),
}

/// What became of the events since the process began.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    /// Records put into a buffer.
    pub recorded: u64,
    /// Ordinary requests left out by sampling.
    pub sampled_out: u64,
    /// Shield refusals counted into another's weight instead of kept.
    pub summarised: u64,
    /// Records let go because the writer could not keep up.
    pub dropped: u64,
    /// Records written to a file, and the bytes they took there.
    pub written: u64,
    pub bytes: u64,
    /// Records lost to a failed write.
    pub failed: u64,
}

#[derive(Default)]
struct Shared {
    shards: Box<[Mutex<Shard>]>,
    floods: Floods,
    /// Emptied buffers, to be filled again.
    spare: Mutex<Vec<Vec<u8>>>,
    recorded: AtomicU64,
    sampled_out: AtomicU64,
    summarised: AtomicU64,
    dropped: AtomicU64,
    written: AtomicU64,
    bytes: AtomicU64,
    failed: AtomicU64,
    /// Why the last write failed, until someone asks.
    error: Mutex<Option<String>>,
    /// Held by a test to keep the writer from writing.
    #[cfg(test)]
    gate: Mutex<()>,
}

impl Shared {
    fn spare(&self) -> Vec<u8> {
        lock(&self.spare).pop().unwrap_or_else(empty_buffer)
    }

    fn give_back(&self, mut buf: Vec<u8>) {
        buf.clear();
        let mut spare = lock(&self.spare);
        if spare.len() < self.shards.len() * 2 {
            spare.push(buf);
        }
    }
}

pub struct Events {
    sample: u32,
    shared: Arc<Shared>,
    queue: SyncSender<Message>,
}

/// Where each network's refusals are in their window: the first is kept as
/// itself, the others counted, and when the window ends one record of the
/// same request stands for them all (its weight). Totals stay exact.
struct Floods {
    window_ms: u64,
    hasher: std::hash::RandomState,
    shards: Box<[Mutex<std::collections::HashMap<u64, Window>>]>,
}

impl Default for Floods {
    fn default() -> Self {
        Self::new(0)
    }
}

struct Window {
    start_ms: u64,
    /// Refusals since the one kept.
    counted: u32,
    /// The one kept, as it was written.
    record: Vec<u8>,
}

impl Window {
    /// The record that stands for what was counted, at the window's end.
    fn summary(&self, end_ms: u64) -> Option<Vec<u8>> {
        if self.counted == 0 {
            return None;
        }
        let mut record = self.record.clone();
        record[2..10].copy_from_slice(&end_ms.to_le_bytes());
        record[10..14].copy_from_slice(&self.counted.to_le_bytes());
        Some(record)
    }
}

/// What to do with a shield refusal.
enum Flood {
    /// Not one: kept as usual.
    No,
    /// Counted into its window; not written now.
    Counted,
    /// The first of a new window, kept and remembered under this key, after
    /// the summary of the window before it, if any.
    Opens(u64, Option<Vec<u8>>),
}

const FLOOD_SHARDS: usize = 16;
/// Networks followed at once, in all: each holds one record, so a few MB.
const FLOOD_NETWORKS: usize = 1 << 14;

impl Floods {
    fn new(window_secs: u64) -> Self {
        let shards = (0..FLOOD_SHARDS).map(|_| Mutex::new(std::collections::HashMap::new())).collect();
        Self { window_ms: window_secs * 1000, hasher: std::hash::RandomState::new(), shards }
    }

    fn shard(&self, key: u64) -> MutexGuard<'_, std::collections::HashMap<u64, Window>> {
        lock(&self.shards[key as usize % FLOOD_SHARDS])
    }

    fn see(&self, e: &Event, now_ms: u64) -> Flood {
        if self.window_ms == 0 || e.shield.is_empty() {
            return Flood::No;
        }
        use std::hash::BuildHasher;
        let key = self.hasher.hash_one((e.site, network(e.ip), e.action, e.shield));
        let mut shard = self.shard(key);
        let Some(window) = shard.get_mut(&key) else {
            return Flood::Opens(key, None);
        };
        if now_ms < window.start_ms + self.window_ms {
            window.counted = window.counted.saturating_add(1);
            return Flood::Counted;
        }
        let summary = window.summary(window.start_ms + self.window_ms);
        shard.remove(&key);
        Flood::Opens(key, summary)
    }

    /// Remembers the record that opens a window. A full shard gives up its
    /// ended windows first, and then all of them, their summaries returned.
    fn open(&self, key: u64, now_ms: u64, record: Vec<u8>) -> Vec<Vec<u8>> {
        let mut shard = self.shard(key);
        let mut summaries = Vec::new();
        if shard.len() >= FLOOD_NETWORKS / FLOOD_SHARDS {
            let window_ms = self.window_ms;
            shard.retain(|_, w| {
                let open = now_ms < w.start_ms + window_ms;
                if !open {
                    summaries.extend(w.summary(w.start_ms + window_ms));
                }
                open
            });
            if shard.len() >= FLOOD_NETWORKS / FLOOD_SHARDS {
                summaries.extend(shard.drain().filter_map(|(_, w)| w.summary(now_ms)));
            }
        }
        shard.insert(key, Window { start_ms: now_ms, counted: 0, record });
        summaries
    }

    /// The summaries of the windows that have ended, which are forgotten.
    fn ended(&self, now_ms: u64) -> Vec<Vec<u8>> {
        let mut summaries = Vec::new();
        for shard in self.shards.iter() {
            lock(shard).retain(|_, w| {
                let open = now_ms < w.start_ms + self.window_ms;
                if !open {
                    summaries.extend(w.summary(w.start_ms + self.window_ms));
                }
                open
            });
        }
        summaries
    }
}

#[cfg(test)]
impl Floods {
    fn len(&self) -> usize {
        self.shards.iter().map(|s| lock(s).len()).sum()
    }
}

#[cfg(test)]
impl Events {
    fn flood_networks(&self) -> usize {
        self.shared.floods.len()
    }
}

/// Records in blocks no larger than a thread's buffer hands over.
fn blocks(records: Vec<Vec<u8>>) -> Vec<Block> {
    let mut blocks: Vec<Block> = Vec::new();
    for record in records {
        match blocks.last_mut() {
            Some(block) if block.bytes.len() + record.len() <= BLOCK => {
                block.bytes.extend_from_slice(&record);
                block.records += 1;
            }
            _ => blocks.push(Block { bytes: record, records: 1 }),
        }
    }
    blocks
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// The network a flood is counted by: an IPv4 /24, an IPv6 /48.
fn network(ip: Option<IpAddr>) -> u128 {
    match ip.map(|ip| ip.to_canonical()) {
        Some(IpAddr::V4(v4)) => u128::from(u32::from(v4) & 0xffff_ff00),
        Some(IpAddr::V6(v6)) => u128::from(v6) & (!0u128 << 80),
        None => 0,
    }
}

impl std::fmt::Debug for Events {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Events").field("sample", &self.sample).finish_non_exhaustive()
    }
}

thread_local! {
    static SHARD: Cell<usize> = const { Cell::new(usize::MAX) };
}
static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);

fn host_name() -> String {
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    match cut(name.trim(), MAX_NODE) {
        "" => "node".to_string(),
        name => name.to_string(),
    }
}

impl Events {
    /// Makes the folder and starts the writer thread.
    pub fn start(cfg: EventsConfig) -> io::Result<Self> {
        Self::start_with(cfg, QUEUE)
    }

    fn start_with(cfg: EventsConfig, queue: usize) -> io::Result<Self> {
        let threads = std::thread::available_parallelism().map_or(8, |n| n.get());
        let shards = (0..threads * 2).map(|_| Mutex::new(Shard { buf: empty_buffer(), records: 0, ordinary: 0, sampled_out: 0 })).collect();
        let shared = Arc::new(Shared { shards, floods: Floods::new(cfg.flood_window_secs), ..Shared::default() });
        let node = if cfg.node.is_empty() { host_name() } else { cfg.node.clone() };
        let mut writer = Writer::new(&cfg, node, shared.clone())?;
        let (tx, rx) = mpsc::sync_channel(queue);
        std::thread::Builder::new().name("waf-events".into()).spawn(move || writer.run(rx))?;
        Ok(Self { sample: cfg.sample, shared, queue: tx })
    }

    /// Takes the request into this thread's buffer. Never waits for the disk.
    pub fn record(&self, e: &Event) {
        let shared = &*self.shared;
        let i = SHARD.with(|shard| {
            if shard.get() == usize::MAX {
                shard.set(NEXT_SHARD.fetch_add(1, Relaxed));
            }
            shard.get()
        });
        let time = now_ms();
        let flood = shared.floods.see(e, time);
        if let Flood::Counted = flood {
            shared.summarised.fetch_add(1, Relaxed);
            return;
        }
        let mut shard = lock(&shared.shards[i % shared.shards.len()]);
        let mut weight = 1;
        if self.sample > 1 && e.ordinary() {
            shard.ordinary += 1;
            if shard.ordinary < self.sample {
                shard.sampled_out += 1;
                return;
            }
            shard.ordinary = 0;
            weight = self.sample;
        }
        if let Flood::Opens(key, summary) = flood {
            if let Some(summary) = summary {
                shard.buf.extend_from_slice(&summary);
                shard.records += 1;
            }
            let start = shard.buf.len();
            encode(&mut shard.buf, e, time, weight);
            // a full table gives back many at once: written apart, a block at a time
            for block in blocks(shared.floods.open(key, time, shard.buf[start..].to_vec())) {
                let records = u64::from(block.records);
                if let Err(TrySendError::Full(Message::Block(block)) | TrySendError::Disconnected(Message::Block(block))) = self.queue.try_send(Message::Block(block)) {
                    shared.dropped.fetch_add(records, Relaxed);
                    shared.give_back(block.bytes);
                }
            }
        } else {
            encode(&mut shard.buf, e, time, weight);
        }
        shard.records += 1;
        if shard.buf.len() < BLOCK {
            return;
        }
        let full = shard.hand_over(shared);
        drop(shard);
        let records = u64::from(full.records);
        if let Err(TrySendError::Full(Message::Block(block)) | TrySendError::Disconnected(Message::Block(block))) = self.queue.try_send(Message::Block(full)) {
            shared.dropped.fetch_add(records, Relaxed);
            shared.give_back(block.bytes);
        }
    }

    /// Has everything recorded so far written to the files. Waits for the
    /// disk: not for a request's thread.
    pub fn flush(&self) {
        let (done, wait) = mpsc::sync_channel(1);
        if self.queue.send(Message::Flush(done)).is_ok() {
            let _ = wait.recv_timeout(Duration::from_secs(10));
        }
    }

    pub fn counts(&self) -> Counts {
        let s = &self.shared;
        Counts {
            recorded: s.recorded.load(Relaxed),
            sampled_out: s.sampled_out.load(Relaxed),
            summarised: s.summarised.load(Relaxed),
            dropped: s.dropped.load(Relaxed),
            written: s.written.load(Relaxed),
            bytes: s.bytes.load(Relaxed),
            failed: s.failed.load(Relaxed),
        }
    }

    /// Why the last write failed, said once.
    pub fn take_error(&self) -> Option<String> {
        lock(&self.shared.error).take()
    }
}

/// The names of the event files in `dir`, oldest first.
pub fn files(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| path.extension().is_some_and(|x| x == EXTENSION) && path.file_name().is_some_and(|n| n.to_string_lossy().starts_with("events-")))
        .collect();
    // the names carry their time at a fixed width
    found.sort();
    Ok(found)
}

/// The one thread that touches the disk.
struct Writer {
    dir: PathBuf,
    node: String,
    file_bytes: u64,
    max_bytes: u64,
    shared: Arc<Shared>,
    /// The file being written and its size.
    open: Option<(File, u64)>,
    compressor: zstd::bulk::Compressor<'static>,
    /// A block as it goes to the file.
    out: Vec<u8>,
    /// After a failed write nothing is tried until then.
    retry_at: Option<Instant>,
}

impl Writer {
    fn new(cfg: &EventsConfig, node: String, shared: Arc<Shared>) -> io::Result<Self> {
        let dir = PathBuf::from(&cfg.dir);
        std::fs::create_dir_all(&dir)?;
        let mut writer = Self {
            dir,
            node,
            file_bytes: cfg.file_bytes,
            max_bytes: cfg.max_bytes,
            shared,
            open: None,
            compressor: zstd::bulk::Compressor::new(1)?,
            out: Vec::new(),
            retry_at: None,
        };
        // found out now, not at the first request, whether the folder can be written
        writer.begin_file()?;
        Ok(writer)
    }

    /// Opens the next file, after making room for it.
    fn begin_file(&mut self) -> io::Result<()> {
        self.open = None;
        // The folder is looked at afresh each time: it also holds the files of
        // earlier runs, and of a proxy being replaced while it finishes.
        let mut files: VecDeque<(PathBuf, u64)> = files(&self.dir)?.into_iter().map(|path| (std::fs::metadata(&path).map_or(0, |m| m.len()), path)).map(|(size, path)| (path, size)).collect();
        while files.iter().map(|(_, size)| size).sum::<u64>() + self.file_bytes > self.max_bytes {
            let Some((oldest, _)) = files.pop_front() else { break };
            let _ = std::fs::remove_file(oldest);
        }
        let mut at = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_millis());
        let mut file = loop {
            let path = self.dir.join(format!("events-{at:013}.{EXTENSION}"));
            match File::options().write(true).create_new(true).open(&path) {
                Ok(file) => break file,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => at += 1,
                Err(e) => return Err(e),
            }
        };
        let mut header = Vec::with_capacity(MAGIC.len() + 2 + self.node.len());
        header.extend_from_slice(MAGIC);
        header.extend_from_slice(&[VERSION, self.node.len() as u8]);
        header.extend_from_slice(self.node.as_bytes());
        file.write_all(&header)?;
        self.open = Some((file, header.len() as u64));
        Ok(())
    }

    /// Compressed, with its sizes and the number of its records before it.
    fn write(&mut self, block: &Block) -> io::Result<()> {
        if self.open.as_ref().is_none_or(|(_, size)| *size >= self.file_bytes) {
            self.begin_file()?;
        }
        const HEAD: usize = 12;
        self.out.clear();
        self.out.resize(HEAD + zstd::zstd_safe::compress_bound(block.bytes.len()), 0);
        let stored = self.compressor.compress_to_buffer(&block.bytes, &mut self.out[HEAD..])?;
        self.out.truncate(HEAD + stored);
        self.out[0..4].copy_from_slice(&(stored as u32).to_le_bytes());
        self.out[4..8].copy_from_slice(&(block.bytes.len() as u32).to_le_bytes());
        self.out[8..12].copy_from_slice(&block.records.to_le_bytes());
        let (file, size) = self.open.as_mut().expect("opened above");
        file.write_all(&self.out)?;
        *size += self.out.len() as u64;
        self.shared.bytes.fetch_add(self.out.len() as u64, Relaxed);
        Ok(())
    }

    fn take(&mut self, block: Block) {
        #[cfg(test)]
        let shared = self.shared.clone();
        #[cfg(test)]
        let _gate = lock(&shared.gate);
        let records = u64::from(block.records);
        if records == 0 {
            return self.shared.give_back(block.bytes);
        }
        let result = match self.retry_at {
            Some(at) if Instant::now() < at => Err(None),
            _ => self.write(&block).map_err(Some),
        };
        match result {
            Ok(()) => {
                self.retry_at = None;
                self.shared.written.fetch_add(records, Relaxed);
            }
            Err(e) => {
                self.shared.failed.fetch_add(records, Relaxed);
                if let Some(e) = e {
                    // half a block may lie at the file's end: readers stop there
                    self.open = None;
                    self.retry_at = Some(Instant::now() + SWEEP);
                    *lock(&self.shared.error) = Some(e.to_string());
                }
            }
        }
        self.shared.give_back(block.bytes);
    }

    /// Writes what the threads' buffers hold, full or not.
    fn sweep(&mut self) {
        let shared = self.shared.clone();
        for block in blocks(shared.floods.ended(now_ms())) {
            self.take(block);
        }
        for shard in shared.shards.iter() {
            let block = {
                let mut shard = lock(shard);
                if shard.records == 0 && shard.sampled_out == 0 {
                    continue;
                }
                shard.hand_over(&shared)
            };
            self.take(block);
        }
    }

    fn run(&mut self, queue: Receiver<Message>) {
        let mut swept = Instant::now();
        loop {
            match queue.recv_timeout(SWEEP.saturating_sub(swept.elapsed())) {
                Ok(Message::Block(block)) => self.take(block),
                Ok(Message::Flush(done)) => {
                    while let Ok(Message::Block(block)) = queue.try_recv() {
                        self.take(block);
                    }
                    self.sweep();
                    let _ = done.send(());
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    // windows still open are summed up as they are
                    for block in blocks(self.shared.floods.ended(u64::MAX)) {
                        self.take(block);
                    }
                    self.sweep();
                    return;
                }
            }
            if swept.elapsed() >= SWEEP {
                self.sweep();
                swept = Instant::now();
            }
        }
    }
}

/// Reads one file's records in the order they were written.
pub struct Reader {
    file: File,
    node: String,
    /// Where the next block begins in the file.
    next_block: u64,
    /// The block being read, and how far.
    block: Vec<u8>,
    at: usize,
    stored: Vec<u8>,
}

impl Reader {
    pub fn open(path: &Path) -> io::Result<Self> {
        let mut file = File::open(path)?;
        let mut head = [0u8; MAGIC.len() + 2];
        file.read_exact(&mut head)?;
        if &head[..MAGIC.len()] != MAGIC || head[MAGIC.len()] != VERSION {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "not an event file of this version"));
        }
        let mut node = vec![0u8; usize::from(head[MAGIC.len() + 1])];
        file.read_exact(&mut node)?;
        let next_block = (head.len() + node.len()) as u64;
        Ok(Self { file, node: String::from_utf8_lossy(&node).into_owned(), next_block, block: Vec::new(), at: 0, stored: Vec::new() })
    }

    /// Reads the next block whole, or nothing if it is not all there yet.
    fn load(&mut self) -> io::Result<bool> {
        self.file.seek(SeekFrom::Start(self.next_block))?;
        let mut head = [0u8; 12];
        if !read_whole(&mut self.file, &mut head)? {
            return Ok(false);
        }
        let stored = u32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
        let raw = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
        if raw > BLOCK + MAX_RECORD || stored > zstd::zstd_safe::compress_bound(BLOCK + MAX_RECORD) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "a block larger than any written"));
        }
        self.stored.resize(stored, 0);
        if !read_whole(&mut self.file, &mut self.stored)? {
            return Ok(false);
        }
        self.block.clear();
        self.block.reserve(raw);
        zstd::bulk::Decompressor::new()?.decompress_to_buffer(&self.stored, &mut self.block)?;
        self.at = 0;
        self.next_block += (head.len() + stored) as u64;
        Ok(true)
    }

    /// The next record, or `None` at the end of what has been written so far:
    /// asked again later, it goes on from there.
    pub fn read(&mut self) -> io::Result<Option<Record>> {
        loop {
            let rest = &self.block[self.at.min(self.block.len())..];
            if rest.len() >= 2 {
                let len = usize::from(u16::from_le_bytes([rest[0], rest[1]]));
                let body = rest.get(2..2 + len).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "a record runs past its block"))?;
                let record = decode(body, &self.node);
                self.at += 2 + len;
                return Ok(Some(record));
            }
            if !self.load()? {
                return Ok(None);
            }
        }
    }
}

/// Fills `buf`, or reports that the file ends before it is full.
fn read_whole(file: &mut File, buf: &mut [u8]) -> io::Result<bool> {
    match file.read_exact(buf) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}
