//! Bots that name themselves in their User-Agent: which one a request claims
//! to be, what kind of bot it is, and whether its address is really that bot's.
//!
//! An address is checked against the lists the bots' operators publish, which
//! are fetched in the background and searched in memory, or by its reverse DNS
//! name, confirmed forward. A name is looked up once per address and kept.
//! Lookups under way and per second are capped: a flood of addresses claiming
//! to be a crawler costs no more than that, and past the cap nothing waits.

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use arc_swap::ArcSwap;
use hickory_resolver::proto::rr::rdata::PTR;
use hickory_resolver::proto::rr::{RData, RecordType};
use hickory_resolver::TokioResolver;
use log::{info, warn};
use quick_cache::sync::Cache;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{watch, Semaphore};

const BUILT_IN: &str = include_str!("../data/bots.txt");

pub const CATEGORIES: [&str; 14] = [
    "search-engine", "ai-crawler", "ai-search", "ai-assistant", "seo", "advertising", "page-preview", "feed-fetcher", "monitoring",
    "archiver", "accessibility", "webhooks", "security", "other",
];

const MAX_LIST_BYTES: usize = 8 << 20;
const CHECK_LISTS_EVERY: Duration = Duration::from_secs(600);
const NAMED_FOR: Duration = Duration::from_secs(24 * 3600);
const NAMELESS_FOR: Duration = Duration::from_secs(6 * 3600);
const FAILED_FOR: Duration = Duration::from_secs(300);

#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct VerifiedBotsConfig {
    /// Entries of your own, in the format of `data/bots.txt`, after the built-in ones.
    pub file: Option<String>,
    /// Where the published lists are kept across restarts.
    pub lists_file: Option<String>,
    /// How often the published lists of bots' addresses are fetched again.
    pub refresh_hours: u64,
    /// Reverse DNS lookups at most, per second; past it a bot is not yet verified.
    pub dns_per_sec: f64,
    /// Lookups under way at once at most.
    pub dns_at_once: usize,
    /// How long one lookup may take.
    pub dns_timeout_ms: u64,
    /// Addresses whose reverse DNS name is kept.
    pub dns_cache: usize,
}

impl Default for VerifiedBotsConfig {
    fn default() -> Self {
        Self { file: None, lists_file: None, refresh_hours: 24, dns_per_sec: 20.0, dns_at_once: 32, dns_timeout_ms: 2000, dns_cache: 100_000 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verification {
    Verified,
    /// The address is known not to be the bot's.
    Spoofed,
    /// No way to tell, or not yet.
    Unknown,
}

#[derive(Debug)]
pub struct Bot {
    pub name: String,
    pub category: &'static str,
    /// The token counts only where the User-Agent begins.
    leading: bool,
    lists: Vec<usize>,
    domains: Vec<String>,
}

impl Bot {
    fn named(&self, host: &str) -> bool {
        self.domains.iter().any(|domain| under(host, domain))
    }
}

fn under(host: &str, domain: &str) -> bool {
    host.strip_suffix(domain).is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

pub struct Catalog {
    bots: Vec<Bot>,
    finder: AhoCorasick,
    lists: Vec<(String, Vec<String>)>,
}

impl Catalog {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut lists: Vec<(String, Vec<String>)> = Vec::new();
        let mut bots: Vec<(String, Bot)> = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let at = |e: String| format!("line {}: {e}", n + 1);
            match line.split_whitespace().collect::<Vec<_>>().as_slice() {
                ["list", name, url] => match lists.iter_mut().find(|(known, _)| known == name) {
                    Some((_, urls)) => urls.push(url.to_string()),
                    None => lists.push((name.to_string(), vec![url.to_string()])),
                },
                [token, name, category, checks @ ..] if !checks.is_empty() => {
                    let category = CATEGORIES.iter().find(|c| *c == category).ok_or_else(|| at(format!("unknown category {category}")))?;
                    let (token, leading) = token.strip_prefix('^').map_or((*token, false), |token| (token, true));
                    let mut bot = Bot { name: name.to_string(), category, leading, lists: Vec::new(), domains: Vec::new() };
                    for check in checks {
                        match check.split_once(':') {
                            Some(("ranges", names)) => {
                                for name in names.split(',') {
                                    let list = lists.iter().position(|(known, _)| known == name).ok_or_else(|| at(format!("no list {name}")))?;
                                    bot.lists.push(list);
                                }
                            }
                            Some(("rdns", domains)) => bot.domains.extend(domains.split(',').map(|d| d.trim_matches('.').to_ascii_lowercase())),
                            None if *check == "-" => {}
                            _ => return Err(at(format!("cannot read {check}"))),
                        }
                    }
                    let token = token.to_ascii_lowercase();
                    bots.retain(|(known, _)| *known != token);
                    bots.push((token, bot));
                }
                _ => return Err(at("neither a list nor a bot".into())),
            }
        }
        let finder = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::LeftmostLongest)
            .kind(Some(AhoCorasickKind::DFA))
            .build(bots.iter().map(|(token, _)| token))
            .map_err(|e| e.to_string())?;
        Ok(Self { bots: bots.into_iter().map(|(_, bot)| bot).collect(), finder, lists })
    }

    fn named(&self, host: &str) -> bool {
        self.bots.iter().any(|bot| bot.named(host))
    }
}

/// Reverse and forward DNS, as verification needs them.
pub trait Dns: Send + Sync {
    /// The names an address points to; empty when it has none, `Err` when DNS did not answer.
    fn names(&self, ip: IpAddr) -> Pin<Box<dyn Future<Output = Result<Vec<String>, ()>> + Send + '_>>;
    /// The addresses a name has; empty when it has none, `Err` when DNS did not answer.
    fn addresses<'a>(&'a self, name: &'a str) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, ()>> + Send + 'a>>;
}

struct SystemDns(TokioResolver);

impl Dns for SystemDns {
    fn names(&self, ip: IpAddr) -> Pin<Box<dyn Future<Output = Result<Vec<String>, ()>> + Send + '_>> {
        Box::pin(async move {
            match self.0.lookup(ip, RecordType::PTR).await {
                Ok(found) => Ok(found
                    .answers()
                    .iter()
                    .filter_map(|record| match &record.data {
                        RData::PTR(PTR(name)) => Some(name.to_ascii()),
                        _ => None,
                    })
                    .collect()),
                Err(e) if e.is_no_records_found() => Ok(Vec::new()),
                Err(_) => Err(()),
            }
        })
    }

    fn addresses<'a>(&'a self, name: &'a str) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, ()>> + Send + 'a>> {
        Box::pin(async move {
            match self.0.lookup_ip(format!("{name}.")).await {
                Ok(found) => Ok(found.iter().collect()),
                Err(e) if e.is_no_records_found() => Ok(Vec::new()),
                Err(_) => Err(()),
            }
        })
    }
}

#[derive(Debug, Clone)]
enum Known {
    Name(Arc<str>),
    Nameless,
    Failed,
}

#[derive(Debug, Clone)]
struct Memo {
    known: Known,
    until: Instant,
}

struct Budget {
    per_sec: f64,
    tokens: f64,
    at: Option<Instant>,
}

impl Budget {
    fn take(&mut self, now: Instant) -> bool {
        let elapsed = self.at.map_or(0.0, |at| now.saturating_duration_since(at).as_secs_f64());
        self.tokens = (self.tokens + elapsed * self.per_sec).min(self.per_sec.max(1.0));
        self.at = Some(now);
        let enough = self.tokens >= 1.0;
        if enough {
            self.tokens -= 1.0;
        }
        enough
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, schemars::JsonSchema)]
struct Saved {
    fetched: u64,
    prefixes: Vec<String>,
}

/// Each published list as sorted, merged address spans; `None` while not fetched.
#[derive(Default)]
struct Ranges(Vec<Option<Vec<(u128, u128)>>>);

impl Ranges {
    fn contains(&self, list: usize, ip: u128) -> Option<bool> {
        let spans = self.0.get(list)?.as_ref()?;
        let at = spans.partition_point(|(start, _)| *start <= ip);
        Some(at > 0 && spans[at - 1].1 >= ip)
    }
}

fn key(ip: IpAddr) -> u128 {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().into(),
        IpAddr::V6(v6) => v6.into(),
    }
}

fn span(prefix: &str) -> Option<(u128, u128)> {
    let (addr, len) = prefix.trim().split_once('/').unwrap_or((prefix.trim(), ""));
    let addr: IpAddr = addr.parse().ok()?;
    // no bot has a sixteenth of the internet: a prefix that wide is a mistake in the list
    let len = match (addr, len) {
        (IpAddr::V4(_), "") => 128,
        (IpAddr::V4(_), len) => len.parse::<u32>().ok().filter(|len| (8..=32).contains(len))? + 96,
        (IpAddr::V6(_), "") => 128,
        (IpAddr::V6(_), len) => len.parse::<u32>().ok().filter(|len| (16..=128).contains(len))?,
    };
    let host = u128::MAX.checked_shr(len).unwrap_or(0);
    let bits = key(addr);
    Some((bits & !host, bits | host))
}

fn spans(prefixes: &[String]) -> Vec<(u128, u128)> {
    let mut spans: Vec<(u128, u128)> = prefixes.iter().filter_map(|p| span(p)).collect();
    spans.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
        match merged.last_mut() {
            Some(last) if start <= last.1.saturating_add(1) => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    merged
}

/// The addresses and prefixes of a published list: JSON that holds them as
/// strings, wherever in it, or text with one to a line and nothing else. A
/// page that is neither, such as an error page, holds none.
fn prefixes(body: &[u8]) -> Vec<String> {
    fn collect(value: &serde_json::Value, found: &mut Vec<String>) {
        match value {
            serde_json::Value::String(text) if span(text).is_some() => found.push(text.clone()),
            serde_json::Value::Object(map) => map.values().for_each(|value| collect(value, found)),
            serde_json::Value::Array(items) => items.iter().for_each(|item| collect(item, found)),
            _ => {}
        }
    }
    if let Ok(json) = serde_json::from_slice(body) {
        let mut found = Vec::new();
        collect(&json, &mut found);
        return found;
    }
    let text = std::str::from_utf8(body).unwrap_or("");
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#')).collect();
    if lines.iter().all(|line| span(line).is_some()) {
        lines.into_iter().map(str::to_string).collect()
    } else {
        Vec::new()
    }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

pub struct VerifiedBots {
    catalog: Catalog,
    ranges: ArcSwap<Ranges>,
    saved: Mutex<HashMap<String, Saved>>,
    dns: Option<Box<dyn Dns>>,
    memo: Cache<IpAddr, Memo>,
    at_once: Semaphore,
    budget: Mutex<Budget>,
    cfg: VerifiedBotsConfig,
}

impl VerifiedBots {
    pub fn new(cfg: &VerifiedBotsConfig) -> Result<Self, String> {
        let mut text = BUILT_IN.to_string();
        if let Some(path) = &cfg.file {
            text.push('\n');
            text.push_str(&std::fs::read_to_string(path).map_err(|e| format!("verified_bots.file {path}: {e}"))?);
        }
        let catalog = Catalog::parse(&text).map_err(|e| format!("verified_bots: {e}"))?;
        let dns = match TokioResolver::builder_tokio().and_then(|builder| builder.build()) {
            Ok(resolver) => Some(Box::new(SystemDns(resolver)) as Box<dyn Dns>),
            Err(e) => {
                warn!("verified bots: no DNS resolver ({e}); bots checked by reverse DNS stay unverified");
                None
            }
        };
        let bots = Self::with(catalog, cfg.clone(), dns);
        if let Some(path) = &cfg.lists_file {
            bots.load(path);
        }
        Ok(bots)
    }

    fn with(catalog: Catalog, cfg: VerifiedBotsConfig, dns: Option<Box<dyn Dns>>) -> Self {
        Self {
            ranges: ArcSwap::from_pointee(Ranges(vec![None; catalog.lists.len()])),
            catalog,
            saved: Mutex::default(),
            dns,
            memo: Cache::new(cfg.dns_cache.max(1)),
            at_once: Semaphore::new(cfg.dns_at_once),
            budget: Mutex::new(Budget { per_sec: cfg.dns_per_sec, tokens: cfg.dns_per_sec.max(1.0), at: None }),
            cfg,
        }
    }

    /// The bot a User-Agent names. Its token must stand apart: `YandexSearch`
    /// is an app people use, not `Yandex`.
    pub fn identify(&self, user_agent: &str) -> Option<&Bot> {
        let text = user_agent.as_bytes();
        let joined = |c: Option<&u8>| c.is_some_and(u8::is_ascii_alphanumeric);
        self.catalog.finder.find_iter(user_agent).find_map(|found| {
            let bot = &self.catalog.bots[found.pattern().as_usize()];
            let apart = !joined(text[..found.start()].last()) && !joined(text.get(found.end()));
            (apart && (!bot.leading || found.start() == 0)).then_some(bot)
        })
    }

    /// With `ask` false, only what is in memory is used: no DNS lookup is made.
    pub async fn verify(&self, bot: &Bot, ip: IpAddr, now: Instant, ask: bool) -> Verification {
        let ip = ip.to_canonical();
        let listed: Vec<Option<bool>> = {
            let ranges = self.ranges.load();
            bot.lists.iter().map(|&list| ranges.contains(list, key(ip))).collect()
        };
        if listed.contains(&Some(true)) {
            return Verification::Verified;
        }
        // every list the bot has is here: they decide, and DNS is not asked
        if !listed.is_empty() && !listed.contains(&None) {
            return Verification::Spoofed;
        }
        if bot.domains.is_empty() {
            return Verification::Unknown;
        }
        match self.name_of(ip, now, ask).await {
            Some(Known::Name(name)) if bot.named(&name) => Verification::Verified,
            Some(Known::Name(_) | Known::Nameless) => Verification::Spoofed,
            _ => Verification::Unknown,
        }
    }

    async fn name_of(&self, ip: IpAddr, now: Instant, ask: bool) -> Option<Known> {
        if let Some(memo) = self.memo.get(&ip).filter(|memo| memo.until > now) {
            return Some(memo.known);
        }
        if !ask {
            return None;
        }
        let dns = self.dns.as_deref()?;
        let _permit = self.at_once.try_acquire().ok()?;
        if !self.budget.lock().unwrap_or_else(|e| e.into_inner()).take(now) {
            return None;
        }
        let timeout = Duration::from_millis(self.cfg.dns_timeout_ms);
        let known = tokio::time::timeout(timeout, self.look_up(dns, ip)).await.unwrap_or(Known::Failed);
        let lasts = match known {
            Known::Name(_) => NAMED_FOR,
            Known::Nameless => NAMELESS_FOR,
            Known::Failed => FAILED_FOR,
        };
        self.memo.insert(ip, Memo { known: known.clone(), until: now + lasts });
        Some(known)
    }

    async fn look_up(&self, dns: &dyn Dns, ip: IpAddr) -> Known {
        let Ok(names) = dns.names(ip).await else {
            return Known::Failed;
        };
        for name in names {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            if !self.catalog.named(&name) {
                continue;
            }
            match dns.addresses(&name).await {
                Ok(found) if found.iter().any(|found| found.to_canonical() == ip) => return Known::Name(name.into()),
                Ok(_) => {}
                Err(()) => return Known::Failed,
            }
        }
        Known::Nameless
    }

    /// Keeps the published lists fresh, and saved when `lists_file` is set.
    pub async fn run(&self, mut shutdown: watch::Receiver<bool>) {
        let http = match reqwest::Client::builder().timeout(Duration::from_secs(30)).build() {
            Ok(http) => http,
            Err(e) => return warn!("verified bots: no HTTP client: {e}"),
        };
        loop {
            self.refresh(&http).await;
            tokio::select! {
                _ = tokio::time::sleep(CHECK_LISTS_EVERY) => {}
                _ = shutdown.changed() => return,
            }
        }
    }

    async fn refresh(&self, http: &reqwest::Client) {
        let now = unix_now();
        let due: Vec<(String, Vec<String>)> = {
            let saved = self.saved.lock().unwrap_or_else(|e| e.into_inner());
            let stale = |name: &String| saved.get(name).is_none_or(|s| s.fetched + self.cfg.refresh_hours * 3600 <= now);
            self.catalog.lists.iter().filter(|(name, _)| stale(name)).cloned().collect()
        };
        if due.is_empty() {
            return;
        }
        let mut fetched = Vec::new();
        for (name, urls) in due {
            let mut parts = Vec::new();
            for url in &urls {
                match fetch(http, url).await.map(|body| prefixes(&body)) {
                    Ok(prefixes) if !prefixes.is_empty() => parts.push(prefixes),
                    Ok(_) => warn!("verified bots: no addresses in {url}"),
                    Err(e) => warn!("verified bots: {url}: {e}"),
                }
            }
            // a list missing a part would call that part's addresses spoofed:
            // the copy from before is kept, and the list tried again
            if let Some(found) = whole(parts, urls.len()) {
                info!("verified bots: list {name}, {} prefixes", found.len());
                fetched.push((name, Saved { fetched: now, prefixes: found }));
            }
        }
        if fetched.is_empty() {
            return;
        }
        self.saved.lock().unwrap_or_else(|e| e.into_inner()).extend(fetched);
        self.publish();
        if let Some(path) = &self.cfg.lists_file {
            self.save(path);
        }
    }

    fn publish(&self) {
        let saved = self.saved.lock().unwrap_or_else(|e| e.into_inner());
        let lists = self.catalog.lists.iter().map(|(name, _)| saved.get(name).map(|s| spans(&s.prefixes))).collect();
        self.ranges.store(Arc::new(Ranges(lists)));
    }

    fn load(&self, path: &str) {
        let Ok(text) = std::fs::read_to_string(path) else {
            return;
        };
        match serde_json::from_str::<HashMap<String, Saved>>(&text) {
            Ok(saved) => {
                *self.saved.lock().unwrap_or_else(|e| e.into_inner()) = saved;
                self.publish();
            }
            Err(e) => warn!("verified bots: {path}: {e}"),
        }
    }

    fn save(&self, path: &str) {
        let json = serde_json::to_vec(&*self.saved.lock().unwrap_or_else(|e| e.into_inner())).unwrap_or_default();
        let temporary = format!("{path}.tmp");
        if let Err(e) = std::fs::write(&temporary, json).and_then(|()| std::fs::rename(&temporary, path)) {
            warn!("verified bots: {path}: {e}");
        }
    }
}

fn whole(parts: Vec<Vec<String>>, expected: usize) -> Option<Vec<String>> {
    (parts.len() == expected).then(|| parts.concat())
}

async fn fetch(http: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
    let mut response = http.get(url).send().await.and_then(|r| r.error_for_status()).map_err(|e| e.to_string())?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| e.to_string())? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_LIST_BYTES {
            return Err("too large".into());
        }
    }
    Ok(body)
}

#[cfg(test)]
mod tests;
