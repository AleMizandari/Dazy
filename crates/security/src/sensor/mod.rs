//! Server side of the browser sensor: hands out per-page keys, opens the sealed
//! reports that come back, and keeps what they showed about each visitor.
//!
//! Nothing the script says is trusted. A report is checked against what the server
//! itself saw of the client, and a client that is given the script and never
//! answers is noticed too.

mod analysis;
mod features;
pub(crate) mod probes;

pub use analysis::{Finding, Kind, ServerView, Severity};

use crate::challenge::{Challenge, ChallengeConfig, Gate, GateRequest, Step, PUZZLES};
use crate::packed::Packed;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hmac::{Hmac, Mac};
use quick_cache::sync::Cache;
use serde::Deserialize;
use sha2::Sha256;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SECRET_ENV: &str = "WAF_SENSOR_SECRET";
/// The script contains this once; it is replaced with the page's config.
pub const CONFIG_MARKER: &str = "%%WAF_SENSOR_CONFIG%%";
pub const COOKIE_NAME: &str = "__waf_sid";
/// Pages of one visitor that can report at the same time (open tabs).
const MAX_PAGES: usize = 4;
/// Clients one visitor's reports are remembered from: a browser, and the same
/// browser after an update changed its User-Agent.
const MAX_CLIENTS: usize = 4;
/// Pages without their script fetched that are remembered per visitor. All of
/// them unfetched at once is no browser: one fetches the script as soon as it
/// reads the page.
const UNFETCHED: usize = 16;
/// Pages left without their script past the grace period after which the
/// visitor's reports no longer speak for whoever shows its cookie.
const UNFETCHED_LATE: usize = 5;
/// Scripts fetched and never run, net of the pages that did report. Tabs
/// closed early and pages past `MAX_PAGES` add to it, so it is generous.
const MAX_SILENT_SCRIPTS: u16 = 32;
/// Pages fetched ahead of a navigation (`Sec-Purpose: prefetch`) since the
/// script was last fetched. Browsers fetch those without running them.
const MAX_AHEAD: u16 = 64;
/// Reports are a few kilobytes; anything much larger is not from the script.
pub const MAX_REPORT_BYTES: usize = 64 * 1024;

#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SensorConfig {
    /// Folder with the built script variants and their `manifest.json`: `sensor/dist`.
    /// The manifest holds each variant's key and must never be served.
    pub bundle: String,
    /// How long a client may hold the script without reporting before it counts
    /// as not running it.
    pub grace_secs: u64,
    /// Milliseconds between heartbeats from an open page.
    pub interval_ms: u64,
    /// Visitors tracked in memory.
    pub max_sessions: usize,
    /// How long what a visitor's browser reported stays believed after its last
    /// report. Open pages keep reporting; a visitor back after longer is
    /// measured again, which takes one page load.
    pub session_secs: u64,
    /// The check served by the `challenge` rule action.
    pub challenge: ChallengeConfig,
}

impl Default for SensorConfig {
    fn default() -> Self {
        Self {
            bundle: "sensor/dist".into(),
            grace_secs: 15,
            interval_ms: 30_000,
            max_sessions: 500_000,
            session_secs: 6 * 3600,
            challenge: ChallengeConfig::default(),
        }
    }
}

/// Where a visitor stands.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Outcome {
    /// Reported, and nothing was wrong.
    Clean,
    /// One medium finding.
    Odd,
    /// Several medium findings.
    Suspicious,
    /// A strong contradiction between sources.
    Inconsistent,
    /// Strong evidence of a driven or modified browser.
    Automation,
    /// Was given the script repeatedly and never reported.
    Missing,
}

impl Outcome {
    pub fn name(self) -> &'static str {
        match self {
            Outcome::Clean => "clean",
            Outcome::Odd => "odd",
            Outcome::Suspicious => "suspicious",
            Outcome::Inconsistent => "inconsistent",
            Outcome::Automation => "automation",
            Outcome::Missing => "missing",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Assessment {
    pub outcome: Outcome,
    pub findings: Vec<Finding>,
    /// A person was seen using a page.
    pub human_input: bool,
}

impl Assessment {
    fn from_findings(findings: Vec<Finding>, human_input: bool) -> Self {
        let strong = |kind: Kind| findings.iter().any(|f| f.severity == Severity::Strong && f.kind == kind);
        let mediums = findings.iter().filter(|f| f.severity == Severity::Medium).count();
        let outcome = if strong(Kind::Automation) || strong(Kind::Behaviour) {
            Outcome::Automation
        } else if strong(Kind::Mismatch) {
            Outcome::Inconsistent
        } else if mediums >= 2 {
            Outcome::Suspicious
        } else if mediums == 1 {
            Outcome::Odd
        } else {
            Outcome::Clean
        };
        Self { outcome, findings, human_input }
    }

    pub fn finding_names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.findings.iter().map(|f| f.name)
    }
}

/// One page load that was handed the script.
struct Page {
    nonce: String,
    last_seq: u32,
    /// Hash of the TLS fingerprint and User-Agent the script was served to.
    served_to: u64,
    /// The network it was served to: see [`network`].
    network: u128,
    touch_device: bool,
    /// Which build of the script this page was given.
    variant: usize,
    /// Set while the page is a challenge the visitor has not finished.
    gate: Option<Gate>,
    /// Its last report came from another client than it was served to.
    moved: bool,
}

struct Session {
    created: Instant,
    /// HTML pages that got the script tag.
    pages_tagged: u32,
    /// Times the script itself was fetched.
    scripts_served: u32,
    first_script: Option<Instant>,
    pages: Vec<Page>,
    findings: Vec<Finding>,
    human_input: bool,
    reports: u32,
    last_report: Option<Instant>,
    /// The clients (TLS stack and User-Agent, and the network they were on)
    /// whose own pages reported: what the reports say holds for them, not for
    /// whoever else shows the cookie.
    clients: Vec<(u64, u128)>,
    /// When the pages whose script was not fetched yet went out, in
    /// milliseconds after `created`, oldest first: what a client that reads
    /// pages without running them leaves behind, cookie or not.
    unfetched: [u32; UNFETCHED],
    unfetched_len: u8,
    silent_scripts: u16,
    ahead: u16,
}

impl Session {
    fn new() -> Self {
        Self {
            created: Instant::now(),
            pages_tagged: 0,
            scripts_served: 0,
            first_script: None,
            pages: Vec::new(),
            findings: Vec::new(),
            human_input: false,
            reports: 0,
            last_report: None,
            clients: Vec::new(),
            unfetched: [0; UNFETCHED],
            unfetched_len: 0,
            silent_scripts: 0,
            ahead: 0,
        }
    }

    fn now_ms(&self) -> u32 {
        self.created.elapsed().as_millis().min(u32::MAX as u128) as u32
    }

    /// A page went out with the script tag in it; `ahead`: fetched ahead of
    /// a navigation that may never come.
    fn tagged(&mut self, ahead: bool) {
        self.pages_tagged += 1;
        if ahead {
            self.ahead = self.ahead.saturating_add(1);
            return;
        }
        let now = self.now_ms();
        let len = usize::from(self.unfetched_len);
        if len == UNFETCHED {
            self.unfetched.copy_within(1.., 0);
            self.unfetched[UNFETCHED - 1] = now;
        } else {
            self.unfetched[len] = now;
            self.unfetched_len += 1;
        }
    }

    /// The script was fetched: for the page waiting longest for it.
    fn script_fetched(&mut self) {
        if self.unfetched_len > 0 {
            self.unfetched.copy_within(1.., 0);
            self.unfetched_len -= 1;
        }
        self.silent_scripts = self.silent_scripts.saturating_add(1);
        self.ahead = 0;
    }

    /// A page's first report arrived.
    fn first_report(&mut self) {
        self.silent_scripts = self.silent_scripts.saturating_sub(1);
    }

    /// Whether pages keep going to this visitor that never run the script:
    /// then what its reports found holds for none of them. A cookie a real
    /// browser earned, used by a program that only reads pages, ends here.
    fn lapsed(&self, grace: Duration) -> bool {
        let len = usize::from(self.unfetched_len);
        let (now, grace) = (self.now_ms(), grace.as_millis().min(u32::MAX as u128) as u32);
        let late = self.unfetched[..len].iter().filter(|&&t| now.saturating_sub(t) > grace).count();
        len == UNFETCHED || late >= UNFETCHED_LATE || self.silent_scripts >= MAX_SILENT_SCRIPTS || self.ahead > MAX_AHEAD
    }

    /// Forgets reports older than `ttl`: the visitor starts over.
    fn expire(&mut self, ttl: Duration) {
        if self.last_report.is_some_and(|at| at.elapsed() > ttl) {
            *self = Session::new();
        }
    }
}

/// What the pages served to one client came to: an address (an IPv6 /64) and
/// TLS stack, whatever cookies it shows. A client that drops the visitor cookie
/// is a new visitor every time, and still the same client here.
#[derive(Clone, Copy)]
struct Audience {
    since: Instant,
    /// HTML pages that went out with the script tag.
    tagged: u32,
    /// Reports that came back.
    reports: u32,
}

/// Counts are halved this often, so a client is judged on what it does lately.
const AUDIENCE_WINDOW: Duration = Duration::from_secs(3600);
/// Tagged pages without one report after which a client is not running the script.
const SILENT_PAGES: u32 = 3;
/// Pages without one report that end the grace period early. Browsers report
/// within seconds of their first page, however many they open at once; a
/// program that drops its cookies reads as many as it likes in that time.
const SILENT_PAGES_IN_GRACE: u32 = 16;
/// With reports among them: pages after which fewer than one report in
/// `SILENT_RATIO` pages means the same. People behind one address all report;
/// a program among them that loads far more pages than all of them does not.
const SILENT_PAGES_AMONG_REPORTS: u32 = 30;
const SILENT_RATIO: u32 = 10;

/// How a client that was served the script stands, by what came back.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Silence {
    /// Its first page went unanswered. Could be a tab closed early.
    Unproven,
    /// It keeps loading pages and does not run the script.
    Missing,
}

/// Why a report was turned away. Deliberately not sent to the client.
#[derive(Debug, PartialEq)]
pub enum Rejected {
    Malformed,
    UnknownSession,
    /// No key of this session opens it: forged, or sealed for a page long gone.
    Unopenable,
    /// Same or lower sequence number than one already seen.
    Replayed,
}

/// The answer to a report.
#[derive(Debug, PartialEq)]
pub struct Reply {
    /// JSON for the script.
    pub body: String,
    /// The report completed a challenge: the client has earned its pass.
    pub passed: bool,
}

pub struct Sensor {
    secret: [u8; 32],
    challenge: Challenge,
    sessions: Cache<String, Arc<Mutex<Session>>>,
    audiences: Cache<u64, Audience>,
    hasher: RandomState,
    grace: Duration,
    session_ttl: Duration,
    interval_ms: u64,
    variants: Vec<Variant>,
}

/// One build of the script. All do the same thing; each is obfuscated differently
/// and seals its reports with its own key.
struct Variant {
    /// The script, split around the config marker.
    before: String,
    after: String,
    /// The same, compressed once.
    packed: Packed,
    key: [u8; 32],
}

/// A script handed out: one of the builds, with its visitor's config.
pub struct Script<'a> {
    variant: &'a Variant,
    config: String,
}

impl Script<'_> {
    pub fn text(&self) -> String {
        let Variant { before, after, .. } = self.variant;
        format!("{before}{}{after}", self.config)
    }

    pub fn gzip(&self) -> Vec<u8> {
        self.variant.packed.gzip(&[&self.config])
    }
}

#[derive(Deserialize, schemars::JsonSchema)]
struct Manifest {
    variants: Vec<ManifestVariant>,
}

#[derive(Deserialize, schemars::JsonSchema)]
struct ManifestVariant {
    file: String,
    key: String,
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::getrandom(&mut bytes).expect("operating system randomness");
    bytes
}

impl Sensor {
    pub fn new(cfg: &SensorConfig) -> Result<Self, String> {
        let dir = std::path::Path::new(&cfg.bundle);
        let read = |name: &str| {
            std::fs::read_to_string(dir.join(name))
                .map_err(|e| format!("sensor.bundle {}/{name}: {e} (build it with `npm run build` in sensor/)", cfg.bundle))
        };
        let manifest: Manifest = serde_json::from_str(&read("manifest.json")?).map_err(|e| format!("sensor manifest: {e}"))?;
        let mut scripts = Vec::new();
        for v in &manifest.variants {
            let key: [u8; 32] = B64
                .decode(&v.key)
                .ok()
                .and_then(|k| k.try_into().ok())
                .ok_or_else(|| format!("sensor manifest: bad key for {}", v.file))?;
            scripts.push((read(&v.file)?, key));
        }
        let secret = match std::env::var(SECRET_ENV) {
            Ok(hex) => parse_secret(&hex).ok_or_else(|| format!("{SECRET_ENV} must be 64 hex characters"))?,
            // Fine for one node; sessions do not survive a restart
            Err(_) => random(),
        };
        Self::with(cfg, &scripts, secret)
    }

    fn with(cfg: &SensorConfig, scripts: &[(String, [u8; 32])], secret: [u8; 32]) -> Result<Self, String> {
        if scripts.is_empty() {
            return Err("sensor manifest lists no script variants".into());
        }
        let mut variants = Vec::new();
        for (script, key) in scripts {
            let (before, after) = script
                .split_once(CONFIG_MARKER)
                .filter(|(_, after)| !after.contains(CONFIG_MARKER))
                .ok_or("sensor script must contain the config marker exactly once")?;
            // the challenge page carries the script inline
            if script.to_ascii_lowercase().contains("</script") {
                return Err("sensor script must not contain a closing script tag".into());
            }
            variants.push(Variant { before: before.to_string(), after: after.to_string(), packed: Packed::new(&[before, after]), key: *key });
        }
        // its own key, so a pass can never be mistaken for anything else we sign
        let mut challenge_key = <Hmac<Sha256> as Mac>::new_from_slice(&secret).expect("any key length");
        challenge_key.update(b"challenge-key");
        Ok(Self {
            secret,
            challenge: Challenge::new(&cfg.challenge, challenge_key.finalize().into_bytes().into())?,
            sessions: Cache::new(cfg.max_sessions.max(1)),
            audiences: Cache::new(cfg.max_sessions.max(1)),
            hasher: RandomState::new(),
            grace: Duration::from_secs(cfg.grace_secs),
            session_ttl: Duration::from_secs(cfg.session_secs),
            interval_ms: cfg.interval_ms,
            variants,
        })
    }

    fn mac(&self, label: &str, parts: &[&[u8]]) -> [u8; 32] {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.secret).expect("any key length");
        mac.update(label.as_bytes());
        for part in parts {
            // length-prefixed, so two different splits can never collide
            mac.update(&(part.len() as u32).to_be_bytes());
            mac.update(part);
        }
        mac.finalize().into_bytes().into()
    }

    /// The key for one report. Derived, never stored: each report of each page has its own.
    fn report_key(&self, sid: &str, nonce: &str, seq: u32) -> [u8; 32] {
        self.mac("report-key", &[sid.as_bytes(), nonce.as_bytes(), &seq.to_be_bytes()])
    }

    fn session(&self, sid: &str) -> Arc<Mutex<Session>> {
        self.sessions
            .get_or_insert_with(sid, || Ok::<_, ()>(Arc::new(Mutex::new(Session::new()))))
            .expect("infallible")
    }

    /// A fresh visitor id and the cookie value carrying it. The value is signed, so a
    /// client cannot invent ids, only present one it was given.
    pub fn new_visitor(&self) -> (String, String) {
        let sid = B64.encode(random::<16>());
        let tag = B64.encode(&self.mac("cookie", &[sid.as_bytes()])[..12]);
        let cookie = format!("{sid}.{tag}");
        (sid, cookie)
    }

    /// The visitor id in a cookie value, if we issued it.
    pub fn visitor<'a>(&self, cookie: &'a str) -> Option<&'a str> {
        let (sid, tag) = cookie.split_once('.')?;
        let expected = B64.encode(&self.mac("cookie", &[sid.as_bytes()])[..12]);
        crate::same(tag.as_bytes(), expected.as_bytes()).then_some(sid)
    }

    /// An HTML page went out with the script tag in it, to this visitor at
    /// this address and TLS fingerprint.
    pub fn page_tagged(&self, sid: &str, ip: Option<IpAddr>, ja4: &str, ahead: bool) {
        self.session(sid).lock().unwrap().tagged(ahead);
        self.audience(ip, ja4, |a| a.tagged += 1);
    }

    /// A report was accepted from this address and TLS fingerprint.
    pub fn reported_from(&self, ip: Option<IpAddr>, ja4: &str) {
        self.audience(ip, ja4, |a| a.reports += 1);
    }

    fn audience_key(&self, ip: IpAddr, ja4: &str) -> u64 {
        let address = match ip.to_canonical() {
            IpAddr::V4(v4) => u128::from(v4.to_ipv6_mapped()),
            IpAddr::V6(v6) => u128::from(v6) & (!0u128 << 64),
        };
        self.hasher.hash_one((address, ja4.split('_').nth(1).unwrap_or("")))
    }

    fn audience(&self, ip: Option<IpAddr>, ja4: &str, change: impl FnOnce(&mut Audience)) {
        let Some(ip) = ip else { return };
        let key = self.audience_key(ip, ja4);
        let mut a = self.audiences.get(&key).unwrap_or(Audience { since: Instant::now(), tagged: 0, reports: 0 });
        if a.since.elapsed() > AUDIENCE_WINDOW {
            a = Audience { since: Instant::now(), tagged: a.tagged / 2, reports: a.reports / 2 };
        }
        change(&mut a);
        self.audiences.insert(key, a);
    }

    /// Whether the client at this address and TLS fingerprint is served the
    /// script and does not answer. `None`: it answers, or was not asked yet,
    /// or is still within the time allowed.
    pub fn silence(&self, ip: IpAddr, ja4: &str) -> Option<Silence> {
        let a = self.audiences.get(&self.audience_key(ip, ja4))?;
        if a.reports == 0 {
            if a.since.elapsed() <= self.grace && a.tagged < SILENT_PAGES_IN_GRACE {
                return None;
            }
            return match a.tagged {
                0 => None,
                n if n < SILENT_PAGES => Some(Silence::Unproven),
                _ => Some(Silence::Missing),
            };
        }
        (a.tagged >= SILENT_PAGES_AMONG_REPORTS && a.reports.saturating_mul(SILENT_RATIO) < a.tagged).then_some(Silence::Missing)
    }

    fn served_to(&self, view: &ServerView) -> u64 {
        self.client(view.ja4, view.user_agent)
    }

    fn client(&self, ja4: &str, user_agent: &str) -> u64 {
        // Only the cipher-list part of JA4: the rest changes between a browser's own
        // connections, since a resumed TLS session carries an extra extension.
        let tls_stack = ja4.split('_').nth(1).unwrap_or("");
        self.hasher.hash_one((tls_stack, user_agent))
    }

    /// Whether the sensor vouches for this request as a person's: the visitor's
    /// reports were clean, a person was seen using a page, and the request comes
    /// from the browser the script was served to (its TLS stack and User-Agent),
    /// so the cookie copied to another client does not carry it over.
    pub fn vouches_for(&self, sid: &str, ip: Option<IpAddr>, ja4: &str, user_agent: &str) -> bool {
        self.seen_running(sid, ip, ja4, user_agent, true)
    }

    /// Whether the request comes from a browser the script ran in, with clean
    /// reports, on a page it was served: what a page's own calls to the site
    /// (fetch, XHR) carry. A person need not have been seen yet: the tab may
    /// just have opened.
    pub fn runs_in(&self, sid: &str, ip: Option<IpAddr>, ja4: &str, user_agent: &str) -> bool {
        self.seen_running(sid, ip, ja4, user_agent, false)
    }

    fn seen_running(&self, sid: &str, ip: Option<IpAddr>, ja4: &str, user_agent: &str, person: bool) -> bool {
        let Some(session) = self.sessions.get(sid) else {
            return false;
        };
        let mut s = session.lock().unwrap();
        s.expire(self.session_ttl);
        if s.reports == 0 || (person && !s.human_input) || s.lapsed(self.grace) || !s.findings.iter().all(|f| f.severity < Severity::Medium) {
            return false;
        }
        // From the same network too: what spares a client an attack's measures
        // must not be a cookie that works from every machine of a botnet that
        // runs the same browser build.
        let (client, network) = (self.client(ja4, user_agent), network(ip));
        s.pages.iter().any(|page| page.served_to == client && page.network == network)
    }

    pub fn challenge(&self) -> &Challenge {
        &self.challenge
    }

    /// The script for one page load, with its own key, nonce and challenge inside.
    pub fn script_for(&self, sid: &str, view: &ServerView) -> Script<'_> {
        self.issue(sid, view, None)
    }

    /// The script for a challenge page: it also does the proof of work, drives the
    /// page, and reports back for a verdict.
    pub fn challenge_script(&self, sid: &str, view: &ServerView, request: GateRequest) -> Script<'_> {
        let claimed = crate::ua::parse(view.user_agent);
        let mobile = claimed.mobile || matches!(claimed.os, crate::ua::Os::Android | crate::ua::Os::Ios);
        self.issue(sid, view, Some((request, mobile)))
    }

    fn issue(&self, sid: &str, view: &ServerView, gate: Option<(GateRequest, bool)>) -> Script<'_> {
        let nonce = B64.encode(random::<9>());
        let challenge_text = B64.encode(random::<6>());
        let seed = u32::from_le_bytes(random());
        let gate = gate.map(|(request, mobile)| {
            let drawing = probes::Drawing { text: challenge_text.clone(), seed, answer: None };
            self.challenge.gate(request, mobile, drawing)
        });
        let mut config = serde_json::json!({
            "sid": sid,
            "key": B64.encode(self.report_key(sid, &nonce, 1)),
            "nonce": nonce,
            "interval": self.interval_ms,
            "challenge": { "text": challenge_text, "seed": seed },
        });
        if let Some(gate) = &gate {
            config["gate"] = puzzle(gate);
        }

        // A different build each time: taking one apart does not help with the next
        let variant = u32::from_le_bytes(random()) as usize % self.variants.len();

        let session = self.session(sid);
        let mut s = session.lock().unwrap();
        s.expire(self.session_ttl);
        s.scripts_served += 1;
        s.script_fetched();
        s.first_script.get_or_insert_with(Instant::now);
        if s.pages.len() >= MAX_PAGES {
            s.pages.remove(0);
        }
        s.pages.push(Page {
            nonce,
            last_seq: 0,
            served_to: self.served_to(view),
            network: network(view.addr),
            touch_device: false,
            variant,
            gate,
            moved: false,
        });
        drop(s);

        Script { variant: &self.variants[variant], config: B64.encode(config.to_string()) }
    }

    /// Opens and judges a report. On success returns the JSON to answer with, which
    /// carries the key the next report must use.
    pub fn receive(&self, body: &str, view: &ServerView) -> Result<Reply, Rejected> {
        let mut parts = body.splitn(4, '.');
        let (Some("1"), Some(sid), Some(seq), Some(blob)) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
            return Err(Rejected::Malformed);
        };
        let seq: u32 = seq.parse().map_err(|_| Rejected::Malformed)?;
        let sealed = B64.decode(blob).map_err(|_| Rejected::Malformed)?;
        if sealed.len() < 12 + 16 {
            return Err(Rejected::Malformed);
        }
        let session = self.sessions.get(sid).ok_or(Rejected::UnknownSession)?;
        let mut s = session.lock().unwrap();
        s.expire(self.session_ttl);

        // Two layers: the session's key for this report on the outside, and inside it
        // the key of the script build that page was given. The nonce is in the sealed
        // part, so each open page's keys are tried.
        let aad = format!("{sid}.{seq}");
        let unseal = |key: &[u8; 32], sealed: &[u8]| {
            let (nonce, msg) = sealed.split_at_checked(12)?;
            let payload = Payload { msg, aad: aad.as_bytes() };
            ChaCha20Poly1305::new(Key::from_slice(key)).decrypt(Nonce::from_slice(nonce), payload).ok()
        };
        let opened = s.pages.iter().enumerate().find_map(|(i, page)| {
            let inner = unseal(&self.report_key(sid, &page.nonce, seq), &sealed)?;
            unseal(&self.variants[page.variant].key, &inner).map(|plain| (i, plain))
        });
        let Some((index, plain)) = opened else {
            return Err(Rejected::Unopenable);
        };
        let report: serde_json::Value = serde_json::from_slice(&plain).map_err(|_| Rejected::Malformed)?;
        let page = &mut s.pages[index];
        if seq <= page.last_seq {
            return Err(Rejected::Replayed);
        }
        if report["seq"].as_u64() != Some(seq as u64) || report["nonce"].as_str() != Some(page.nonce.as_str()) {
            return Err(Rejected::Malformed);
        }
        // a page's first report is the one that carries what the browser is
        let first = page.last_seq == 0;
        page.last_seq = seq;

        let result = analysis::analyze(&report, view, page.touch_device, first);
        page.touch_device = result.touch_device;
        let client = (page.served_to, page.network);
        let moved = client != (self.served_to(view), network(view.addr));
        let next_key = self.report_key(sid, &page.nonce, seq + 1);

        s.reports += 1;
        if first {
            s.first_report();
        }
        s.last_report = Some(Instant::now());
        s.human_input |= result.human_input;
        // the client this page was served to and reported from is now measured
        if !moved && !s.clients.contains(&client) {
            if s.clients.len() >= MAX_CLIENTS {
                s.clients.remove(0);
            }
            s.clients.push(client);
        }
        for finding in result.findings {
            if !s.findings.iter().any(|f| f.name == finding.name) {
                s.findings.push(finding);
            }
        }
        // The script ran somewhere other than the client it was served to. That
        // is held against the visitor for as long as its newest page says so: a
        // tab left open across a browser update reports from a client it was
        // not served to, and the next page the browser loads puts that right,
        // where a program that fetches with one client and runs the script in
        // another does it on every page.
        s.pages[index].moved = moved;
        let still_moved = s.pages.iter().rev().find(|page| page.last_seq > 0).is_some_and(|page| page.moved);
        s.findings.retain(|f| f.name != "session-moved");
        if still_moved {
            s.findings.push(Finding {
                name: "session-moved",
                kind: Kind::Mismatch,
                severity: Severity::Strong,
            });
        }
        let mut reply = serde_json::json!({ "key": B64.encode(next_key) });
        let mut passed = false;
        // Answers to the questions a challenge page was sent count like any other finding
        let probed = s.pages[index].gate.as_ref().map(|gate| gate.check_probes(&report, view.user_agent)).unwrap_or_default();
        if probed.iter().any(|f| f.name == probes::PROTOCOL_FINDING) {
            s.pages[index].gate.as_mut().expect("probed pages have a gate").require_click();
        }
        for finding in probed {
            match s.findings.iter_mut().find(|f| f.name == finding.name) {
                Some(known) => known.severity = if finding.severity > known.severity { finding.severity } else { known.severity },
                None => s.findings.push(finding),
            }
        }
        let outcome = Assessment::from_findings(s.findings.clone(), s.human_input).outcome;
        let page = &mut s.pages[index];
        if let Some(gate) = &mut page.gate {
            if let Some(step) = self.challenge.judge(gate, &report, outcome, page.touch_device) {
                reply["gate"] = match step {
                    Step::Verify | Step::Retry => puzzle(gate),
                    Step::Probe => serde_json::json!({ "p": gate.probe_request() }),
                    Step::Pass | Step::Denied => serde_json::json!({}),
                };
                reply["gate"]["s"] = step.name().into();
                passed = step == Step::Pass;
                if matches!(step, Step::Pass | Step::Denied) {
                    page.gate = None;
                }
            }
        }
        Ok(Reply { body: reply.to_string(), passed })
    }

    /// What is known about a visitor right now, for a request from the client
    /// with this TLS fingerprint and User-Agent. `None` while there is nothing
    /// to say: a new visitor, or one still within the time allowed to report.
    ///
    /// What the reports found wrong counts against whoever shows the visitor's
    /// cookie. That they found nothing wrong counts only for a client whose own
    /// pages reported, on the network they reported from: the cookie copied to
    /// another client carries no trust, be it the same browser build on
    /// another machine of a botnet.
    pub fn assess(&self, sid: &str, ip: Option<IpAddr>, ja4: &str, user_agent: &str) -> Option<Assessment> {
        let session = self.sessions.get(sid)?;
        let mut s = session.lock().unwrap();
        s.expire(self.session_ttl);
        let missing = || Assessment { outcome: Outcome::Missing, findings: Vec::new(), human_input: false };
        let lapsed = s.lapsed(self.grace);
        if s.reports > 0 {
            let measured = s.clients.contains(&(self.client(ja4, user_agent), network(ip)));
            let assessment = Assessment::from_findings(s.findings.clone(), measured && s.human_input);
            if lapsed && matches!(assessment.outcome, Outcome::Clean | Outcome::Odd) {
                return Some(missing());
            }
            return (measured || assessment.outcome != Outcome::Clean).then_some(assessment);
        }
        // Fetching the script twice without ever running it, or loading page after page
        // without fetching it at all, is not how a browser behaves. One miss is allowed:
        // people do close a tab before it finishes loading.
        let held_script = s.scripts_served >= 2 && s.first_script.is_some_and(|t| t.elapsed() > self.grace);
        let ignored_tag = s.scripts_served == 0 && s.pages_tagged >= 3 && s.created.elapsed() > self.grace;
        (held_script || ignored_tag || lapsed).then(missing)
    }
}

/// The network a visitor's word is good in: an IPv4 /24 or an IPv6 /64, as for
/// the challenge pass. Wide enough for an address that changes within its
/// provider's block.
fn network(ip: Option<IpAddr>) -> u128 {
    match ip.map(|ip| ip.to_canonical()) {
        Some(IpAddr::V4(v4)) => u128::from(v4.to_ipv6_mapped()) & (!0u128 << 8),
        Some(IpAddr::V6(v6)) => u128::from(v6) & (!0u128 << 64),
        None => 0,
    }
}

/// What the script needs to do a gate's proof of work.
fn puzzle(gate: &Gate) -> serde_json::Value {
    serde_json::json!({ "salt": B64.encode(gate.salt), "bits": gate.bits, "n": PUZZLES })
}

fn parse_secret(hex: &str) -> Option<[u8; 32]> {
    let hex = hex.trim();
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests;
