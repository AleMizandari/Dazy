//! The check a visitor passes before reaching a site: a short page that runs the
//! browser sensor and a proof of work, and asks for a click when the automatic
//! part is not convincing.
//!
//! Passing sets a signed cookie tied to the client's TLS stack and User-Agent, so
//! it is worthless when copied to another client. A client that keeps failing is
//! locked out for a while.

use crate::sensor::probes::{self, Drawing, Spec};
use crate::sensor::{Finding, Outcome};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use quick_cache::sync::Cache;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::LazyLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const PASS_COOKIE: &str = "__waf_pass";
/// The pass of a client that came over IPv6. A browser that reaches the site
/// over both families holds one of each, instead of losing its only pass every
/// time it switches.
pub const PASS_COOKIE_V6: &str = "__waf_pass6";
/// Puzzles per proof of work. Several small ones take a far more predictable time
/// than one large one, so an unlucky visitor does not wait ten times longer.
pub const PUZZLES: usize = 8;
const MAX_BITS: u8 = 23;
/// Nobody sees a box appear and clicks it faster than this.
const MIN_REACTION: Duration = Duration::from_millis(300);
const PAGE: &str = include_str!("challenge.html");

/// The challenge page cut where its values go.
struct Template {
    /// The fixed text, in order.
    fixed: Vec<&'static str>,
    /// The value that follows each fixed piece but the last.
    names: Vec<&'static str>,
}

static TEMPLATE: LazyLock<Template> = LazyLock::new(|| {
    let (mut fixed, mut names) = (Vec::new(), Vec::new());
    let mut rest = PAGE;
    while let Some((before, after)) = rest.split_once("{{") {
        let (name, after) = after.split_once("}}").expect("placeholders are closed");
        fixed.push(before);
        names.push(name);
        rest = after;
    }
    fixed.push(rest);
    Template { fixed, names }
});

/// A challenge page filled in for one visitor.
pub struct Page {
    /// What goes between the pieces of [`Page::fixed`], in order.
    pub values: Vec<String>,
    pub id: String,
}

impl Page {
    /// The page's fixed text, cut where the values go.
    pub fn fixed() -> &'static [&'static str] {
        &TEMPLATE.fixed
    }

    pub fn html(&self) -> String {
        let mut html = String::with_capacity(PAGE.len() + self.values.iter().map(String::len).sum::<usize>());
        for (i, fixed) in TEMPLATE.fixed.iter().enumerate() {
            html.push_str(fixed);
            if let Some(value) = self.values.get(i) {
                html.push_str(value);
            }
        }
        html
    }
}

#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ChallengeConfig {
    /// Seconds a passed check stays valid.
    pub pass_secs: u64,
    /// Proof-of-work difficulty for a client nothing is known against: each of the
    /// puzzles takes 2^bits hashes on average. Suspicion and failures add to it.
    pub base_bits: u8,
    /// The same for phones and tablets, which hash several times slower.
    pub mobile_bits: u8,
    /// Failed attempts before a client is locked out.
    pub max_attempts: u32,
    /// Seconds a locked-out client stays refused.
    pub lockout_secs: u64,
    /// Clients with failures tracked in memory.
    pub max_clients: usize,
}

impl Default for ChallengeConfig {
    fn default() -> Self {
        Self {
            pass_secs: 1800,
            base_bits: 19,
            mobile_bits: 17,
            max_attempts: 3,
            lockout_secs: 300,
            max_clients: 200_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Mode {
    /// Automatic; asks for a click only when the browser does not look clean.
    Managed,
    /// Always asks for a click.
    Interactive,
}

/// What a page needs to be given a check.
#[derive(Debug, Clone, Copy)]
pub struct GateRequest {
    /// The client's network and TLS stack: [`Challenge::client_key`].
    pub client: u64,
    /// The one visitor among those who share them: [`Challenge::visitor_key`].
    pub visitor: u64,
    /// Bot score of the request that was challenged.
    pub score: u8,
    pub mode: Mode,
}

/// The check one page is working through.
pub(crate) struct Gate {
    pub salt: [u8; 16],
    pub bits: u8,
    client: u64,
    visitor: u64,
    score: u8,
    mobile: bool,
    mode: Mode,
    stage: Stage,
    /// The follow-up questions, chosen once the first report is in.
    rounds: Vec<Spec>,
    drawing: Drawing,
    /// Something was seen that is not held against the client, but is reason
    /// enough to ask for the click.
    needs_click: bool,
    issued: Instant,
}

/// Where a page is in its check, which is also the report expected next.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Stage {
    /// Waiting for the first report: signals and proof of work.
    Init,
    /// Waiting for the answers to this round of probes.
    Probe(usize),
    /// The automatic part is over; the page is showing the checkbox.
    Interactive,
}

impl Gate {
    /// The probes the page should run now, if it is at that stage.
    pub fn probe_request(&self) -> Option<Value> {
        match self.stage {
            Stage::Probe(round) => self.rounds.get(round).map(Spec::to_json),
            _ => None,
        }
    }

    pub fn require_click(&mut self) {
        self.needs_click = true;
    }

    /// What a report's probe answers show, if the page was asked for any.
    pub fn check_probes(&self, report: &Value, user_agent: &str) -> Vec<Finding> {
        match self.stage {
            Stage::Probe(round) if report["kind"].as_str() == Some("probe") => {
                self.rounds.get(round).map(|spec| spec.check(&report["probes"], user_agent)).unwrap_or_default()
            }
            _ => Vec::new(),
        }
    }
}

#[derive(Debug, PartialEq)]
pub(crate) enum Step {
    Pass,
    /// Run the next round of probes.
    Probe,
    /// Show the checkbox.
    Verify,
    /// The click was not accepted; show the checkbox again.
    Retry,
    Denied,
}

impl Step {
    pub fn name(&self) -> &'static str {
        match self {
            Step::Pass => "pass",
            Step::Probe => "probe",
            Step::Verify => "verify",
            Step::Retry => "retry",
            Step::Denied => "denied",
        }
    }
}

#[derive(Clone, Copy)]
struct Client {
    fails: u32,
    last_fail: Instant,
    locked_until: Option<Instant>,
}

/// What the check page does when its script does not arrive (the client's share
/// of scripts is used up for the moment, or the network failed): tries again a
/// few times, then says the check could not be finished.
const SCRIPT_RETRY: &str = "(function(s){var n=window.__r=(window.__r||0)+1;if(n>8){document.documentElement.setAttribute('data-s','error');return}setTimeout(function(){var e=document.createElement('script');e.src=s.src;e.onerror=s.onerror;document.body.appendChild(e)},4000)})(this)";

/// How long the link to a check's script stays good after its page was given.
const SCRIPT_LINK_SECS: u64 = 120;
/// Scripts one client (a network and TLS stack) may fetch: this many at once,
/// then `SCRIPT_PER_SEC`. The script is the large part of a check, so this
/// bounds what one address can draw out of the proxy; a person needs one per
/// check, and an office or a carrier's shared address holds many people, who
/// may all be checked in the same minute.
const SCRIPT_BURST: f64 = 300.0;
const SCRIPT_PER_SEC: f64 = 5.0;
/// Failed checks from one network and TLS stack per extra bit of work asked of
/// everyone on it, and the most bits that adds. Nobody is locked out for what
/// a neighbour did.
const CLIENT_FAILS_PER_BIT: u32 = 10;
const CLIENT_MAX_EXTRA_BITS: u32 = 2;

pub struct Challenge {
    secret: [u8; 32],
    cfg: ChallengeConfig,
    clients: Cache<u64, Client>,
    /// Scripts each client may still fetch, and when that was worked out.
    scripts: Cache<u64, (f64, Instant)>,
    /// Requests each pass may still make, and when that was worked out.
    passes: Cache<u64, (f64, Instant)>,
    hasher: RandomState,
}

/// Requests one pass is good for: what one browser makes, and no more than
/// the shield lets one address make. A pass handed round within its network
/// is worth one client, not many.
const PASS_PER_SEC: f64 = 50.0;
const PASS_BURST: f64 = 250.0;

/// The network a pass is good in, and the cookie that carries it: an IPv4 /24,
/// or an IPv6 /64, which is one subscriber. Wide enough for an address that
/// changes within its provider's block, too narrow to share across a botnet.
fn pass_network(ip: Option<IpAddr>) -> (u128, &'static str) {
    match ip.map(|ip| ip.to_canonical()) {
        Some(IpAddr::V4(v4)) => (u128::from(v4.to_ipv6_mapped()) & (!0u128 << 8), PASS_COOKIE),
        Some(IpAddr::V6(v6)) => (u128::from(v6) & (!0u128 << 64), PASS_COOKIE_V6),
        None => (0, PASS_COOKIE),
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::getrandom(&mut bytes).expect("operating system randomness");
    bytes
}

/// The part of JA4 that is the same on every connection a browser makes.
fn tls_stack(ja4: &str) -> &str {
    ja4.split('_').nth(1).unwrap_or("")
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl Challenge {
    pub(crate) fn new(cfg: &ChallengeConfig, secret: [u8; 32]) -> Result<Self, String> {
        if !(8..=20).contains(&cfg.base_bits) || !(8..=20).contains(&cfg.mobile_bits) {
            return Err("sensor.challenge: base_bits and mobile_bits must be between 8 and 20".into());
        }
        if cfg.pass_secs == 0 || cfg.max_attempts == 0 {
            return Err("sensor.challenge: pass_secs and max_attempts must be at least 1".into());
        }
        Ok(Self {
            secret,
            cfg: cfg.clone(),
            clients: Cache::new(cfg.max_clients.max(1)),
            scripts: Cache::new(cfg.max_clients.max(1)),
            passes: Cache::new(cfg.max_clients.max(1)),
            hasher: RandomState::new(),
        })
    }

    fn link_tag(&self, fields: &str) -> [u8; 32] {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.secret).expect("any key length");
        mac.update(b"link");
        mac.update(fields.as_bytes());
        mac.finalize().into_bytes().into()
    }

    /// What the page of a check given to visitor `sid` loads its script with:
    /// signed, so only checks that were handed out can be fetched, and good for
    /// a short while. URL-safe.
    pub fn script_link(&self, sid: &str, request: GateRequest) -> String {
        let mode = match request.mode {
            Mode::Managed => 'm',
            Mode::Interactive => 'i',
        };
        let fields = format!("{}.{}.{}.{mode}.{sid}", now_secs() + SCRIPT_LINK_SECS, request.client, request.score);
        let tag = B64.encode(&self.link_tag(&fields)[..16]);
        format!("{fields}.{tag}")
    }

    /// The visitor and check a link was made for, if it is ours and current.
    pub fn open_script_link(&self, link: &str) -> Option<(String, GateRequest)> {
        let (fields, tag) = link.rsplit_once('.')?;
        let tag = B64.decode(tag).ok()?;
        let expected = self.link_tag(fields);
        // compared without stopping at the first difference
        if tag.len() != 16 || tag.iter().zip(&expected[..16]).fold(0u8, |acc, (a, b)| acc | (a ^ b)) != 0 {
            return None;
        }
        let mut parts = fields.splitn(5, '.');
        let (Some(expires), Some(client), Some(score), Some(mode), Some(sid)) = (parts.next(), parts.next(), parts.next(), parts.next(), parts.next()) else {
            return None;
        };
        if expires.parse::<u64>().ok()? <= now_secs() {
            return None;
        }
        let mode = match mode {
            "m" => Mode::Managed,
            "i" => Mode::Interactive,
            _ => return None,
        };
        let client = client.parse().ok()?;
        Some((sid.to_string(), GateRequest { client, visitor: self.visitor_key(client, sid), score: score.parse().ok()?, mode }))
    }

    /// Takes one script from what `client` may fetch; false when it has had its share.
    pub fn may_fetch_script(&self, client: u64) -> bool {
        let now = Instant::now();
        let (left, at) = self.scripts.get(&client).unwrap_or((SCRIPT_BURST, now));
        let left = (left + now.duration_since(at).as_secs_f64() * SCRIPT_PER_SEC).min(SCRIPT_BURST);
        if left < 1.0 {
            self.scripts.insert(client, (left, now));
            return false;
        }
        self.scripts.insert(client, (left - 1.0, now));
        true
    }

    /// A client as far as the network shows it: its address (IPv6: its /64, since
    /// one subscriber owns the whole block) and TLS stack. Many people can share
    /// one: everyone with the same browser behind an office's or a carrier's address.
    pub fn client_key(&self, ip: Option<IpAddr>, ja4: &str) -> u64 {
        let network = match ip.map(|ip| ip.to_canonical()) {
            Some(IpAddr::V4(v4)) => u128::from(v4.to_ipv6_mapped()),
            Some(IpAddr::V6(v6)) => u128::from(v6) & (!0u128 << 64),
            None => 0,
        };
        self.hasher.hash_one((network, tls_stack(ja4)))
    }

    /// One visitor of a client: who failed attempts are held against.
    pub fn visitor_key(&self, client: u64, sid: &str) -> u64 {
        self.hasher.hash_one((client, sid))
    }

    /// Whether this visitor failed too often and is refused for now.
    pub fn locked(&self, visitor: u64) -> bool {
        self.clients.get(&visitor).is_some_and(|c| c.locked_until.is_some_and(|until| until > Instant::now()))
    }

    fn fails(&self, key: u64) -> u32 {
        let window = Duration::from_secs(self.cfg.lockout_secs);
        self.clients.get(&key).filter(|c| c.last_fail.elapsed() <= window).map_or(0, |c| c.fails)
    }

    /// Records a failed attempt. True if the visitor is now locked out. The
    /// visitor's client is only counted: a visitor who starts over as a new
    /// one after every failure still meets more work each time.
    fn fail(&self, client: u64, visitor: u64) -> bool {
        let now = Instant::now();
        let fails = self.fails(visitor) + 1;
        let locked = fails >= self.cfg.max_attempts;
        let locked_until = locked.then(|| now + Duration::from_secs(self.cfg.lockout_secs));
        self.clients.insert(visitor, Client { fails, last_fail: now, locked_until });
        self.clients.insert(client, Client { fails: self.fails(client) + 1, last_fail: now, locked_until: None });
        locked
    }

    /// Work asked of a visitor: more the worse it looks and the more often it failed.
    fn bits(&self, client: u64, visitor: u64, score: u8, mobile: bool) -> u8 {
        let base = if mobile { self.cfg.mobile_bits } else { self.cfg.base_bits };
        // each bit doubles the work
        let suspicion = match score {
            0..=29 => 2,
            30..=49 => 1,
            _ => 0,
        };
        let fails = self.fails(visitor).min(8) + (self.fails(client) / CLIENT_FAILS_PER_BIT).min(CLIENT_MAX_EXTRA_BITS);
        (base + suspicion + fails as u8).min(MAX_BITS)
    }

    /// `mobile` is what the client says it is. A desktop claiming to be a phone
    /// saves some work here and is then caught by the sensor for the claim.
    pub(crate) fn gate(&self, request: GateRequest, mobile: bool, drawing: Drawing) -> Gate {
        Gate {
            salt: random(),
            bits: self.bits(request.client, request.visitor, request.score, mobile),
            mobile,
            client: request.client,
            visitor: request.visitor,
            score: request.score,
            mode: request.mode,
            stage: Stage::Init,
            rounds: Vec::new(),
            drawing,
            needs_click: false,
            issued: Instant::now(),
        }
    }

    fn renew(&self, gate: &mut Gate) {
        gate.salt = random();
        gate.bits = self.bits(gate.client, gate.visitor, gate.score, gate.mobile);
        gate.stage = Stage::Interactive;
        gate.issued = Instant::now();
    }

    /// Decides what a page's report means for its check. `None` when the report is
    /// not an answer to the step the page is on.
    pub(crate) fn judge(&self, gate: &mut Gate, report: &Value, outcome: Outcome, touch_device: bool) -> Option<Step> {
        let expected = match gate.stage {
            Stage::Init => "init",
            Stage::Probe(_) => "probe",
            Stage::Interactive => "gate",
        };
        if report["kind"].as_str() != Some(expected) {
            return None;
        }
        if self.locked(gate.visitor) {
            return Some(Step::Denied);
        }
        let solved = || {
            report["pow"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| u32::try_from(v.as_u64()?).ok()).collect::<Vec<_>>())
                .is_some_and(|counters| verify_pow(&gate.salt, gate.bits, &counters))
        };

        let passed = match gate.stage {
            Stage::Init if solved() => {
                gate.drawing.answer = report["challenge"]["canvas"].as_str().map(str::to_string);
                gate.rounds = probes::rounds(&gate.drawing);
                gate.stage = Stage::Probe(0);
                return Some(Step::Probe);
            }
            Stage::Init => false,
            Stage::Probe(round) if round + 1 < gate.rounds.len() => {
                gate.stage = Stage::Probe(round + 1);
                return Some(Step::Probe);
            }
            Stage::Probe(_) => {
                if gate.mode == Mode::Managed && outcome == Outcome::Clean && !gate.needs_click {
                    true
                } else {
                    // Not a failure yet: the visitor gets to show there is a person
                    self.renew(gate);
                    return Some(Step::Verify);
                }
            }
            Stage::Interactive => {
                solved()
                    && gate.issued.elapsed() >= MIN_REACTION
                    && !matches!(outcome, Outcome::Automation | Outcome::Missing)
                    && human_click(report, touch_device)
            }
        };

        if passed {
            self.clients.remove(&gate.visitor);
            return Some(Step::Pass);
        }
        if self.fail(gate.client, gate.visitor) {
            return Some(Step::Denied);
        }
        self.renew(gate);
        Some(Step::Retry)
    }

    fn pass_tag(&self, expires: u64, host: &str, network: u128, ja4: &str, user_agent: &str) -> [u8; 32] {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.secret).expect("any key length");
        mac.update(b"pass");
        for part in [&expires.to_be_bytes()[..], host.as_bytes(), &network.to_be_bytes(), tls_stack(ja4).as_bytes(), user_agent.as_bytes()] {
            // length-prefixed, so two different splits can never collide
            mac.update(&(part.len() as u32).to_be_bytes());
            mac.update(part);
        }
        mac.finalize().into_bytes().into()
    }

    /// The `Set-Cookie` value for a client that passed: valid on this host, from
    /// this client's network, for its TLS stack and User-Agent.
    pub fn pass_cookie(&self, host: &str, ip: Option<IpAddr>, ja4: &str, user_agent: &str, secure: bool) -> String {
        let expires = now_secs() + self.cfg.pass_secs;
        let (network, name) = pass_network(ip);
        let tag = B64.encode(&self.pass_tag(expires, &host.to_ascii_lowercase(), network, ja4, user_agent)[..16]);
        let secure = if secure { "; Secure" } else { "" };
        format!("{name}={expires}.{tag}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{secure}", self.cfg.pass_secs)
    }

    /// The pass in the request's cookies, if it is ours, current, and was given
    /// to this client for this host: what tells it from every other pass.
    fn pass(&self, cookies: &str, host: &str, ip: Option<IpAddr>, ja4: &str, user_agent: &str) -> Option<u64> {
        let (network, name) = pass_network(ip);
        let value = cookies.split(';').find_map(|c| c.trim().strip_prefix(name)?.strip_prefix('='))?;
        let (expires, tag) = value.split_once('.')?;
        let (Ok(expires), Ok(tag)) = (expires.parse::<u64>(), B64.decode(tag)) else {
            return None;
        };
        let expected = self.pass_tag(expires, &host.to_ascii_lowercase(), network, ja4, user_agent);
        // compared without stopping at the first difference
        let same = tag.len() == 16 && tag.iter().zip(&expected[..16]).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0;
        (same && expires > now_secs()).then(|| self.hasher.hash_one(&expected[..16]))
    }

    /// Whether the request's cookies hold a pass that is ours, current, and was
    /// given to this client for this host.
    pub fn has_pass(&self, cookies: &str, host: &str, ip: Option<IpAddr>, ja4: &str, user_agent: &str) -> bool {
        self.pass(cookies, host, ip, ja4, user_agent).is_some()
    }

    /// [`Self::has_pass`] for a request that is to go through on its pass: it
    /// counts against what one pass is good for, and a pass used faster than
    /// one browser would is not honoured until it slows down. Once per request.
    pub fn use_pass(&self, cookies: &str, host: &str, ip: Option<IpAddr>, ja4: &str, user_agent: &str) -> bool {
        let Some(pass) = self.pass(cookies, host, ip, ja4, user_agent) else {
            return false;
        };
        let now = Instant::now();
        let (left, at) = self.passes.get(&pass).unwrap_or((PASS_BURST, now));
        let left = (left + now.duration_since(at).as_secs_f64() * PASS_PER_SEC).min(PASS_BURST);
        self.passes.insert(pass, (if left < 1.0 { left } else { left - 1.0 }, now));
        left >= 1.0
    }

    /// The page shown instead of the site. With the address of its script it runs
    /// the check; without one it is the final refusal. Also returns the id
    /// printed on the page. The script is loaded, not part of the page, so that
    /// a flood that runs none gets only the small page.
    pub fn page(&self, host: &str, ip: Option<IpAddr>, script: Option<&str>) -> Page {
        let id: String = random::<8>().iter().map(|b| format!("{b:02x}")).collect();
        let host = escape(host);
        let ip = ip.map(|ip| ip.to_canonical().to_string()).unwrap_or_default();
        let time = utc(now_secs());
        let script = script.map(|src| format!(r#"<script src="{}" onerror="{SCRIPT_RETRY}"></script>"#, escape(src))).unwrap_or_default();
        let state = if script.is_empty() { "denied" } else { "checking" };
        let values = TEMPLATE
            .names
            .iter()
            .map(|name| match *name {
                "host" => host.clone(),
                "state" => state.to_string(),
                "id" => id.clone(),
                "ip" => ip.clone(),
                "time" => time.clone(),
                "script" => script.clone(),
                other => unreachable!("unknown placeholder {other}"),
            })
            .collect();
        Page { values, id }
    }
}

/// Whether the click on the checkbox came from a person's hand.
fn human_click(report: &Value, touch_device: bool) -> bool {
    let click = &report["click"];
    let num = |name: &str| click[name].as_f64().unwrap_or(-1.0);
    if click["trusted"].as_bool() != Some(true) {
        return false;
    }
    // Space or Enter on the focused box: real key presses must have been seen
    if click["key"].as_bool() == Some(true) {
        return report["behaviour"]["counts"]["keydown"].as_u64().unwrap_or(0) > 0;
    }
    let (x, y, w, h) = (num("x"), num("y"), num("w"), num("h"));
    let inside = w > 0.0 && h > 0.0 && (0.0..=w).contains(&x) && (0.0..=h).contains(&y);
    // Automation clicks the exact middle of an element; a hand never does
    let dead_centre = (x - w / 2.0).abs() < 1.5 && (y - h / 2.0).abs() < 1.5;
    let pointer = match click["pointer"].as_str() {
        Some("touch" | "pen") => touch_device,
        // A mouse has to travel to the box before it can click it
        _ => num("moves") >= 3.0,
    };
    inside && !dead_centre && pointer
}

/// One puzzle is solved by a counter whose hash, together with the puzzle's number
/// and the salt, starts with `bits` zero bits.
pub fn verify_pow(salt: &[u8; 16], bits: u8, counters: &[u32]) -> bool {
    counters.len() == PUZZLES
        && counters.iter().enumerate().all(|(i, counter)| {
            let mut hash = Sha256::new();
            hash.update(counter.to_be_bytes());
            hash.update((i as u32).to_be_bytes());
            hash.update(salt);
            let digest = hash.finalize();
            u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]).leading_zeros() >= bits as u32
        })
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// `2026-11-23 14:02 UTC`
fn utc(secs: u64) -> String {
    let (days, rem) = (secs / 86400, secs % 86400);
    // civil-from-days, Howard Hinnant's algorithm
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02} UTC", rem / 3600, rem % 3600 / 60)
}

#[cfg(test)]
pub(crate) fn solve_pow(salt: &[u8; 16], bits: u8) -> Vec<u32> {
    (0..PUZZLES as u32)
        .map(|i| {
            (0u32..)
                .find(|counter| {
                    let mut hash = Sha256::new();
                    hash.update(counter.to_be_bytes());
                    hash.update(i.to_be_bytes());
                    hash.update(salt);
                    let d = hash.finalize();
                    u32::from_be_bytes([d[0], d[1], d[2], d[3]]).leading_zeros() >= bits as u32
                })
                .unwrap()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const JA4: &str = "t13d1516h2_8daaf6152771_02713d6af862";
    const UA: &str = "Mozilla/5.0 Chrome/151.0.0.0";

    fn challenge() -> Challenge {
        let cfg = ChallengeConfig { base_bits: 9, mobile_bits: 8, ..Default::default() };
        Challenge::new(&cfg, [5; 32]).unwrap()
    }

    fn request(c: &Challenge, mode: Mode) -> GateRequest {
        visitor(c, "visitor-1", mode)
    }

    /// A visitor of the one client these tests use: an office's address and Chrome.
    fn visitor(c: &Challenge, sid: &str, mode: Mode) -> GateRequest {
        let client = c.client_key("203.0.113.9".parse().ok(), JA4);
        GateRequest { client, visitor: c.visitor_key(client, sid), score: 60, mode }
    }

    fn click() -> Value {
        json!({ "trusted": true, "key": false, "pointer": "mouse", "moves": 14, "x": 31.5, "y": 40.0, "w": 180.0, "h": 66.0 })
    }

    fn answer(gate: &Gate, kind: &str, click: Value) -> Value {
        json!({ "kind": kind, "pow": solve_pow(&gate.salt, gate.bits), "click": click })
    }

    /// The checkbox step, as if it had been on screen for a while.
    fn shown(c: &Challenge, mode: Mode) -> Gate {
        let mut gate = c.gate(request(c, mode), false, drawing());
        assert_eq!(auto(c, &mut gate, Outcome::Odd), Some(Step::Verify));
        gate.issued -= Duration::from_secs(2);
        gate
    }

    /// The automatic part: first report, then every round of probes.
    fn auto(c: &Challenge, gate: &mut Gate, outcome: Outcome) -> Option<Step> {
        let init = answer(gate, "init", Value::Null);
        let mut step = c.judge(gate, &init, outcome, false);
        let mut rounds = 0;
        while step == Some(Step::Probe) {
            assert!(gate.probe_request().is_some());
            step = c.judge(gate, &json!({ "kind": "probe" }), outcome, false);
            rounds += 1;
        }
        assert!(rounds == 0 || rounds == 2, "{rounds} rounds");
        step
    }

    fn drawing() -> Drawing {
        Drawing { text: "abc".into(), seed: 1, answer: None }
    }

    #[test]
    fn proof_of_work() {
        let salt = [9u8; 16];
        let solved = solve_pow(&salt, 10);
        assert!(verify_pow(&salt, 10, &solved));
        assert!(!verify_pow(&[8u8; 16], 10, &solved));
        assert!(!verify_pow(&salt, 10, &solved[1..]));
        assert!(!verify_pow(&salt, 10, &[0; PUZZLES]));
        assert!(verify_pow(&salt, 0, &[0; PUZZLES]));
    }

    #[test]
    fn clean_browser_passes_without_a_click() {
        let c = challenge();
        let mut gate = c.gate(request(&c, Mode::Managed), false, drawing());
        assert_eq!(auto(&c, &mut gate, Outcome::Clean), Some(Step::Pass));
    }

    #[test]
    fn doubtful_browser_is_asked_to_click() {
        let c = challenge();
        // clean, but being watched over the DevTools protocol
        let mut gate = c.gate(request(&c, Mode::Managed), false, drawing());
        gate.require_click();
        assert_eq!(auto(&c, &mut gate, Outcome::Clean), Some(Step::Verify));

        let mut gate = shown(&c, Mode::Managed);
        // a heartbeat is not an answer, and neither is a report for an earlier step
        assert_eq!(c.judge(&mut gate, &json!({ "kind": "beat" }), Outcome::Odd, false), None);
        assert_eq!(c.judge(&mut gate, &json!({ "kind": "probe" }), Outcome::Odd, false), None);
        let report = answer(&gate, "gate", click());
        assert_eq!(c.judge(&mut gate, &report, Outcome::Odd, false), Some(Step::Pass));

        // interactive mode asks even a clean browser
        let mut gate = c.gate(request(&c, Mode::Interactive), false, drawing());
        assert_eq!(auto(&c, &mut gate, Outcome::Clean), Some(Step::Verify));
    }

    #[test]
    fn clicks_that_no_hand_made() {
        let c = challenge();
        let edit = |change: Value| {
            let mut click = click();
            click.as_object_mut().unwrap().extend(change.as_object().unwrap().clone());
            json!({ "click": click, "behaviour": { "counts": { "keydown": 0 } } })
        };
        assert!(human_click(&edit(json!({})), false));
        assert!(!human_click(&edit(json!({ "trusted": false })), false));
        assert!(!human_click(&edit(json!({ "moves": 1 })), false));
        assert!(!human_click(&edit(json!({ "x": 90.0, "y": 33.0 })), false));
        assert!(!human_click(&edit(json!({ "x": 91.0, "y": 32.5 })), false));
        assert!(!human_click(&edit(json!({ "x": 400.0 })), false));
        assert!(!human_click(&edit(json!({ "key": true })), false));
        // a finger does not move a mouse first, but only a touch screen has fingers
        assert!(human_click(&edit(json!({ "pointer": "touch", "moves": 0 })), true));
        assert!(!human_click(&edit(json!({ "pointer": "touch", "moves": 0 })), false));

        // too fast after the box appeared
        let mut gate = c.gate(request(&c, Mode::Managed), false, drawing());
        auto(&c, &mut gate, Outcome::Odd);
        let report = answer(&gate, "gate", click());
        assert_eq!(c.judge(&mut gate, &report, Outcome::Odd, false), Some(Step::Retry));
    }

    #[test]
    fn repeated_failures_lock_the_visitor_out_and_nobody_else() {
        let c = challenge();
        let mut gate = shown(&c, Mode::Managed);
        let first_bits = gate.bits;
        for expected in [Step::Retry, Step::Retry, Step::Denied] {
            gate.issued -= Duration::from_secs(2);
            // an automated browser never passes, however good its click
            let report = answer(&gate, "gate", click());
            assert_eq!(c.judge(&mut gate, &report, Outcome::Automation, false), Some(expected));
        }
        // each failure made the next attempt more expensive
        assert_eq!(gate.bits, first_bits + 2);
        assert!(c.locked(request(&c, Mode::Managed).visitor));
        // a new page, even a clean one, is refused while locked
        let mut gate = c.gate(request(&c, Mode::Managed), false, drawing());
        assert_eq!(auto(&c, &mut gate, Outcome::Clean), Some(Step::Denied));

        // the next person at the same address with the same browser is let in,
        // with no more work than anyone
        let colleague = visitor(&c, "visitor-2", Mode::Managed);
        assert!(!c.locked(colleague.visitor));
        let mut gate = c.gate(colleague, false, drawing());
        assert_eq!(gate.bits, first_bits);
        assert_eq!(auto(&c, &mut gate, Outcome::Clean), Some(Step::Pass));
    }

    #[test]
    fn a_client_that_keeps_failing_as_new_visitors_meets_more_work_but_no_lock() {
        let c = challenge();
        let first_bits = c.gate(request(&c, Mode::Managed), false, drawing()).bits;
        // a bot that drops its cookie after every failed click
        for n in 0..(CLIENT_FAILS_PER_BIT * 5) {
            let mut gate = c.gate(visitor(&c, &format!("bot-{n}"), Mode::Managed), false, drawing());
            auto(&c, &mut gate, Outcome::Automation);
            gate.issued -= Duration::from_secs(2);
            let report = answer(&gate, "gate", click());
            assert_eq!(c.judge(&mut gate, &report, Outcome::Automation, false), Some(Step::Retry), "{n}");
        }
        // everyone there now does a little more work, bounded, and is not refused
        let neighbour = visitor(&c, "neighbour", Mode::Managed);
        assert!(!c.locked(neighbour.visitor));
        let mut gate = c.gate(neighbour, false, drawing());
        assert_eq!(gate.bits, first_bits + CLIENT_MAX_EXTRA_BITS as u8);
        assert_eq!(auto(&c, &mut gate, Outcome::Clean), Some(Step::Pass));
    }

    #[test]
    fn wrong_work_is_a_failure() {
        let c = challenge();
        let mut gate = c.gate(request(&c, Mode::Managed), false, drawing());
        let report = json!({ "kind": "init", "pow": [1, 2, 3, 4, 5, 6, 7, 8] });
        assert_eq!(c.judge(&mut gate, &report, Outcome::Clean, false), Some(Step::Retry));
    }

    #[test]
    fn suspicion_costs_work() {
        let c = challenge();
        let (client, visitor) = (1, 2);
        assert_eq!((c.bits(client, visitor, 90, false), c.bits(client, visitor, 40, false), c.bits(client, visitor, 5, false)), (9, 10, 11));
        assert_eq!(c.bits(client, visitor, 90, true), 8);
    }

    #[test]
    fn pass_is_bound_to_client_network_and_host() {
        let c = challenge();
        let home: Option<IpAddr> = "203.0.113.20".parse().ok();
        let set = c.pass_cookie("Example.com", home, JA4, UA, true);
        assert!(set.starts_with("__waf_pass=") && set.ends_with("; Path=/; Max-Age=1800; HttpOnly; SameSite=Lax; Secure"));
        let cookies = format!("other=1; {}", set.split(';').next().unwrap());
        assert!(c.has_pass(&cookies, "example.com", home, JA4, UA));
        // same browser on a resumed connection: only the last JA4 part differs
        assert!(c.has_pass(&cookies, "example.com", home, "t13d1516h2_8daaf6152771_d8a2da3f94cd", UA));
        // its address changed within its provider's block
        assert!(c.has_pass(&cookies, "example.com", "203.0.113.250".parse().ok(), JA4, UA));
        // the cookie copied to a machine elsewhere
        assert!(!c.has_pass(&cookies, "example.com", "203.0.114.20".parse().ok(), JA4, UA));
        assert!(!c.has_pass(&cookies, "example.com", "2001:db8::1".parse().ok(), JA4, UA));
        assert!(!c.has_pass(&cookies, "other.example", home, JA4, UA));
        assert!(!c.has_pass(&cookies, "example.com", home, "t13d1516h2_9dc949149365_97f8aa674fd9", UA));
        assert!(!c.has_pass(&cookies, "example.com", home, JA4, "curl/8.0"));
        assert!(!c.has_pass("other=1", "example.com", home, JA4, UA));

        // a later expiry needs a new signature
        let (expires, tag) = cookies.rsplit_once('=').unwrap().1.split_once('.').unwrap();
        let forged = format!("{PASS_COOKIE}={}.{tag}", expires.parse::<u64>().unwrap() + 1);
        assert!(!c.has_pass(&forged, "example.com", home, JA4, UA));
        // and an expired one is refused
        let old = now_secs() - 1;
        let (network, _) = pass_network(home);
        let tag = B64.encode(&c.pass_tag(old, "example.com", network, JA4, UA)[..16]);
        assert!(!c.has_pass(&format!("{PASS_COOKIE}={old}.{tag}"), "example.com", home, JA4, UA));
    }

    #[test]
    fn a_browser_on_both_address_families_keeps_a_pass_for_each() {
        let c = challenge();
        let v4: Option<IpAddr> = "203.0.113.20".parse().ok();
        let v6: Option<IpAddr> = "2001:db8:1:2:aaaa::1".parse().ok();
        let first = c.pass_cookie("example.com", v4, JA4, UA, true);
        let second = c.pass_cookie("example.com", v6, JA4, UA, true);
        assert!(second.starts_with("__waf_pass6="));
        // the browser now holds both, and switching back and forth costs nothing
        let cookies = format!("{}; {}", first.split(';').next().unwrap(), second.split(';').next().unwrap());
        assert!(c.has_pass(&cookies, "example.com", v4, JA4, UA) && c.has_pass(&cookies, "example.com", v6, JA4, UA));
        // IPv6: the subscriber's /64, whatever the address within it; not the next one
        assert!(c.has_pass(&cookies, "example.com", "2001:db8:1:2:bbbb::9".parse().ok(), JA4, UA));
        assert!(!c.has_pass(&cookies, "example.com", "2001:db8:1:3::1".parse().ok(), JA4, UA));
        // an IPv4-mapped address is the IPv4 one
        assert!(c.has_pass(&cookies, "example.com", "::ffff:203.0.113.99".parse().ok(), JA4, UA));
    }

    #[test]
    fn a_pass_is_good_for_one_browser_s_worth_of_requests() {
        let c = challenge();
        let ip: Option<IpAddr> = "203.0.113.20".parse().ok();
        let cookies = c.pass_cookie("example.com", ip, JA4, UA, true);
        let cookies = cookies.split(';').next().unwrap();
        // shared by a flood within its network: the burst, then no more
        let honoured = (0..2000).filter(|_| c.use_pass(cookies, "example.com", ip, JA4, UA)).count();
        assert!((PASS_BURST as usize..PASS_BURST as usize + 5).contains(&honoured), "{honoured}");
        // it is still a pass, and is honoured again once it is used like one
        assert!(c.has_pass(cookies, "example.com", ip, JA4, UA));
        let pass = c.pass(cookies, "example.com", ip, JA4, UA).unwrap();
        c.passes.insert(pass, (0.0, Instant::now() - Duration::from_secs(1)));
        let honoured = (0..200).filter(|_| c.use_pass(cookies, "example.com", ip, JA4, UA)).count();
        assert!((PASS_PER_SEC as usize..PASS_PER_SEC as usize + 5).contains(&honoured), "{honoured}");
        // someone else's pass is not affected, nor is having none
        let other: Option<IpAddr> = "198.51.100.7".parse().ok();
        let theirs = c.pass_cookie("example.com", other, JA4, UA, true);
        assert!(c.use_pass(theirs.split(';').next().unwrap(), "example.com", other, JA4, UA));
        assert!(!c.use_pass("other=1", "example.com", ip, JA4, UA));
    }

    #[test]
    fn page_is_filled_in_safely() {
        let c = challenge();
        let page = c.page("exa<mple>.com", "2001:db8::1".parse().ok(), Some("/__waf/c.js?g=1.2\"><x>{{host}}"));
        let (html, id) = (page.html(), page.id);
        assert!(html.contains("exa&lt;mple&gt;.com") && !html.contains("exa<mple>"));
        assert!(html.contains(&id) && html.contains("2001:db8::1"));
        assert!(html.contains(r#"data-s="checking""#));
        // the script's address cannot break out of its attribute, and text in it
        // that looks like a placeholder is left alone
        assert!(html.contains(r#"<script src="/__waf/c.js?g=1.2&quot;&gt;&lt;x&gt;{{host}}" onerror="#), "{html}");
        assert_eq!(html.matches("<script").count(), 1);
        let html = c.page("example.com", None, None).html();
        assert!(html.contains(r#"data-s="denied""#) && !html.contains("<script"));
    }

    #[test]
    fn a_script_link_opens_only_as_it_was_given() {
        let c = challenge();
        let request = GateRequest { client: 12345678901234567890, visitor: 0, score: 30, mode: Mode::Interactive };
        let link = c.script_link("sid.with-dots_and-dashes", request);
        assert!(link.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)), "{link}");
        let (sid, opened) = c.open_script_link(&link).unwrap();
        assert_eq!(sid, "sid.with-dots_and-dashes");
        assert_eq!((opened.client, opened.score, opened.mode), (request.client, 30, Mode::Interactive));
        assert_eq!(opened.visitor, c.visitor_key(request.client, "sid.with-dots_and-dashes"));
        // altered, cut, from another secret, or expired
        assert!(c.open_script_link(&link.replacen(".30.", ".99.", 1)).is_none());
        assert!(c.open_script_link(&link[..link.len() - 2]).is_none());
        assert!(Challenge::new(&ChallengeConfig::default(), [9; 32]).unwrap().open_script_link(&link).is_none());
        let old = format!("{}.1.30.m.sid", now_secs() - 1);
        let tag = B64.encode(&c.link_tag(&old)[..16]);
        assert!(c.open_script_link(&format!("{old}.{tag}")).is_none());
        assert!(c.open_script_link("").is_none() && c.open_script_link("a.b").is_none());
    }

    #[test]
    fn scripts_are_handed_out_a_few_at_a_time_per_client() {
        let c = challenge();
        let given = (0..1000).filter(|_| c.may_fetch_script(1)).count();
        assert!((SCRIPT_BURST as usize..SCRIPT_BURST as usize + 3).contains(&given), "{given}");
        // another client has its own share
        assert!(c.may_fetch_script(2));
        // and the share comes back with time
        c.scripts.insert(1, (0.0, Instant::now() - Duration::from_secs_f64(2.0 / SCRIPT_PER_SEC)));
        assert_eq!((0..5).filter(|_| c.may_fetch_script(1)).count(), 2);
    }

    #[test]
    fn dates() {
        assert_eq!(utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc(1_795_442_520), "2026-11-23 14:02 UTC");
        assert_eq!(utc(1_709_251_199), "2024-02-29 23:59 UTC");
    }
}
