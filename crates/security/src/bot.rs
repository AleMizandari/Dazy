//! Bot scoring: does the client look like what its User-Agent claims to be?
//!
//! Scores follow Cloudflare's convention: 1 = certainly automated, 99 = certainly human.
//! Nothing is blocked here; the verdict is forwarded and logged for the layers above.

use crate::tls_fingerprint::ClientInfo;
use aho_corasick::AhoCorasick;
use std::sync::LazyLock;
use crate::ipintel::{flag, IpInfo};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    pub score: u8,
    pub class: &'static str,
}

const fn verdict(score: u8, class: &'static str) -> Verdict {
    Verdict { score, class }
}

/// The User-Agent names a tool or library, or admits to being a bot.
pub const DECLARED_BOT: Verdict = verdict(5, "declared-bot");
pub const NO_USER_AGENT: Verdict = verdict(3, "no-user-agent");
/// TLS stack of a scripting language behind a non-browser User-Agent.
pub const LIBRARY: Verdict = verdict(5, "library");
/// Claims to be a browser but a lower layer proves otherwise.
pub const SPOOFED_BROWSER: Verdict = verdict(2, "spoofed-browser");
/// Claims to be a browser with someone else's TLS stack. Bots do this, but so do
/// corporate proxies and antivirus that intercept TLS, so it is not proof.
pub const TLS_MISMATCH: Verdict = verdict(20, "tls-mismatch");
/// The same, but the request carries the headers the browser it claims sends
/// by itself: there may well be that browser behind the foreign TLS stack.
/// Told apart from [`TLS_MISMATCH`] only until the address is weighed in.
pub const TLS_MISMATCH_BROWSER_HEADERS: Verdict = verdict(21, "tls-mismatch");
/// Claims to be a browser, with someone else's TLS stack and without the headers
/// that browser sends by itself: two layers say otherwise. Short of
/// [`SPOOFED_BROWSER`] because download managers and the like do this for people.
pub const NO_BROWSER_HEADERS: Verdict = verdict(10, "no-browser-headers");
/// The TLS stack is the claimed browser's, the headers it sends by itself are
/// missing: a browser's handshake copied, the rest left as the program's own.
pub const BROWSER_TLS_ONLY: Verdict = verdict(25, "no-browser-headers");
pub const UNKNOWN: Verdict = verdict(30, "unknown");
/// Claims to be a browser over plain HTTP: nothing to check it against.
pub const UNVERIFIED: Verdict = verdict(50, "unverified");
/// TLS and HTTP/2 both match the claimed browser. Not 99: good impersonation tools exist.
pub const BROWSER: Verdict = verdict(80, "browser");

/// Self-declared bot whose address was checked to be its own (Googlebot and the
/// like), by us or by the provider. Automated, but usually welcome: scored neutral.
pub const VERIFIED_BOT: Verdict = verdict(50, "verified-bot");
/// Names a bot from an address that is checked not to be that bot's.
pub const SPOOFED_BOT: Verdict = verdict(1, "spoofed-bot");
/// The provider rates it 80+ out of 100, or lists it as an attack source and rates it 50+.
/// The attacker flag alone is not trusted: it is set on some harmless public services.
pub const BAD_IP: Verdict = verdict(1, "bad-ip");
pub const BOT_IP: Verdict = verdict(10, "bot-ip");
/// A genuine browser stack on such addresses. An address's record is that of
/// whoever used it before: VPN exits, carriers' shared addresses and hosted
/// desktops are full of people. So the address decides where a browser
/// starts, low enough to be checked, and not where it ends: see
/// [`apply_sensor`]. Blocking takes more than the address.
pub const BAD_IP_BROWSER: Verdict = verdict(1, "bad-ip-browser");
pub const BOT_IP_BROWSER: Verdict = verdict(10, "bot-ip-browser");
pub const ANONYMIZER_BROWSER: Verdict = verdict(15, "anonymizer-browser");
pub const RISKY_BROWSER: Verdict = verdict(25, "risky-browser");
/// Tor exit or open proxy; or an address listed as a residential proxy with
/// nothing of a browser behind it.
pub const ANONYMIZER: Verdict = verdict(15, "anonymizer");
/// A genuine browser stack on an address listed as a residential proxy. Such
/// lists are full of mobile carriers' shared addresses, where one phone with a
/// proxy app marks thousands of people: checked, and believed once the sensor
/// has seen the browser.
pub const PROXY_BROWSER: Verdict = verdict(40, "proxy-browser");
/// Claims to be a person's browser, with nothing to back it, from a server network.
pub const DATACENTER_IP: Verdict = verdict(10, "datacenter-ip");
/// A genuine browser stack running on a server: Puppeteer, Playwright, Selenium and friends.
pub const DATACENTER_BROWSER: Verdict = verdict(20, "datacenter-browser");
pub const RISKY_IP: Verdict = verdict(25, "risky-ip");
/// Real people use VPNs, so this is only as bad as the rest of the picture.
pub const VPN: Verdict = verdict(30, "vpn");
pub const VPN_BROWSER: Verdict = verdict(60, "vpn-browser");
/// Foreign TLS stack, but from a known corporate gateway that intercepts TLS: explained.
pub const CORPORATE_PROXY: Verdict = verdict(60, "corporate-proxy");
/// Foreign TLS stack from an ordinary home or mobile line: most likely antivirus.
pub const TLS_MISMATCH_RESIDENTIAL: Verdict = verdict(35, "tls-mismatch");
/// Foreign TLS stack on a server network or an anonymizer, with a browser's own
/// headers: a bot dressed up with care, or a person behind a cloud gateway or a
/// VPN that inspects TLS. Low enough to be checked, not proof enough to refuse.
pub const TLS_MISMATCH_HOSTED: Verdict = verdict(10, "tls-mismatch");
/// The browser the sensor's script was served to did not answer yet, on its
/// first page: nothing against it, nothing for it beyond its fingerprints.
pub const UNPROVEN_BROWSER: Verdict = verdict(50, "unproven-browser");
/// Browser fingerprints match and the address is an ordinary, clean one.
pub const TRUSTED_BROWSER: Verdict = verdict(90, "browser");

/// A program calling an endpoint that is meant for programs. Expected, so scored
/// neutral: neither human nor a problem.
pub const API_CLIENT: Verdict = verdict(50, "api-client");

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Engine {
    Chromium,
    Gecko,
    WebKit,
}

impl Engine {
    /// JA4 cipher-list hashes. Set by the TLS library, so shared by every browser
    /// on the engine, and changed only when the engine drops or adds a cipher
    /// suite. Firefox has, twice: 17 suites, then 16 (seen in 153 ESR), then 15
    /// (seen in 161), which are the very ones Chromium offers. Where two engines
    /// share a list, HTTP/2 still tells them apart: see `h2_pseudo_orders`.
    /// First values from FoxIO's ja4plus-mapping, the rest from our own captures.
    fn ja4_ciphers(self) -> &'static [&'static str] {
        match self {
            Engine::Chromium => &["8daaf6152771"],
            Engine::Gecko => &["5b57614c22b0", "86a278354501", "8daaf6152771"],
            Engine::WebKit => &["a09f3c656075"],
        }
    }

    /// HTTP/2 pseudo-header order (last part of the Akamai fingerprint).
    fn h2_pseudo_orders(self) -> &'static [&'static str] {
        match self {
            Engine::Chromium => &["m,a,s,p"],
            Engine::Gecko => &["m,p,a,s"],
            Engine::WebKit => &["m,s,p,a", "m,s,a,p"],
        }
    }
}

/// JA4 cipher-list hashes of non-browser TLS stacks that prove a browser claim
/// false. Narrower than what the JA4 database calls libraries on purpose: OpenSSL's
/// default list is also what TLS-inspecting proxies and antivirus present on behalf
/// of the browsers behind them.
const LIBRARY_CIPHERS: &[&str] = &[
    "9dc949149365", // Go crypto/tls, older Go
    "f57a46bbacb6", // Go crypto/tls, Go 1.27
    "85036bcba153", // Python ssl
];

/// Lowercase substrings that mark a User-Agent as a tool, library or self-declared bot.
const TOOL_MARKERS: &[&str] = &[
    "curl/", "wget/", "python", "go-http-client", "okhttp", "java/", "libwww", "scrapy", "httpx",
    "aiohttp", "node-fetch", "axios", "postman", "insomnia", "headless", "phantomjs", "httpclient",
    "apachebench", "ruby", "php", "perl", "bot", "crawler", "spider",
];

/// All the markers in one pass over the User-Agent: it is read on every request.
static TOOL_FINDER: LazyLock<AhoCorasick> =
    LazyLock::new(|| AhoCorasick::builder().ascii_case_insensitive(true).build(TOOL_MARKERS).expect("plain strings"));

pub fn claimed_engine(ua: &str) -> Option<Engine> {
    if !ua.starts_with("Mozilla/5.0") {
        return None;
    }
    let has = |s| ua.contains(s);
    // Every browser on iOS is WebKit underneath, whatever it calls itself
    if has("iPhone") || has("iPad") || has("iPod") {
        Some(Engine::WebKit)
    } else if has("Firefox/") {
        Some(Engine::Gecko)
    } else if has("Chrome/") || has("Chromium/") {
        Some(Engine::Chromium)
    } else if has("Safari/") && has("Version/") {
        Some(Engine::WebKit)
    } else {
        None
    }
}

/// `info` is absent on plain-HTTP connections.
pub fn classify(user_agent: Option<&str>, info: Option<&ClientInfo>) -> Verdict {
    let ua = user_agent.unwrap_or("").trim();
    if ua.is_empty() {
        return NO_USER_AGENT;
    }
    if TOOL_FINDER.is_match(ua) {
        return DECLARED_BOT;
    }

    // JA4 is `t13d1516h2_<ciphers>_<extensions>`
    let ja4 = info.map(|i| i.ja4.as_str()).unwrap_or("");
    let ciphers = ja4.split('_').nth(1).unwrap_or("");
    let is_library = LIBRARY_CIPHERS.contains(&ciphers);

    let Some(engine) = claimed_engine(ua) else {
        // not claiming a browser, so nothing to protect: whatever the database
        // knows not to be one counts
        let not_a_browser = info.and_then(|i| i.known).is_some_and(|k| k.kind != crate::ja4db::Kind::Browser);
        return if is_library || not_a_browser { LIBRARY } else { UNKNOWN };
    };
    let Some(info) = info else {
        return UNVERIFIED;
    };
    // A command-line tool's stack (curl, wget) is nothing a proxy or antivirus
    // puts in front of a browser: the claim is false. What the database calls
    // a library is not held against it here, see `LIBRARY_CIPHERS`.
    let is_tool = info.known.is_some_and(|k| k.kind == crate::ja4db::Kind::Tool);
    if is_library || is_tool {
        return SPOOFED_BROWSER;
    }
    // Every current browser speaks TLS 1.3 and offers HTTP/2. (Not on the
    // connections it opens for WebSockets: see `check_headers`.)
    let modern = ja4.get(1..3) == Some("13") && ja4.get(8..10) == Some("h2");
    if !modern || !engine.ja4_ciphers().contains(&ciphers) {
        // A stack that verified people were seen using from several networks:
        // what an antivirus or a company's proxy puts in front of their browsers
        return if crate::ja4db::db().people_use(ja4) { CORPORATE_PROXY } else { TLS_MISMATCH };
    }
    match info.h2.get().and_then(|fp| fp.rsplit('|').next()) {
        // The usual slip: TLS copied from a browser, HTTP/2 left as the library's own
        Some(order) if !engine.h2_pseudo_orders().contains(&order) => SPOOFED_BROWSER,
        _ => BROWSER,
    }
}

/// [`classify`] for endpoints marked as API. Being a script is normal there, so honest
/// automation is not held against the client. A browser claim is still checked: web and
/// mobile apps call APIs from real browsers, and a script that fakes one has something to hide.
pub fn classify_api(user_agent: Option<&str>, info: Option<&ClientInfo>) -> Verdict {
    match classify(user_agent, info) {
        DECLARED_BOT | NO_USER_AGENT | LIBRARY | UNKNOWN => API_CLIENT,
        browser_claim => browser_claim,
    }
}

/// What a request shows of the headers browsers add by themselves, which a
/// page's script cannot set and a TLS-inspecting proxy leaves alone.
#[derive(Debug, Clone, Copy, Default)]
pub struct RequestShape {
    /// Came over TLS. Browsers send fetch metadata to secure origins only.
    pub tls: bool,
    /// Any of `Sec-Fetch-Site`, `Sec-Fetch-Mode`, `Sec-Fetch-Dest` is there.
    pub fetch_metadata: bool,
    /// A WebSocket handshake: left out of the check.
    pub websocket: bool,
}

/// Whether the browser the User-Agent claims sends fetch metadata with every
/// request: Chrome from 80, Firefox from 90, Safari from 17 (it began in 16.4).
/// `false` for anything older or not recognised: nothing can be expected of it.
fn sends_fetch_metadata(user_agent: &str) -> bool {
    let ua = crate::ua::parse(user_agent);
    match (ua.engine, ua.major) {
        (Some(Engine::Chromium), Some(major)) => major >= 80,
        (Some(Engine::Gecko), Some(major)) => major >= 90,
        (Some(Engine::WebKit), Some(major)) => major >= 17,
        _ => false,
    }
}

/// Holds a browser claim against the headers that browser sends by itself.
/// Present, they speak for a real browser behind a foreign TLS stack; missing,
/// against one. On API endpoints, where apps call with a browser's name and
/// their own HTTP library, their absence is not held against the client.
///
/// WebSocket handshakes are judged apart. Browsers send no fetch metadata with
/// them, and open their connections offering HTTP/1.1 alone, which on any
/// other request is not what a browser does.
pub fn check_headers(identity: Verdict, user_agent: Option<&str>, info: Option<&ClientInfo>, shape: RequestShape, is_api: bool) -> Verdict {
    let user_agent = user_agent.unwrap_or("");
    if shape.websocket {
        let ja4 = info.map_or("", |i| i.ja4.as_str());
        let browsers = ja4.get(1..3) == Some("13")
            && ja4.get(8..10) == Some("h1")
            && claimed_engine(user_agent).is_some_and(|engine| ja4.split('_').nth(1).is_some_and(|ciphers| engine.ja4_ciphers().contains(&ciphers)));
        return if identity == TLS_MISMATCH && browsers { BROWSER } else { identity };
    }
    if !matches!(identity, TLS_MISMATCH | BROWSER) || !shape.tls || !sends_fetch_metadata(user_agent) {
        return identity;
    }
    match (identity, shape.fetch_metadata) {
        (TLS_MISMATCH, true) => TLS_MISMATCH_BROWSER_HEADERS,
        (TLS_MISMATCH, false) if !is_api => NO_BROWSER_HEADERS,
        (BROWSER, false) if !is_api => BROWSER_TLS_ONLY,
        _ => identity,
    }
}

/// The verdict for a client whose address nothing is known about: what
/// [`combine`] would say of a neutral one.
pub fn without_ip(identity: Verdict) -> Verdict {
    if identity == TLS_MISMATCH_BROWSER_HEADERS { TLS_MISMATCH } else { identity }
}

/// Whether the client presented itself as a browser, truthfully or not, as far
/// as [`classify`] and [`check_headers`] could tell: what the sensor's script is
/// expected to run in.
pub fn claims_browser(identity: Verdict) -> bool {
    matches!(identity, BROWSER | UNVERIFIED | TLS_MISMATCH | TLS_MISMATCH_BROWSER_HEADERS | CORPORATE_PROXY | NO_BROWSER_HEADERS | BROWSER_TLS_ONLY)
}

/// A browser that was served the sensor's script on a page and has not
/// answered: its fingerprints alone do not earn it more than a neutral score.
pub fn cap_unproven(base: Verdict) -> Verdict {
    lower(base, UNPROVEN_BROWSER)
}

/// The sensor script caught the browser being driven by a program.
pub const AUTOMATED_BROWSER: Verdict = verdict(1, "automated-browser");
/// What the browser reports about itself contradicts what the server can see.
pub const INCONSISTENT_CLIENT: Verdict = verdict(3, "inconsistent-client");
/// Several weaker oddities in the sensor report.
pub const SUSPICIOUS_CLIENT: Verdict = verdict(15, "suspicious-client");
/// One oddity: not enough to act on, enough to withhold trust.
pub const ODD_CLIENT: Verdict = verdict(40, "suspicious-client");
/// Keeps loading pages but never runs the sensor script.
pub const NO_SENSOR: Verdict = verdict(20, "no-sensor");
/// The sensor ran in a real, unmodified browser and nothing contradicted it.
pub const VERIFIED_BROWSER: Verdict = verdict(90, "verified-browser");
/// As above, and a person was seen using the page.
pub const VERIFIED_HUMAN: Verdict = verdict(95, "verified-browser");

/// A person seen using a real, unmodified browser, on an address with a record:
/// believed, the less the worse the record, and never as much as on a clean one.
pub const fn person_despite_address(score: u8) -> Verdict {
    verdict(score, "verified-browser")
}

/// Folds in what the sensor script reported from inside the browser. It can sink a
/// verdict, or lift one that the network layers alone could not vouch for. A verdict
/// already below 30 is not lifted, with one exception: a genuine browser held down
/// by its address alone is lifted once a person was seen using it, since that is
/// evidence about this visitor and the address's record is about earlier ones. A
/// clean report without a person is what a driven browser on a server sends too.
pub fn apply_sensor(base: Verdict, sensor: &crate::sensor::Assessment) -> Verdict {
    use crate::sensor::Outcome::*;
    match sensor.outcome {
        Automation => AUTOMATED_BROWSER,
        Inconsistent => lower(base, INCONSISTENT_CLIENT),
        Suspicious => lower(base, SUSPICIOUS_CLIENT),
        Odd => lower(base, ODD_CLIENT),
        Missing => lower(base, NO_SENSOR),
        Clean if sensor.human_input && base == BAD_IP_BROWSER => person_despite_address(50),
        Clean if sensor.human_input && base == BOT_IP_BROWSER => person_despite_address(60),
        Clean if sensor.human_input && base == ANONYMIZER_BROWSER => person_despite_address(65),
        Clean if sensor.human_input && base == DATACENTER_BROWSER => person_despite_address(70),
        Clean if sensor.human_input && base == RISKY_BROWSER => person_despite_address(75),
        Clean if base.score < 30 => base,
        Clean if sensor.human_input => VERIFIED_HUMAN,
        Clean => VERIFIED_BROWSER,
    }
}

/// Several things it did over many requests are what programs do, not people.
pub const BOT_BEHAVIOUR: Verdict = verdict(10, "bot-behaviour");

/// Folds in how the client behaved across its requests. One finding alone is
/// left to rules (`behaviour.findings`): people rarely trip one, never two.
/// It only ever lowers a verdict.
pub fn apply_behaviour(base: Verdict, findings: crate::behaviour::Findings) -> Verdict {
    if findings.count() >= 2 {
        lower(base, BOT_BEHAVIOUR)
    } else {
        base
    }
}

/// Folds in whether the bot the User-Agent names was verified.
pub fn known_bot(identity: Verdict, verification: crate::verified_bots::Verification) -> Verdict {
    use crate::verified_bots::Verification::*;
    match verification {
        Verified => VERIFIED_BOT,
        Spoofed => SPOOFED_BOT,
        // on an API endpoint a program is expected, whatever it calls itself
        Unknown if identity == API_CLIENT => identity,
        Unknown => lower(identity, DECLARED_BOT),
    }
}

/// What kind of network an address belongs to, worst finding first.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum IpKind {
    Bad,
    Bot,
    Anonymizer,
    /// Listed as a residential proxy: a home or mobile line some device on
    /// which relays for others. Behind a carrier's shared address, most of
    /// its users have nothing to do with that.
    ResidentialProxy,
    Datacenter,
    Risky,
    Vpn,
    Corporate,
    /// Nothing against it: an ordinary home, office or mobile line.
    Clean,
    /// Neither suspicious nor clearly clean (privacy relays, middling threat scores).
    Neutral,
}

impl IpKind {
    pub fn of(ip: &IpInfo) -> Self {
        // Corporate gateways, VPNs and privacy relays sit in datacenters but carry real people
        let people_behind = ip.has(flag::CORPORATE_GATEWAY | flag::VPN | flag::RELAY);
        if ip.threat >= 80 || (ip.has(flag::ATTACKER) && ip.threat >= 50) {
            IpKind::Bad
        } else if ip.has(flag::BOT) && !ip.has(flag::GOOD_BOT) {
            IpKind::Bot
        } else if ip.has(flag::RESIDENTIAL_PROXY) && !ip.has(flag::TOR) {
            IpKind::ResidentialProxy
        } else if ip.has(flag::TOR | flag::PROXY) {
            IpKind::Anonymizer
        } else if ip.has(flag::DATACENTER) && !people_behind {
            IpKind::Datacenter
        } else if ip.has(flag::SPAM | flag::ATTACKER) || ip.threat >= 50 {
            IpKind::Risky
        } else if ip.has(flag::VPN) {
            IpKind::Vpn
        } else if ip.has(flag::CORPORATE_GATEWAY) {
            IpKind::Corporate
        } else if ip.threat < 30 && !ip.has(flag::RELAY | flag::DATACENTER) {
            IpKind::Clean
        } else {
            IpKind::Neutral
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            IpKind::Bad => "bad",
            IpKind::Bot => "bot",
            IpKind::Anonymizer => "anonymizer",
            IpKind::ResidentialProxy => "residential-proxy",
            IpKind::Datacenter => "datacenter",
            IpKind::Risky => "risky",
            IpKind::Vpn => "vpn",
            IpKind::Corporate => "corporate",
            IpKind::Clean => "clean",
            IpKind::Neutral => "neutral",
        }
    }
}

fn lower(a: Verdict, b: Verdict) -> Verdict {
    if b.score < a.score { b } else { a }
}

/// Joins the two independent views of a client: what its fingerprints say it is
/// (`identity`, from [`classify`]) and where it connects from. Each explains the other:
/// a foreign TLS stack is innocent behind a corporate gateway and damning on a proxy,
/// and a perfect browser fingerprint means little when it runs in a datacenter.
pub fn combine(identity: Verdict, ip: &IpInfo) -> Verdict {
    use IpKind::*;
    let kind = IpKind::of(ip);
    match (identity, kind) {
        // what we checked ourselves stands
        (VERIFIED_BOT | SPOOFED_BOT, _) => identity,
        (BROWSER, Bad) => BAD_IP_BROWSER,
        (_, Bad) => BAD_IP,
        (DECLARED_BOT, _) if ip.has(flag::GOOD_BOT) => VERIFIED_BOT,
        // Already known to be automated; the address adds nothing
        (DECLARED_BOT | NO_USER_AGENT | LIBRARY | SPOOFED_BROWSER, _) => identity,

        (TLS_MISMATCH | TLS_MISMATCH_BROWSER_HEADERS, Corporate) => CORPORATE_PROXY,
        // Nothing of a browser but the name, on a network where browsers are rare
        (TLS_MISMATCH | NO_BROWSER_HEADERS, Bot | Anonymizer | ResidentialProxy | Datacenter) => SPOOFED_BROWSER,
        (TLS_MISMATCH_BROWSER_HEADERS, Bot | Anonymizer | ResidentialProxy | Datacenter) => TLS_MISMATCH_HOSTED,
        (TLS_MISMATCH | TLS_MISMATCH_BROWSER_HEADERS, Clean) => TLS_MISMATCH_RESIDENTIAL,
        (TLS_MISMATCH | TLS_MISMATCH_BROWSER_HEADERS, _) => TLS_MISMATCH,

        // A stack people's browsers are known to sit behind is as good as theirs
        (CORPORATE_PROXY, Datacenter) => DATACENTER_BROWSER,

        (BROWSER, Clean) => TRUSTED_BROWSER,
        (BROWSER, Datacenter) => DATACENTER_BROWSER,
        (BROWSER, Vpn) => VPN_BROWSER,
        (BROWSER, ResidentialProxy) => PROXY_BROWSER,
        (BROWSER, Bot) => BOT_IP_BROWSER,
        (BROWSER, Anonymizer) => ANONYMIZER_BROWSER,
        (BROWSER, Risky) => RISKY_BROWSER,

        // Servers are where API clients live
        (API_CLIENT, Datacenter | Vpn) => API_CLIENT,

        (_, Bot) => BOT_IP,
        (_, Anonymizer | ResidentialProxy) => ANONYMIZER,
        (_, Datacenter) => DATACENTER_IP,
        (_, Risky) => lower(identity, RISKY_IP),
        (_, Vpn) => lower(identity, VPN),
        _ => identity,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHROME_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    const FIREFOX_UA: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0";
    const SAFARI_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15";
    const CHROME_IOS_UA: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.0.0 Mobile/15E148 Safari/604.1";

    const CHROME_JA4: &str = "t13d1516h2_8daaf6152771_02713d6af862";
    const FIREFOX_JA4: &str = "t13d1715h2_5b57614c22b0_7121afd63204";
    const SAFARI_JA4: &str = "t13d2014h2_a09f3c656075_14788d8d241b";
    const FIREFOX_153_JA4: &str = "t13d1617h2_86a278354501_3cbfd9057e0d";
    const FIREFOX_161_JA4: &str = "t13d1517h2_8daaf6152771_3cbfd9057e0d";
    const GO_JA4: &str = "t13d190900_9dc949149365_97f8aa674fd9";

    const CHROME_H2: &str = "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p";
    const FIREFOX_H2: &str = "1:65536;4:131072;5:16384|12517377|0|m,p,a,s";
    const SAFARI_H2: &str = "4:4194304;3:100|10485760|0|m,s,p,a";
    const GO_H2: &str = "2:0;4:4194304;6:10485760|1073741824|0|a,m,p,s";

    fn info(ja4: &str, h2: Option<&str>) -> ClientInfo {
        let info = ClientInfo {
            ja4: ja4.into(),
            known: crate::ja4db::db().lookup(ja4),
            ..Default::default()
        };
        if let Some(h2) = h2 {
            info.h2.set(h2.into()).unwrap();
        }
        info
    }

    #[test]
    fn what_the_ja4_database_knows() {
        const GO_127: &str = "t13d1312h2_f57a46bbacb6_f50d94e863eb";
        const OPENSSL_3: &str = "t13d1712h1_ab0a1bf427ad_8e6e362c5eac";
        // today's Go cannot pass for Chrome
        assert_eq!(classify(Some(CHROME_UA), Some(&info(GO_127, None))), SPOOFED_BROWSER);
        // OpenSSL could be a proxy or antivirus in front of a real Chrome: not proof
        assert_eq!(classify(Some(CHROME_UA), Some(&info(OPENSSL_3, None))), TLS_MISMATCH);
        // curl and wget with a browser's name are not a browser behind anything
        for tool in ["t13d4907h2_0d8feac7bc37_7395dae3b2f3", "t13d4906h2_0d8feac7bc37_000000000000", "t13d761100_13e0e9e1c501_000000000000"] {
            assert_eq!(classify(Some(CHROME_UA), Some(&info(tool, None))), SPOOFED_BROWSER, "{tool}");
            assert_eq!(classify(Some(FIREFOX_UA), Some(&info(tool, None))), SPOOFED_BROWSER, "{tool}");
            // saying what they are stays honest automation
            assert_eq!(classify(Some("curl/8.7.1"), Some(&info(tool, None))), DECLARED_BOT);
            assert_eq!(classify_api(Some("curl/8.7.1"), Some(&info(tool, None))), API_CLIENT);
        }
        // a stack nobody knows is still only a mismatch
        assert_eq!(classify(Some(CHROME_UA), Some(&info("t13d3112h2_e8f1e7e78f70_b26ce05bbdd6", None))), TLS_MISMATCH);
        // a made-up User-Agent on a known library stack is a program
        assert_eq!(classify(Some("AcmeSync 2.0"), Some(&info(OPENSSL_3, None))), LIBRARY);
        assert_eq!(classify(Some("AcmeSync 2.0"), Some(&info("t13d1312h2_123456789abc_f50d94e863eb", None))), UNKNOWN);
    }

    #[test]
    fn a_browser_claim_is_held_against_the_headers_browsers_send() {
        const UNKNOWN_STACK: &str = "t13d3112h2_e8f1e7e78f70_b26ce05bbdd6";
        let https = RequestShape { tls: true, fetch_metadata: false, websocket: false };
        let with = RequestShape { fetch_metadata: true, ..https };
        let check = |ua: &str, ja4: &str, h2: Option<&str>, shape, api| {
            let info = info(ja4, h2);
            check_headers(classify(Some(ua), Some(&info)), Some(ua), Some(&info), shape, api)
        };

        // curl with Chrome's name, on a stack nobody knows
        assert_eq!(check(CHROME_UA, UNKNOWN_STACK, None, https, false), NO_BROWSER_HEADERS);
        // Chrome behind an antivirus: the same stack, Chrome's own headers
        assert_eq!(check(CHROME_UA, UNKNOWN_STACK, None, with, false), TLS_MISMATCH_BROWSER_HEADERS);
        // Chrome's handshake copied, the headers forgotten
        assert_eq!(check(CHROME_UA, CHROME_JA4, Some(CHROME_H2), https, false), BROWSER_TLS_ONLY);
        for (ua, ja4, h2) in [(CHROME_UA, CHROME_JA4, CHROME_H2), (FIREFOX_UA, FIREFOX_JA4, FIREFOX_H2), (SAFARI_UA, SAFARI_JA4, SAFARI_H2)] {
            assert_eq!(check(ua, ja4, Some(h2), with, false), BROWSER, "{ua}");
        }

        // nothing is expected where browsers send nothing: plain HTTP, WebSocket
        // handshakes, browsers from before fetch metadata, unknown versions
        let plain = RequestShape { tls: false, ..https };
        assert_eq!(check_headers(UNVERIFIED, Some(CHROME_UA), None, plain, false), UNVERIFIED);
        assert_eq!(check_headers(BROWSER, Some(CHROME_UA), None, plain, false), BROWSER);
        assert_eq!(check(CHROME_UA, CHROME_JA4, Some(CHROME_H2), RequestShape { websocket: true, ..https }, false), BROWSER);
        let old_chrome = CHROME_UA.replace("Chrome/131", "Chrome/79");
        let old_safari = SAFARI_UA.replace("Version/17.4", "Version/15.6");
        assert_eq!(check(&old_chrome, CHROME_JA4, Some(CHROME_H2), https, false), BROWSER);
        assert_eq!(check(&old_safari, SAFARI_JA4, Some(SAFARI_H2), https, false), BROWSER);
        assert_eq!(check(&old_safari, UNKNOWN_STACK, None, https, false), TLS_MISMATCH);
        // Chrome on iOS carries no version of the engine it runs on
        assert_eq!(check(CHROME_IOS_UA, SAFARI_JA4, Some(SAFARI_H2), https, false), BROWSER);

        // an app calling an API with a browser's name and its own HTTP library
        assert_eq!(check(CHROME_UA, UNKNOWN_STACK, None, https, true), TLS_MISMATCH);
        assert_eq!(check(CHROME_UA, CHROME_JA4, Some(CHROME_H2), https, true), BROWSER);
        // what is already known to be a program stays what it was
        assert_eq!(check("curl/8.7.1", UNKNOWN_STACK, None, https, false), DECLARED_BOT);
        assert_eq!(check(CHROME_UA, GO_JA4, None, https, false), SPOOFED_BROWSER);
        assert!(claims_browser(NO_BROWSER_HEADERS) && claims_browser(BROWSER) && !claims_browser(DECLARED_BOT) && !claims_browser(API_CLIENT));
    }

    #[test]
    fn a_browser_s_websocket_connection_and_a_learned_stack_are_not_mismatches() {
        // Chrome opens WebSocket connections offering HTTP/1.1 alone, and sends
        // no fetch metadata with the handshake (seen from Chrome 151)
        let wss = info("t13d1516h1_8daaf6152771_3bf25d69fb96", None);
        let handshake = RequestShape { tls: true, fetch_metadata: false, websocket: true };
        assert_eq!(classify(Some(CHROME_UA), Some(&wss)), TLS_MISMATCH);
        assert_eq!(check_headers(TLS_MISMATCH, Some(CHROME_UA), Some(&wss), handshake, false), BROWSER);
        // the same connection used for anything else is not a browser's
        let page = RequestShape { websocket: false, ..handshake };
        assert_eq!(check_headers(TLS_MISMATCH, Some(CHROME_UA), Some(&wss), page, false), NO_BROWSER_HEADERS);
        // nor is a WebSocket from another stack, or one that claims another browser
        let other = info("t13d3112h1_e8f1e7e78f70_b26ce05bbdd6", None);
        assert_eq!(check_headers(TLS_MISMATCH, Some(CHROME_UA), Some(&other), handshake, false), TLS_MISMATCH);
        assert_eq!(check_headers(TLS_MISMATCH, Some(SAFARI_UA), Some(&wss), handshake, false), TLS_MISMATCH);
        assert_eq!(check_headers(SPOOFED_BROWSER, Some(CHROME_UA), Some(&wss), handshake, false), SPOOFED_BROWSER);
        // Firefox's, as captured from 153 ESR and 161 (it does send fetch metadata with them)
        for firefox_wss in ["t13d1616h1_86a278354501_e6d2851837fd", "t13d1516h1_8daaf6152771_e6d2851837fd"] {
            let hello = info(firefox_wss, None);
            let with = RequestShape { fetch_metadata: true, ..handshake };
            assert_eq!(check_headers(classify(Some(FIREFOX_UA), Some(&hello)), Some(FIREFOX_UA), Some(&hello), with, false), BROWSER, "{firefox_wss}");
        }

        // an antivirus's stack, once verified people were seen behind it
        let antivirus = "t13d1713h2_aabbccddeeff_112233445566";
        assert_eq!(classify(Some(CHROME_UA), Some(&info(antivirus, None))), TLS_MISMATCH);
        for n in 1..=5 {
            crate::ja4db::db().seen_with_people(antivirus, format!("198.51.{n}.9").parse().unwrap());
        }
        assert_eq!(classify(Some(CHROME_UA), Some(&info(antivirus, None))), CORPORATE_PROXY);
        // a library stack is never learned into a browser
        for n in 1..=5 {
            crate::ja4db::db().seen_with_people(GO_JA4, format!("198.51.{n}.9").parse().unwrap());
        }
        assert_eq!(classify(Some(CHROME_UA), Some(&info(GO_JA4, None))), SPOOFED_BROWSER);
    }

    #[test]
    fn real_browsers() {
        for (ua, ja4, h2) in [
            (CHROME_UA, CHROME_JA4, CHROME_H2),
            (FIREFOX_UA, FIREFOX_JA4, FIREFOX_H2),
            // captured 2026-11-25 from Firefox 153 ESR and 161 on Linux
            (FIREFOX_UA, FIREFOX_153_JA4, FIREFOX_H2),
            (FIREFOX_UA, FIREFOX_161_JA4, FIREFOX_H2),
            // and Chromium 156 on Linux, Safari 27 on macOS
            (CHROME_UA, "t13d1517h2_8daaf6152771_43736b97bd57", CHROME_H2),
            (SAFARI_UA, "t13d2013h2_a09f3c656075_7f0f34a4126d", SAFARI_H2),
            (SAFARI_UA, SAFARI_JA4, SAFARI_H2),
            (CHROME_IOS_UA, SAFARI_JA4, SAFARI_H2),
        ] {
            assert_eq!(classify(Some(ua), Some(&info(ja4, Some(h2)))), BROWSER, "{ua}");
        }
    }

    #[test]
    fn honest_automation() {
        assert_eq!(classify(Some("curl/8.7.1"), None), DECLARED_BOT);
        assert_eq!(classify(Some("python-requests/2.32"), Some(&info(GO_JA4, None))), DECLARED_BOT);
        let googlebot = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Googlebot/2.1) Chrome/131.0 Safari/537.36";
        assert_eq!(classify(Some(googlebot), None), DECLARED_BOT);
        assert_eq!(classify(None, None), NO_USER_AGENT);
        assert_eq!(classify(Some("  "), None), NO_USER_AGENT);
        assert_eq!(classify(Some("MyApp/1.0"), Some(&info(GO_JA4, None))), LIBRARY);
        assert_eq!(classify(Some("MyApp/1.0"), Some(&info(CHROME_JA4, None))), UNKNOWN);
    }

    #[test]
    fn lying_clients() {
        // Go program with a Chrome User-Agent
        assert_eq!(classify(Some(CHROME_UA), Some(&info(GO_JA4, Some(GO_H2)))), SPOOFED_BROWSER);
        // Chrome's TLS replayed, HTTP/2 still Go's
        assert_eq!(classify(Some(CHROME_UA), Some(&info(CHROME_JA4, Some(GO_H2)))), SPOOFED_BROWSER);
        // Firefox User-Agent on Chrome's stack. Today's Firefox offers the same
        // cipher suites as Chrome; it still does not speak HTTP/2 like Chrome
        assert_eq!(classify(Some(FIREFOX_UA), Some(&info(CHROME_JA4, Some(CHROME_H2)))), SPOOFED_BROWSER);
        // and the other way round, with either of Firefox's lists
        for firefox in [FIREFOX_JA4, FIREFOX_161_JA4] {
            assert_eq!(classify(Some(CHROME_UA), Some(&info(firefox, Some(FIREFOX_H2)))), if firefox == FIREFOX_JA4 { TLS_MISMATCH } else { SPOOFED_BROWSER });
        }
        // Safari's name on either
        assert_eq!(classify(Some(SAFARI_UA), Some(&info(FIREFOX_161_JA4, Some(FIREFOX_H2)))), TLS_MISMATCH);
        // "Browser" that only speaks TLS 1.2 or does not offer HTTP/2
        let old = "t12d1516h2_8daaf6152771_02713d6af862";
        let no_h2 = "t13d1516h1_8daaf6152771_02713d6af862";
        assert_eq!(classify(Some(CHROME_UA), Some(&info(old, None))), TLS_MISMATCH);
        assert_eq!(classify(Some(CHROME_UA), Some(&info(no_h2, None))), TLS_MISMATCH);
        assert_eq!(classify(Some(CHROME_UA), None), UNVERIFIED);
    }

    fn ip(flags: u16, threat: u8) -> IpInfo {
        IpInfo { flags, threat, ..Default::default() }
    }

    #[test]
    fn ip_kinds() {
        assert_eq!(IpKind::of(&ip(0, 5)), IpKind::Clean);
        assert_eq!(IpKind::of(&ip(0, 40)), IpKind::Neutral);
        assert_eq!(IpKind::of(&ip(flag::RELAY, 5)), IpKind::Neutral);
        assert_eq!(IpKind::of(&ip(flag::TOR | flag::ATTACKER, 95)), IpKind::Bad);
        assert_eq!(IpKind::of(&ip(0, 85)), IpKind::Bad);
        // the attacker flag alone is not enough
        assert_eq!(IpKind::of(&ip(flag::ATTACKER, 35)), IpKind::Risky);
        assert_eq!(IpKind::of(&ip(flag::BOT | flag::DATACENTER, 20)), IpKind::Bot);
        assert_eq!(IpKind::of(&ip(flag::RESIDENTIAL_PROXY, 20)), IpKind::ResidentialProxy);
        // as a mobile carrier's shared address is listed: both flags, a middling score
        assert_eq!(IpKind::of(&ip(flag::PROXY | flag::RESIDENTIAL_PROXY, 45)), IpKind::ResidentialProxy);
        assert_eq!(IpKind::of(&ip(flag::PROXY, 20)), IpKind::Anonymizer);
        assert_eq!(IpKind::of(&ip(flag::TOR | flag::RESIDENTIAL_PROXY, 20)), IpKind::Anonymizer);
        assert_eq!(IpKind::of(&ip(flag::DATACENTER, 5)), IpKind::Datacenter);
        assert_eq!(IpKind::of(&ip(flag::DATACENTER | flag::VPN, 5)), IpKind::Vpn);
        assert_eq!(IpKind::of(&ip(flag::DATACENTER | flag::CORPORATE_GATEWAY, 5)), IpKind::Corporate);
    }

    #[test]
    fn fingerprints_and_ip_together() {
        let clean = ip(0, 5);
        let datacenter = ip(flag::DATACENTER, 5);
        let corporate = ip(flag::DATACENTER | flag::CORPORATE_GATEWAY, 5);
        let vpn = ip(flag::DATACENTER | flag::VPN, 5);
        let res_proxy = ip(flag::RESIDENTIAL_PROXY, 30);

        // A matching browser is trusted more on a home line, far less on a server
        assert_eq!(combine(BROWSER, &clean), TRUSTED_BROWSER);
        assert_eq!(combine(BROWSER, &datacenter), DATACENTER_BROWSER);
        assert_eq!(combine(BROWSER, &vpn), VPN_BROWSER);
        // a browser on a listed home or mobile line is checked, not written off;
        // on Tor or an open proxy it is
        assert_eq!(combine(BROWSER, &res_proxy), PROXY_BROWSER);
        assert_eq!(combine(BROWSER, &ip(flag::PROXY, 30)), ANONYMIZER_BROWSER);
        assert_eq!(combine(BROWSER, &ip(flag::TOR, 30)), ANONYMIZER_BROWSER);
        assert_eq!(combine(UNVERIFIED, &res_proxy), ANONYMIZER);
        assert_eq!(combine(BROWSER, &corporate), BROWSER);

        // The same TLS mismatch reads three different ways
        assert_eq!(combine(TLS_MISMATCH, &corporate), CORPORATE_PROXY);
        assert_eq!(combine(TLS_MISMATCH, &clean), TLS_MISMATCH_RESIDENTIAL);
        assert_eq!(combine(TLS_MISMATCH, &datacenter), SPOOFED_BROWSER);
        assert_eq!(combine(TLS_MISMATCH, &res_proxy), SPOOFED_BROWSER);
        assert_eq!(combine(TLS_MISMATCH, &vpn), TLS_MISMATCH);

        // ...and a fourth: with the browser's own headers there may be a person
        // behind a gateway, who is checked, not refused
        assert_eq!(combine(TLS_MISMATCH_BROWSER_HEADERS, &datacenter), TLS_MISMATCH_HOSTED);
        assert_eq!(combine(TLS_MISMATCH_BROWSER_HEADERS, &res_proxy), TLS_MISMATCH_HOSTED);
        assert_eq!(combine(TLS_MISMATCH_BROWSER_HEADERS, &corporate), CORPORATE_PROXY);
        assert_eq!(combine(TLS_MISMATCH_BROWSER_HEADERS, &clean), TLS_MISMATCH_RESIDENTIAL);
        assert_eq!(combine(TLS_MISMATCH_BROWSER_HEADERS, &vpn), TLS_MISMATCH);
        // without them, only the name is a browser's
        assert_eq!(combine(NO_BROWSER_HEADERS, &datacenter), SPOOFED_BROWSER);
        assert_eq!(combine(NO_BROWSER_HEADERS, &res_proxy), SPOOFED_BROWSER);
        assert_eq!(combine(NO_BROWSER_HEADERS, &clean), NO_BROWSER_HEADERS);
        assert_eq!(combine(NO_BROWSER_HEADERS, &vpn), NO_BROWSER_HEADERS);
        assert_eq!(combine(BROWSER_TLS_ONLY, &clean), BROWSER_TLS_ONLY);
        assert_eq!(combine(BROWSER_TLS_ONLY, &datacenter), DATACENTER_IP);
        // nothing known of the address: the plain mismatch
        assert_eq!(without_ip(TLS_MISMATCH_BROWSER_HEADERS), TLS_MISMATCH);
        assert_eq!(combine(TLS_MISMATCH_BROWSER_HEADERS, &ip(flag::RELAY, 40)), TLS_MISMATCH);
        assert_eq!(without_ip(BROWSER), BROWSER);
        // a stack learned from people: a browser's, wherever it is
        assert_eq!(combine(CORPORATE_PROXY, &clean), CORPORATE_PROXY);
        assert_eq!(combine(CORPORATE_PROXY, &datacenter), DATACENTER_BROWSER);
        assert_eq!(combine(CORPORATE_PROXY, &res_proxy), ANONYMIZER);

        // Unbacked browser claims
        assert_eq!(combine(UNVERIFIED, &datacenter), DATACENTER_IP);
        assert_eq!(combine(UNVERIFIED, &clean), UNVERIFIED);
        assert_eq!(combine(UNVERIFIED, &vpn), VPN);
        assert_eq!(combine(UNKNOWN, &ip(flag::SPAM, 30)), RISKY_IP);

        // Googlebot from Google's crawler range vs. "Googlebot" from anywhere else
        let crawler = ip(flag::BOT | flag::GOOD_BOT | flag::DATACENTER, 15);
        assert_eq!(combine(DECLARED_BOT, &crawler), VERIFIED_BOT);
        assert_eq!(combine(DECLARED_BOT, &datacenter), DECLARED_BOT);

        // A bad address puts everything at the bottom, a browser included, though
        // that one can still show who is using it; known automation is never raised
        assert_eq!(combine(BROWSER, &ip(flag::TOR, 95)), BAD_IP_BROWSER);
        assert_eq!(combine(UNVERIFIED, &ip(flag::TOR, 95)), BAD_IP);
        assert_eq!(combine(BROWSER, &ip(flag::BOT, 40)), BOT_IP_BROWSER);
        assert_eq!(combine(BROWSER, &ip(flag::SPAM, 30)), RISKY_BROWSER);
        // a bot verified by its operator's list or DNS is that bot, whatever its address's record
        assert_eq!(combine(VERIFIED_BOT, &ip(0, 90)), VERIFIED_BOT);
        assert_eq!(combine(SPOOFED_BOT, &crawler), SPOOFED_BOT);
        assert_eq!(combine(SPOOFED_BROWSER, &clean), SPOOFED_BROWSER);
        assert_eq!(combine(LIBRARY, &clean), LIBRARY);
    }

    #[test]
    fn a_named_bot_is_what_its_verification_says() {
        use crate::verified_bots::Verification::*;
        assert_eq!(known_bot(DECLARED_BOT, Verified), VERIFIED_BOT);
        assert_eq!(known_bot(DECLARED_BOT, Spoofed), SPOOFED_BOT);
        assert_eq!(known_bot(DECLARED_BOT, Unknown), DECLARED_BOT);
        // a name like WhatsApp's, with no bot or crawler in it, is a bot's all the same
        assert_eq!(known_bot(UNKNOWN, Unknown), DECLARED_BOT);
        assert_eq!(known_bot(BROWSER, Spoofed), SPOOFED_BOT);
        // a webhook on an API endpoint stays an API client, unless its name is proven false
        assert_eq!(known_bot(API_CLIENT, Unknown), API_CLIENT);
        assert_eq!(known_bot(API_CLIENT, Spoofed), SPOOFED_BOT);
    }

    #[test]
    fn api_endpoints() {
        let go = info(GO_JA4, Some(GO_H2));
        // scripts being scripts
        for ua in [Some("python-requests/2.32"), Some("MyApp/1.0"), Some("okhttp/4.12"), None] {
            assert_eq!(classify_api(ua, Some(&go)), API_CLIENT, "{ua:?}");
        }
        // a real browser calling the API from a web app
        assert_eq!(classify_api(Some(CHROME_UA), Some(&info(CHROME_JA4, Some(CHROME_H2)))), BROWSER);
        // a script hiding behind a browser User-Agent is still caught
        assert_eq!(classify_api(Some(CHROME_UA), Some(&go)), SPOOFED_BROWSER);

        let ip = |flags, threat| IpInfo { flags, threat, ..Default::default() };
        assert_eq!(combine(API_CLIENT, &ip(flag::DATACENTER, 5)), API_CLIENT);
        assert_eq!(combine(API_CLIENT, &ip(0, 5)), API_CLIENT);
        assert_eq!(combine(API_CLIENT, &ip(flag::TOR, 40)), ANONYMIZER);
        assert_eq!(combine(API_CLIENT, &ip(flag::BOT, 40)), BOT_IP);
        assert_eq!(combine(API_CLIENT, &ip(flag::ATTACKER, 95)), BAD_IP);
    }

    #[test]
    fn sensor_reports() {
        use crate::sensor::{Assessment, Outcome};
        let sensor = |outcome, human_input| Assessment { outcome, findings: Vec::new(), human_input };

        // a clean report lifts what the network layers could not vouch for
        assert_eq!(apply_sensor(BROWSER, &sensor(Outcome::Clean, false)), VERIFIED_BROWSER);
        assert_eq!(apply_sensor(UNVERIFIED, &sensor(Outcome::Clean, true)), VERIFIED_HUMAN);
        assert_eq!(apply_sensor(TLS_MISMATCH_RESIDENTIAL, &sensor(Outcome::Clean, true)), VERIFIED_HUMAN);
        // On an address with a record, a clean report alone changes nothing: a
        // driven browser on a server sends one too. Nor does anything lift a
        // client that is not a browser.
        for held_down in [BAD_IP_BROWSER, BOT_IP_BROWSER, ANONYMIZER_BROWSER, DATACENTER_BROWSER, RISKY_BROWSER] {
            assert_eq!(apply_sensor(held_down, &sensor(Outcome::Clean, false)), held_down);
        }
        for not_a_browser in [BAD_IP, BOT_IP, ANONYMIZER, DATACENTER_IP, RISKY_IP, SPOOFED_BROWSER, LIBRARY] {
            assert_eq!(apply_sensor(not_a_browser, &sensor(Outcome::Clean, true)), not_a_browser);
        }
        // A person seen using the browser is believed, the less the worse the
        // address, and never as much as on a clean one
        let person = |base| apply_sensor(base, &sensor(Outcome::Clean, true));
        let scores = [BAD_IP_BROWSER, BOT_IP_BROWSER, ANONYMIZER_BROWSER, DATACENTER_BROWSER, RISKY_BROWSER].map(|base| person(base).score);
        assert_eq!(scores, [50, 60, 65, 70, 75]);
        assert!(scores.iter().all(|score| *score < VERIFIED_BROWSER.score));
        assert_eq!(person(BAD_IP_BROWSER).class, "verified-browser");
        // and what the sensor finds wrong still sinks it, from any address
        assert_eq!(apply_sensor(BAD_IP_BROWSER, &sensor(Outcome::Automation, true)), AUTOMATED_BROWSER);
        assert_eq!(apply_sensor(DATACENTER_BROWSER, &sensor(Outcome::Inconsistent, true)), INCONSISTENT_CLIENT);

        assert_eq!(apply_sensor(TRUSTED_BROWSER, &sensor(Outcome::Automation, true)), AUTOMATED_BROWSER);
        assert_eq!(apply_sensor(BROWSER, &sensor(Outcome::Inconsistent, false)), INCONSISTENT_CLIENT);
        assert_eq!(apply_sensor(BROWSER, &sensor(Outcome::Suspicious, false)), SUSPICIOUS_CLIENT);
        assert_eq!(apply_sensor(BROWSER, &sensor(Outcome::Odd, false)), ODD_CLIENT);
        assert_eq!(apply_sensor(BROWSER, &sensor(Outcome::Missing, false)), NO_SENSOR);
        // never raises through a penalty
        assert_eq!(apply_sensor(SPOOFED_BROWSER, &sensor(Outcome::Missing, false)), SPOOFED_BROWSER);
    }
}
