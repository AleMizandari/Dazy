//! Bot scoring: does the client look like what its User-Agent claims to be?
//!
//! Scores follow Cloudflare's convention: 1 = certainly automated, 99 = certainly human.
//! Nothing is blocked here; the verdict is forwarded and logged for the layers above.

use crate::fingerprint::ClientInfo;
use crate::ipintel::{flag, IpInfo};

#[derive(Debug, Clone, Copy, PartialEq)]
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
pub const UNKNOWN: Verdict = verdict(30, "unknown");
/// Claims to be a browser over plain HTTP: nothing to check it against.
pub const UNVERIFIED: Verdict = verdict(50, "unverified");
/// TLS and HTTP/2 both match the claimed browser. Not 99: good impersonation tools exist.
pub const BROWSER: Verdict = verdict(80, "browser");

/// Self-declared bot coming from an address the provider knows as a legitimate crawler
/// (Googlebot and the like). Automated, but usually welcome: scored neutral.
pub const VERIFIED_BOT: Verdict = verdict(50, "verified-bot");
/// The provider rates it 80+ out of 100, or lists it as an attack source and rates it 50+.
/// The attacker flag alone is not trusted: it is set on some harmless public services.
pub const BAD_IP: Verdict = verdict(1, "bad-ip");
pub const BOT_IP: Verdict = verdict(10, "bot-ip");
/// Tor exit or open/residential proxy.
pub const ANONYMIZER: Verdict = verdict(15, "anonymizer");
/// Claims to be a person's browser but connects from a server network.
pub const DATACENTER_IP: Verdict = verdict(15, "datacenter-ip");
pub const RISKY_IP: Verdict = verdict(25, "risky-ip");
/// Plenty of real people use VPNs; a mild penalty only.
pub const VPN: Verdict = verdict(40, "vpn");

#[derive(Debug, Clone, Copy, PartialEq)]
enum Engine {
    Chromium,
    Gecko,
    WebKit,
}

impl Engine {
    /// JA4 cipher-list hash. Set by the TLS library, so it is shared by every browser
    /// on the engine and stays put across versions. Values from FoxIO's ja4plus-mapping.
    fn ja4_ciphers(self) -> &'static str {
        match self {
            Engine::Chromium => "8daaf6152771",
            Engine::Gecko => "5b57614c22b0",
            Engine::WebKit => "a09f3c656075",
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

/// JA4 cipher-list hashes of common non-browser TLS stacks.
const LIBRARY_CIPHERS: &[&str] = &[
    "9dc949149365", // Go crypto/tls
    "85036bcba153", // Python ssl
];

/// Lowercase substrings that mark a User-Agent as a tool, library or self-declared bot.
const TOOL_MARKERS: &[&str] = &[
    "curl/", "wget/", "python", "go-http-client", "okhttp", "java/", "libwww", "scrapy", "httpx",
    "aiohttp", "node-fetch", "axios", "postman", "insomnia", "headless", "phantomjs", "httpclient",
    "apachebench", "ruby", "php", "perl", "bot", "crawler", "spider",
];

fn contains_ignore_case(haystack: &str, needle: &str) -> bool {
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

fn claimed_engine(ua: &str) -> Option<Engine> {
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
    if TOOL_MARKERS.iter().any(|m| contains_ignore_case(ua, m)) {
        return DECLARED_BOT;
    }

    // JA4 is `t13d1516h2_<ciphers>_<extensions>`
    let ja4 = info.map(|i| i.ja4.as_str()).unwrap_or("");
    let ciphers = ja4.split('_').nth(1).unwrap_or("");
    let is_library = LIBRARY_CIPHERS.contains(&ciphers);

    let Some(engine) = claimed_engine(ua) else {
        return if is_library { LIBRARY } else { UNKNOWN };
    };
    let Some(info) = info else {
        return UNVERIFIED;
    };
    if is_library {
        return SPOOFED_BROWSER;
    }
    // Every current browser speaks TLS 1.3 and offers HTTP/2
    let modern = ja4.get(1..3) == Some("13") && ja4.get(8..10) == Some("h2");
    if !modern || ciphers != engine.ja4_ciphers() {
        return TLS_MISMATCH;
    }
    match info.h2.get().and_then(|fp| fp.rsplit('|').next()) {
        // The usual slip: TLS copied from a browser, HTTP/2 left as the library's own
        Some(order) if !engine.h2_pseudo_orders().contains(&order) => SPOOFED_BROWSER,
        _ => BROWSER,
    }
}

/// Folds IP reputation into a verdict. Reputation can only lower a score, with one
/// exception: it can vouch for a declared bot.
pub fn apply_ip(base: Verdict, ip: &IpInfo) -> Verdict {
    if base == DECLARED_BOT && ip.has(flag::GOOD_BOT) {
        return VERIFIED_BOT;
    }
    // Corporate gateways, VPNs and privacy relays sit in datacenters but carry real people
    let people_behind = ip.has(flag::CORPORATE_GATEWAY | flag::VPN | flag::RELAY);
    let claims_human = base.score >= TLS_MISMATCH.score;
    let findings = [
        (ip.threat >= 80 || (ip.has(flag::ATTACKER) && ip.threat >= 50), BAD_IP),
        (ip.has(flag::BOT) && !ip.has(flag::GOOD_BOT), BOT_IP),
        (ip.has(flag::TOR | flag::PROXY | flag::RESIDENTIAL_PROXY), ANONYMIZER),
        (ip.has(flag::DATACENTER) && !people_behind && claims_human, DATACENTER_IP),
        (ip.has(flag::SPAM | flag::ATTACKER) || ip.threat >= 50, RISKY_IP),
        (ip.has(flag::VPN), VPN),
    ];
    findings
        .into_iter()
        .filter(|(hit, v)| *hit && v.score < base.score)
        .map(|(_, v)| v)
        .min_by_key(|v| v.score)
        .unwrap_or(base)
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
    const GO_JA4: &str = "t13d190900_9dc949149365_97f8aa674fd9";

    const CHROME_H2: &str = "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p";
    const FIREFOX_H2: &str = "1:65536;4:131072;5:16384|12517377|0|m,p,a,s";
    const SAFARI_H2: &str = "4:4194304;3:100|10485760|0|m,s,p,a";
    const GO_H2: &str = "2:0;4:4194304;6:10485760|1073741824|0|a,m,p,s";

    fn info(ja4: &str, h2: Option<&str>) -> ClientInfo {
        let info = ClientInfo {
            ja4: ja4.into(),
            ..Default::default()
        };
        if let Some(h2) = h2 {
            info.h2.set(h2.into()).unwrap();
        }
        info
    }

    #[test]
    fn real_browsers() {
        for (ua, ja4, h2) in [
            (CHROME_UA, CHROME_JA4, CHROME_H2),
            (FIREFOX_UA, FIREFOX_JA4, FIREFOX_H2),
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
        // Firefox User-Agent on Chrome's stack
        assert_eq!(classify(Some(FIREFOX_UA), Some(&info(CHROME_JA4, Some(CHROME_H2)))), TLS_MISMATCH);
        // "Browser" that only speaks TLS 1.2 or does not offer HTTP/2
        let old = "t12d1516h2_8daaf6152771_02713d6af862";
        let no_h2 = "t13d1516h1_8daaf6152771_02713d6af862";
        assert_eq!(classify(Some(CHROME_UA), Some(&info(old, None))), TLS_MISMATCH);
        assert_eq!(classify(Some(CHROME_UA), Some(&info(no_h2, None))), TLS_MISMATCH);
        assert_eq!(classify(Some(CHROME_UA), None), UNVERIFIED);
    }

    #[test]
    fn ip_reputation() {
        let ip = |flags, threat| IpInfo { flags, threat, ..Default::default() };
        let clean = ip(0, 5);
        assert_eq!(apply_ip(BROWSER, &clean), BROWSER);
        assert_eq!(apply_ip(DECLARED_BOT, &clean), DECLARED_BOT);

        // Googlebot from Google's crawler range vs. "Googlebot" from anywhere else
        let crawler = ip(flag::BOT | flag::GOOD_BOT | flag::DATACENTER, 15);
        assert_eq!(apply_ip(DECLARED_BOT, &crawler), VERIFIED_BOT);
        assert_eq!(apply_ip(DECLARED_BOT, &ip(flag::DATACENTER, 5)), DECLARED_BOT);

        assert_eq!(apply_ip(BROWSER, &ip(flag::TOR | flag::ATTACKER, 95)), BAD_IP);
        assert_eq!(apply_ip(BROWSER, &ip(0, 85)), BAD_IP);
        assert_eq!(apply_ip(BROWSER, &ip(flag::ATTACKER, 35)), RISKY_IP);
        assert_eq!(apply_ip(BROWSER, &ip(flag::TOR, 40)), ANONYMIZER);
        assert_eq!(apply_ip(BROWSER, &ip(flag::DATACENTER, 5)), DATACENTER_IP);
        assert_eq!(apply_ip(BROWSER, &ip(flag::DATACENTER | flag::VPN, 5)), VPN);
        assert_eq!(apply_ip(BROWSER, &ip(flag::DATACENTER | flag::CORPORATE_GATEWAY, 5)), BROWSER);
        assert_eq!(apply_ip(BROWSER, &ip(flag::SPAM, 30)), RISKY_IP);
        // never raises a score that is already lower
        assert_eq!(apply_ip(SPOOFED_BROWSER, &ip(flag::VPN, 5)), SPOOFED_BROWSER);
        assert_eq!(apply_ip(DECLARED_BOT, &ip(flag::DATACENTER, 5)), DECLARED_BOT);
    }
}
