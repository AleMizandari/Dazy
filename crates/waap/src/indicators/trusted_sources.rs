//! Sources the site's owner vouches for, and what is learned from them alone.
//!
//! Port of open-appsec's `waap_clib/TrustedSources.{h,cc}` (the policy: who is
//! trusted), `TrustedSourcesConfidence.{h,cc}` (what trusted sources sent) and
//! of `IndicatorFilterBase::getTrustedSource` in `IndicatorsFilterBase.cc`
//! (which identity of a request is the trusted one).
//!
//! A value sent by enough trusted sources is learned at once, without waiting
//! for windows to close. An agent without the learning service never merges its
//! log into the service's state, so there is one log here, counted directly.

use super::confidence::{from_saved, to_saved, SavedLog, SourcesLog};
use crate::regex::Single;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr};

/// The ways a trusted source can be recognised, in the order they are tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TrustedSourceType {
    /// The address the connection comes from, against CIDRs.
    SourceIp,
    /// The address of the proxy in front, against CIDRs.
    XForwardedFor,
    /// The user in the `_oauth2_proxy` cookie, against regular expressions.
    CookieOauth2Proxy,
    /// The `sm_user` header, against regular expressions.
    SmUser,
}

impl TrustedSourceType {
    /// Reads the name used in open-appsec's policy, in any letter case.
    pub fn from_name(name: &str) -> Option<Self> {
        const NAMES: [(&str, TrustedSourceType); 4] = [
            ("Source IP", TrustedSourceType::SourceIp),
            ("Cookie:_oauth2_proxy", TrustedSourceType::CookieOauth2Proxy),
            ("X-Forwarded-For", TrustedSourceType::XForwardedFor),
            ("Header:sm_user", TrustedSourceType::SmUser),
        ];
        NAMES.iter().find(|(known, _)| known.eq_ignore_ascii_case(name)).map(|(_, kind)| *kind)
    }
}

/// One way to recognise a trusted source, as written in the policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identifier {
    /// `Source IP`, `X-Forwarded-For`, `Cookie:_oauth2_proxy` or `Header:sm_user`.
    #[serde(rename = "sourceIdentifier")]
    pub source_identifier: String,
    /// A CIDR for the first two, a regular expression for the others.
    pub value: String,
}

/// The trusted sources policy, in open-appsec's shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedSourcesPolicy {
    #[serde(rename = "sourcesIdentifiers")]
    pub identifiers: Vec<Identifier>,
    /// Trusted sources that have to send a value before it is learned.
    #[serde(rename = "numOfSources")]
    pub num_of_sources: usize,
}

/// What a request says about who sent it.
#[derive(Debug, Clone, Copy, Default)]
pub struct Sender<'a> {
    /// The identity learning counts by: the client address unless the
    /// deployment identifies users by something else (a header, a token).
    pub source_id: &'a str,
    /// The address the connection comes from.
    pub remote_addr: &'a str,
    /// The nearest address the request came from that is not a trusted proxy
    /// (see `SourceIdentifiers::proxy_address`).
    pub proxy_ip: Option<&'a str>,
    /// The `X-Forwarded-For` header, empty if absent.
    pub x_forwarded_for: &'a str,
    /// The `sm_user` header, empty if absent.
    pub sm_user: &'a str,
    /// The `Cookie` header, empty if absent.
    pub cookie: &'a str,
}

/// A policy ready to be asked.
pub struct TrustedSources {
    policy: TrustedSourcesPolicy,
    cidrs: BTreeMap<TrustedSourceType, Vec<Cidr>>,
    patterns: BTreeMap<TrustedSourceType, Vec<Single>>,
    types: BTreeSet<TrustedSourceType>,
}

impl TrustedSources {
    /// Identifiers of a kind that is not known are skipped, as in the original;
    /// so are CIDRs that do not parse, which never match there. A regular
    /// expression that does not compile is an error.
    pub fn new(policy: &TrustedSourcesPolicy) -> Result<Self, String> {
        let mut trusted = Self { policy: policy.clone(), cidrs: BTreeMap::new(), patterns: BTreeMap::new(), types: BTreeSet::new() };
        for identifier in &policy.identifiers {
            let Some(kind) = TrustedSourceType::from_name(&identifier.source_identifier) else { continue };
            trusted.types.insert(kind);
            match kind {
                TrustedSourceType::SourceIp | TrustedSourceType::XForwardedFor => {
                    trusted.cidrs.entry(kind).or_default().extend(Cidr::parse(&identifier.value));
                }
                TrustedSourceType::CookieOauth2Proxy | TrustedSourceType::SmUser => {
                    let pattern = Single::new(&identifier.value).map_err(|e| format!("trusted sources: {e}"))?;
                    trusted.patterns.entry(kind).or_default().push(pattern);
                }
            }
        }
        Ok(trusted)
    }

    pub fn policy(&self) -> &TrustedSourcesPolicy {
        &self.policy
    }

    /// Trusted sources that have to send a value before it is learned.
    pub fn num_of_sources(&self) -> usize {
        self.policy.num_of_sources
    }

    fn is_source_trusted(&self, source: &[u8], kind: TrustedSourceType) -> bool {
        if source.is_empty() {
            return false;
        }
        match kind {
            TrustedSourceType::SourceIp | TrustedSourceType::XForwardedFor => {
                let Ok(source) = std::str::from_utf8(source) else { return false };
                self.cidrs.get(&kind).is_some_and(|cidrs| cidrs.iter().any(|cidr| cidr.contains(source)))
            }
            TrustedSourceType::CookieOauth2Proxy | TrustedSourceType::SmUser => {
                self.patterns.get(&kind).is_some_and(|patterns| patterns.iter().any(|pattern| pattern.has_sure_match(source)))
            }
        }
    }

    /// The trusted identity of the sender, if it has one. What is returned is
    /// what the original counts by, oddities included: for a trusted proxy it
    /// is the whole `X-Forwarded-For` header (empty if there is none), for the
    /// OAuth2 cookie the whole `Cookie` header.
    pub fn trusted_source(&self, sender: &Sender) -> Option<String> {
        for kind in &self.types {
            let (checked, identity): (Vec<u8>, &str) = match kind {
                TrustedSourceType::SourceIp => (sender.remote_addr.into(), sender.remote_addr),
                TrustedSourceType::XForwardedFor => (sender.proxy_ip.unwrap_or("").into(), sender.x_forwarded_for),
                TrustedSourceType::SmUser => (sender.sm_user.into(), sender.sm_user),
                TrustedSourceType::CookieOauth2Proxy => (extract_key_value_from_cookie(sender.cookie, "_oauth2_proxy"), sender.cookie),
            };
            if self.is_source_trusted(&checked, *kind) {
                return Some(identity.to_string());
            }
        }
        None
    }
}

/// A network, IPv4 or IPv6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cidr {
    V4(u32, u8),
    V6(u128, u8),
}

impl Cidr {
    /// `address/bits`, or an address alone for a single host.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let (address, bits) = match text.rsplit_once('/') {
            Some((address, bits)) => (address, bits.parse::<u8>().ok().filter(|bits| *bits <= 128)?),
            None => (text, if text.contains(':') { 128 } else { 32 }),
        };
        if let (Ok(v4), true) = (address.parse::<Ipv4Addr>(), bits <= 32) {
            return Some(Cidr::V4(u32::from(v4), bits));
        }
        address.parse::<Ipv6Addr>().ok().map(|v6| Cidr::V6(u128::from(v6), bits))
    }

    pub(crate) fn contains(&self, source: &str) -> bool {
        match *self {
            Cidr::V4(network, bits) => source.parse::<Ipv4Addr>().is_ok_and(|address| {
                let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
                (u32::from(address) ^ network) & mask == 0
            }),
            Cidr::V6(network, bits) => source.parse::<Ipv6Addr>().is_ok_and(|address| {
                let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
                (u128::from(address) ^ network) & mask == 0
            }),
        }
    }
}

/// Strips what C's `isspace` calls space from both ends.
fn trim(mut text: &[u8]) -> &[u8] {
    let is_space = |byte: &u8| *byte == b' ' || (9..=13).contains(byte);
    while let Some((first, rest)) = text.split_first().filter(|(first, _)| is_space(first)) {
        let _ = first;
        text = rest;
    }
    while let Some((last, rest)) = text.split_last().filter(|(last, _)| is_space(last)) {
        let _ = last;
        text = rest;
    }
    text
}

/// Cuts at every `delimiter` like the original's `getline` loop: no piece after
/// a trailing delimiter, none for empty text.
fn split(text: &[u8], delimiter: u8) -> Vec<&[u8]> {
    let mut pieces: Vec<&[u8]> = text.split(|byte| *byte == delimiter).map(trim).collect();
    if text.is_empty() || text.ends_with(&[delimiter]) {
        pieces.pop();
    }
    pieces
}

/// Decodes until the first byte that is not base64; padding is not needed.
fn base64_decode(input: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let (mut value, mut bits) = (0u32, -8i32);
    for byte in input {
        let Some(digit) = ALPHABET.iter().position(|c| c == byte) else { break };
        value = (value << 6) | digit as u32;
        bits += 6;
        if bits >= 0 {
            out.push((value >> bits) as u8);
            bits -= 8;
        }
    }
    out
}

/// The value of the cookie `key` in a `Cookie` header. For `_oauth2_proxy` it
/// is the user in it: the cookie decoded, up to the first `|`.
pub fn extract_key_value_from_cookie(cookie: &str, key: &str) -> Vec<u8> {
    for pair in split(cookie.as_bytes(), b';') {
        let parts = split(pair, b'=');
        if parts.first() != Some(&key.as_bytes()) {
            continue;
        }
        let value = parts.get(1).copied().unwrap_or_default();
        if key != "_oauth2_proxy" {
            return value.to_vec();
        }
        let decoded = base64_decode(value);
        return match split(&decoded, b'|').first() {
            Some(user) => user.to_vec(),
            None => decoded,
        };
    }
    Vec::new()
}

/// What trusted sources sent: key -> value -> who.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct TrustedConfidence {
    logs: SourcesLog,
}

impl TrustedConfidence {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records that the trusted `source` sent `value` in `key`. Returns whether
    /// that was news.
    pub fn log(&mut self, key: &str, value: &str, source: &str) -> bool {
        self.logs.entry(key.to_string()).or_default().entry(value.to_string()).or_default().insert(source.to_string())
    }

    /// Whether at least `min_sources` trusted sources sent `value` in `key`.
    pub fn is_confident(&self, key: &str, value: &str, min_sources: usize) -> bool {
        self.logs.get(key).and_then(|values| values.get(value)).is_some_and(|sources| sources.len() >= min_sources)
    }

    /// The values of `key` that at least `min_sources` trusted sources sent.
    pub fn confidence_values(&self, key: &str, min_sources: usize) -> BTreeSet<String> {
        let values = self.logs.get(key).into_iter().flatten();
        values.filter(|(_, sources)| sources.len() >= min_sources).map(|(value, _)| value.clone()).collect()
    }

    /// `confidence_values` of every key that has any.
    pub fn confident_values(&self, min_sources: usize) -> HashMap<String, BTreeSet<String>> {
        let all = self.logs.keys().map(|key| (key.clone(), self.confidence_values(key, min_sources)));
        all.filter(|(_, values)| !values.is_empty()).collect()
    }

    pub fn reset(&mut self) {
        self.logs.clear();
    }

    pub fn save(&self) -> Value {
        serde_json::to_value(to_saved(&self.logs)).unwrap_or(Value::Null)
    }

    /// Replaces the log with a saved one. On an error nothing changes.
    pub fn load(&mut self, saved: &Value) -> Result<(), String> {
        let saved: SavedLog = serde_json::from_value(saved.clone()).map_err(|e| format!("trusted sources state: {e}"))?;
        self.logs = from_saved(saved);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(identifiers: &[(&str, &str)], num_of_sources: usize) -> TrustedSourcesPolicy {
        TrustedSourcesPolicy {
            identifiers: identifiers.iter().map(|(kind, value)| Identifier { source_identifier: kind.to_string(), value: value.to_string() }).collect(),
            num_of_sources,
        }
    }

    #[test]
    fn policy_is_read_in_the_original_shape() {
        let text = r#"{"sourcesIdentifiers":[{"sourceIdentifier":"Source IP","value":"10.0.0.0/8"}],"numOfSources":2}"#;
        let read: TrustedSourcesPolicy = serde_json::from_str(text).unwrap();
        assert_eq!(read, policy(&[("Source IP", "10.0.0.0/8")], 2));
        assert_eq!(TrustedSourceType::from_name("source ip"), Some(TrustedSourceType::SourceIp));
        assert_eq!(TrustedSourceType::from_name("header:SM_USER"), Some(TrustedSourceType::SmUser));
        assert_eq!(TrustedSourceType::from_name("Source"), None);
    }

    #[test]
    fn cidrs() {
        let net = Cidr::parse("192.168.1.0/24").unwrap();
        assert!(net.contains("192.168.1.77"));
        assert!(!net.contains("192.168.2.1"));
        assert!(!net.contains("::1"));
        assert!(!net.contains("not an address"));
        assert!(Cidr::parse("10.1.2.3").unwrap().contains("10.1.2.3"));
        assert!(!Cidr::parse("10.1.2.3").unwrap().contains("10.1.2.4"));
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains("8.8.8.8"));
        assert!(Cidr::parse("2001:db8::/32").unwrap().contains("2001:db8:1::5"));
        assert!(!Cidr::parse("2001:db8::/32").unwrap().contains("2001:db9::5"));
        assert!(Cidr::parse("::/0").unwrap().contains("fe80::1"));
        for bad in ["10.0.0.0/33", "10.0.0.0/x", "10.0.0/8", "2001:db8::/129", ""] {
            assert_eq!(Cidr::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn who_is_trusted() {
        let trusted = TrustedSources::new(&policy(
            &[("Source IP", "10.0.0.0/8"), ("source ip", "bogus"), ("Header:sm_user", "^admin-"), ("Carrier pigeon", "x")],
            2,
        ))
        .unwrap();
        assert_eq!(trusted.num_of_sources(), 2);
        let sender = Sender { source_id: "10.1.1.1", remote_addr: "10.1.1.1", ..Sender::default() };
        assert_eq!(trusted.trusted_source(&sender).as_deref(), Some("10.1.1.1"));
        let sender = Sender { remote_addr: "11.1.1.1", sm_user: "admin-joe", ..Sender::default() };
        assert_eq!(trusted.trusted_source(&sender).as_deref(), Some("admin-joe"));
        let sender = Sender { remote_addr: "11.1.1.1", sm_user: "joe", ..Sender::default() };
        assert_eq!(trusted.trusted_source(&sender), None);
        assert_eq!(trusted.trusted_source(&Sender::default()), None);

        assert!(TrustedSources::new(&policy(&[("Header:sm_user", "(")], 1)).is_err());
    }

    #[test]
    fn trusted_proxy_and_cookie() {
        let trusted = TrustedSources::new(&policy(&[("X-Forwarded-For", "172.16.0.0/12"), ("Cookie:_oauth2_proxy", "@example\\.com$")], 1)).unwrap();
        // The proxy is what is checked, the header is what is counted by
        let sender = Sender { remote_addr: "1.2.3.4", proxy_ip: Some("172.16.5.5"), x_forwarded_for: "9.9.9.9, 172.16.5.5", ..Sender::default() };
        assert_eq!(trusted.trusted_source(&sender).as_deref(), Some("9.9.9.9, 172.16.5.5"));
        let sender = Sender { proxy_ip: Some("8.8.8.8"), x_forwarded_for: "172.16.5.5", ..Sender::default() };
        assert_eq!(trusted.trusted_source(&sender), None);

        // "joe@example.com|1700000000|sig" in base64
        let cookie = "theme=dark; _oauth2_proxy=am9lQGV4YW1wbGUuY29tfDE3MDAwMDAwMDB8c2ln; x=1";
        assert_eq!(extract_key_value_from_cookie(cookie, "_oauth2_proxy"), b"joe@example.com");
        assert_eq!(extract_key_value_from_cookie(cookie, "theme"), b"dark");
        assert_eq!(extract_key_value_from_cookie(cookie, "missing"), b"");
        assert_eq!(extract_key_value_from_cookie("_oauth2_proxy", "_oauth2_proxy"), b"");
        let sender = Sender { cookie, ..Sender::default() };
        assert_eq!(trusted.trusted_source(&sender).as_deref(), Some(cookie));
    }

    #[test]
    fn splitting_follows_the_original() {
        assert_eq!(split(b"", b';'), Vec::<&[u8]>::new());
        assert_eq!(split(b"a; b ;", b';'), [&b"a"[..], b"b"]);
        assert_eq!(split(b"a;;b", b';'), [&b"a"[..], b"", b"b"]);
        assert_eq!(split(b";", b';'), [&b""[..]]);
        assert_eq!(base64_decode(b"aGVsbG8=!!"), b"hello");
    }

    #[test]
    fn enough_trusted_sources_make_a_value_confident() {
        let mut calc = TrustedConfidence::new();
        assert!(!calc.is_confident("k", "v", 0));
        assert!(calc.log("k", "v", "alice"));
        assert!(!calc.log("k", "v", "alice"));
        assert!(calc.is_confident("k", "v", 1));
        assert!(!calc.is_confident("k", "v", 2));
        calc.log("k", "v", "bob");
        calc.log("k", "w", "bob");
        assert!(calc.is_confident("k", "v", 2));
        assert_eq!(calc.confidence_values("k", 2), BTreeSet::from(["v".to_string()]));
        assert_eq!(calc.confidence_values("k", 1).len(), 2);
        assert_eq!(calc.confident_values(2).len(), 1);
        assert!(calc.confidence_values("other", 0).is_empty());

        let saved: Value = serde_json::from_str(&calc.save().to_string()).unwrap();
        let mut copy = TrustedConfidence::new();
        copy.load(&saved).unwrap();
        assert_eq!(copy, calc);
        calc.reset();
        assert!(!calc.is_confident("k", "v", 1));
    }
}
