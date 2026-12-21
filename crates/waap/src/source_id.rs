//! Who sent a request, for learning: by default the client address, or else
//! a user named by a header, a cookie, a token claim or a forwarded address.
//! Port of open-appsec's user identifiers (`UsersAllIdentifiersConfig` in
//! nginx_attachment/user_identifiers_config.cc and the header loop in
//! nginx_parser.cc).
//!
//! The headers are looked at in the order they arrive. Each kind of identifier
//! has a rank given by the configuration; an identifier found in a header
//! replaces the current one only if it ranks higher. Learning counts distinct
//! senders, so behind a CDN or a corporate proxy, where every request comes from
//! a few addresses, the sender has to come from something else.

use crate::engine::decode_base64;
use crate::indicators::trusted_sources::Cidr;
use serde::Deserialize;
use std::net::IpAddr;

/// One way to name the sender, as written in the configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IdentifierConfig {
    /// `source_ip`, `header`, `cookie`, `jwt` or `x_forwarded_for`.
    pub source: String,
    /// For `header`: header names. For `cookie`: cookie names. For `jwt`: claim
    /// names. For `x_forwarded_for`: the networks of trusted proxies. The
    /// forwarded address and the headers count only in requests a trusted
    /// proxy sent, since a client can write any header.
    #[serde(default)]
    pub values: Vec<String>,
}

/// What one rank stands for: a header name (`cookie`, `authorization`,
/// `x-forwarded-for` or any other), or `sourceip`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Rank {
    name: String,
    values: Vec<String>,
}

/// The configured ways to name the sender, in order of preference.
#[derive(Debug, Clone, Default)]
pub struct SourceIdentifiers {
    ranks: Vec<Rank>,
    proxies: Vec<Cidr>,
}

const SOURCE_IP: &str = "sourceip";
const COOKIE: &str = "cookie";
const JWT: &str = "authorization";
const XFF: &str = "x-forwarded-for";
/// Cookies that always name the user when the cookie header is a source.
const OAUTH2_PROXY: &str = "_oauth2_proxy";
const JSESSIONID: &str = "jsessionid";

fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

impl SourceIdentifiers {
    /// An empty list leaves the sender as the client address, as the original
    /// does without a configuration. A non-empty one is completed with the
    /// cookie, token and forwarded-address identifiers after the last of them
    /// that it names, as the original's loader does.
    pub fn new(config: &[IdentifierConfig]) -> Result<Self, String> {
        let mut ranks = Vec::new();
        for entry in config {
            let name = match entry.source.to_ascii_lowercase().replace('-', "_").as_str() {
                "source_ip" | "sourceip" => SOURCE_IP,
                "cookie" => COOKIE,
                "jwt" | "authorization" => JWT,
                "x_forwarded_for" => XFF,
                "header" | "headerkey" => {
                    if entry.values.is_empty() {
                        return Err("source identifier `header` needs header names in `values`".into());
                    }
                    ranks.extend(entry.values.iter().map(|header| Rank { name: header.to_ascii_lowercase(), values: Vec::new() }));
                    continue;
                }
                other => return Err(format!("unknown source identifier '{other}' (use source_ip, header, cookie, jwt, x_forwarded_for)")),
            };
            ranks.push(Rank { name: name.to_string(), values: entry.values.clone() });
        }
        if !ranks.is_empty() {
            let defaults = [COOKIE, JWT, XFF];
            // after the last default the configuration names, the rest follow in order
            let start = defaults.iter().rposition(|d| ranks.iter().any(|r| same(&r.name, d))).map_or(0, |i| i + 1);
            ranks.extend(defaults[start..].iter().map(|d| Rank { name: d.to_string(), values: Vec::new() }));
        }
        let proxies = ranks
            .iter()
            .filter(|r| r.name == XFF)
            .flat_map(|r| r.values.iter())
            .map(|net| Cidr::parse(net).ok_or_else(|| format!("x_forwarded_for: '{net}' is not an address or network")))
            .collect::<Result<_, _>>()?;
        Ok(Self { ranks, proxies })
    }

    fn values_of(&self, header: &str) -> &[String] {
        self.ranks.iter().find(|r| same(&r.name, header)).map_or(&[], |r| &r.values)
    }

    /// Whether `header` outranks the identifier now in use.
    fn outranks(&self, current: &str, header: &str) -> bool {
        for rank in &self.ranks {
            if same(&rank.name, current) {
                return false;
            }
            if same(&rank.name, header) {
                return true;
            }
        }
        false
    }

    fn is_proxy(&self, peer: &str) -> bool {
        self.proxies.iter().any(|net| net.contains(peer))
    }

    /// The nearest address a request came from that is not a trusted proxy,
    /// which a trusted source of the `X-Forwarded-For` kind is recognised by:
    /// the peer's, or the hop its `X-Forwarded-For` names when the peer is a
    /// trusted proxy.
    pub fn proxy_address(&self, peer: &str, x_forwarded_for: Option<&str>) -> Option<String> {
        match x_forwarded_for {
            Some(header) if self.is_proxy(peer) => forwarded_client(header, &self.proxies),
            _ => Some(peer.to_string()).filter(|peer| !peer.is_empty()),
        }
    }

    /// The sender of a request: the client address unless a header that ranks
    /// higher names it.
    pub fn identify<'h>(&self, client: &str, headers: impl Iterator<Item = (&'h str, &'h [u8])>) -> String {
        let (mut kind, mut id) = (SOURCE_IP.to_string(), client.to_string());
        let from_proxy = self.is_proxy(client);
        for (name, value) in headers {
            if !self.outranks(&kind, name) {
                continue;
            }
            let found = if same(name, JWT) {
                self.token_claim(value)
            } else if same(name, COOKIE) {
                self.cookie_user(&String::from_utf8_lossy(value))
            } else if !from_proxy {
                None
            } else if same(name, XFF) {
                forwarded_client(&String::from_utf8_lossy(value), &self.proxies)
            } else {
                Some(String::from_utf8_lossy(value).into_owned())
            };
            if let Some(found) = found {
                (kind, id) = (name.to_string(), found);
            }
        }
        id
    }

    /// The first configured claim of a bearer token that is a string.
    fn token_claim(&self, value: &[u8]) -> Option<String> {
        let claims = self.values_of(JWT);
        if claims.is_empty() {
            return None;
        }
        let token = value.strip_prefix(b"Bearer ")?;
        let mut dots = token.iter().enumerate().filter(|(_, c)| **c == b'.').map(|(i, _)| i);
        let (first, second) = (dots.next()?, dots.next()?);
        let payload: serde_json::Value = serde_json::from_slice(&decode_base64(&token[first + 1..second])?).ok()?;
        claims.iter().find_map(|claim| payload.get(claim)?.as_str().map(str::to_string))
    }

    fn cookie_user(&self, header: &str) -> Option<String> {
        let configured = self.values_of(COOKIE).iter().map(String::as_str);
        for name in configured.chain([OAUTH2_PROXY, JSESSIONID]) {
            let Some(value) = header.split(';').find_map(|element| cookie_value(element, name)) else {
                continue;
            };
            if name != OAUTH2_PROXY {
                return Some(value.to_string()).filter(|v| !v.is_empty());
            }
            // the proxy's cookie holds "user|..." in base64
            let decoded = decode_base64(value.as_bytes()).unwrap_or_default();
            let user = decoded.split(|c| *c == b'|').next().unwrap_or_default();
            if !user.is_empty() {
                return Some(String::from_utf8_lossy(user).into_owned());
            }
        }
        None
    }
}

/// `name=value` with spaces allowed around both, and nothing after the value.
fn cookie_value<'c>(element: &'c str, name: &str) -> Option<&'c str> {
    let rest = element.trim_start();
    let rest = rest.get(..name.len()).filter(|key| same(key, name)).map(|_| &rest[name.len()..])?;
    let rest = rest.trim_start().strip_prefix('=')?.trim_start();
    let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    rest[end..].trim().is_empty().then_some(&rest[..end])
}

/// `[::1]:80` and `1.2.3.4:80` without the port; a bare IPv6 address is left
/// alone.
fn strip_port(text: &str) -> &str {
    if let Some(inner) = text.strip_prefix('[') {
        return inner.split_once(']').map_or(text, |(address, _)| address);
    }
    match text.split_once(':') {
        Some((address, rest)) if !rest.contains(':') => address,
        _ => text,
    }
}

/// The client named by an `X-Forwarded-For` list: the nearest address that is
/// not a trusted proxy.
fn forwarded_client(header: &str, proxies: &[Cidr]) -> Option<String> {
    let entries: Vec<&str> = header.split(',').map(str::trim).filter(|e| !e.is_empty()).map(strip_port).collect();
    let valid = |address: &str| address.parse::<IpAddr>().is_ok();
    let first = *entries.first()?;
    let mut last_valid: Option<&str> = None;
    for entry in entries.iter().skip(1).rev() {
        if !valid(entry) {
            return last_valid.map(str::to_string);
        }
        last_valid = Some(entry);
        if !proxies.iter().any(|net| net.contains(entry)) {
            return Some(entry.to_string());
        }
    }
    if valid(first) { Some(first.to_string()) } else { last_valid.map(str::to_string) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(yaml: &[(&str, &[&str])]) -> SourceIdentifiers {
        let entries: Vec<IdentifierConfig> =
            yaml.iter().map(|(source, values)| IdentifierConfig { source: source.to_string(), values: values.iter().map(|v| v.to_string()).collect() }).collect();
        SourceIdentifiers::new(&entries).unwrap()
    }

    fn identify(ids: &SourceIdentifiers, headers: &[(&str, &str)]) -> String {
        ids.identify("203.0.113.7", headers.iter().map(|(n, v)| (*n, v.as_bytes())))
    }

    #[test]
    fn without_configuration_the_address_is_the_sender() {
        let ids = SourceIdentifiers::default();
        assert_eq!(identify(&ids, &[("X-Forwarded-For", "198.51.100.1"), ("Cookie", "JSESSIONID=abc")]), "203.0.113.7");
    }

    #[test]
    fn headers_rank_by_the_configuration() {
        let ids = config(&[("header", &["X-User"]), ("source_ip", &[]), ("x_forwarded_for", &["203.0.113.0/24"])]);
        assert_eq!(identify(&ids, &[("X-User", "alice")]), "alice");
        // the client address ranks above the forwarded address here, so it never wins
        assert_eq!(identify(&ids, &[("Cookie", "JSESSIONID=abc"), ("X-Forwarded-For", "198.51.100.1")]), "203.0.113.7");

        let ids = config(&[("x_forwarded_for", &["203.0.113.0/24", "10.0.0.0/8"])]);
        // the defaults named before it are left out; none follow it
        assert_eq!(identify(&ids, &[("Cookie", "JSESSIONID=abc"), ("X-Forwarded-For", "198.51.100.1, 10.0.0.1")]), "198.51.100.1");

        let ids = config(&[("cookie", &["session"]), ("x_forwarded_for", &["203.0.113.7"])]);
        // cookie outranks the forwarded address added after it
        assert_eq!(identify(&ids, &[("X-Forwarded-For", "198.51.100.1"), ("Cookie", "a=1; session = u-42 ")]), "u-42");
        assert_eq!(identify(&ids, &[("Cookie", "JSESSIONID=j1")]), "j1");
        assert_eq!(identify(&ids, &[("Cookie", "other=1"), ("X-Forwarded-For", "198.51.100.1")]), "198.51.100.1");
    }

    #[test]
    fn only_a_trusted_proxy_names_the_sender_by_header() {
        for ids in [config(&[("header", &["X-User"]), ("x_forwarded_for", &["10.0.0.0/8"])]), config(&[("x_forwarded_for", &[])])] {
            assert_eq!(identify(&ids, &[("X-User", "alice"), ("X-Forwarded-For", "198.51.100.1")]), "203.0.113.7");
        }
        let ids = config(&[("x_forwarded_for", &["10.0.0.0/8"])]);
        assert_eq!(ids.proxy_address("203.0.113.7", Some("10.1.2.3")).as_deref(), Some("203.0.113.7"));
        assert_eq!(ids.proxy_address("10.0.0.1", Some("198.51.100.1, 10.1.2.3")).as_deref(), Some("198.51.100.1"));
        assert_eq!(ids.proxy_address("10.0.0.1", None).as_deref(), Some("10.0.0.1"));
        assert_eq!(SourceIdentifiers::default().proxy_address("203.0.113.7", Some("10.1.2.3")).as_deref(), Some("203.0.113.7"));
    }

    #[test]
    fn tokens_and_proxy_cookies() {
        let ids = config(&[("jwt", &["email", "sub"])]);
        // {"sub":"user-1","n":1}
        assert_eq!(identify(&ids, &[("Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLTEiLCJuIjoxfQ.sig")]), "user-1");
        assert_eq!(identify(&ids, &[("Authorization", "Basic dTpw")]), "203.0.113.7");
        let ids = config(&[("cookie", &[])]);
        // base64 of "bob|secret"
        assert_eq!(identify(&ids, &[("Cookie", "_oauth2_proxy=Ym9ifHNlY3JldA==")]), "bob");
    }

    #[test]
    fn forwarded_addresses() {
        let proxies = [Cidr::parse("10.0.0.0/8").unwrap()];
        // nearest untrusted hop
        assert_eq!(forwarded_client("198.51.100.1, 192.0.2.9, 10.0.0.1", &proxies).as_deref(), Some("192.0.2.9"));
        assert_eq!(forwarded_client("198.51.100.1, 10.0.0.2:8080, 10.0.0.1", &proxies).as_deref(), Some("198.51.100.1"));
        assert_eq!(forwarded_client("[2001:db8::1]:443", &proxies).as_deref(), Some("2001:db8::1"));
        assert_eq!(forwarded_client("junk, 192.0.2.9", &proxies).as_deref(), Some("192.0.2.9"));
        assert_eq!(forwarded_client("junk", &proxies), None);
        assert_eq!(forwarded_client("", &proxies), None);
        assert!(SourceIdentifiers::new(&[IdentifierConfig { source: "x_forwarded_for".into(), values: vec!["nope".into()] }]).is_err());
        assert!(SourceIdentifiers::new(&[IdentifierConfig { source: "ip".into(), values: vec![] }]).is_err());
    }
}
