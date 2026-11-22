//! What a matched rule does. Actions are compiled once when the rules load, so the
//! request path never parses parameters.

use serde::Deserialize;
use std::net::IpAddr;
use std::time::Duration;
use waf_ratelimit::{Limit, RateLimiter};
use waf_rules::{Facts, RuleSet};

pub enum Action {
    RateLimit(RateLimit),
    /// Not implemented yet: the match is recorded and the request carries on.
    RecordOnly,
}

/// The rules plus the action each one resolved to, swapped in as one unit.
pub struct Policy {
    pub rules: RuleSet,
    /// Parallel to `rules.rules()`.
    pub actions: Vec<Action>,
}

impl Policy {
    pub fn load(path: &str) -> Result<Self, String> {
        let rules = RuleSet::load(path)?;
        let actions = rules
            .rules()
            .iter()
            .map(|rule| match rule.action.as_str() {
                "rate_limit" => RateLimit::from_params(&rule.params)
                    .map(Action::RateLimit)
                    .map_err(|e| format!("{path}: rule '{}': {e}", rule.id)),
                _ => Ok(Action::RecordOnly),
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { rules, actions })
    }
}

/// What requests are grouped by when counting.
enum By {
    Ip,
    Host,
    Path,
    Ja4,
    Country,
    Asn,
    UserAgent,
    Header(String),
}

pub struct RateLimit {
    pub limit: Limit,
    by: Vec<By>,
    /// Response status when over the limit.
    pub status: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RateLimitParams {
    requests: u32,
    /// Seconds.
    period: u64,
    /// Seconds to keep refusing once the limit is hit.
    #[serde(default)]
    timeout: u64,
    #[serde(default = "by_ip")]
    by: Vec<String>,
    #[serde(default = "too_many_requests")]
    status: u16,
}

fn by_ip() -> Vec<String> {
    vec!["ip".into()]
}

fn too_many_requests() -> u16 {
    429
}

impl RateLimit {
    fn from_params(params: &serde_yaml::Value) -> Result<Self, String> {
        let p: RateLimitParams =
            serde_yaml::from_value(params.clone()).map_err(|e| format!("rate_limit params: {e}"))?;
        if p.requests == 0 || p.period == 0 {
            return Err("rate_limit: `requests` and `period` must be at least 1".into());
        }
        if !(400..=599).contains(&p.status) {
            return Err(format!("rate_limit: status {} is not an error status", p.status));
        }
        if p.by.is_empty() {
            return Err("rate_limit: `by` is empty".into());
        }
        let by = p
            .by
            .iter()
            .map(|name| match name.as_str() {
                "ip" => Ok(By::Ip),
                "host" => Ok(By::Host),
                "path" => Ok(By::Path),
                "ja4" => Ok(By::Ja4),
                "country" => Ok(By::Country),
                "asn" => Ok(By::Asn),
                "user_agent" => Ok(By::UserAgent),
                other => match other.strip_prefix("header:") {
                    Some(header) if !header.is_empty() => Ok(By::Header(header.to_ascii_lowercase())),
                    _ => Err(format!(
                        "rate_limit: unknown `by` value '{other}' (use ip, host, path, ja4, country, asn, user_agent, header:<name>)"
                    )),
                },
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            limit: Limit {
                requests: p.requests,
                period: Duration::from_secs(p.period),
                timeout: Duration::from_secs(p.timeout),
            },
            by,
            status: p.status,
        })
    }

    /// The counter this request falls into for the given rule.
    pub fn key(&self, limiter: &RateLimiter, rule_id: &str, facts: &Facts<'_>) -> u64 {
        let ip = client_bucket(facts.ip);
        let asn = facts.ip_info.map_or(0, |i| i.asn).to_be_bytes();
        let parts = self.by.iter().map(|by| match by {
            By::Ip => &ip[..],
            By::Host => facts.host.as_bytes(),
            By::Path => facts.path.as_bytes(),
            By::Ja4 => facts.ja4.as_bytes(),
            By::Country => facts.ip_info.map_or("", |i| i.country).as_bytes(),
            By::Asn => &asn[..],
            By::UserAgent => facts.user_agent.as_bytes(),
            By::Header(name) => facts.headers.get(name).map_or(&[][..], |v| v.as_bytes()),
        });
        limiter.key(rule_id, parts)
    }
}

/// IPv6 clients are counted per /64: one subscriber owns the whole block.
fn client_bucket(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => (u128::from(v6) & (!0u128 << 64)).to_be_bytes(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(yaml: &str) -> Result<RateLimit, String> {
        RateLimit::from_params(&serde_yaml::from_str(yaml).unwrap())
    }

    #[test]
    fn params() {
        let rl = parse("{ requests: 10, period: 60 }").unwrap();
        assert_eq!((rl.limit.requests, rl.limit.period.as_secs(), rl.limit.timeout.as_secs(), rl.status), (10, 60, 0, 429));
        assert!(matches!(rl.by[..], [By::Ip]));
        let rl = parse("{ requests: 1, period: 1, timeout: 300, status: 503, by: [ip, path, 'header:X-Api-Key'] }").unwrap();
        assert!(matches!(&rl.by[..], [By::Ip, By::Path, By::Header(h)] if h == "x-api-key"));

        for bad in [
            "{ requests: 0, period: 60 }",
            "{ requests: 10 }",
            "{ requests: 10, period: 60, by: [] }",
            "{ requests: 10, period: 60, by: [cookie] }",
            "{ requests: 10, period: 60, status: 200 }",
            "{ requests: 10, period: 60, perod: 1 }",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn ipv6_neighbours_share_a_counter() {
        let bucket = |s: &str| client_bucket(s.parse().unwrap());
        assert_eq!(bucket("2001:db8:1:2::1"), bucket("2001:db8:1:2:ffff::9"));
        assert_ne!(bucket("2001:db8:1:2::1"), bucket("2001:db8:1:3::1"));
        assert_ne!(bucket("1.2.3.4"), bucket("1.2.3.5"));
    }
}
