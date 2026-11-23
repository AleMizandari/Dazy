//! What a matched rule does. Actions are compiled once when the rules load, so the
//! request path never parses parameters.

use serde::Deserialize;
use std::net::IpAddr;
use std::time::Duration;
use waf_ratelimit::{Limit, RateLimiter};
use waf_rules::{Facts, RuleSet};
use waf_security::challenge::Mode;

pub enum Action {
    /// Refuse the request. Later rules are not checked.
    Block(Block),
    /// Let the request through and skip the remaining rules.
    Allow,
    /// Write a log line and carry on.
    Log,
    /// Count the request; refuse it if its counter is over the limit.
    RateLimit(RateLimit),
    /// Make the browser pass a check first. Once it has, later rules carry on.
    Challenge(Mode),
    /// Say how the response is cached, then carry on. The first such rule that
    /// matches decides.
    Cache(waf_cache::Override),
}

impl Action {
    fn compile(name: &str, params: &serde_yaml::Value) -> Result<Self, String> {
        match name {
            "block" => Block::from_params(params).map(Action::Block),
            "allow" => no_params(name, params).map(|_| Action::Allow),
            "log" => no_params(name, params).map(|_| Action::Log),
            "rate_limit" => RateLimit::from_params(params).map(Action::RateLimit),
            "challenge" => challenge_mode(params).map(Action::Challenge),
            "cache" => cache_override(params).map(Action::Cache),
            // A typo here would otherwise leave a rule silently doing nothing
            other => Err(format!("unknown action '{other}' (use block, allow, log, rate_limit, challenge, cache)")),
        }
    }
}

fn no_params(action: &str, params: &serde_yaml::Value) -> Result<(), String> {
    let empty = params.is_null() || params.as_mapping().is_some_and(|m| m.is_empty());
    empty.then_some(()).ok_or_else(|| format!("{action} takes no params"))
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct ChallengeParams {
    mode: Option<String>,
}

fn challenge_mode(params: &serde_yaml::Value) -> Result<Mode, String> {
    let p: ChallengeParams = if params.is_null() {
        ChallengeParams::default()
    } else {
        serde_yaml::from_value(params.clone()).map_err(|e| format!("challenge params: {e}"))?
    };
    match p.mode.as_deref() {
        None | Some("managed") => Ok(Mode::Managed),
        Some("interactive") => Ok(Mode::Interactive),
        Some(other) => Err(format!("challenge: unknown mode '{other}' (use managed, interactive)")),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheParams {
    /// Seconds to keep the response, whatever the origin says about freshness.
    #[serde(default)]
    ttl: Option<u64>,
    /// Neither look the request up nor keep its response.
    #[serde(default)]
    bypass: bool,
}

fn cache_override(params: &serde_yaml::Value) -> Result<waf_cache::Override, String> {
    let p: CacheParams = serde_yaml::from_value(params.clone()).map_err(|e| format!("cache params: {e}"))?;
    match (p.ttl, p.bypass) {
        (None, false) => Err("cache: give `ttl` (seconds) or `bypass: true`".into()),
        (Some(_), true) => Err("cache: `ttl` and `bypass` together make no sense".into()),
        (Some(0), _) => Err("cache: `ttl` must be at least 1".into()),
        (ttl, bypass) => Ok(waf_cache::Override { ttl: ttl.map(Duration::from_secs), bypass }),
    }
}

fn error_status(action: &str, status: u16) -> Result<u16, String> {
    if (400..=599).contains(&status) {
        Ok(status)
    } else {
        Err(format!("{action}: status {status} is not an error status"))
    }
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
            .map(|rule| {
                Action::compile(&rule.action, &rule.params)
                    .map_err(|e| format!("{path}: rule '{}': {e}", rule.id))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { rules, actions })
    }

    pub fn uses_challenge(&self) -> bool {
        self.actions.iter().any(|a| matches!(a, Action::Challenge(_)))
    }
}

pub struct Block {
    pub status: u16,
    /// Plain-text response body.
    pub body: String,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct BlockParams {
    status: u16,
    body: String,
}

impl Default for BlockParams {
    fn default() -> Self {
        Self {
            status: 403,
            body: "Forbidden\n".into(),
        }
    }
}

impl Block {
    fn from_params(params: &serde_yaml::Value) -> Result<Self, String> {
        let p = if params.is_null() {
            BlockParams::default()
        } else {
            serde_yaml::from_value(params.clone()).map_err(|e| format!("block params: {e}"))?
        };
        Ok(Self {
            status: error_status("block", p.status)?,
            body: p.body,
        })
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
        error_status("rate_limit", p.status)?;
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
    fn compile() {
        let action = |name, params: &str| Action::compile(name, &serde_yaml::from_str(params).unwrap());
        assert!(matches!(action("block", "~"), Ok(Action::Block(b)) if b.status == 403 && b.body == "Forbidden\n"));
        assert!(matches!(action("block", "{ status: 451, body: gone }"), Ok(Action::Block(b)) if b.status == 451 && b.body == "gone"));
        assert!(matches!(action("allow", "~"), Ok(Action::Allow)));
        assert!(matches!(action("log", "{}"), Ok(Action::Log)));
        assert!(matches!(action("rate_limit", "{ requests: 1, period: 1 }"), Ok(Action::RateLimit(_))));

        assert!(action("block", "{ status: 200 }").is_err());
        assert!(action("block", "{ stauts: 403 }").is_err());
        assert!(action("allow", "{ status: 403 }").is_err());
        assert!(action("blok", "~").err().unwrap().contains("unknown action"));
        assert!(matches!(action("challenge", "~"), Ok(Action::Challenge(Mode::Managed))));
        assert!(matches!(action("challenge", "{ mode: interactive }"), Ok(Action::Challenge(Mode::Interactive))));
        assert!(action("challenge", "{ mode: hard }").is_err());
        assert!(action("challenge", "{ level: 1 }").is_err());
        assert!(matches!(action("cache", "{ ttl: 600 }"), Ok(Action::Cache(o)) if o.ttl == Some(Duration::from_secs(600)) && !o.bypass));
        assert!(matches!(action("cache", "{ bypass: true }"), Ok(Action::Cache(o)) if o.bypass));
        for bad in ["~", "{}", "{ ttl: 0 }", "{ ttl: 5, bypass: true }", "{ tll: 5 }"] {
            assert!(action("cache", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_example_rules_load() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../config/rules.example.yaml");
        let policy = Policy::load(path).unwrap();
        assert!(policy.actions.iter().any(|a| matches!(a, Action::Cache(o) if o.bypass)));
    }

    #[test]
    fn ipv6_neighbours_share_a_counter() {
        let bucket = |s: &str| client_bucket(s.parse().unwrap());
        assert_eq!(bucket("2001:db8:1:2::1"), bucket("2001:db8:1:2:ffff::9"));
        assert_ne!(bucket("2001:db8:1:2::1"), bucket("2001:db8:1:3::1"));
        assert_ne!(bucket("1.2.3.4"), bucket("1.2.3.5"));
    }
}
