//! What a matched rule does. Actions are compiled once when the rules load, so the
//! request path never parses parameters.

use serde::Deserialize;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use waf_ratelimit::{Limit, RateLimiter};
use waf_rules::{Facts, Flow, RuleFile, RuleSet, RuleSource, Stage};
use waf_security::challenge::Mode;

pub enum Action {
    /// Refuse the request. Later rules are not checked.
    Block(Block),
    /// Let the request through and skip the remaining rules. With `skip` it is
    /// an exception instead: decided before anything else (see [`Rules::exceptions`]).
    Allow,
    /// Write a log line and carry on.
    Log,
    /// Count the request; refuse it if its counter is over the limit.
    RateLimit(RateLimit),
    /// Make the browser pass a check first. Once it has, later rules carry on.
    Challenge(Mode),
    /// Say how the response is cached, then carry on. The first such rule that
    /// matches decides.
    Cache(Arc<waf_cache::Override>),
}

fn params_schema<T: schemars::JsonSchema>() -> serde_json::Value {
    serde_json::to_value(schemars::schema_for!(T)).expect("a schema is JSON")
}

/// Every action: its name, what it does, and its params as a JSON Schema (null: none).
pub fn catalogue() -> serde_json::Value {
    serde_json::json!([
        { "name": "block", "doc": "Refuse the request. Later rules are not checked.", "params": params_schema::<BlockParams>() },
        { "name": "allow", "doc": "Let the request through and skip the remaining rules; with `skip`, whatever else would stop it, decided before all other rules.", "params": params_schema::<AllowParams>() },
        { "name": "log", "doc": "Record the match and carry on.", "params": null },
        { "name": "rate_limit", "doc": "Count the request; refuse it if its counter is over the limit.", "params": params_schema::<RateLimitParams>() },
        { "name": "challenge", "doc": "Make the browser pass a check first. Once it has, later rules carry on.", "params": params_schema::<ChallengeParams>() },
        { "name": "cache", "doc": "Say how the response is cached, then carry on. The first such rule that matches decides.", "params": params_schema::<CacheParams>() },
    ])
}

impl Action {
    fn compile(name: &str, params: &serde_yaml::Value) -> Result<Self, String> {
        match name {
            "block" => Block::from_params(params).map(Action::Block),
            "allow" => Skip::from_params(params).map(|_| Action::Allow),
            "log" => no_params(name, params).map(|_| Action::Log),
            "rate_limit" => RateLimit::from_params(params).map(Action::RateLimit),
            "challenge" => challenge_mode(params).map(Action::Challenge),
            "cache" => cache_override(params).map(|o| Action::Cache(Arc::new(o))),
            // A typo here would otherwise leave a rule silently doing nothing
            other => Err(format!("unknown action '{other}' (use block, allow, log, rate_limit, challenge, cache)")),
        }
    }
}

fn no_params(action: &str, params: &serde_yaml::Value) -> Result<(), String> {
    let empty = params.is_null() || params.as_mapping().is_some_and(|m| m.is_empty());
    empty.then_some(()).ok_or_else(|| format!("{action} takes no params"))
}

#[derive(Deserialize, Default, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct AllowParams {
    /// What the request is spared, wherever the rule stands: `shield` (limits, bans and
    /// challenges against floods), `rules` (every rule that would block, challenge or limit
    /// it, those of all sites too) and `inspection`. Left out: the rules after this one, and
    /// inspection.
    skip: Option<Vec<Skippable>>,
}

#[derive(Deserialize, Clone, Copy, PartialEq, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
enum Skippable {
    Shield,
    Rules,
    Inspection,
}

/// What an exception spares a request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Skip {
    pub shield: bool,
    pub rules: bool,
    pub inspection: bool,
}

impl Skip {
    /// `None` for an `allow` that is no exception, but acts in its place among the rules.
    fn from_params(params: &serde_yaml::Value) -> Result<Option<Self>, String> {
        let p: AllowParams = if params.is_null() { AllowParams::default() } else { serde_yaml::from_value(params.clone()).map_err(|e| format!("allow params: {e}"))? };
        let Some(skip) = p.skip else { return Ok(None) };
        if skip.is_empty() {
            return Err("allow: `skip` names nothing (use shield, rules, inspection)".into());
        }
        let has = |what| skip.contains(&what);
        Ok(Some(Self { shield: has(Skippable::Shield), rules: has(Skippable::Rules), inspection: has(Skippable::Inspection) }))
    }

    fn and(self, other: Self) -> Self {
        Self { shield: self.shield || other.shield, rules: self.rules || other.rules, inspection: self.inspection || other.inspection }
    }
}

#[derive(Deserialize, Default, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ChallengeParams {
    /// `managed` (the default: most visitors pass without doing anything) or `interactive` (a click).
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

#[derive(Deserialize, Default, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct CacheParams {
    /// Seconds to keep the response, whatever the origin says about freshness.
    ttl: Option<u64>,
    /// Seconds by status (`"404"`, `"4xx"`, `"200-299"`); 0 never keeps it.
    ttl_by_status: std::collections::BTreeMap<String, u64>,
    /// Seconds browsers are told to keep it.
    browser_ttl: Option<u64>,
    /// Neither look the request up nor keep its response.
    bypass: bool,
    /// Bypass when the request carries one of these cookies (`name*` for a prefix).
    bypass_cookies: Vec<String>,
    key: KeyParams,
}

#[derive(Deserialize, Default, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct KeyParams {
    /// `{ only: [...] }` or `{ except: [...] }`; all parameters when left out.
    query: Option<QueryParams>,
    headers: Vec<String>,
    cookies: Vec<String>,
    device: bool,
}

/// One of the two.
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct QueryParams {
    only: Option<Vec<String>>,
    except: Option<Vec<String>>,
}

fn cache_override(params: &serde_yaml::Value) -> Result<waf_cache::Override, String> {
    let p: CacheParams = if params.is_null() { CacheParams::default() } else { serde_yaml::from_value(params.clone()).map_err(|e| format!("cache params: {e}"))? };
    let shapes = p.ttl.is_some() || !p.ttl_by_status.is_empty() || p.browser_ttl.is_some() || !p.bypass_cookies.is_empty();
    let keyed = p.key.query.is_some() || !p.key.headers.is_empty() || !p.key.cookies.is_empty() || p.key.device;
    if p.bypass && (shapes || keyed) {
        return Err("cache: `bypass: true` stands alone".into());
    }
    if !p.bypass && !shapes && !keyed {
        return Err("cache: give `ttl`, `ttl_by_status`, `browser_ttl`, `bypass_cookies`, `key` or `bypass: true`".into());
    }
    if p.ttl == Some(0) {
        return Err("cache: `ttl` must be at least 1 (use `bypass: true` to not cache)".into());
    }
    let ttl_by_status = p
        .ttl_by_status
        .iter()
        .map(|(range, secs)| waf_cache::StatusTtl::parse(range, Duration::from_secs(*secs)).map_err(|e| format!("cache: ttl_by_status: {e}")))
        .collect::<Result<_, _>>()?;
    let query = match p.key.query {
        None => waf_cache::QueryFilter::All,
        Some(QueryParams { only: Some(names), except: None }) => waf_cache::QueryFilter::Only(names),
        Some(QueryParams { only: None, except: Some(names) }) => waf_cache::QueryFilter::Except(names),
        Some(_) => return Err("cache: key.query takes one of `only` and `except`".into()),
    };
    Ok(waf_cache::Override {
        ttl: p.ttl.map(Duration::from_secs),
        ttl_by_status,
        browser_ttl: p.browser_ttl.map(Duration::from_secs),
        bypass: p.bypass,
        bypass_cookies: p.bypass_cookies,
        key: waf_cache::KeyOptions { query, headers: p.key.headers, cookies: p.key.cookies, device: p.key.device },
    })
}

fn error_status(action: &str, status: u16) -> Result<u16, String> {
    if (400..=599).contains(&status) {
        Ok(status)
    } else {
        Err(format!("{action}: status {status} is not an error status"))
    }
}

/// One list of rules plus the action each resolved to.
pub struct Rules {
    pub rules: RuleSet,
    /// Parallel to `rules.rules()`.
    pub actions: Vec<Action>,
    /// What each rule's rate-limit counters are kept under: a site's own
    /// rules count apart from another site's of the same id.
    pub counters: Vec<String>,
    pub exceptions: Exceptions,
}

/// The `allow` rules with a `skip`: decided before the shield and before every
/// other rule, whatever their place, so that nothing stops a request first.
pub struct Exceptions {
    rules: RuleSet,
    /// Parallel to `rules.rules()`.
    skips: Vec<Skip>,
}

impl Exceptions {
    fn compile(sources: Vec<RuleSource>) -> Result<Self, String> {
        let rules = RuleSet::compile(sources)?;
        let mut skips = Vec::new();
        for rule in rules.rules() {
            let err = |e: &str| format!("rule '{}': {e}", rule.id);
            if rule.needs == Stage::Inspection {
                return Err(err("allow with `skip` is decided before content inspection, so it cannot ask about waf.*"));
            }
            skips.push(Skip::from_params(&rule.params).map_err(|e| err(&e))?.unwrap_or_default());
        }
        Ok(Self { rules, skips })
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Whether some of them wait for the client to be judged.
    pub fn need_verdict(&self) -> bool {
        self.rules.rules().iter().any(|r| r.needs == Stage::Verdict)
    }

    /// What the request is spared, by all that match; each one's id goes to `matched`.
    pub fn of(&self, facts: &Facts<'_>, mut matched: impl FnMut(&str)) -> Skip {
        let mut skip = Skip::default();
        self.rules.evaluate(facts, |index, rule| {
            matched(&rule.id);
            skip = skip.and(self.skips[index]);
            Flow::Continue
        });
        skip
    }

    /// Whether a handshake must go on, since the request behind it is or may
    /// be one that is let past the shield.
    pub fn spare_handshake(&self, facts: &Facts<'_>) -> bool {
        let past_shield = || self.rules.rules().iter().zip(&self.skips).filter(|(_, skip)| skip.shield);
        past_shield().any(|(rule, _)| rule.needs > Stage::Handshake) || (past_shield().next().is_some() && self.of(facts, |_| ()).shield)
    }
}

impl Rules {
    fn compile(sources: Vec<(RuleSource, String)>) -> Result<Self, String> {
        let counters_of: std::collections::HashMap<String, String> = sources.iter().map(|(r, counter)| (r.id.clone(), counter.clone())).collect();
        if counters_of.len() < sources.len() {
            let mut seen = std::collections::HashSet::new();
            let twice = sources.iter().find(|(r, _)| !seen.insert(&r.id)).map_or("", |(r, _)| &r.id);
            return Err(format!("rule id '{twice}' is used more than once"));
        }
        let is_exception = |r: &RuleSource| r.action == "allow" && r.params.get("skip").is_some();
        let (exceptions, others): (Vec<_>, Vec<_>) = sources.into_iter().map(|(r, _)| r).partition(is_exception);
        let exceptions = Exceptions::compile(exceptions)?;
        let rules = RuleSet::compile(others)?;
        let actions = rules.rules().iter().map(|rule| Action::compile(&rule.action, &rule.params).map_err(|e| format!("rule '{}': {e}", rule.id))).collect::<Result<_, _>>()?;
        let counters = rules.rules().iter().map(|rule| counters_of[&rule.id].clone()).collect();
        Ok(Self { rules, actions, counters, exceptions })
    }
}

/// The rules every site runs, and each site's set: those, its own, and what
/// its settings make. Swapped in as one unit.
pub struct Policy {
    /// For requests of no site.
    pub all: Rules,
    /// By site name.
    pub sites: std::collections::HashMap<String, Rules>,
}

/// A site's settings, made rules.
pub struct SiteMade {
    pub name: String,
    pub made: crate::site::MadeRules,
}

impl Policy {
    pub fn load(path: Option<&str>, sites: &[SiteMade]) -> Result<Self, String> {
        let file = match path {
            Some(path) => std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}")).and_then(|text| RuleFile::parse(&text)).map_err(|e| format!("{path}: {e}"))?,
            None => RuleFile::default(),
        };
        Self::compile(file, sites).map_err(|e| format!("{}: {e}", path.unwrap_or("rules")))
    }

    pub fn compile(mut file: RuleFile, sites: &[SiteMade]) -> Result<Self, String> {
        if let Some(unknown) = file.sites.keys().find(|name| !sites.iter().any(|s| &s.name == *name)) {
            return Err(format!("rules for site {unknown}, which is not configured"));
        }
        let fleet: Vec<(RuleSource, String)> = file.rules.into_iter().map(|r| (r.clone(), r.id)).collect();
        let all = Rules::compile(fleet.clone())?;
        let mut by_site = std::collections::HashMap::new();
        for site in sites {
            let own = file.sites.remove(&site.name).unwrap_or_default().ordered().map_err(|e| format!("site {}: {e}", site.name))?;
            let counted = |rules: Vec<RuleSource>| rules.into_iter().map(|r| {
                let counter = format!("{}/{}", site.name, r.id);
                (r, counter)
            }).collect::<Vec<_>>();
            let sources: Vec<_> = counted(site.made.first.clone()).into_iter().chain(fleet.iter().cloned()).chain(counted(own)).chain(counted(site.made.last.clone())).collect();
            by_site.insert(site.name.clone(), Rules::compile(sources).map_err(|e| format!("site {}: {e}", site.name))?);
        }
        Ok(Self { all, sites: by_site })
    }

    /// The rules for a request to `site`.
    pub fn of(&self, site: Option<&str>) -> &Rules {
        site.and_then(|s| self.sites.get(s)).unwrap_or(&self.all)
    }

    pub fn uses_challenge(&self) -> bool {
        std::iter::once(&self.all).chain(self.sites.values()).flat_map(|r| &r.actions).any(|a| matches!(a, Action::Challenge(_)))
    }

    /// Rules in force, across all sites, each counted once.
    pub fn len(&self) -> usize {
        std::iter::once(&self.all).chain(self.sites.values()).flat_map(|r| r.rules.rules().iter().chain(r.exceptions.rules.rules())).map(|r| &r.id).collect::<std::collections::HashSet<_>>().len()
    }
}

pub struct Block {
    pub status: u16,
    /// Plain-text response body.
    pub body: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct BlockParams {
    /// The response status, 400 to 599; 403 when left out.
    status: u16,
    /// Plain-text response body.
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
    /// Over the limit, the request is recorded and goes on: for trying a limit out.
    pub log_only: bool,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct RateLimitParams {
    /// Requests allowed in each period.
    requests: u32,
    /// Seconds.
    period: u64,
    /// Seconds to keep refusing once the limit is hit.
    #[serde(default)]
    timeout: u64,
    /// What gets its own counter: `ip`, `host`, `path`, `ja4`, `country`, `asn`, `user_agent`, `header:<name>`, or several together.
    #[serde(default = "by_ip")]
    by: Vec<String>,
    /// The response status when over the limit.
    #[serde(default = "too_many_requests")]
    status: u16,
    /// Only record what would be refused, and let it go on: for trying a limit out.
    #[serde(default)]
    log_only: bool,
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
            log_only: p.log_only,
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
        assert!(matches!(action("rate_limit", "{ requests: 5, period: 60, log_only: true }"), Ok(Action::RateLimit(rl)) if rl.log_only));
        assert!(matches!(action("challenge", "{ mode: interactive }"), Ok(Action::Challenge(Mode::Interactive))));
        assert!(action("challenge", "{ mode: hard }").is_err());
        assert!(action("challenge", "{ level: 1 }").is_err());
        assert!(matches!(action("cache", "{ ttl: 600 }"), Ok(Action::Cache(o)) if o.ttl == Some(Duration::from_secs(600)) && !o.bypass));
        assert!(matches!(action("cache", "{ bypass: true }"), Ok(Action::Cache(o)) if o.bypass));
        let full = action(
            "cache",
            r#"{ ttl: 300, ttl_by_status: { "2xx": 3600, "404": 60, "5xx": 0 }, browser_ttl: 60, bypass_cookies: ["session"],
                 key: { query: { only: [page] }, headers: [X-Region], cookies: [currency], device: true } }"#,
        );
        let o = match full { Ok(Action::Cache(o)) => o, Err(e) => panic!("{e}"), Ok(_) => panic!("not a cache action") };
        assert_eq!((o.ttl_by_status.len(), o.browser_ttl, o.bypass_cookies.len()), (3, Some(Duration::from_secs(60)), 1));
        assert_eq!(o.key.query, waf_cache::QueryFilter::Only(vec!["page".into()]));
        assert!(o.key.device && o.key.headers == ["X-Region"] && o.key.cookies == ["currency"]);
        assert!(matches!(action("cache", "{ key: { query: { except: [v] } } }"), Ok(Action::Cache(o)) if o.key.query == waf_cache::QueryFilter::Except(vec!["v".into()])));
        for bad in [
            "~",
            "{}",
            "{ ttl: 0 }",
            "{ ttl: 5, bypass: true }",
            "{ tll: 5 }",
            "{ ttl_by_status: { \"9xx\": 5 } }",
            "{ key: { query: { some: [a] } } }",
            "{ key: { query: { only: [a], except: [b] } } }",
            "{ key: { query: {} } }",
            "{ bypass: true, key: { device: true } }",
        ] {
            assert!(action("cache", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_example_rules_load() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../config/rules.example.yaml");
        let policy = Policy::load(Some(path), &[]).unwrap();
        assert!(policy.all.actions.iter().any(|a| matches!(a, Action::Cache(o) if o.bypass)));
    }

    #[test]
    fn each_site_runs_its_own_rules_after_the_fleet_s() {
        let file = RuleFile::parse(
            "rules:\n  - { id: all, expression: ssl, action: log }\nsites:\n  a.test:\n    custom: [{ id: mine, expression: ssl, action: block }]\n    rate_limits: [{ id: login, expression: ssl, action: rate_limit, params: { requests: 5, period: 60 } }]\n    cache: [{ id: imgs, expression: ssl, action: cache, params: { ttl: 60 } }]\n",
        )
        .unwrap();
        let access: crate::site::Access = serde_yaml::from_str("block: [\"192.0.2.1\"]").unwrap();
        let bots: crate::site::Bots = serde_yaml::from_str("categories: { ai-crawler: block }").unwrap();
        let sites = [
            SiteMade { name: "a.test".into(), made: crate::site::MadeRules::of(&access, &bots).unwrap() },
            SiteMade { name: "b.test".into(), made: Default::default() },
        ];
        let policy = Policy::compile(file, &sites).unwrap();
        let ids = |site| policy.of(site).rules.rules().iter().map(|r| r.id.as_str()).collect::<Vec<_>>();
        assert_eq!(ids(Some("a.test")), ["site.access.block", "all", "mine", "login", "imgs", "site.bots.category"]);
        assert_eq!(ids(Some("b.test")), ["all"]);
        assert_eq!(ids(None), ["all"]);
        assert_eq!(ids(Some("nowhere")), ["all"]);
        assert_eq!(policy.of(Some("a.test")).counters[3], "a.test/login", "a site's limits count apart from another's");
        assert_eq!(policy.of(Some("a.test")).counters[1], "all", "the fleet's count across sites, as before");

        let parse = |text: &str| RuleFile::parse(text).unwrap();
        assert!(Policy::compile(parse("sites:\n  c.test: {}\n"), &sites).err().unwrap().contains("not configured"));
        let wrong = parse("sites:\n  a.test:\n    rate_limits: [{ id: x, expression: ssl, action: block }]\n");
        assert!(Policy::compile(wrong, &sites).err().unwrap().contains("rate_limits take rate_limit"));
        let twice = parse("rules: [{ id: x, expression: ssl, action: log }]\nsites:\n  a.test:\n    custom: [{ id: x, expression: ssl, action: log }]\n");
        assert!(Policy::compile(twice, &sites).err().unwrap().contains("more than once"));
    }

    #[test]
    fn an_allow_with_skip_is_decided_first_wherever_it_stands() {
        let compile = |rules: &str| Rules::compile(RuleFile::parse(rules).unwrap().rules.into_iter().map(|r| (r.clone(), r.id)).collect());
        let rules = compile(
            r#"rules:
  - { id: block, expression: ssl, action: block }
  - { id: in-place, expression: ssl, action: allow }
  - { id: scanner, expression: 'tls.ja4 eq "ours"', action: allow, params: { skip: [shield, rules] } }
  - { id: uploads, expression: 'http.host eq "up.test"', action: allow, params: { skip: [inspection] } }
"#,
        )
        .unwrap();
        assert_eq!(rules.rules.rules().iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), ["block", "in-place"]);
        let of = |host, ja4| {
            let mut ids = Vec::new();
            let skip = rules.exceptions.of(&Facts::of_handshake(host, "", ja4, None), |id| ids.push(id.to_string()));
            (skip, ids.join(","))
        };
        assert_eq!(of("a.test", "theirs"), (Skip::default(), String::new()));
        assert_eq!(of("a.test", "ours"), (Skip { shield: true, rules: true, inspection: false }, "scanner".into()));
        assert_eq!(of("up.test", "ours"), (Skip { shield: true, rules: true, inspection: true }, "scanner,uploads".into()));

        for bad in ["{ skip: [] }", "{ skip: [firewall] }", "{ skpi: [rules] }"] {
            assert!(compile(&format!("rules: [{{ id: x, expression: ssl, action: allow, params: {bad} }}]")).is_err(), "{bad}");
        }
        let late = compile("rules: [{ id: x, expression: 'waf.score lt 5', action: allow, params: { skip: [rules] } }]");
        assert!(late.err().unwrap().contains("before content inspection"));
        let twice = "rules: [{ id: x, expression: ssl, action: block }, { id: x, expression: ssl, action: allow, params: { skip: [rules] } }]";
        assert!(compile(twice).err().unwrap().contains("more than once"));
    }

    #[test]
    fn a_handshake_goes_on_when_its_request_may_be_let_past_the_shield() {
        let spared = |expression: &str, skip: &str, ja4| {
            let rule = format!("rules: [{{ id: x, expression: '{expression}', action: allow, params: {{ skip: [{skip}] }} }}]");
            let rules = Policy::compile(RuleFile::parse(&rule).unwrap(), &[]).unwrap();
            rules.all.exceptions.spare_handshake(&Facts::of_handshake("a.test", "", ja4, None))
        };
        assert!(spared(r#"tls.ja4 eq "ours""#, "shield", "ours"));
        assert!(!spared(r#"tls.ja4 eq "ours""#, "shield", "theirs"));
        assert!(!spared(r#"tls.ja4 eq "ours""#, "rules", "ours"));
        // not known until the request is here
        assert!(spared(r#"http.request.uri.path eq "/hook""#, "shield", "theirs"));
        assert!(!spared(r#"http.request.uri.path eq "/hook""#, "rules", "theirs"));
    }

    #[test]
    fn ipv6_neighbours_share_a_counter() {
        let bucket = |s: &str| client_bucket(s.parse().unwrap());
        assert_eq!(bucket("2001:db8:1:2::1"), bucket("2001:db8:1:2:ffff::9"));
        assert_ne!(bucket("2001:db8:1:2::1"), bucket("2001:db8:1:3::1"));
        assert_ne!(bucket("1.2.3.4"), bucket("1.2.3.5"));
    }
}
