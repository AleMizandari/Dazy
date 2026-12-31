//! Rule engine: Cloudflare-style expressions matched against facts about a request.
//!
//! ```text
//! http.host eq "example.com" and bot.score lt 30 and not ip.src in {10.0.0.0/8}
//! ```
//!
//! The engine only answers "which rules match?". What a match does is up to the
//! caller: each rule carries an action name and free-form parameters for that.

mod device;
mod fields;
mod functions;
pub mod normal;

pub use fields::{field_names, fields, Facts, IpFacts, Stage};
pub use functions::{FUNCTIONS, OPERATORS};

use fields::{FieldDef, FIELDS, SCHEME};
use serde::Deserialize;
use std::collections::HashSet;
use wirefilter::{ExecutionContext, Field, Filter};

/// A rules file: the rules every site runs, and each site's own.
#[derive(Deserialize, schemars::JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct RuleFile {
    /// Checked in order, for every site, before a site's own; a rule whose
    /// action stops (block, allow, challenge) ends it.
    #[serde(default)]
    pub rules: Vec<RuleSource>,
    /// Each site's own rules, by the site's name.
    #[serde(default)]
    pub sites: std::collections::BTreeMap<String, SiteRules>,
}

/// A site's rules, in the order they run: custom rules, rate limits, bot
/// rules, then cache rules.
#[derive(Deserialize, schemars::JsonSchema, Default)]
#[serde(default, deny_unknown_fields)]
pub struct SiteRules {
    /// Blocks, allows, challenges and logs.
    pub custom: Vec<RuleSource>,
    /// `rate_limit` rules.
    pub rate_limits: Vec<RuleSource>,
    /// Blocks, allows, challenges and logs about bots.
    pub bots: Vec<RuleSource>,
    /// `cache` rules.
    pub cache: Vec<RuleSource>,
}

const ANSWERS: [&str; 4] = ["block", "allow", "log", "challenge"];

impl SiteRules {
    /// The rules in the order they run, each checked to belong to its list.
    pub fn ordered(self) -> Result<Vec<RuleSource>, String> {
        let lists = [("custom", self.custom, &ANSWERS[..]), ("rate_limits", self.rate_limits, &["rate_limit"][..]), ("bots", self.bots, &ANSWERS[..]), ("cache", self.cache, &["cache"][..])];
        let mut all = Vec::new();
        for (name, list, actions) in lists {
            if let Some(rule) = list.iter().find(|r| !actions.contains(&r.action.as_str())) {
                return Err(format!("rule '{}': {name} take {}, not {}", rule.id, actions.join(", "), rule.action));
            }
            all.extend(list);
        }
        Ok(all)
    }
}

impl RuleFile {
    pub fn parse(text: &str) -> Result<Self, String> {
        serde_yaml::from_str::<Option<Self>>(text).map(Option::unwrap_or_default).map_err(|e| e.to_string())
    }
}

#[derive(Deserialize, schemars::JsonSchema, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct RuleSource {
    /// Unique; recorded in the event log for each request it matched.
    pub id: String,
    #[serde(default)]
    pub description: String,
    /// What a request must be, in the rule language: fields, operators, functions.
    pub expression: String,
    /// block, allow, log, rate_limit, challenge or cache.
    pub action: String,
    /// The action's settings.
    #[serde(default)]
    #[schemars(with = "serde_json::Value")]
    pub params: serde_yaml::Value,
    #[serde(default = "yes")]
    pub enabled: bool,
}

/// The rule file's form, as a JSON Schema.
pub fn file_schema() -> schemars::Schema {
    schemars::schema_for!(RuleFile)
}

fn yes() -> bool {
    true
}

pub struct Rule {
    pub id: String,
    pub description: String,
    /// Name of the action to run on a match. Not interpreted by the engine.
    pub action: String,
    /// Action settings, passed through as written in the rule file.
    pub params: serde_yaml::Value,
    /// When all the expression asks about is known.
    pub needs: Stage,
    filter: Filter,
}

/// Whether to keep checking the remaining rules after a match.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Flow {
    Continue,
    Stop,
}

/// A compiled, immutable set of rules. Build a new one to change rules.
pub struct RuleSet {
    rules: Vec<Rule>,
    /// Only fields some rule mentions are computed per request.
    used_fields: Vec<(Field, &'static FieldDef)>,
}

impl RuleSet {
    /// The rules every site runs, from a rules file's text.
    pub fn from_yaml(text: &str) -> Result<Self, String> {
        Self::compile(RuleFile::parse(text)?.rules)
    }

    pub fn compile(sources: impl IntoIterator<Item = RuleSource>) -> Result<Self, String> {
        let mut ids = HashSet::new();
        let mut rules = Vec::new();
        let mut used = vec![false; FIELDS.len()];

        for src in sources {
            if src.id.is_empty() {
                return Err("a rule has an empty id".into());
            }
            if !ids.insert(src.id.clone()) {
                return Err(format!("rule id '{}' is used more than once", src.id));
            }
            if src.action.is_empty() {
                return Err(format!("rule '{}': no action", src.id));
            }
            // Disabled rules are still compiled so mistakes surface before they are switched on
            let ast = SCHEME
                .parse(&src.expression)
                .map_err(|e| format!("rule '{}': {e}", src.id))?;
            if !src.enabled {
                continue;
            }
            let mut needs = Stage::Handshake;
            for (i, def) in FIELDS.iter().enumerate() {
                let uses = ast.uses(def.name).unwrap_or(false);
                used[i] |= uses;
                if uses {
                    needs = needs.max(def.stage());
                }
            }
            rules.push(Rule {
                id: src.id,
                description: src.description,
                action: src.action,
                params: src.params,
                needs,
                filter: ast.compile(),
            });
        }

        let used_fields = FIELDS
            .iter()
            .zip(used)
            .filter(|(_, used)| *used)
            .map(|(def, _)| (SCHEME.get_field(def.name).expect("registered field").to_owned(), def))
            .collect();
        Ok(Self { rules, used_fields })
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Calls `on_match` for each matching rule, in file order, until it returns [`Flow::Stop`].
    /// The index is the rule's position in [`RuleSet::rules`].
    pub fn evaluate(&self, facts: &Facts<'_>, mut on_match: impl FnMut(usize, &Rule) -> Flow) {
        if self.rules.is_empty() {
            return;
        }
        let mut ctx = ExecutionContext::new(&SCHEME);
        for (field, def) in &self.used_fields {
            ctx.set_field_value(field.as_ref(), (def.get)(facts))
                .expect("field getter returns the registered type");
        }
        for (index, rule) in self.rules.iter().enumerate() {
            let matched = rule.filter.execute(&ctx).expect("rules share one scheme");
            if matched && on_match(index, rule) == Flow::Stop {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderMap;

    fn headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("accept-language", "en-US,en;q=0.9".parse().unwrap());
        h.append("x-tag", "one".parse().unwrap());
        h.append("x-tag", "two".parse().unwrap());
        h
    }

    fn facts(headers: &HeaderMap) -> Facts<'_> {
        Facts {
            host: "shop.example.com",
            method: "POST",
            uri: "/login?next=%2Fadmin",
            path: "/login",
            raw_uri: "//login?next=%2Fadmin",
            raw_path: "//login",
            query: "next=%2Fadmin&tag=a&tag=b+c",
            version: "HTTP/2",
            user_agent: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
            referer: "",
            cookie: "session=abc; theme=dark=er",
            headers,
            ssl: true,
            is_api: true,
            ip: "185.220.101.1".parse().unwrap(),
            ip_info: Some(IpFacts {
                country: "DE",
                asn: 60729,
                threat_score: 95,
                is_tor: true,
                is_attacker: true,
                ..Default::default()
            }),
            bot_score: 2,
            bot_class: "spoofed-browser",
            bot_name: "Googlebot",
            bot_category: "search-engine",
            bot_verified: false,
            ja3: "375c6162a492dfbf2795909110ce8424",
            ja4: "t13d1516h2_8daaf6152771_02713d6af862",
            tls_client_kind: "library",
            tls_client_name: "Go crypto/tls (Go 1.27)",
            h2_fingerprint: "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p",
            sensor_status: "automation",
            sensor_findings: &["webdriver", "timezone-ip-mismatch"],
            behaviour_findings: &["scanning"],
            waf_score: 96,
            waf_threat: "high",
            waf_attack_types: &["SQL Injection"],
            waf_location: "url_param",
        }
    }

    fn matches(expression: &str) -> bool {
        let yaml = format!("rules:\n  - id: t\n    action: test\n    expression: '{expression}'\n");
        let set = RuleSet::from_yaml(&yaml).unwrap_or_else(|e| panic!("{expression}: {e}"));
        let headers = headers();
        let mut hit = false;
        set.evaluate(&facts(&headers), |_, _| {
            hit = true;
            Flow::Continue
        });
        hit
    }

    #[test]
    fn every_getter_matches_its_registered_type() {
        let headers = headers();
        let f = facts(&headers);
        let mut ctx = ExecutionContext::<()>::new(&SCHEME);
        for def in FIELDS {
            let field = SCHEME.get_field(def.name).unwrap();
            ctx.set_field_value(field, (def.get)(&f)).unwrap_or_else(|e| panic!("{}: {e}", def.name));
        }
        assert_eq!(field_names().count(), SCHEME.field_count());
    }

    #[test]
    fn expressions() {
        for expr in [
            r#"http.host eq "shop.example.com""#,
            r#"http.host wildcard "*.example.com" and http.request.method in {"POST" "PUT"}"#,
            r#"http.request.uri.path eq "/login" and http.request.uri.query contains "admin""#,
            r#"http.request.uri matches "^/log(in|out)""#,
            r#"raw.http.request.uri.path eq "//login" and raw.http.request.uri eq "//login?next=%2Fadmin""#,
            r#"starts_with(http.request.uri.path, "/log") and ends_with(http.host, ".com")"#,
            r#"len(http.request.uri.path) eq 6 and lower(http.request.method) eq "post""#,
            r#"ssl and http.request.version eq "HTTP/2""#,
            r#"http.request.is_api and not http.request.has_authorization"#,
            // "this header is missing or empty", for API keys in custom headers
            r#"not len(http.request.headers["x-api-key"][0]) gt 0"#,
            r#"len(http.request.headers["x-tag"][0]) gt 0"#,
            r#"http.cookie contains "session=" and http.referer eq """#,
            r#"http.request.headers["accept-language"][0] contains "en""#,
            r#"any(http.request.headers["x-tag"][*] eq "two")"#,
            r#"not all(http.request.headers["x-tag"][*] eq "two")"#,
            r#"ip.src in {185.220.101.0/24 10.0.0.0/8}"#,
            r#"ip.src.country in {"DE" "NL"} and ip.src.asnum eq 60729"#,
            r#"ip.src.known and ip.src.is_tor and ip.src.threat_score ge 80 and not ip.src.is_vpn"#,
            r#"bot.score lt 30 and bot.class eq "spoofed-browser""#,
            r#"bot.name eq "Googlebot" and bot.category eq "search-engine" and not bot.verified"#,
            r#"tls.ja4 contains "_8daaf6152771_" and http2.fingerprint contains "m,a,s,p""#,
            r#"sensor.status in {"automation" "inconsistent"} and any(sensor.findings[*] eq "webdriver")"#,
            r#"any(behaviour.findings[*] eq "scanning")"#,
            r#"tls.client.kind in {"library" "tool" "bot"} and starts_with(tls.client.name, "Go ")"#,
            r#"waf.score ge 60 and waf.threat eq "high" and waf.location eq "url_param""#,
            r#"any(waf.attack_types[*] eq "SQL Injection")"#,
            r#"device.type eq "mobile" and device.os eq "ios" and device.browser eq "safari""#,
            r#"(bot.score lt 5 or ip.src.is_attacker) and not http.request.uri.path in {"/health"}"#,
        ] {
            assert!(matches(expr), "{expr}");
        }
        for expr in [
            r#"http.host eq "other.com""#,
            r#"bot.score ge 30"#,
            r#"ip.src in {10.0.0.0/8}"#,
            r#"http.request.headers["missing"][0] eq "x""#,
            r#"any(http.request.headers["x-tag"][*] eq "three")"#,
            r#"any(sensor.findings[*] eq "selenium")"#,
            r#"any(behaviour.findings[*] eq "no-navigation")"#,
            r#"waf.threat eq "low""#,
            r#"any(waf.attack_types[*] eq "Cross Site Scripting")"#,
        ] {
            assert!(!matches(expr), "{expr}");
        }
    }

    #[test]
    fn order_stop_and_disabled() {
        let yaml = r#"
rules:
  - id: first
    expression: bot.score lt 50
    action: log
  - id: off
    expression: bot.score lt 50
    action: block
    enabled: false
  - id: second
    description: tor on login
    expression: ip.src.is_tor
    action: block
    params: { status: 403 }
  - id: no-match
    expression: not ssl
    action: block
"#;
        let set = RuleSet::from_yaml(yaml).unwrap();
        assert_eq!(set.len(), 3);
        let headers = headers();
        let f = facts(&headers);

        let mut seen = Vec::new();
        set.evaluate(&f, |i, r| {
            assert_eq!(set.rules()[i].id, r.id);
            seen.push(r.id.clone());
            Flow::Continue
        });
        assert_eq!(seen, ["first", "second"]);
        assert_eq!(set.rules()[1].params["status"], 403);

        let mut seen = Vec::new();
        set.evaluate(&f, |i, r| {
            assert_eq!(set.rules()[i].id, r.id);
            seen.push(r.id.clone());
            Flow::Stop
        });
        assert_eq!(seen, ["first"]);
    }

    #[test]
    fn bad_rules_are_rejected() {
        let rule = |body: &str| RuleSet::from_yaml(&format!("rules:\n  - {body}\n")).err();
        let err = rule("{ id: a, action: block, expression: 'http.hots eq \"x\"' }").unwrap();
        assert!(err.contains("rule 'a'") && err.contains("unknown identifier"), "{err}");
        // type errors are caught at load time, not per request
        assert!(rule("{ id: a, action: block, expression: 'bot.score eq \"high\"' }").is_some());
        // also inside disabled rules
        assert!(rule("{ id: a, action: block, enabled: false, expression: 'nope' }").is_some());
        assert!(rule("{ id: a, expression: ssl }").is_some());
        assert!(rule("{ id: a, action: block, expression: ssl, typo: 1 }").is_some());
        let dup = "rules:\n  - { id: a, action: x, expression: ssl }\n  - { id: a, action: x, expression: ssl }\n";
        assert!(RuleSet::from_yaml(dup).err().unwrap().contains("more than once"));
        assert!(RuleSet::from_yaml("rules: []").unwrap().is_empty());
    }

    #[test]
    fn rules_know_what_they_wait_for() {
        let set = RuleSet::from_yaml(
            "rules:\n  - { id: a, action: block, expression: 'bot.score lt 10' }\n  - { id: b, action: block, expression: 'bot.score lt 10 and waf.score ge 50' }\n  - { id: c, action: block, expression: 'tls.ja4 eq \"x\" and ssl' }\n  - { id: d, action: block, expression: 'tls.ja4 eq \"x\" and ip.src.country eq \"DE\"' }\n",
        )
        .unwrap();
        let needs: Vec<Stage> = set.rules().iter().map(|r| r.needs).collect();
        assert_eq!(needs, [Stage::Verdict, Stage::Inspection, Stage::Handshake, Stage::Request]);
    }

    /// The forms the dashboard's rule builder writes.
    #[test]
    fn values_by_name() {
        for (expression, expected) in [
            (r#"any(http.request.uri.args["next"][*] eq "/admin")"#, true),
            (r#"any(http.request.uri.args["tag"][*] eq "b c")"#, true),
            (r#"any(http.request.cookies["session"][*] eq "abc")"#, true),
            (r#"any(http.request.cookies["theme"][*] eq "dark=er")"#, true),
            (r#"any(http.request.headers["x-tag"][*] eq "two")"#, true),
            (r#"any(http.request.headers["x-tag"][*] in {"two" "three"})"#, true),
            (r#"any(http.request.headers["x-tag"][*] contains "tw")"#, true),
            (r#"any(http.request.headers["x-tag"][*] matches "^tw")"#, true),
            (r#"any(http.request.headers["x-tag"][*] wildcard "TW*")"#, true),
            (r#"any(starts_with(http.request.headers["x-tag"][*], "tw"))"#, true),
            (r#"any(ends_with(http.request.headers["x-tag"][*], "wo"))"#, true),
            (r#"not any(http.request.headers["x-tag"][*] eq "two")"#, false),
            (r#"not any(http.request.headers["x-none"][*] eq "two")"#, true),
            (r#"any(http.request.headers["x-none"][*] eq "two")"#, false),
            (r#"any(http.request.headers["x-tag"][*] ge "")"#, true),
            (r#"any(http.request.headers["x-none"][*] ge "")"#, false),
            (r#"not any(http.request.headers["x-none"][*] ge "")"#, true),
        ] {
            assert_eq!(matches(expression), expected, "{expression}");
        }
    }

    #[test]
    fn the_catalogue_s_examples_work() {
        assert!(matches(r#"any(sensor.findings[*] eq "webdriver")"#));
        assert!(matches(r#"http.host wildcard "*.EXAMPLE.com" and not http.host strict wildcard "*.EXAMPLE.com""#));
        assert!(matches(r#"waf.score in {90..100} and ip.src in {185.220.101.0/24}"#));
        assert!(matches(r#"ip.src.asnum & 1"#));
        assert_eq!(fields().count(), field_names().count());
        assert!(fields().all(|(_, kind, doc)| !kind.is_empty() && doc.ends_with('.')));
    }
}
