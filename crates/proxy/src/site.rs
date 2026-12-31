use crate::config::UpstreamDefaults;
use crate::waap::{BeyondLimit, Mode, Sensitivity};
use serde::Deserialize;
use std::collections::BTreeMap;
use waf_rules::RuleSource;
use waf_security::verified_bots::CATEGORIES;
use waf_waap::engine::Exception;

/// What happens to a kind of client.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Response {
    /// Nothing: it goes on to the rest of the checks.
    #[default]
    Allow,
    Log,
    Challenge,
    Block,
}

#[derive(Debug, Deserialize, serde::Serialize, Clone, Copy, PartialEq, Eq, Default, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChallengeStyle {
    /// Most visitors pass without doing anything.
    #[default]
    Managed,
    /// Always a click.
    Interactive,
}

/// An address or network, with an optional note on whose it is.
#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(untagged)]
pub enum Entry {
    Plain(String),
    Noted {
        ip: String,
        /// For whoever reads the list.
        #[allow(dead_code)]
        note: String,
    },
}

impl Entry {
    fn ip(&self) -> &str {
        match self {
            Self::Plain(ip) | Self::Noted { ip, .. } => ip,
        }
    }
}

/// Addresses the site always lets in, past every rule and content
/// inspection, or always refuses. The shield still limits both.
#[derive(Debug, Deserialize, Clone, Default, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Access {
    /// Let in past every rule and content inspection.
    pub allow: Vec<Entry>,
    /// Refused with 403.
    pub block: Vec<Entry>,
}

/// Findings of `behaviour`, and `two-or-more` for any two together.
pub const BEHAVIOUR: [&str; 6] = [
    "scanning",
    "no-resources",
    "ignores-cookies",
    "machine-timing",
    "no-navigation",
    "two-or-more",
];

#[derive(Debug, Deserialize, Clone, Copy, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Threshold {
    /// Threat scores above this, 0 to 100.
    pub above: u8,
    /// What is done to them.
    pub action: Response,
}

/// What is done to addresses by what IP reputation knows of them.
#[derive(Debug, Deserialize, Clone, Default, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Reputation {
    /// Addresses the provider lists as sources of attacks.
    pub attacker: Response,
    /// Addresses by the provider's threat score.
    pub threat_score: Option<Threshold>,
    /// Tor exit nodes.
    pub tor: Response,
    /// Open proxies.
    pub proxy: Response,
    /// VPN services.
    pub vpn: Response,
    /// Hosting and cloud networks.
    pub datacenter: Response,
}

#[derive(Debug, Deserialize, Clone, Default, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Countries {
    /// Two-letter codes: `KP`.
    pub block: Vec<String>,
    /// Two-letter codes whose visitors are challenged.
    pub challenge: Vec<String>,
}

/// What the site does to kinds of client. Everything left out lets them be.
#[derive(Debug, Deserialize, Clone, Default, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Bots {
    /// Bots whose address is not the one they name.
    pub spoofed: Response,
    /// Bots that name themselves, by category: `ai-crawler: block`.
    pub categories: BTreeMap<String, Response>,
    /// Clients by what their behaviour gave away: `scanning: challenge`.
    pub behaviour: BTreeMap<String, Response>,
    /// Addresses, by what IP reputation knows of them.
    pub reputation: Reputation,
    /// Visitors by the country of their address.
    pub countries: Countries,
    /// A bot score below 30, unless a verified bot.
    pub likely_automated: Response,
    /// The browser sensor caught an automation tool or headless browser.
    pub automation: Response,
    /// A library or tool by its TLS fingerprint, asking for a page outside the API paths.
    pub not_a_browser: Response,
    /// How the challenges these give are taken: `managed` or `interactive`.
    pub challenge: ChallengeStyle,
    /// Whether the browser sensor goes into the site's pages, when the
    /// `sensor` section is on.
    pub sensor: Option<bool>,
}

/// Where the site's content inspection differs from the `waap` section;
/// whatever is left out is as there.
#[derive(Debug, Deserialize, Clone, Default, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SiteWaap {
    /// `off`, `detect` or `prevent`.
    pub mode: Option<Mode>,
    /// How bad a request has to look before it is refused.
    pub sensitivity: Option<Sensitivity>,
    /// Request bodies are held back and fully taken apart up to this size.
    pub max_body_bytes: Option<usize>,
    /// What happens to the part of a body past `max_body_bytes`.
    pub beyond_limit: Option<BeyondLimit>,
    /// Kinds of attack to leave alone, by the model's names.
    pub disabled_attack_types: Option<Vec<String>>,
    /// Single keywords or pattern names that never count.
    pub disabled_indicators: Option<Vec<String>>,
    /// Places where findings are ignored.
    pub exceptions: Option<Vec<Exception>>,
    /// Monitoring products the site uses: `dynatrace`, `tealeaf`.
    pub monitoring: Option<Vec<String>>,
}

/// `waap: detect`, or the settings that differ.
#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(untagged)]
pub enum WaapOverride {
    Mode(Mode),
    Settings(SiteWaap),
}

impl WaapOverride {
    pub fn settings(&self) -> SiteWaap {
        match self {
            Self::Mode(mode) => SiteWaap {
                mode: Some(*mode),
                ..Default::default()
            },
            Self::Settings(settings) => settings.clone(),
        }
    }
}

/// Where the site's origins differ from the `upstream` section.
#[derive(Debug, Deserialize, Clone, Default, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SiteUpstream {
    /// How long connecting to an origin may take; also for the health check.
    pub connect_timeout_ms: Option<u64>,
    /// Max wait for the origin's next chunk of a response.
    pub read_timeout_secs: Option<u64>,
    /// Max wait for the origin to take the next chunk of a request.
    pub write_timeout_secs: Option<u64>,
    /// Extra connection attempts (on another origin) when connecting fails.
    pub connect_retries: Option<u8>,
    /// Seconds between checks that each origin takes connections.
    pub health_check_interval_secs: Option<u64>,
    /// Send the client's bot score and fingerprints to the origin as request headers.
    pub forward_fingerprints: Option<bool>,
}

impl SiteUpstream {
    pub fn over(&self, fleet: &UpstreamDefaults) -> UpstreamDefaults {
        UpstreamDefaults {
            connect_timeout_ms: self.connect_timeout_ms.unwrap_or(fleet.connect_timeout_ms),
            read_timeout_secs: self.read_timeout_secs.unwrap_or(fleet.read_timeout_secs),
            write_timeout_secs: self.write_timeout_secs.unwrap_or(fleet.write_timeout_secs),
            idle_timeout_secs: fleet.idle_timeout_secs,
            connect_retries: self.connect_retries.unwrap_or(fleet.connect_retries),
            health_check_interval_secs: self
                .health_check_interval_secs
                .unwrap_or(fleet.health_check_interval_secs),
            forward_fingerprints: self
                .forward_fingerprints
                .unwrap_or(fleet.forward_fingerprints),
        }
    }
}

/// A site's settings made rules: those run before the rules of the file
/// (who is always let in or kept out), and those run after them (what is done
/// to kinds of client), so that a site's own rules can make exceptions.
#[derive(Default)]
pub struct MadeRules {
    pub first: Vec<RuleSource>,
    pub last: Vec<RuleSource>,
}

fn network(entry: &str) -> Result<String, String> {
    let entry = entry.trim();
    let (ip, len) = entry.split_once('/').unwrap_or((entry, ""));
    let ip: std::net::IpAddr = ip
        .parse()
        .map_err(|_| format!("{entry}: not an address or network"))?;
    let width = if ip.is_ipv4() { 32 } else { 128 };
    match len {
        "" => Ok(ip.to_string()),
        len => match len.parse::<u8>() {
            Ok(len) if len <= width => Ok(format!("{ip}/{len}")),
            _ => Err(format!("{entry}: not a network")),
        },
    }
}

fn country(code: &str) -> Result<String, String> {
    match code.len() == 2 && code.bytes().all(|b| b.is_ascii_uppercase()) {
        true => Ok(format!("\"{code}\"")),
        false => Err(format!("{code}: a country is two capital letters")),
    }
}

/// The block list's rule, which no exception of the rules lifts.
pub const BLOCK_LIST: &str = "site.access.block";

impl MadeRules {
    /// Every value goes into an expression only once it is known to be what it
    /// should: an address, a country code, a category from the list.
    pub fn of(access: &Access, bots: &Bots) -> Result<Self, String> {
        let mut made = Self::default();
        let rule = |id: &str, expression: String, response: Response| {
            let (action, params) = match response {
                Response::Allow if id == "access.allow" => ("allow", serde_yaml::from_str("skip: [shield, rules, inspection]").expect("plain")),
                Response::Allow => ("allow", serde_yaml::Value::Null),
                Response::Log => ("log", serde_yaml::Value::Null),
                Response::Block => ("block", serde_yaml::Value::Null),
                Response::Challenge => (
                    "challenge",
                    serde_yaml::to_value(ChallengeParams {
                        mode: bots.challenge,
                    })
                    .expect("plain"),
                ),
            };
            RuleSource {
                id: format!("site.{id}"),
                description: String::new(),
                expression,
                action: action.into(),
                params,
                enabled: true,
            }
        };
        for (id, list, response) in [
            ("access.allow", &access.allow, Response::Allow),
            ("access.block", &access.block, Response::Block),
        ] {
            if !list.is_empty() {
                let networks = list
                    .iter()
                    .map(|e| network(e.ip()))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| format!("access: {e}"))?;
                let mut expression = format!("ip.src in {{{}}}", networks.join(" "));
                // exceptions do not lift this block, so the allow list says so itself
                if let (Response::Block, Some(allow)) = (response, made.first.first()) {
                    expression = format!("{expression} and not {}", allow.expression);
                }
                made.first.push(rule(id, expression, response));
            }
        }

        let mut last = Vec::new();
        last.push((
            "bots.spoofed",
            "bot.class eq \"spoofed-bot\"".to_string(),
            bots.spoofed,
        ));
        for (category, response) in &bots.categories {
            if !CATEGORIES.contains(&category.as_str()) {
                return Err(format!(
                    "bots.categories: unknown category {category} (known: {})",
                    CATEGORIES.join(", ")
                ));
            }
            last.push((
                "bots.category",
                format!("bot.category eq \"{category}\""),
                *response,
            ));
        }
        for (finding, response) in &bots.behaviour {
            let expression = match finding.as_str() {
                "two-or-more" => "bot.class eq \"bot-behaviour\"".to_string(),
                f if BEHAVIOUR.contains(&f) => format!("any(behaviour.findings[*] eq \"{f}\")"),
                f => {
                    return Err(format!(
                        "bots.behaviour: unknown finding {f} (known: {})",
                        BEHAVIOUR.join(", ")
                    ))
                }
            };
            last.push(("bots.behaviour", expression, *response));
        }
        let reputation = &bots.reputation;
        for (id, field, response) in [
            (
                "reputation.attacker",
                "ip.src.is_attacker",
                reputation.attacker,
            ),
            ("reputation.tor", "ip.src.is_tor", reputation.tor),
            ("reputation.proxy", "ip.src.is_proxy", reputation.proxy),
            ("reputation.vpn", "ip.src.is_vpn", reputation.vpn),
            (
                "reputation.datacenter",
                "ip.src.is_datacenter",
                reputation.datacenter,
            ),
        ] {
            last.push((id, field.to_string(), response));
        }
        if let Some(threshold) = reputation.threat_score {
            if threshold.above > 100 {
                return Err("bots.reputation.threat_score.above: 0 to 100".into());
            }
            last.push((
                "reputation.threat_score",
                format!("ip.src.threat_score gt {}", threshold.above),
                threshold.action,
            ));
        }
        for (id, codes, response) in [
            ("countries.block", &bots.countries.block, Response::Block),
            (
                "countries.challenge",
                &bots.countries.challenge,
                Response::Challenge,
            ),
        ] {
            if !codes.is_empty() {
                let codes = codes
                    .iter()
                    .map(|c| country(c))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| format!("bots.countries: {e}"))?;
                last.push((
                    id,
                    format!("ip.src.country in {{{}}}", codes.join(" ")),
                    response,
                ));
            }
        }
        last.push((
            "bots.likely_automated",
            "bot.score lt 30 and not bot.verified".into(),
            bots.likely_automated,
        ));
        last.push((
            "bots.automation",
            "sensor.status eq \"automation\"".into(),
            bots.automation,
        ));
        last.push(("bots.not_a_browser", "tls.client.kind in {\"library\" \"tool\"} and not http.request.is_api and not bot.verified".into(), bots.not_a_browser));

        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for (id, expression, response) in last.into_iter().filter(|(_, _, r)| *r != Response::Allow)
        {
            let n = counts.entry(id).or_default();
            *n += 1;
            let id = if *n == 1 {
                id.to_string()
            } else {
                format!("{id}.{n}")
            };
            made.last.push(rule(&id, expression, response));
        }
        Ok(made)
    }
}

#[derive(serde::Serialize)]
struct ChallengeParams {
    mode: ChallengeStyle,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bots(yaml: &str) -> Bots {
        serde_yaml::from_str(yaml).unwrap()
    }

    #[test]
    fn settings_become_rules_that_compile() {
        let access: Access = serde_yaml::from_str("allow: [\"10.0.0.0/8\", { ip: 192.0.2.10, note: monitor }]\nblock: [\"2001:db8::/32\"]\n").unwrap();
        let made = MadeRules::of(
            &access,
            &bots("spoofed: block\ncategories: { ai-crawler: block, seo: challenge, search-engine: allow }\nbehaviour: { scanning: challenge, two-or-more: log }\nreputation: { attacker: block, threat_score: { above: 70, action: challenge } }\ncountries: { block: [KP], challenge: [RU, CN] }\nlikely_automated: challenge\nchallenge: interactive\n"),
        )
        .unwrap();
        assert_eq!(
            made.first[0].expression,
            "ip.src in {10.0.0.0/8 192.0.2.10}"
        );
        assert_eq!(made.first[1].action, "block");
        assert_eq!(made.first[1].expression, "ip.src in {2001:db8::/32} and not ip.src in {10.0.0.0/8 192.0.2.10}");
        let ids: Vec<&str> = made.last.iter().map(|r| r.id.as_str()).collect();
        assert!(
            ids.contains(&"site.bots.category") && ids.contains(&"site.bots.category.2"),
            "{ids:?}"
        );
        assert!(
            !made
                .last
                .iter()
                .any(|r| r.expression.contains("search-engine")),
            "allow makes no rule"
        );
        let challenge = made
            .last
            .iter()
            .find(|r| r.id == "site.countries.challenge")
            .unwrap();
        assert_eq!(challenge.expression, "ip.src.country in {\"RU\" \"CN\"}");
        assert_eq!(challenge.params["mode"], "interactive");
        waf_rules::RuleSet::compile(made.first.into_iter().chain(made.last)).unwrap();
        assert!(MadeRules::of(&Access::default(), &Bots::default())
            .unwrap()
            .last
            .is_empty());
    }

    #[test]
    fn nothing_but_what_it_should_be_goes_into_an_expression() {
        let access = |ip: &str| Access {
            allow: vec![Entry::Plain(ip.into())],
            block: vec![],
        };
        assert!(MadeRules::of(
            &access("10.0.0.0/8} or ip.src in {0.0.0.0/0"),
            &Bots::default()
        )
        .is_err());
        assert!(MadeRules::of(&access("10.0.0.0/33"), &Bots::default()).is_err());
        assert!(MadeRules::of(
            &Access::default(),
            &bots("countries: { block: [\"K\\\" or true\"] }")
        )
        .is_err());
        assert!(MadeRules::of(
            &Access::default(),
            &bots("categories: { \"x\\\" or true\": block }")
        )
        .is_err());
        assert!(MadeRules::of(&Access::default(), &bots("behaviour: { nope: block }")).is_err());
    }
}
