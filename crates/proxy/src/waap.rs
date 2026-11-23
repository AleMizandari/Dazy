//! Content inspection: connects the `waf-waap` engine to the proxy. The engine
//! judges what a request contains; this decides what to do about it.

use serde::Deserialize;
use std::collections::HashMap;
use std::time::Duration;
use waf_waap::engine::{self, Exception, Hit, Learning, Origin, Part, Tuning};
use waf_waap::model::{Model, ThreatLevel};

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Requests are not inspected.
    Off,
    /// Findings are logged and shown to the rules, nothing is refused.
    Detect,
    /// Requests that look like attacks are refused.
    #[default]
    Prevent,
}

/// How bad a request has to look before it is refused.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Sensitivity {
    /// Only what is almost certainly an attack.
    Low,
    #[default]
    Medium,
    /// Anything suspicious. Expect ordinary requests to be refused now and then.
    High,
}

/// What happens to the part of a body that lies past `max_body_bytes`.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Default)]
#[serde(rename_all = "snake_case")]
pub enum BeyondLimit {
    /// It is scanned as plain text, piece by piece as it arrives. Costs time on
    /// large uploads, and does not see into nested formats.
    #[default]
    Scan,
    /// It passes unread.
    Pass,
    /// Bodies that large are refused with 413.
    Block,
}

/// How much of the previous piece is looked at again together with the next, so
/// an attack cut in two by a piece boundary is still seen whole.
pub const TAIL_OVERLAP: usize = 2048;

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct WaapConfig {
    /// open-appsec model file (`waap.data`).
    pub model: String,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub sensitivity: Sensitivity,
    /// Request bodies are held back and fully taken apart up to this size.
    #[serde(default = "default_max_body")]
    pub max_body_bytes: usize,
    #[serde(default)]
    pub beyond_limit: BeyondLimit,
    /// Kinds of attack to leave alone, by the model's names, e.g. "SQL Injection".
    #[serde(default)]
    pub disabled_attack_types: Vec<String>,
    /// Single keywords or pattern names that never count.
    #[serde(default)]
    pub disabled_indicators: Vec<String>,
    /// Places where findings are ignored.
    #[serde(default)]
    pub exceptions: Vec<Exception>,
    #[serde(default)]
    pub learning: LearningConfig,
}

/// Learning from each site's own traffic: which keywords are ordinary in which
/// parameter, and how each sender has behaved.
#[derive(Debug, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct LearningConfig {
    pub enabled: bool,
    /// File the learned state is kept in across restarts. Without it, learning
    /// starts from nothing every time.
    pub state_file: Option<String>,
    /// Length of one learning window. Something is learned for a parameter once
    /// enough different senders have shown it in enough windows.
    pub window_minutes: u64,
    /// How a sender is told apart, in order of preference. Empty: by client
    /// address. Needed behind a CDN or a proxy, where many users share one.
    pub source_identifiers: Vec<waf_waap::source_id::IdentifierConfig>,
    /// Senders whose traffic is taken as ordinary on sight.
    pub trusted_sources: Option<TrustedSourcesConfig>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct TrustedSourcesConfig {
    /// How many different trusted senders must show something before it is
    /// learned.
    #[serde(default = "one")]
    pub min_sources: usize,
    pub sources: Vec<TrustedSource>,
}

fn one() -> usize {
    1
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct TrustedSource {
    /// `source_ip` or `x_forwarded_for` (a network), `oauth2_proxy_cookie` or
    /// `sm_user_header` (a regular expression).
    pub kind: String,
    pub value: String,
}

impl Default for LearningConfig {
    fn default() -> Self {
        Self { enabled: true, state_file: None, window_minutes: 120, source_identifiers: Vec::new(), trusted_sources: None }
    }
}

fn default_max_body() -> usize {
    1024 * 1024
}

/// Our names for the kinds of trusted source, to open-appsec's.
fn trusted_policy(cfg: &TrustedSourcesConfig) -> Result<waf_waap::indicators::trusted_sources::TrustedSourcesPolicy, String> {
    use waf_waap::indicators::trusted_sources::{Identifier, TrustedSourcesPolicy};
    let identifiers = cfg
        .sources
        .iter()
        .map(|source| {
            let kind = match source.kind.as_str() {
                "source_ip" => "Source IP",
                "x_forwarded_for" => "X-Forwarded-For",
                "oauth2_proxy_cookie" => "Cookie:_oauth2_proxy",
                "sm_user_header" => "Header:sm_user",
                other => {
                    return Err(format!(
                        "waap.learning.trusted_sources: unknown kind '{other}' (use source_ip, x_forwarded_for, oauth2_proxy_cookie, sm_user_header)"
                    ))
                }
            };
            Ok(Identifier { source_identifier: kind.into(), value: source.value.clone() })
        })
        .collect::<Result<_, String>>()?;
    if cfg.min_sources == 0 {
        return Err("waap.learning.trusted_sources.min_sources must be at least 1".into());
    }
    Ok(TrustedSourcesPolicy { identifiers, num_of_sources: cfg.min_sources })
}

/// What was found in a request, in the form the log and the rules use.
#[derive(Debug, Clone)]
pub struct Verdict {
    /// 0 (nothing) to 100 (certain attack).
    pub score: u8,
    pub threat: ThreatLevel,
    pub location: String,
    pub param: String,
    pub attack_types: Vec<String>,
    pub keywords: Vec<String>,
}

impl From<Hit> for Verdict {
    fn from(hit: Hit) -> Self {
        Self {
            score: (hit.final_score * 10.0).round().clamp(0.0, 100.0) as u8,
            threat: hit.threat,
            location: hit.location,
            param: hit.param,
            attack_types: hit.finding.attack_types.into_iter().collect(),
            keywords: hit.finding.keywords,
        }
    }
}

pub struct Waap {
    model: Model,
    tuning: Tuning,
    pub mode: Mode,
    sensitivity: Sensitivity,
    pub max_body_bytes: usize,
    pub beyond_limit: BeyondLimit,
    /// What each site has learned, by site name. Empty when learning is off.
    learning: HashMap<String, Learning>,
    state_file: Option<String>,
    pub source_identifiers: waf_waap::source_id::SourceIdentifiers,
}

impl Waap {
    /// `sites` are the names of the sites that will be inspected.
    pub fn load(cfg: &WaapConfig, sites: &[String]) -> Result<Self, String> {
        let model = Model::load(&cfg.model).map_err(|e| format!("waap.model: {e}"))?;
        let tuning = Tuning {
            disabled_attack_types: cfg.disabled_attack_types.iter().cloned().collect(),
            disabled_indicators: cfg.disabled_indicators.iter().cloned().collect(),
            exceptions: cfg.exceptions.clone(),
        };
        tuning.check(&model).map_err(|e| format!("waap: {e}"))?;

        let mut learning = HashMap::new();
        if cfg.learning.enabled {
            if cfg.learning.window_minutes == 0 {
                return Err("waap.learning.window_minutes must be at least 1".into());
            }
            let saved: serde_json::Value = match &cfg.learning.state_file {
                Some(path) => match std::fs::read_to_string(path) {
                    Ok(text) => serde_json::from_str(&text).map_err(|e| format!("waap.learning.state_file {path}: {e}"))?,
                    // nothing learned yet
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => serde_json::Value::Null,
                    Err(e) => return Err(format!("waap.learning.state_file {path}: {e}")),
                },
                None => serde_json::Value::Null,
            };
            let trusted_sources = cfg.learning.trusted_sources.as_ref().map(trusted_policy).transpose()?;
            for site in sites {
                let config = waf_waap::indicators::Config {
                    interval_minutes: cfg.learning.window_minutes,
                    trusted_sources: trusted_sources.clone(),
                    ..Default::default()
                };
                let state = Learning::new(&model, config).map_err(|e| format!("waap.learning: {e}"))?;
                if let Some(saved) = saved.get(site) {
                    state.load(saved).map_err(|e| format!("waap.learning.state_file, site {site}: {e}"))?;
                }
                learning.insert(site.clone(), state);
            }
        }
        Ok(Self {
            model,
            tuning,
            mode: cfg.mode,
            sensitivity: cfg.sensitivity,
            max_body_bytes: cfg.max_body_bytes,
            beyond_limit: cfg.beyond_limit,
            learning,
            state_file: cfg.learning.state_file.clone(),
            source_identifiers: waf_waap::source_id::SourceIdentifiers::new(&cfg.learning.source_identifiers)
                .map_err(|e| format!("waap.learning.source_identifiers: {e}"))?,
        })
    }

    pub fn learns(&self) -> bool {
        !self.learning.is_empty()
    }

    /// Closes learning windows that are due. True if any site closed one.
    pub fn tick(&self, since_start: Duration) -> bool {
        self.learning.values().fold(false, |closed, site| site.tick(since_start) | closed)
    }

    /// Writes what was learned to the state file, if one is configured.
    pub fn save(&self) -> Result<(), String> {
        let Some(path) = &self.state_file else {
            return Ok(());
        };
        let state: serde_json::Map<String, serde_json::Value> = self.learning.iter().map(|(site, learned)| (site.clone(), learned.save())).collect();
        // written beside the file and moved over it, so a crash never leaves half a file
        let partial = format!("{path}.tmp");
        std::fs::write(&partial, serde_json::Value::Object(state).to_string()).map_err(|e| format!("write {partial}: {e}"))?;
        std::fs::rename(&partial, path).map_err(|e| format!("rename {partial}: {e}"))
    }

    pub fn model_version(&self) -> &str {
        &self.model.version
    }

    /// Whether a finding of this level is refused in prevent mode.
    pub fn refuses(&self, threat: ThreatLevel) -> bool {
        match self.sensitivity {
            Sensitivity::Low => threat >= ThreatLevel::High,
            Sensitivity::Medium => threat >= ThreatLevel::Medium,
            Sensitivity::High => threat >= ThreatLevel::Low,
        }
    }

    /// The URL, headers and cookies.
    pub fn inspect_head<'h>(&self, origin: &Origin, headers: impl Iterator<Item = (&'h [u8], &'h [u8])> + Clone) -> Option<Verdict> {
        engine::inspect(&self.model, &self.tuning, self.learning.get(origin.site), origin, Part::Head { headers }).map(Verdict::from)
    }

    pub fn inspect_body(&self, origin: &Origin, content_type: Option<&[u8]>, body: &[u8]) -> Option<Verdict> {
        let part: Part<'_, std::iter::Empty<(&[u8], &[u8])>> = Part::Body { content_type, data: body };
        engine::inspect(&self.model, &self.tuning, self.learning.get(origin.site), origin, part).map(Verdict::from)
    }
}
