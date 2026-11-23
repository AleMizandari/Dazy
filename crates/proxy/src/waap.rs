//! Content inspection: connects the `waf-waap` engine to the proxy. The engine
//! judges what a request contains; this decides what to do about it.

use serde::Deserialize;
use waf_waap::engine::{Exception, Hit, Inspector, Tuning};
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
}

fn default_max_body() -> usize {
    1024 * 1024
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
            score: (hit.finding.score * 10.0).round().clamp(0.0, 100.0) as u8,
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
}

impl Waap {
    pub fn load(cfg: &WaapConfig) -> Result<Self, String> {
        let model = Model::load(&cfg.model).map_err(|e| format!("waap.model: {e}"))?;
        let tuning = Tuning {
            disabled_attack_types: cfg.disabled_attack_types.iter().cloned().collect(),
            disabled_indicators: cfg.disabled_indicators.iter().cloned().collect(),
            exceptions: cfg.exceptions.clone(),
        };
        tuning.check(&model).map_err(|e| format!("waap: {e}"))?;
        Ok(Self { model, tuning, mode: cfg.mode, sensitivity: cfg.sensitivity, max_body_bytes: cfg.max_body_bytes, beyond_limit: cfg.beyond_limit })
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
    pub fn inspect_head<'h>(&self, path: &str, uri: &[u8], headers: impl Iterator<Item = (&'h [u8], &'h [u8])> + Clone) -> Option<Verdict> {
        let mut inspector = Inspector::new(&self.model, &self.tuning, path);
        inspector.head(uri, headers);
        inspector.into_worst().map(Verdict::from)
    }

    pub fn inspect_body(&self, path: &str, content_type: Option<&[u8]>, body: &[u8]) -> Option<Verdict> {
        let mut inspector = Inspector::new(&self.model, &self.tuning, path);
        if let Some(content_type) = content_type {
            inspector.content_type(content_type);
        }
        inspector.body(body);
        inspector.end_body();
        inspector.into_worst().map(Verdict::from)
    }
}
