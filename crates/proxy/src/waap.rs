//! Content inspection: connects the `waf-waap` engine to the proxy. The engine
//! judges what a request contains; this decides what to do about it.

use serde::Deserialize;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use waf_waap::engine::{self, Exception, Hit, Inspector, Learning, Origin, Part, Tuning};
use waf_waap::model::{Model, ThreatLevel};

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Default, schemars::JsonSchema)]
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

/// What scores a value the signatures found something in.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Default, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Engine {
    /// The model's score table.
    #[default]
    Scores,
    /// Gradient-boosted trees (`waap.trees`), which read the table's score
    /// along with the value's shape.
    Trees,
}

/// How bad a request has to look before it is refused.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Default, schemars::JsonSchema)]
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
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Default, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BeyondLimit {
    /// It is read as it arrives, by the same parsers that read the start of
    /// the body, so a field behind any amount of padding is read as it would
    /// be without. It is forwarded piece by piece, each once it has been read.
    #[default]
    Scan,
    /// It passes unread.
    Pass,
    /// Bodies that large are refused with 413.
    Block,
}

#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WaapConfig {
    /// open-appsec model file (`waap.data`).
    pub model: String,
    /// How a value is scored.
    #[serde(default)]
    pub engine: Engine,
    /// The trees' file, for `engine: trees`.
    #[serde(default)]
    pub trees: Option<String>,
    /// Whether findings refuse requests.
    #[serde(default)]
    pub mode: Mode,
    /// How bad a request has to look before it is refused.
    #[serde(default)]
    pub sensitivity: Sensitivity,
    /// Request bodies are held back and fully taken apart up to this size.
    #[serde(default = "default_max_body")]
    pub max_body_bytes: usize,
    /// What happens to the part of a body past `max_body_bytes`.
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
    /// Monitoring products the sites use, whose browser reports are not
    /// scanned: "dynatrace", "tealeaf".
    #[serde(default)]
    pub monitoring: Vec<String>,
    /// Learning what is ordinary on each site.
    #[serde(default)]
    pub learning: LearningConfig,
    /// How many requests inspection may take on, and which ones first.
    #[serde(default)]
    pub budget: BudgetConfig,
    /// How long inspection may spend on one request.
    #[serde(default)]
    pub time: TimeConfig,
}

/// A body can be made costly to take apart: deep nesting, text that keeps the
/// expressions busy. Inspection runs on the proxy's workers, so the time one
/// request may take is capped, counted over all of its body. The cap grows with
/// the size of the body: ordinary content of any size costs far less per
/// megabyte than the allowance, content made to be slow far more.
#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct TimeConfig {
    /// Milliseconds of inspection one request's body may take whatever its
    /// size. Ordinary requests take well under one.
    pub per_request_ms: u64,
    /// And this many more for each megabyte of body read.
    pub per_megabyte_ms: u64,
    /// What happens to a request whose body is not read through in that time:
    /// `refuse` it with 413, or `pass` the rest unread.
    pub when_exceeded: Exceeded,
}

impl Default for TimeConfig {
    fn default() -> Self {
        Self { per_request_ms: 250, per_megabyte_ms: 100, when_exceeded: Exceeded::Refuse }
    }
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Default, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Exceeded {
    /// An attack can sit behind a body made slow to read, so the safe choice.
    #[default]
    Refuse,
    Pass,
}

/// Inspection costs real CPU; under a load larger than the machine can inspect,
/// the requests most likely to carry an attack are inspected first.
#[derive(Debug, Deserialize, Clone, Default, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct BudgetConfig {
    /// Requests per second inspection takes on in full. 0: no limit.
    pub per_second: u64,
    /// Past the budget, requests that carry input (a query, a body) or come
    /// from a client that looks automated may still use this many more per
    /// second. 0: as many as `per_second`.
    pub reserve_per_second: u64,
    /// What happens to a request that carries input when even the reserve is
    /// spent: `pass` it uninspected, or `refuse` it with 503.
    pub when_exhausted: Exhausted,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Default, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Exhausted {
    #[default]
    Pass,
    Refuse,
}

/// Whether a request is inspected.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Selection {
    Inspect,
    /// Not inspected, and why: `allowed` by a rule, `budget` spent, a
    /// `verified` visitor during an attack with nothing to inspect.
    Skip(&'static str),
    /// Turned away: inspection is out of capacity and the request carries input.
    Refuse,
}

impl Selection {
    pub fn name(self) -> &'static str {
        match self {
            Selection::Inspect => "inspected",
            Selection::Skip(why) => why,
            Selection::Refuse => "refused",
        }
    }
}

/// Counts requests per second, without locks.
#[derive(Debug, Default)]
struct PerSecond {
    second: AtomicU64,
    count: AtomicU64,
}

impl PerSecond {
    /// Takes one from this second's allowance, if any is left.
    fn take(&self, limit: u64, now: u64) -> bool {
        if self.second.swap(now, Ordering::Relaxed) != now {
            // a new second; two threads may both reset it, which only errs on the generous side
            self.count.store(0, Ordering::Relaxed);
        }
        self.count.fetch_add(1, Ordering::Relaxed) < limit
    }
}

/// Learning from each site's own traffic: which keywords are ordinary in which
/// parameter, and how each sender has behaved.
#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct LearningConfig {
    /// Learn from the sites' own traffic.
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

#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustedSourcesConfig {
    /// How many different trusted senders must show something before it is
    /// learned.
    #[serde(default = "one")]
    pub min_sources: usize,
    /// The trusted senders.
    pub sources: Vec<TrustedSource>,
}

fn one() -> usize {
    1
}

#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TrustedSource {
    /// `source_ip` or `x_forwarded_for` (a network), `oauth2_proxy_cookie` or
    /// `sm_user_header` (a regular expression).
    pub kind: String,
    /// The network or the expression.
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
    /// The beginning of the value it was found in, decoded as it was scanned.
    pub sample: String,
}

/// How much of a suspicious value is kept.
const SAMPLE_BYTES: usize = 512;

impl From<Hit> for Verdict {
    fn from(hit: Hit) -> Self {
        Self {
            score: (hit.final_score * 10.0).round().clamp(0.0, 100.0) as u8,
            threat: hit.threat,
            location: hit.location,
            param: hit.param,
            attack_types: hit.finding.attack_types.into_iter().collect(),
            sample: {
                let line = &hit.finding.scan.unescaped_line;
                String::from_utf8_lossy(&line[..line.len().min(SAMPLE_BYTES)]).into_owned()
            },
            keywords: hit.finding.keywords,
        }
    }
}

/// How one site's requests are inspected: the `waap` section, with what the
/// site sets differently.
pub struct SiteInspection {
    tuning: Tuning,
    sensitivity: Sensitivity,
    pub max_body_bytes: usize,
    pub beyond_limit: BeyondLimit,
}

impl SiteInspection {
    /// Whether a finding of this level is refused in prevent mode.
    pub fn refuses(&self, threat: ThreatLevel) -> bool {
        match self.sensitivity {
            Sensitivity::Low => threat >= ThreatLevel::High,
            Sensitivity::Medium => threat >= ThreatLevel::Medium,
            Sensitivity::High => threat >= ThreatLevel::Low,
        }
    }
}

pub struct Waap {
    model: Model,
    /// Requests of no site.
    fleet: SiteInspection,
    /// By site name.
    sites: HashMap<String, SiteInspection>,
    pub mode: Mode,
    pub time: TimeConfig,
    /// What each site has learned, by site name. Empty when learning is off.
    learning: HashMap<String, Learning>,
    state_file: Option<String>,
    budget: BudgetConfig,
    spent: PerSecond,
    reserve: PerSecond,
    started: std::time::Instant,
    pub source_identifiers: waf_waap::source_id::SourceIdentifiers,
}

impl Waap {
    /// `sites` are the sites that will be inspected, with where each differs.
    pub fn load(cfg: &WaapConfig, sites: &[(String, crate::site::SiteWaap)]) -> Result<Self, String> {
        let mut model = Model::load(&cfg.model).map_err(|e| format!("waap.model: {e}"))?;
        match (cfg.engine, &cfg.trees) {
            (Engine::Trees, Some(path)) => {
                let trees = waf_waap::trees::Trees::load(path).map_err(|e| format!("waap.trees: {e}"))?;
                log::info!("waap: values scored by {} (line {})", trees.version, trees.line);
                model.trees = Some(trees);
            }
            (Engine::Trees, None) => return Err("waap.engine is trees: set waap.trees to the trees' file".into()),
            (Engine::Scores, _) => {}
        }
        let inspection = |own: &crate::site::SiteWaap| {
            let tuning = Tuning {
                disabled_attack_types: own.disabled_attack_types.as_ref().unwrap_or(&cfg.disabled_attack_types).iter().cloned().collect(),
                disabled_indicators: own.disabled_indicators.as_ref().unwrap_or(&cfg.disabled_indicators).iter().cloned().collect(),
                exceptions: own.exceptions.clone().unwrap_or_else(|| cfg.exceptions.clone()),
                monitoring: own.monitoring.as_ref().unwrap_or(&cfg.monitoring).iter().cloned().collect(),
            };
            tuning.check(&model)?;
            Ok::<_, String>(SiteInspection {
                tuning,
                sensitivity: own.sensitivity.unwrap_or(cfg.sensitivity),
                max_body_bytes: own.max_body_bytes.unwrap_or(cfg.max_body_bytes),
                beyond_limit: own.beyond_limit.unwrap_or(cfg.beyond_limit),
            })
        };
        let fleet = inspection(&Default::default()).map_err(|e| format!("waap: {e}"))?;
        let mut by_site = HashMap::new();
        for (site, own) in sites {
            by_site.insert(site.clone(), inspection(own).map_err(|e| format!("site {site}: waap: {e}"))?);
        }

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
            for site in sites.iter().map(|(name, _)| name) {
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
            fleet,
            sites: by_site,
            mode: cfg.mode,
            time: cfg.time.clone(),
            learning,
            state_file: cfg.learning.state_file.clone(),
            budget: cfg.budget.clone(),
            spent: PerSecond::default(),
            reserve: PerSecond::default(),
            started: std::time::Instant::now(),
            source_identifiers: waf_waap::source_id::SourceIdentifiers::new(&cfg.learning.source_identifiers)
                .map_err(|e| format!("waap.learning.source_identifiers: {e}"))?,
        })
    }

    /// Decides whether a request is inspected. `bot_score` is the request's bot
    /// score, `human` whether a person was seen using the visitor's pages,
    /// `under_attack` whether the shield says the site is being flooded.
    pub fn select(&self, req: &pingora::http::RequestHeader, bot_score: u8, human: bool, under_attack: bool) -> Selection {
        let bodyless = matches!(req.method.as_str(), "GET" | "HEAD" | "OPTIONS");
        let has_body = !bodyless
            || req.headers.contains_key(http::header::TRANSFER_ENCODING)
            || req.headers.get(http::header::CONTENT_LENGTH).is_some_and(|len| len.as_bytes() != b"0");
        let has_input = has_body || req.uri.query().is_some_and(|q| !q.is_empty());
        let suspicious = bot_score < 30;

        // During a flood a visitor a person was seen using, asking for a page with
        // nothing to inspect but its headers, is not worth the time
        if under_attack && human && !has_input && !suspicious {
            return Selection::Skip("verified");
        }
        if self.budget.per_second == 0 {
            return Selection::Inspect;
        }
        let now = self.started.elapsed().as_secs();
        if self.spent.take(self.budget.per_second, now) {
            return Selection::Inspect;
        }
        if has_input || suspicious {
            let reserve = if self.budget.reserve_per_second == 0 { self.budget.per_second } else { self.budget.reserve_per_second };
            if self.reserve.take(reserve, now) {
                return Selection::Inspect;
            }
            if has_input && self.budget.when_exhausted == Exhausted::Refuse {
                return Selection::Refuse;
            }
        }
        Selection::Skip("budget")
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

    /// How `site`'s requests are inspected.
    pub fn of(&self, site: &str) -> &SiteInspection {
        self.sites.get(site).unwrap_or(&self.fleet)
    }

    /// The URL, headers and cookies.
    pub fn inspect_head<'h>(&self, origin: &Origin, headers: impl Iterator<Item = (&'h [u8], &'h [u8])> + Clone) -> Option<Verdict> {
        engine::inspect(&self.model, &self.of(origin.site).tuning, self.learning.get(origin.site), origin, Part::Head { headers }).map(Verdict::from)
    }

    /// How long inspection may have spent on a request once `bytes` of its
    /// body have been read.
    pub fn time_allowed(&self, bytes: usize) -> std::time::Duration {
        let per_megabyte = u128::from(self.time.per_megabyte_ms) * bytes as u128 / (1 << 20) as u128;
        std::time::Duration::from_millis(self.time.per_request_ms.saturating_add(u64::try_from(per_megabyte).unwrap_or(u64::MAX)))
    }

    /// An inspection of a body that is read as it arrives, for bodies larger
    /// than can be held back whole. It reads without what the site has
    /// learned: that needs the request's own strings, which do not outlive the
    /// call that inspects.
    pub fn body_stream(&'static self, site: &str, path: &str, content_type: Option<&[u8]>) -> BodyStream {
        let mut inspector = Inspector::new(&self.model, &self.of(site).tuning, path);
        if let Some(content_type) = content_type {
            inspector.content_type(content_type);
        }
        BodyStream { inspector: std::sync::Mutex::new(inspector) }
    }

    /// What the body holds, and whether it was read through before
    /// `origin.deadline`.
    pub fn inspect_body(&self, origin: &Origin, content_type: Option<&[u8]>, body: &[u8]) -> (Option<Verdict>, bool) {
        let part: Part<'_, std::iter::Empty<(&[u8], &[u8])>> = Part::Body { content_type, data: body };
        let inspected = engine::inspect_part(&self.model, &self.of(origin.site).tuning, self.learning.get(origin.site), origin, part);
        (inspected.hit.map(Verdict::from), inspected.complete)
    }
}

/// See `Waap::body_stream`.
pub struct BodyStream {
    /// Only ever reached through `&mut self`, so never locked: the mutex is
    /// there because a request's state has to be `Sync`, and parsers are not.
    inspector: std::sync::Mutex<Inspector<'static>>,
}

impl BodyStream {
    fn inspector(&mut self) -> &mut Inspector<'static> {
        self.inspector.get_mut().unwrap_or_else(|e| e.into_inner())
    }

    /// Reads the next piece of the body; false if `deadline` came first.
    pub fn push(&mut self, data: &[u8], deadline: std::time::Instant) -> bool {
        let inspector = self.inspector();
        inspector.deadline = Some(deadline);
        inspector.body(data);
        !inspector.out_of_time
    }

    /// The body has ended: the parsers finish what they were reading.
    pub fn finish(&mut self, deadline: std::time::Instant) -> bool {
        let inspector = self.inspector();
        inspector.deadline = Some(deadline);
        inspector.end_body();
        !inspector.out_of_time
    }

    /// The worst value read so far.
    pub fn worst(&mut self) -> Option<Verdict> {
        self.inspector().worst().cloned().map(Verdict::from)
    }
}
