//! Content inspection: connects the `waf-waap` engine to the proxy. The engine
//! judges what a request contains; this decides what to do about it.

use serde::Deserialize;
use arc_swap::ArcSwap;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use waf_waap::engine::{self, Exception, Hit, Inspector, Learning, Origin, Part, Tuning};
use waf_waap::content_encoding::{Decoder, Encoding, Stop};
use waf_waap::model::{Model, ThreatLevel};
use waf_waap::util::may_be_compressed;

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
    /// Milliseconds the URL, headers and cookies may take. Ordinary ones take
    /// microseconds; ones built to be slow, such as a header that is a list
    /// of thousands of items, would otherwise take seconds.
    pub per_head_ms: u64,
    /// What happens to a request not read through in that time: `refuse` it,
    /// with 413 for a body and 431 for a head, or `pass` the rest unread.
    pub when_exceeded: Exceeded,
}

impl Default for TimeConfig {
    fn default() -> Self {
        Self { per_request_ms: 250, per_megabyte_ms: 100, per_head_ms: 50, when_exceeded: Exceeded::Refuse }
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

/// What a compressed body is taken to unpack to, for the time it is given.
const UNPACKED_SHARE: usize = 4;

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
#[derive(Clone, Copy)]
pub struct SiteInspection {
    tuning: &'static Tuning,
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

/// Each distinct tuning, kept for the life of the process: an inspection that
/// reads a body as it arrives holds on to its tuning past any reload. Sites
/// change their tuning seldom, and each is a few lists.
fn intern(tuning: Tuning) -> &'static Tuning {
    static KEPT: Mutex<Vec<&'static Tuning>> = Mutex::new(Vec::new());
    let mut kept = KEPT.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(known) = kept.iter().find(|t| ***t == tuning) {
        return known;
    }
    let leaked: &'static Tuning = Box::leak(Box::new(tuning));
    kept.push(leaked);
    leaked
}

/// What the sites learn from their own traffic. A site's state is made with
/// its first inspected request: it holds a copy of the model's score tables,
/// a few megabytes, which sites without traffic need not have.
struct Learner {
    window_minutes: u64,
    trusted_sources: Option<waf_waap::indicators::trusted_sources::TrustedSourcesPolicy>,
    sites: ArcSwap<HashMap<String, Arc<Learning>>>,
    /// What was saved for sites not inspected since the start.
    saved: Mutex<serde_json::Map<String, serde_json::Value>>,
}

pub struct Waap {
    model: Model,
    cfg: WaapConfig,
    /// Requests of no site.
    fleet: SiteInspection,
    /// By site name; swapped when the sites change.
    sites: ArcSwap<HashMap<String, SiteInspection>>,
    pub mode: Mode,
    pub time: TimeConfig,
    learner: Option<Learner>,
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
        let learner = match cfg.learning.enabled {
            false => None,
            true => {
                if cfg.learning.window_minutes == 0 {
                    return Err("waap.learning.window_minutes must be at least 1".into());
                }
                let saved = match &cfg.learning.state_file {
                    Some(path) => match std::fs::read_to_string(path) {
                        Ok(text) => serde_json::from_str(&text).map_err(|e| format!("waap.learning.state_file {path}: {e}"))?,
                        // nothing learned yet
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => serde_json::Map::new(),
                        Err(e) => return Err(format!("waap.learning.state_file {path}: {e}")),
                    },
                    None => serde_json::Map::new(),
                };
                Some(Learner {
                    window_minutes: cfg.learning.window_minutes,
                    trusted_sources: cfg.learning.trusted_sources.as_ref().map(trusted_policy).transpose()?,
                    sites: ArcSwap::default(),
                    saved: Mutex::new(saved),
                })
            }
        };
        let mut waap = Self {
            fleet: SiteInspection { tuning: intern(Tuning::default()), sensitivity: cfg.sensitivity, max_body_bytes: cfg.max_body_bytes, beyond_limit: cfg.beyond_limit },
            model,
            cfg: cfg.clone(),
            sites: ArcSwap::default(),
            mode: cfg.mode,
            time: cfg.time.clone(),
            learner,
            state_file: cfg.learning.state_file.clone(),
            budget: cfg.budget.clone(),
            spent: PerSecond::default(),
            reserve: PerSecond::default(),
            started: std::time::Instant::now(),
            source_identifiers: waf_waap::source_id::SourceIdentifiers::new(&cfg.learning.source_identifiers)
                .map_err(|e| format!("waap.learning.source_identifiers: {e}"))?,
        };
        waap.fleet = waap.inspection(&Default::default()).map_err(|e| format!("waap: {e}"))?;
        waap.set_sites(waap.inspections(sites)?);
        Ok(waap)
    }

    fn inspection(&self, own: &crate::site::SiteWaap) -> Result<SiteInspection, String> {
        let cfg = &self.cfg;
        let tuning = Tuning {
            disabled_attack_types: own.disabled_attack_types.as_ref().unwrap_or(&cfg.disabled_attack_types).iter().cloned().collect(),
            disabled_indicators: own.disabled_indicators.as_ref().unwrap_or(&cfg.disabled_indicators).iter().cloned().collect(),
            exceptions: own.exceptions.clone().unwrap_or_else(|| cfg.exceptions.clone()),
            monitoring: own.monitoring.as_ref().unwrap_or(&cfg.monitoring).iter().cloned().collect(),
        };
        tuning.check(&self.model)?;
        Ok(SiteInspection {
            tuning: intern(tuning),
            sensitivity: own.sensitivity.unwrap_or(cfg.sensitivity),
            max_body_bytes: own.max_body_bytes.unwrap_or(cfg.max_body_bytes),
            beyond_limit: own.beyond_limit.unwrap_or(cfg.beyond_limit),
        })
    }

    /// How each of `sites` is inspected, checked against the model.
    pub fn inspections(&self, sites: &[(String, crate::site::SiteWaap)]) -> Result<HashMap<String, SiteInspection>, String> {
        sites.iter().map(|(site, own)| Ok((site.clone(), self.inspection(own).map_err(|e| format!("site {site}: waap: {e}"))?))).collect()
    }

    /// The sites from now on. What sites that are gone had learned goes with them.
    pub fn set_sites(&self, sites: HashMap<String, SiteInspection>) {
        if let Some(learner) = &self.learner {
            learner.saved.lock().unwrap_or_else(|e| e.into_inner()).retain(|site, _| sites.contains_key(site));
            let kept: HashMap<String, Arc<Learning>> = learner.sites.load().iter().filter(|(site, _)| sites.contains_key(*site)).map(|(s, l)| (s.clone(), l.clone())).collect();
            learner.sites.store(Arc::new(kept));
        }
        self.sites.store(Arc::new(sites));
    }

    /// What `site` has learned, made with its first inspected request.
    fn learned(&self, site: &str) -> Option<Arc<Learning>> {
        let learner = self.learner.as_ref()?;
        if let Some(known) = learner.sites.load().get(site) {
            return Some(known.clone());
        }
        if !self.sites.load().contains_key(site) {
            return None;
        }
        // the saved state is taken under its lock, so a site is made once
        let mut saved = learner.saved.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(known) = learner.sites.load().get(site) {
            return Some(known.clone());
        }
        let config = waf_waap::indicators::Config { interval_minutes: learner.window_minutes, trusted_sources: learner.trusted_sources.clone(), ..Default::default() };
        let state = Learning::new(&self.model, config).ok()?;
        if let Some(before) = saved.remove(site) {
            if let Err(e) = state.load(&before) {
                log::warn!("content inspection: what {site} had learned is not read again: {e}");
            }
        }
        let state = Arc::new(state);
        let mut sites = HashMap::clone(&learner.sites.load());
        sites.insert(site.to_string(), state.clone());
        learner.sites.store(Arc::new(sites));
        Some(state)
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
        self.learner.is_some()
    }

    /// Closes learning windows that are due. True if any site closed one.
    pub fn tick(&self, since_start: Duration) -> bool {
        let Some(learner) = &self.learner else { return false };
        learner.sites.load().values().fold(false, |closed, site| site.tick(since_start) | closed)
    }

    /// Writes what was learned to the state file, if one is configured.
    pub fn save(&self) -> Result<(), String> {
        let Some(path) = &self.state_file else {
            return Ok(());
        };
        let Some(learner) = &self.learner else { return Ok(()) };
        let mut state = learner.saved.lock().unwrap_or_else(|e| e.into_inner()).clone();
        state.extend(learner.sites.load().iter().map(|(site, learned)| (site.clone(), learned.save())));
        // written beside the file and moved over it, so a crash never leaves half a file
        let partial = format!("{path}.tmp");
        std::fs::write(&partial, serde_json::Value::Object(state).to_string()).map_err(|e| format!("write {partial}: {e}"))?;
        std::fs::rename(&partial, path).map_err(|e| format!("rename {partial}: {e}"))
    }

    pub fn model_version(&self) -> &str {
        &self.model.version
    }

    /// How `site`'s requests are inspected.
    pub fn of(&self, site: &str) -> SiteInspection {
        self.sites.load().get(site).copied().unwrap_or(self.fleet)
    }

    /// What the URL, headers and cookies hold, and whether they were read
    /// through in the time a head may take.
    pub fn inspect_head<'h>(&self, origin: &Origin, headers: impl Iterator<Item = (&'h [u8], &'h [u8])> + Clone) -> (Option<Verdict>, bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(self.time.per_head_ms);
        let origin = Origin { deadline: Some(deadline), ..*origin };
        let inspected = engine::inspect_part(&self.model, self.of(origin.site).tuning, self.learned(origin.site).as_deref(), &origin, Part::Head { headers });
        (inspected.hit.map(Verdict::from), inspected.complete)
    }

    /// How long inspection may have spent on a request once `bytes` of its
    /// body have been read.
    pub fn time_allowed(&self, bytes: usize) -> std::time::Duration {
        let per_megabyte = u128::from(self.time.per_megabyte_ms) * bytes as u128 / (1 << 20) as u128;
        std::time::Duration::from_millis(self.time.per_request_ms.saturating_add(u64::try_from(per_megabyte).unwrap_or(u64::MAX)))
    }

    /// How many bytes a piece of the body counts for in `time_allowed`. What is
    /// read of a compressed one is what it unpacks to, several times as much;
    /// the factor is fixed, so one that unpacks without end gains no more time.
    pub fn weight(encoding: &Encoding, bytes: usize) -> usize {
        if matches!(encoding, Encoding::Packed(_)) { bytes.saturating_mul(UNPACKED_SHARE) } else { bytes }
    }

    /// An inspection of a body that is read as it arrives, for bodies larger
    /// than can be held back whole; `start` is how it begins. It reads without
    /// what the site has learned: that needs the request's own strings, which
    /// do not outlive the call that inspects.
    pub fn body_stream(&'static self, site: &str, path: &str, content_type: Option<&[u8]>, encoding: &Encoding, start: &[u8]) -> BodyStream {
        let inspector = || {
            let mut inspector = Inspector::new(&self.model, self.of(site).tuning, path);
            if let Some(content_type) = content_type {
                inspector.content_type(content_type);
            }
            inspector
        };
        let decoder = match encoding {
            Encoding::Packed(codings) => Decoder::new(codings).ok(),
            _ => None,
        };
        let unreadable = *encoding != Encoding::Plain && decoder.is_none();
        let as_sent = (decoder.is_some() && !may_be_compressed(start)).then(inspector);
        BodyStream { state: std::sync::Mutex::new(StreamState { inspector: inspector(), as_sent, decoder, unreadable }) }
    }

    /// What the body holds, and how far it was read before `origin.deadline`.
    /// `whole` is false when `body` is only its beginning.
    ///
    /// A compressed body is read as the origin would read it, and as it was
    /// sent, for an origin that takes no notice of `Content-Encoding`; unless
    /// it starts like gzip or zlib, which the engine unpacks by itself.
    pub fn inspect_body(&'static self, origin: &Origin, content_type: Option<&[u8]>, encoding: &Encoding, body: &[u8], whole: bool) -> (Option<Verdict>, Read) {
        let inspect = |data: &[u8]| {
            let part: Part<'_, std::iter::Empty<(&[u8], &[u8])>> = Part::Body { content_type, data };
            let inspected = engine::inspect_part(&self.model, self.of(origin.site).tuning, self.learned(origin.site).as_deref(), origin, part);
            (inspected.hit.map(Verdict::from), if inspected.complete { Read::All } else { Read::OutOfTime })
        };
        let codings = match encoding {
            Encoding::Plain => return inspect(body),
            Encoding::Unknown => return (inspect(body).0, self.unreadable(origin)),
            Encoding::Packed(codings) => codings,
        };
        let (limit, mut unpacked) = (self.of(origin.site).max_body_bytes, Vec::new());
        let result = Decoder::new(codings).and_then(|mut decoder| {
            decoder.push(body, origin.deadline, &mut |piece| {
                if unpacked.len() + piece.len() > limit {
                    return Err(Stop::Full);
                }
                unpacked.extend_from_slice(piece);
                Ok(())
            })?;
            if whole { decoder.finish() } else { Ok(()) }
        });
        let (mut found, mut read) = match result {
            // Too large to unpack in memory: read as it unpacks
            Err(Stop::Full) => {
                drop(unpacked);
                let path = origin.uri.split('?').next().unwrap_or_default();
                let mut stream = self.body_stream(origin.site, path, content_type, encoding, body);
                let deadline = origin.deadline.unwrap_or_else(|| std::time::Instant::now() + self.time_allowed(body.len()));
                let mut read = stream.push(body, deadline);
                if whole && read == Read::All {
                    read = stream.finish(deadline);
                }
                return (stream.worst(), if read == Read::Unreadable { self.unreadable(origin) } else { read });
            }
            Ok(()) => inspect(&unpacked),
            Err(Stop::Late) => (inspect(&unpacked).0, Read::OutOfTime),
            Err(Stop::Corrupt) => (inspect(&unpacked).0, self.unreadable(origin)),
        };
        if read != Read::All || !may_be_compressed(body) {
            let (as_sent, as_sent_read) = inspect(body);
            if as_sent.as_ref().map(|v| v.score) > found.as_ref().map(|v| v.score) {
                found = as_sent;
            }
            if read == Read::All {
                read = as_sent_read;
            }
        }
        (found, read)
    }

    /// `Read::Unreadable`, unless nothing is read at the request's path anyway.
    fn unreadable(&self, origin: &Origin) -> Read {
        let path = origin.uri.split('?').next().unwrap_or_default();
        if Inspector::new(&self.model, self.of(origin.site).tuning, path).skips() { Read::All } else { Read::Unreadable }
    }
}

/// How far a body was read.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Read {
    All,
    /// The deadline came first.
    OutOfTime,
    /// It is in a `Content-Encoding` that is not known, or is not what its
    /// `Content-Encoding` says.
    Unreadable,
}

/// See `Waap::body_stream`.
pub struct BodyStream {
    /// Only ever reached through `&mut self`, so never locked: the mutex is
    /// there because a request's state has to be `Sync`, and parsers are not.
    state: std::sync::Mutex<StreamState>,
}

struct StreamState {
    /// Reads the body, unpacked if it has to be.
    inspector: Inspector<'static>,
    /// Reads a compressed body as it was sent; see `Waap::inspect_body`.
    as_sent: Option<Inspector<'static>>,
    decoder: Option<Decoder>,
    unreadable: bool,
}

impl StreamState {
    fn read(&self) -> Read {
        if self.inspector.skips() {
            Read::All
        } else if self.unreadable {
            Read::Unreadable
        } else if self.inspector.out_of_time() || self.as_sent.as_ref().is_some_and(|i| i.out_of_time()) {
            Read::OutOfTime
        } else {
            Read::All
        }
    }
}

impl BodyStream {
    fn state(&mut self) -> &mut StreamState {
        self.state.get_mut().unwrap_or_else(|e| e.into_inner())
    }

    /// Reads the next piece of the body, until `deadline` at most.
    pub fn push(&mut self, data: &[u8], deadline: std::time::Instant) -> Read {
        let state = self.state();
        let StreamState { inspector, as_sent, decoder, unreadable } = state;
        inspector.set_deadline(Some(deadline));
        // nothing is read on an excepted path, so nothing is unpacked either
        if inspector.skips() {
            return Read::All;
        }
        if let Some(as_sent) = as_sent {
            as_sent.set_deadline(Some(deadline));
            as_sent.body(data);
        }
        match decoder {
            None => inspector.body(data),
            Some(decoder) => {
                let result = decoder.push(data, Some(deadline), &mut |piece| {
                    inspector.body(piece);
                    if inspector.out_of_time() { Err(Stop::Late) } else { Ok(()) }
                });
                match result {
                    Ok(()) => {}
                    Err(Stop::Corrupt) => *unreadable = true,
                    Err(Stop::Late | Stop::Full) => return Read::OutOfTime,
                }
            }
        }
        state.read()
    }

    /// The body has ended: the parsers finish what they were reading.
    pub fn finish(&mut self, deadline: std::time::Instant) -> Read {
        let state = self.state();
        for inspector in std::iter::once(&mut state.inspector).chain(&mut state.as_sent) {
            inspector.set_deadline(Some(deadline));
            inspector.end_body();
        }
        state.unreadable |= state.decoder.as_ref().is_some_and(|decoder| decoder.finish().is_err());
        state.read()
    }

    /// The worst value read so far.
    pub fn worst(&mut self) -> Option<Verdict> {
        let state = self.state();
        let hits = [state.inspector.worst(), state.as_sent.as_ref().and_then(|i| i.worst())];
        hits.into_iter().flatten().max_by(|a, b| a.final_score.total_cmp(&b.final_score)).cloned().map(Verdict::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::Instant;

    const ATTACK: &[u8] = br#"{"q":"1' UNION SELECT username,password FROM users--"}"#;
    const ORDINARY: &[u8] = br#"{"name":"Anna","note":"Leave it at the door, please."}"#;
    const JSON: Option<&[u8]> = Some(b"application/json");

    fn waap(more: &str) -> &'static Waap {
        let models = concat!(env!("CARGO_MANIFEST_DIR"), "/../../training/models");
        let config = format!("model: {models}/waap.data\nengine: trees\ntrees: {models}/waap-trees.json\nlearning: {{ enabled: false }}\n{more}");
        Box::leak(Box::new(Waap::load(&serde_yaml::from_str(&config).unwrap(), &[]).unwrap()))
    }

    fn pack(kind: &str, data: &[u8]) -> Vec<u8> {
        let level = flate2::Compression::default();
        match kind {
            "gzip" => {
                let mut e = flate2::write::GzEncoder::new(Vec::new(), level);
                e.write_all(data).unwrap();
                e.finish().unwrap()
            }
            "zlib" => {
                let mut e = flate2::write::ZlibEncoder::new(Vec::new(), level);
                e.write_all(data).unwrap();
                e.finish().unwrap()
            }
            "raw deflate" => {
                let mut e = flate2::write::DeflateEncoder::new(Vec::new(), level);
                e.write_all(data).unwrap();
                e.finish().unwrap()
            }
            "br" => {
                let mut out = Vec::new();
                brotli::CompressorWriter::new(&mut out, 4096, 5, 22).write_all(data).unwrap();
                out
            }
            "zstd" => zstd::encode_all(data, 3).unwrap(),
            other => panic!("{other}"),
        }
    }

    const KINDS: [(&str, &str); 5] = [("gzip", "gzip"), ("deflate", "zlib"), ("deflate", "raw deflate"), ("br", "br"), ("zstd", "zstd")];

    fn encoding(header: &str) -> Encoding {
        Encoding::of([header.as_bytes()].into_iter())
    }

    fn soon() -> Instant {
        // unoptimised code is slow: what is tested is not the time
        Instant::now() + Duration::from_secs(120)
    }

    /// Whether a body held back whole is refused for what it holds, and how far it was read.
    fn whole(waap: &'static Waap, header: &str, body: &[u8]) -> (bool, Read) {
        let origin = Origin { uri: "/api/search?page=1", host: "shop.example", site: "shop", deadline: Some(soon()), ..Default::default() };
        let (found, read) = waap.inspect_body(&origin, JSON, &encoding(header), body, true);
        (found.is_some_and(|found| waap.of("shop").refuses(found.threat)), read)
    }

    /// The same for one read as it arrives.
    fn streamed(waap: &'static Waap, header: &str, body: &[u8], cut: usize) -> (bool, Read) {
        let mut stream = waap.body_stream("shop", "/api/search", JSON, &encoding(header), body);
        let mut read = Read::All;
        for piece in body.chunks(cut) {
            read = stream.push(piece, soon());
            if read != Read::All {
                break;
            }
        }
        if read == Read::All {
            read = stream.finish(soon());
        }
        (stream.worst().is_some_and(|found| waap.of("shop").refuses(found.threat)), read)
    }

    /// Words that compress, but not to nothing, so that the attack behind them
    /// is not left readable in the compressed body.
    fn padded(words: usize) -> Vec<u8> {
        let pad: String = (0..words as u32).map(|n| ["red ", "blue ", "green ", "tree ", "house "][(n.wrapping_mul(2_654_435_761) >> 16) as usize % 5]).collect();
        [format!(r#"{{"pad":"{pad}","#).as_bytes(), &ATTACK[1..]].concat()
    }

    #[test]
    fn an_attack_is_found_in_every_content_encoding() {
        let waap = waap("");
        assert_eq!(whole(waap, "", ATTACK), (true, Read::All));
        for (header, kind) in KINDS {
            for body in [ATTACK.to_vec(), padded(500)] {
                let packed = pack(kind, &body);
                assert_eq!(whole(waap, header, &packed), (true, Read::All), "{kind}, {} bytes", body.len());
                for cut in [5, 1000] {
                    assert_eq!(streamed(waap, header, &packed, cut), (true, Read::All), "{kind}, {} bytes, streamed by {cut}", body.len());
                }
            }
            let packed = pack(kind, ORDINARY);
            assert_eq!(whole(waap, header, &packed), (false, Read::All), "{kind}, ordinary");
            assert_eq!(streamed(waap, header, &packed, 7), (false, Read::All), "{kind}, ordinary, streamed");
        }
    }

    #[test]
    fn an_attack_is_found_under_two_encodings_and_in_a_second_stream() {
        let waap = waap("");
        let twice = pack("br", &pack("gzip", ATTACK));
        assert_eq!(whole(waap, "gzip, br", &twice), (true, Read::All));
        for kind in ["gzip", "zstd"] {
            let (start, end) = ATTACK.split_at(5);
            let two = [pack(kind, start), pack(kind, end)].concat();
            assert_eq!(whole(waap, kind, &two), (true, Read::All), "{kind}");
            assert_eq!(streamed(waap, kind, &two, 9), (true, Read::All), "{kind}, streamed");
        }
    }

    #[test]
    fn an_attack_far_into_what_a_small_body_unpacks_to_is_found() {
        let waap = waap("max_body_bytes: 65536\n");
        let body = padded(40_000);
        assert!(body.len() > 2 * 65536);
        for (header, kind) in KINDS {
            assert_eq!(whole(waap, header, &pack(kind, &body)), (true, Read::All), "{kind}");
        }
    }

    #[test]
    fn a_body_that_cannot_be_unpacked_is_unreadable() {
        let waap = waap("exceptions:\n  - { path: /metrics/ }\n");
        for header in ["snappy", "compress", "gzip, xz"] {
            assert_eq!(whole(waap, header, ORDINARY), (false, Read::Unreadable), "{header}");
            assert_eq!(streamed(waap, header, ORDINARY, 7), (false, Read::Unreadable), "{header}");
        }
        for (header, kind) in KINDS {
            let packed = pack(kind, ORDINARY);
            let short = &packed[..packed.len() - 1];
            assert_eq!(whole(waap, header, short), (false, Read::Unreadable), "{kind} cut short");
            assert_eq!(streamed(waap, header, short, 7), (false, Read::Unreadable), "{kind} cut short, streamed");
            // an origin that takes no notice of the header reads it as it is
            assert_eq!(whole(waap, header, ATTACK), (true, Read::Unreadable), "{kind} that is not");
        }
        // names that are no compression, and no body at all
        for header in ["identity", "utf-8", "aws-chunked"] {
            assert_eq!(whole(waap, header, ORDINARY), (false, Read::All), "{header}");
            assert_eq!(whole(waap, header, ATTACK), (true, Read::All), "{header}");
        }
        assert_eq!(whole(waap, "br", b""), (false, Read::All));
        // where nothing is read, nothing has to be readable
        let origin = Origin { uri: "/metrics/push", site: "shop", deadline: Some(soon()), ..Default::default() };
        assert_eq!(waap.inspect_body(&origin, None, &encoding("snappy"), b"\x01\x02", true).1, Read::All);
    }

    #[test]
    fn a_small_body_that_unpacks_to_gigabytes_runs_out_of_time() {
        let waap = waap("");
        for (header, kind) in KINDS {
            let bomb = pack(kind, &vec![b' '; 64 << 20]);
            let started = Instant::now();
            let deadline = started + Duration::from_millis(100);
            let origin = Origin { uri: "/", site: "shop", deadline: Some(deadline), ..Default::default() };
            assert_eq!(waap.inspect_body(&origin, JSON, &encoding(header), &bomb, true).1, Read::OutOfTime, "{kind}");
            assert!(started.elapsed() < Duration::from_secs(5), "{kind}");
        }
    }

    #[test]
    fn a_compressed_body_has_time_for_what_it_unpacks_to() {
        let waap = waap("");
        let megabyte = 1 << 20;
        let allowed = |header: &str| waap.time_allowed(Waap::weight(&encoding(header), megabyte));
        assert_eq!(allowed(""), Duration::from_millis(350));
        assert_eq!(allowed("snappy"), Duration::from_millis(350));
        assert_eq!(allowed("br"), Duration::from_millis(650));
    }

    #[test]
    fn the_beginning_of_a_body_is_not_taken_for_a_damaged_one() {
        let waap = waap("");
        let origin = Origin { uri: "/", site: "shop", deadline: Some(soon()), ..Default::default() };
        for (header, kind) in KINDS {
            let packed = pack(kind, &padded(5000));
            assert_eq!(waap.inspect_body(&origin, JSON, &encoding(header), &packed[..packed.len() / 2], false).1, Read::All, "{kind}");
        }
    }
}
