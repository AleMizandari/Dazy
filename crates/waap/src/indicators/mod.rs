//! What a site's own traffic teaches about its parameters: which attack
//! keywords are ordinary in which parameter, and which kind of content a
//! parameter holds. Learned keywords are taken out before a value is scored,
//! which is what removes most false alarms.
//!
//! Port of open-appsec's `waap_clib/IndicatorsFiltersManager.{h,cc}` and of
//! what it owns: `KeywordIndicatorFilter`, `TypeIndicatorsFilter`,
//! `KeywordTypeValidator`, `ConfidenceCalculator`, `TrustedSources`,
//! `TrustedSourcesConfidence` and `ScannerDetector`, each in its own module
//! here. `Transaction` ports the callers: `Scanner::getScoreData` in
//! `WaapScanner.cc` and `logParamHit` in `WaapAssetState.cc`.
//!
//! The original can leave the counting to a learning service that gathers the
//! logs of all agents. This is the path of an agent without one (offline, or no
//! remote storage): every window is closed and judged locally, in
//! `Indicators::tick`. Left out with the service: the tuning decisions of the
//! management server, the unified/central logging mode with its Redis queue,
//! and telemetry.
//!
//! One `Indicators` serves a site and is shared by all threads. What was
//! learned sits in a table behind a read-write lock that the request threads
//! only read; the windows being counted sit behind a mutex.

pub mod confidence;
pub mod key;
pub mod keyword_filter;
pub mod scanner_detector;
pub mod trusted_sources;
pub mod type_filter;

use crate::deep_parser::LearnedTypes;
use crate::model::Model;
use confidence::Params;
use keyword_filter::{KeywordIndicatorFilter, LearnedKeywords};
use scanner_detector::ScannerDetector;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;
use trusted_sources::{TrustedSources, TrustedSourcesPolicy};
use type_filter::{LearnedParamTypes, TypeIndicatorFilter};

pub use key::{generate_key, location_from_key, KeyContext};
pub use trusted_sources::Sender;
pub use type_filter::KeywordTypes;

/// Distinct sources learned from, unless configured otherwise.
pub const DEFAULT_SOURCES_LIMIT: usize = 1000;
/// Length of a learning window in minutes, unless configured otherwise.
pub const DEFAULT_INTERVAL_MINUTES: u64 = 120;

const TYPE_FILTER_NAME: &str = "type indicators filter";
const KEYWORDS_FILTER_NAME: &str = "keywords frequency indicators filter";

/// The thresholds of one filter. What is not set keeps open-appsec's default.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FilterConfig {
    /// Sources a key needs within one window (keywords: 3, types: 10).
    pub min_sources: Option<usize>,
    /// Windows a value needs at the nominal pace (5).
    pub min_intervals: Option<usize>,
    /// Share of a key's sources that have to send a value (0.8).
    pub ratio: Option<f64>,
    /// Keep what was learned for good (true).
    pub learn_permanently: Option<bool>,
    /// Bound of the estimated size of a window in bytes (40 MB).
    pub max_memory_usage: Option<usize>,
}

impl FilterConfig {
    fn params(&self, defaults: Params, interval_minutes: u64) -> Params {
        Params {
            min_sources: self.min_sources.unwrap_or(defaults.min_sources),
            min_intervals: self.min_intervals.unwrap_or(defaults.min_intervals),
            interval_minutes,
            ratio_threshold: self.ratio.unwrap_or(defaults.ratio_threshold),
            learn_permanently: self.learn_permanently.unwrap_or(defaults.learn_permanently),
            max_memory_usage: self.max_memory_usage.unwrap_or(defaults.max_memory_usage),
        }
    }
}

/// How learning is set up for a site. Everything has open-appsec's default.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Collect from traffic. When off, what was learned still filters.
    pub learning: bool,
    /// Length of a learning window.
    pub interval_minutes: u64,
    /// Thresholds for learning keywords.
    pub keywords: FilterConfig,
    /// Thresholds for learning the kind of content of a parameter.
    pub types: FilterConfig,
    /// Distinct sources learned from in one window. Sources beyond the limit
    /// are ignored until the window closes, unless they are trusted.
    pub sources_limit: usize,
    /// Sources watched at a time for scanner-like behaviour.
    pub scanner_max_sources: usize,
    /// Who is trusted, if anybody.
    pub trusted_sources: Option<TrustedSourcesPolicy>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            learning: true,
            interval_minutes: DEFAULT_INTERVAL_MINUTES,
            keywords: FilterConfig::default(),
            types: FilterConfig::default(),
            sources_limit: DEFAULT_SOURCES_LIMIT,
            scanner_max_sources: scanner_detector::DEFAULT_MAX_SOURCES,
            trusted_sources: None,
        }
    }
}

/// Who sent a request, as learning sees it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Source {
    /// The identity sources are counted by.
    pub id: String,
    /// The identity it is trusted under, if it is. Can be empty: then the
    /// source is trusted, but what it sends is not logged as trusted.
    pub trusted: Option<String>,
}

impl Source {
    /// A source nobody vouches for.
    pub fn untrusted(id: &str) -> Self {
        Self { id: id.to_string(), trusted: None }
    }
}

/// The identity a source is counted by. One IPv6 host commonly holds a whole
/// /64, so every address in it is one source.
fn counted_as(id: &str) -> String {
    match id.parse::<std::net::Ipv6Addr>() {
        Ok(address) if address.to_ipv4_mapped().is_none() => format!("{}/64", std::net::Ipv6Addr::from(u128::from(address) & u128::MAX << 64)),
        _ => id.to_string(),
    }
}

/// The windows being counted, and everything else that changes with traffic.
struct Learning {
    config: Config,
    keywords: KeywordIndicatorFilter,
    types: TypeIndicatorFilter,
    scanners: ScannerDetector,
    unique_sources: HashSet<String>,
    /// Trusted sources a value needs, `None` without a policy.
    trusted_min_sources: Option<usize>,
    /// When the window in progress is to be closed.
    window_ends: Option<Duration>,
}

/// What the request threads read.
#[derive(Default)]
struct Learned {
    keywords: LearnedKeywords,
    types: LearnedParamTypes,
    trusted_sources: Option<Arc<TrustedSources>>,
}

impl Learned {
    fn should_filter_keyword(&self, key: &str, keyword: &str, keyword_types: &KeywordTypes, ignored: &BTreeSet<String>) -> bool {
        self.keywords.should_filter_keyword(key, keyword)
            || self.types.should_filter_keyword(key, keyword, keyword_types)
            // What was learned for a kind of content holds for every parameter of that kind
            || self.types.param_types(key).iter().any(|param_type| self.keywords.should_filter_keyword(param_type, keyword))
            || ignored.contains(keyword)
    }
}

/// The learned indicator filters of one site.
pub struct Indicators {
    learning: Mutex<Learning>,
    learned: RwLock<Learned>,
    /// Requests' observations that found the learning log busy, waiting for
    /// whoever holds it next.
    inbox: Mutex<Vec<(Vec<Observation>, Source)>>,
    /// Observations recorded in the current window. Learning counts the
    /// different senders that showed something; the same sender showing the
    /// same thing again in the same window changes nothing, and is not taken
    /// to the learning log at all.
    recorded: quick_cache::sync::Cache<u128, ()>,
    recorded_keys: (ahash::RandomState, ahash::RandomState),
    /// Windows closed so far: part of what an observation is remembered by.
    window: std::sync::atomic::AtomicU64,
}

/// Observations remembered per window, to recognise repeats.
const RECORDED_ENTRIES: usize = 512 * 1024;

/// Batches that may wait in the inbox. Past this, under a load the learning log
/// cannot keep up with, further batches are dropped: learning is a statistic
/// over many requests and is not worth stalling the traffic for.
const INBOX_LIMIT: usize = 4096;

impl Indicators {
    pub fn new(config: Config) -> Result<Self, String> {
        let trusted_sources = config.trusted_sources.as_ref().map(TrustedSources::new).transpose()?.map(Arc::new);
        let learning = Learning {
            keywords: KeywordIndicatorFilter::new(config.keywords.params(Params::keywords(), config.interval_minutes)),
            types: TypeIndicatorFilter::new(config.types.params(Params::types(), config.interval_minutes)),
            scanners: ScannerDetector::new(config.scanner_max_sources),
            unique_sources: HashSet::new(),
            trusted_min_sources: trusted_sources.as_ref().map(|trusted| trusted.num_of_sources()),
            window_ends: None,
            config,
        };
        Ok(Self { learning: Mutex::new(learning), learned: RwLock::new(Learned { trusted_sources, ..Learned::default() }), inbox: Mutex::new(Vec::new()),
            recorded: quick_cache::sync::Cache::new(RECORDED_ENTRIES),
            recorded_keys: Default::default(),
            window: Default::default(),
        })
    }

    // A panic elsewhere must not stop a site from being served: the state
    // behind these locks is consistent after every single operation.
    /// The learning log, with whatever waited in the inbox recorded first.
    fn learning(&self) -> MutexGuard<'_, Learning> {
        let mut learning = self.learning.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        self.drain_inbox(&mut learning);
        learning
    }

    fn drain_inbox(&self, learning: &mut Learning) {
        let waiting = std::mem::take(&mut *self.inbox.lock().unwrap_or_else(|poisoned| poisoned.into_inner()));
        for (observations, source) in waiting {
            self.record_locked(learning, observations, &source);
        }
    }

    fn learned(&self) -> RwLockReadGuard<'_, Learned> {
        self.learned.read().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn learned_mut(&self) -> RwLockWriteGuard<'_, Learned> {
        self.learned.write().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Copies what the filters know to where the request threads read it.
    fn publish(&self, learning: &Learning) {
        let keywords = learning.keywords.learned(learning.trusted_min_sources);
        let types = learning.types.learned(learning.trusted_min_sources);
        let mut learned = self.learned_mut();
        learned.keywords = keywords;
        learned.types = types;
    }

    /// Copies what trusted sources taught about `key`: that changes with a
    /// single request, not with the windows.
    fn publish_trusted(&self, learning: &Learning, key: &str, keywords: bool, types: bool) {
        let Some(min) = learning.trusted_min_sources else { return };
        let mut learned = self.learned_mut();
        if keywords {
            learned.keywords.trusted.insert(key.to_string(), learning.keywords.trusted.confidence_values(key, min));
        }
        if types {
            learned.types.trusted.insert(key.to_string(), learning.types.trusted.confidence_values(key, min));
        }
    }

    /// Takes a new configuration (`loadPolicy`). Changed thresholds or a
    /// changed window length start the windows over; a changed trusted
    /// sources policy forgets what trusted sources taught. Unlike the
    /// original, removing the policy also stops it from being applied.
    pub fn set_config(&self, config: Config) -> Result<(), String> {
        let trusted_sources = config.trusted_sources.as_ref().map(TrustedSources::new).transpose()?.map(Arc::new);
        let mut learning = self.learning();
        let st = &mut *learning;
        if config.trusted_sources != st.config.trusted_sources {
            st.keywords.trusted.reset();
            st.types.trusted.reset();
        }
        st.trusted_min_sources = trusted_sources.as_ref().map(|trusted| trusted.num_of_sources());
        if config.interval_minutes != st.config.interval_minutes {
            st.keywords.trusted.reset();
            st.types.trusted.reset();
            st.window_ends = None;
        }
        st.keywords.calc.reset_params(&config.keywords.params(Params::keywords(), config.interval_minutes));
        st.types.calc.reset_params(&config.types.params(Params::types(), config.interval_minutes));
        st.scanners.set_max_sources(config.scanner_max_sources);
        st.config = config;
        self.learned_mut().trusted_sources = trusted_sources;
        self.publish(&learning);
        Ok(())
    }

    /// Who the sender of a request is to learning: its identity, and whether
    /// the trusted sources policy vouches for it.
    pub fn source(&self, sender: &Sender) -> Source {
        let trusted_sources = self.learned().trusted_sources.clone();
        Source { id: counted_as(sender.source_id), trusted: trusted_sources.and_then(|trusted| trusted.trusted_source(sender)) }
    }

    /// Starts the work on one request.
    pub fn transaction<'a>(&'a self, model: &'a Model, context: KeyContext<'a>, sender: &Sender) -> Transaction<'a> {
        Transaction { indicators: self, model, context, source: self.source(sender), pending: Mutex::new(Vec::new()), ignored_keywords: BTreeSet::new() }
    }

    fn should_register(st: &mut Learning, key: &str, keywords: &BTreeSet<String>, sample_types: &BTreeSet<String>, source: &Source) -> bool {
        if !st.config.learning {
            return false;
        }
        if !st.keywords.should_track(key, keywords) && !st.types.should_track(key, sample_types) {
            return false;
        }
        if source.trusted.is_some() {
            return true;
        }
        // Bounds what a flood of addresses can make the windows hold
        if st.unique_sources.len() >= st.config.sources_limit && !st.unique_sources.contains(&source.id) {
            return false;
        }
        st.unique_sources.insert(source.id.clone());
        true
    }

    /// Records what `source` sent in `key`: the keywords found in the value
    /// (none for a clean value, which still counts the source for the key) and
    /// the kinds of content the value could be (`util::get_sample_type` of the
    /// unescaped value).
    pub fn register_keywords(&self, key: &str, keywords: &BTreeSet<String>, sample_types: &BTreeSet<String>, source: &Source) {
        let mut learning = self.learning();
        self.register_locked(&mut learning, key, keywords, sample_types, source);
    }

    /// What an observation of `source` in the current window is remembered by.
    fn seen_key(&self, source: &Source, observation: &Observation) -> u128 {
        use std::hash::{BuildHasher, Hash, Hasher};
        let hash = |state: &ahash::RandomState| {
            let mut hasher = state.build_hasher();
            self.window.load(std::sync::atomic::Ordering::Relaxed).hash(&mut hasher);
            source.id.hash(&mut hasher);
            match observation {
                Observation::Keywords { key, keywords, sample_types, .. } => (0u8, key, keywords, sample_types).hash(&mut hasher),
                Observation::Sample { key, sample_types, .. } => (1u8, key, sample_types).hash(&mut hasher),
            }
            hasher.finish()
        };
        (u128::from(hash(&self.recorded_keys.0)) << 64) | u128::from(hash(&self.recorded_keys.1))
    }

    /// Returns whether the observation was taken into the window.
    fn register_locked(&self, st: &mut Learning, key: &str, keywords: &BTreeSet<String>, sample_types: &BTreeSet<String>, source: &Source) -> bool {
        if !Self::should_register(st, key, keywords, sample_types, source) {
            return false;
        }
        let trusted = source.trusted.as_deref().unwrap_or("");
        if !keywords.is_empty() {
            st.scanners.log(&source.id, key, keywords);
        }
        let keywords_changed = st.keywords.register_keywords(key, keywords, &source.id, trusted);
        // What a URL path holds is not a parameter with a kind of content
        if key.starts_with("url#") {
            if keywords_changed {
                self.publish_trusted(st, key, true, false);
            }
            return true;
        }
        let types_changed = st.types.register(key, sample_types, &source.id, trusted);
        let html_changed = st.types.param_types(key, st.trusted_min_sources).contains("html_input")
            && st.keywords.register_keywords("html_input", keywords, &source.id, trusted);
        if keywords_changed || types_changed {
            self.publish_trusted(st, key, keywords_changed, types_changed);
        }
        if html_changed {
            self.publish_trusted(st, "html_input", true, false);
        }
        true
    }

    /// Records the kinds of content of a value the deep parser is about to
    /// split into a list, before the pieces hide what the whole looked like.
    pub fn push_sample(&self, key: &str, sample_types: &BTreeSet<String>, source: &Source) {
        let mut learning = self.learning();
        self.sample_locked(&mut learning, key, sample_types, source);
    }

    fn sample_locked(&self, learning: &mut Learning, key: &str, sample_types: &BTreeSet<String>, source: &Source) -> bool {
        if !learning.config.learning || key.starts_with("url#") {
            return false;
        }
        let trusted = source.trusted.as_deref().unwrap_or("");
        if learning.types.register(key, sample_types, &source.id, trusted) {
            self.publish_trusted(learning, key, false, true);
        }
        true
    }

    /// Records a request's observations in one go, in the order they were made.
    /// Never waits for the learning log: if another request holds it, the batch
    /// is left in the inbox for the holder to record.
    fn record(&self, observations: Vec<Observation>, source: &Source) {
        if observations.is_empty() {
            return;
        }
        match self.learning.try_lock() {
            Ok(mut learning) => {
                self.drain_inbox(&mut learning);
                self.record_locked(&mut learning, observations, source);
            }
            Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                let mut learning = poisoned.into_inner();
                self.record_locked(&mut learning, observations, source);
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                let mut inbox = self.inbox.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                if inbox.len() < INBOX_LIMIT {
                    inbox.push((observations, source.clone()));
                }
            }
        }
    }

    fn record_locked(&self, learning: &mut Learning, observations: Vec<Observation>, source: &Source) {
        let learning = &mut *learning;
        for observation in observations {
            let taken = match &observation {
                Observation::Keywords { key, keywords, sample_types, .. } => self.register_locked(learning, key, keywords, sample_types, source),
                Observation::Sample { key, sample_types, .. } => self.sample_locked(learning, key, sample_types, source),
            };
            // only what was taken into the window is a repeat when seen again
            if taken {
                self.recorded.insert(observation.seen(), ());
            }
        }
    }

    /// Whether `keyword` should not count in `key`: it was learned for the key,
    /// for the kind of content the key holds, or it is in `ignored` (the
    /// keywords an exception of the site's policy matched for this request).
    pub fn should_filter_keyword(&self, key: &str, keyword: &str, keyword_types: &KeywordTypes, ignored: &BTreeSet<String>) -> bool {
        self.learned().should_filter_keyword(key, keyword, keyword_types, ignored)
    }

    /// Moves the keywords that should not count in `key` from `keywords` to
    /// `filtered`.
    pub fn filter_keywords(&self, key: &str, keywords: &mut BTreeSet<String>, filtered: &mut Vec<String>, keyword_types: &KeywordTypes, ignored: &BTreeSet<String>) {
        if keywords.is_empty() {
            return;
        }
        let learned = self.learned();
        keywords.retain(|keyword| {
            let filter = learned.should_filter_keyword(key, keyword, keyword_types, ignored);
            if filter {
                filtered.push(keyword.clone());
            }
            !filter
        });
    }

    /// Says which filter took each of `filtered` out, as `key#keyword` (and
    /// `key#type#keyword` where the kind of content did it), for the log.
    pub fn filter_verbose(&self, key: &str, filtered: &[String], keyword_types: &KeywordTypes, verbose: &mut BTreeMap<String, Vec<String>>) {
        let learned = self.learned();
        let types = learned.types.param_types(key);
        let mut by_type = Vec::new();
        let mut by_keyword = Vec::new();
        for keyword in filtered {
            if learned.types.should_filter_keyword(key, keyword, keyword_types) {
                by_type.push(format!("{key}#{keyword}"));
            }
            if learned.keywords.should_filter_keyword(key, keyword) {
                by_keyword.push(format!("{key}#{keyword}"));
                for param_type in &types {
                    if learned.keywords.should_filter_keyword(param_type, keyword) {
                        by_keyword.push(format!("{key}#{param_type}#{keyword}"));
                    }
                }
            }
        }
        verbose.entry(TYPE_FILTER_NAME.to_string()).or_default().extend(by_type);
        verbose.entry(KEYWORDS_FILTER_NAME.to_string()).or_default().extend(by_keyword);
    }

    /// The kinds of content learned for `key`.
    pub fn parameter_types(&self, key: &str) -> BTreeSet<String> {
        self.learned().types.param_types(key)
    }

    /// Runs what the original runs periodically. Call it now and then with
    /// the current time (any clock, as long as it is always the same one; the
    /// time since the Unix epoch gives meaningful stamps). The first call
    /// starts a window; a call after `interval_minutes` closes it. Returns
    /// whether a window was closed, which is a good moment to `save`.
    pub fn tick(&self, now: Duration) -> bool {
        let mut learning = self.learning();
        let interval = Duration::from_secs(learning.config.interval_minutes * 60);
        match learning.window_ends {
            Some(end) if now >= end => {
                learning.window_ends = Some(now + interval);
                self.close_window(&mut learning, now);
                true
            }
            Some(_) => false,
            None => {
                learning.window_ends = Some(now + interval);
                false
            }
        }
    }

    /// Closes the window in progress whatever the time.
    pub fn process_window(&self, now: Duration) {
        self.close_window(&mut self.learning(), now);
    }

    fn close_window(&self, st: &mut Learning, now: Duration) {
        // a new window: nothing in it is a repeat yet
        self.window.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        st.unique_sources.clear();
        // Scanners first: the keyword filter leaves out what they sent. The
        // type filter does not, as in the original.
        st.scanners.process();
        st.keywords.calc.process_window(st.scanners.sources_to_ignore(), now.as_secs());
        st.types.calc.process_window(&[], now.as_secs());
        self.publish(st);
    }

    /// Forgets what was learned (`reset`). The confidence levels survive, as
    /// in the original: see `ConfidenceCalculator::hard_reset`.
    pub fn reset(&self) {
        let mut learning = self.learning();
        self.window.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        learning.types.reset();
        learning.keywords.reset();
        self.publish(&learning);
    }

    /// Everything worth keeping across a restart: what was learned, the
    /// confidence levels, the windows in progress, what trusted sources sent
    /// and the scanners. The format is this crate's own.
    pub fn save(&self) -> Value {
        let learning = self.learning();
        json!({
            "version": 1,
            "keywords": { "confidence": learning.keywords.calc.save(), "trusted": learning.keywords.trusted.save() },
            "types": { "confidence": learning.types.calc.save(), "trusted": learning.types.trusted.save() },
            "scanners": learning.scanners.save(),
        })
    }

    /// Takes over a saved state. The thresholds of the current configuration
    /// stay in force: where the saved state was made with others, its window
    /// in progress is dropped as on a configuration change. On an error the
    /// state is whatever was taken over up to it; start from `new` then.
    pub fn load(&self, saved: &Value) -> Result<(), String> {
        // what was recorded before belongs to another state
        self.window.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if saved["version"] != 1 {
            return Err(format!("learned state: unknown version {}", saved["version"]));
        }
        let mut learning = self.learning();
        let st = &mut *learning;
        let result = (|| {
            let params = st.keywords.calc.params().clone();
            st.keywords.calc.load(&saved["keywords"]["confidence"])?;
            st.keywords.calc.reset_params(&params);
            st.keywords.trusted.load(&saved["keywords"]["trusted"])?;
            let params = st.types.calc.params().clone();
            st.types.calc.load(&saved["types"]["confidence"])?;
            st.types.calc.reset_params(&params);
            st.types.trusted.load(&saved["types"]["trusted"])?;
            st.scanners.load(&saved["scanners"])
        })();
        self.publish(st);
        result
    }
}

/// Something a request showed, waiting to be recorded.
enum Observation {
    Keywords { key: String, keywords: BTreeSet<String>, sample_types: BTreeSet<String>, seen: u128 },
    Sample { key: String, sample_types: BTreeSet<String>, seen: u128 },
}

impl Observation {
    fn seen(&self) -> u128 {
        match self {
            Observation::Keywords { seen, .. } | Observation::Sample { seen, .. } => *seen,
        }
    }

    fn set_seen(&mut self, key: u128) {
        match self {
            Observation::Keywords { seen, .. } | Observation::Sample { seen, .. } => *seen = key,
        }
    }
}

/// One request's view of the site's indicators: knows the request's keys and
/// its sender. Port of what `Waf2Transaction` supplies to the filters.
///
/// What the request shows is collected while it is inspected and recorded in
/// one go when the transaction ends (`finish`, or when it is dropped), so that
/// requests on different threads do not queue for the learning log once per
/// value. Only a trusted sender's observations are recorded at once: what it
/// sends is learned immediately, and may already be filtered later in the same
/// request, as in the original.
pub struct Transaction<'a> {
    indicators: &'a Indicators,
    model: &'a Model,
    context: KeyContext<'a>,
    source: Source,
    pending: Mutex<Vec<Observation>>,
    /// Keywords that an exception of the site's policy says to ignore in this
    /// request (`getMatchedOverrideKeywords`). They are filtered like learned
    /// ones.
    pub ignored_keywords: BTreeSet<String>,
}

impl Transaction<'_> {
    pub fn source(&self) -> &Source {
        &self.source
    }

    /// The key of the value `param` in the part `location` of this request.
    pub fn key(&self, location: &str, param: &str) -> String {
        generate_key(location, param, &self.context)
    }

    /// Counts the sender for a value's key (`logParamHit`). To be called for
    /// every value the deep parser hands over, before it is scanned, with the
    /// unescaped value.
    pub fn log_param_hit(&self, location: &str, param: &str, sample: &[u8]) {
        let sample_types = (*self.model.sample_types(sample)).clone();
        self.observe(Observation::Keywords { key: self.key(location, param), keywords: BTreeSet::new(), sample_types, seen: 0 });
    }

    fn observe(&self, mut observation: Observation) {
        let seen = self.indicators.seen_key(&self.source, &observation);
        if self.indicators.recorded.get(&seen).is_some() {
            return;
        }
        observation.set_seen(seen);
        if self.source.trusted.is_some() {
            self.indicators.record(vec![observation], &self.source);
        } else {
            self.pending.lock().unwrap_or_else(|e| e.into_inner()).push(observation);
        }
    }

    /// Forgets what the request showed so far: a request that is surely an
    /// attack must not teach that anything in it is ordinary.
    pub fn discard(&self) {
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    /// Records what the request showed. Also done when the transaction is dropped.
    pub fn finish(&self) {
        let pending = std::mem::take(&mut *self.pending.lock().unwrap_or_else(|e| e.into_inner()));
        self.indicators.record(pending, &self.source);
    }

    /// What `getScoreData` does with learning switched on: logs the keywords
    /// of a suspicious value, then takes out the ones that do not count in
    /// its place. `keywords` is the keyword set the score is about to be
    /// computed from, before the model's own per-parameter filtering;
    /// `sample` the unescaped value the scan worked on. Returns what was
    /// taken out.
    pub fn apply_learning(&self, location: &str, param: &str, sample: &[u8], keywords: &mut BTreeSet<String>) -> Vec<String> {
        let key = self.key(location, param);
        let sample_types = (*self.model.sample_types(sample)).clone();
        self.observe(Observation::Keywords { key: key.clone(), keywords: keywords.clone(), sample_types, seen: 0 });
        let mut filtered = Vec::new();
        self.indicators.filter_keywords(&key, keywords, &mut filtered, &self.model.keyword_types, &self.ignored_keywords);
        filtered
    }

    /// Records the kinds of content of a value that is about to be split at
    /// `|` or `;` (`pushSample`).
    pub fn push_sample(&self, location: &str, param: &str, sample: &[u8]) {
        let sample_types = (*self.model.sample_types(sample)).clone();
        self.observe(Observation::Sample { key: self.key(location, param), sample_types, seen: 0 });
    }

    /// Says which filter took each of `filtered` out of the value `param`.
    pub fn filter_verbose(&self, location: &str, param: &str, filtered: &[String], verbose: &mut BTreeMap<String, Vec<String>>) {
        self.indicators.filter_verbose(&self.key(location, param), filtered, &self.model.keyword_types, verbose);
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        self.finish();
    }
}

impl LearnedTypes for Transaction<'_> {
    fn parameter_types(&self, location: &[u8], key: &[u8]) -> BTreeSet<String> {
        self.indicators.parameter_types(&self.key(&String::from_utf8_lossy(location), &String::from_utf8_lossy(key)))
    }

    fn push_sample(&self, location: &[u8], key: &[u8], sample: &[u8]) {
        Transaction::push_sample(self, &String::from_utf8_lossy(location), &String::from_utf8_lossy(key), sample);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use trusted_sources::Identifier;

    const HOUR: u64 = 3600;

    fn keywords(words: &[&str]) -> BTreeSet<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    fn indicators() -> Indicators {
        Indicators::new(Config::default()).unwrap()
    }

    fn at(hours: u64) -> Duration {
        Duration::from_secs(hours * HOUR)
    }

    /// A value with `words` in it from each of `sources`.
    fn hits(indicators: &Indicators, key: &str, words: &[&str], sources: &[&str]) {
        let unknown = keywords(&["unknown"]);
        for source in sources {
            let source = Source::untrusted(source);
            indicators.register_keywords(key, &BTreeSet::new(), &unknown, &source);
            indicators.register_keywords(key, &keywords(words), &unknown, &source);
        }
    }

    fn filtered(indicators: &Indicators, key: &str, words: &[&str]) -> Vec<String> {
        let mut set = keywords(words);
        let mut out = Vec::new();
        indicators.filter_keywords(key, &mut set, &mut out, &KeywordTypes::default(), &BTreeSet::new());
        assert_eq!(set.len() + out.len(), words.len());
        out
    }

    const THREE: [&str; 3] = ["1.1.1.1", "2.2.2.2", "3.3.3.3"];

    #[test]
    fn config_defaults_are_the_originals() {
        let config: Config = serde_json::from_str("{}").unwrap();
        assert_eq!(config, Config::default());
        assert_eq!(config.keywords.params(Params::keywords(), config.interval_minutes), Params::keywords());
        assert_eq!(config.types.params(Params::types(), config.interval_minutes), Params::types());
        let config: Config = serde_json::from_str(r#"{"interval_minutes": 30, "types": {"min_sources": 4}}"#).unwrap();
        let params = config.types.params(Params::types(), config.interval_minutes);
        assert_eq!((params.min_sources, params.min_intervals, params.interval_minutes), (4, 5, 30));
        assert!(serde_json::from_str::<Config>(r#"{"windows": 3}"#).is_err());
    }

    #[test]
    fn nothing_learned_nothing_filtered() {
        let indicators = indicators();
        assert!(filtered(&indicators, "url_param#q", &["select", "union"]).is_empty());
        assert!(indicators.parameter_types("url_param#q").is_empty());
        assert!(!indicators.tick(at(0)));
        assert!(indicators.tick(at(2)));
        assert!(filtered(&indicators, "url_param#q", &["select", "union"]).is_empty());
    }

    #[test]
    fn one_source_repeating_a_keyword_teaches_nothing() {
        let indicators = indicators();
        indicators.tick(at(0));
        for window in 1..=20 {
            for _ in 0..50 {
                hits(&indicators, "url_param#q", &["select"], &["1.1.1.1"]);
            }
            assert!(indicators.tick(at(2 * window)));
        }
        assert!(filtered(&indicators, "url_param#q", &["select"]).is_empty());
    }

    #[test]
    fn three_sources_over_four_windows_teach_a_keyword() {
        let indicators = indicators();
        indicators.tick(at(0));
        for window in 1..=4 {
            assert!(filtered(&indicators, "url_param#q", &["select"]).is_empty(), "window {window}");
            hits(&indicators, "url_param#q", &["select", "union"], &THREE);
            // Not yet time
            assert!(!indicators.tick(at(2 * window) - Duration::from_secs(1)));
            assert!(indicators.tick(at(2 * window)));
        }
        assert_eq!(filtered(&indicators, "url_param#q", &["select", "union", "<script"]), ["select", "union"]);
        assert!(filtered(&indicators, "url_param#other", &["select"]).is_empty());
        assert!(indicators.should_filter_keyword("url_param#q", "select", &KeywordTypes::default(), &BTreeSet::new()));
    }

    #[test]
    fn windows_roll_over_at_the_configured_length() {
        let indicators = Indicators::new(Config { interval_minutes: 10, ..Config::default() }).unwrap();
        let minutes = |m: u64| Duration::from_secs(m * 60);
        assert!(!indicators.tick(minutes(100)));
        hits(&indicators, "k", &["select"], &THREE);
        assert!(!indicators.tick(minutes(109)));
        // A late tick closes one window, and the next one is a full length again
        assert!(indicators.tick(minutes(125)));
        assert!(!indicators.tick(minutes(134)));
        assert!(indicators.tick(minutes(135)));
        // The window that was closed late counted once
        hits(&indicators, "k", &["select"], &THREE);
        hits(&indicators, "k", &["select"], &THREE);
        indicators.tick(minutes(145));
        hits(&indicators, "k", &["select"], &THREE);
        indicators.tick(minutes(155));
        assert!(filtered(&indicators, "k", &["select"]).is_empty());
        hits(&indicators, "k", &["select"], &THREE);
        indicators.tick(minutes(165));
        assert_eq!(filtered(&indicators, "k", &["select"]), ["select"]);
    }

    #[test]
    fn scanners_are_left_out() {
        let indicators = indicators();
        // The scanner sprays three parameters; two honest sources use one
        for window in 0..20 {
            for key in ["url_param#a", "url_param#b", "url_param#c"] {
                hits(&indicators, key, &["select"], &["6.6.6.6"]);
            }
            hits(&indicators, "url_param#a", &["select"], &["1.1.1.1", "2.2.2.2"]);
            indicators.process_window(at(window));
        }
        assert!(filtered(&indicators, "url_param#a", &["select"]).is_empty());

        // The same traffic with a third honest source instead is learned
        let indicators = Indicators::new(Config::default()).unwrap();
        for window in 0..4 {
            hits(&indicators, "url_param#a", &["select"], &THREE);
            indicators.process_window(at(window));
        }
        assert_eq!(filtered(&indicators, "url_param#a", &["select"]), ["select"]);
    }

    #[test]
    fn learning_can_be_switched_off() {
        let indicators = Indicators::new(Config { learning: false, ..Config::default() }).unwrap();
        for window in 0..4 {
            hits(&indicators, "k", &["select"], &THREE);
            indicators.push_sample("k", &keywords(&["pipes"]), &Source::untrusted("1.1.1.1"));
            indicators.process_window(at(window));
        }
        assert!(filtered(&indicators, "k", &["select"]).is_empty());
        assert_eq!(indicators.save()["keywords"]["confidence"]["tracking_keys"], json!([]));
    }

    #[test]
    fn sources_beyond_the_limit_are_not_learned_from() {
        let indicators = Indicators::new(Config { sources_limit: 2, ..Config::default() }).unwrap();
        for window in 0..10 {
            hits(&indicators, "k", &["select"], &THREE);
            indicators.process_window(at(window));
        }
        assert!(filtered(&indicators, "k", &["select"]).is_empty());
        let saved = indicators.save();
        assert_eq!(saved["keywords"]["confidence"]["confidence_level"], json!({}));

        // A trusted source is not subject to the limit
        let config = Config {
            sources_limit: 2,
            trusted_sources: Some(TrustedSourcesPolicy {
                identifiers: vec![Identifier { source_identifier: "Source IP".into(), value: "3.3.3.3".into() }],
                num_of_sources: 5,
            }),
            ..Config::default()
        };
        let indicators = Indicators::new(config).unwrap();
        for window in 0..4 {
            for address in THREE {
                let source = indicators.source(&Sender { source_id: address, remote_addr: address, ..Sender::default() });
                indicators.register_keywords("k", &keywords(&["select"]), &keywords(&["unknown"]), &source);
            }
            indicators.process_window(at(window));
        }
        assert_eq!(filtered(&indicators, "k", &["select"]), ["select"]);
    }

    #[test]
    fn the_sources_limit_starts_over_with_each_window() {
        let indicators = Indicators::new(Config { sources_limit: 3, ..Config::default() }).unwrap();
        hits(&indicators, "k", &["union"], &["9.9.9.1", "9.9.9.2", "9.9.9.3"]);
        indicators.process_window(at(0));
        for window in 1..=10 {
            hits(&indicators, "k", &["select"], &THREE);
            indicators.process_window(at(window));
        }
        assert_eq!(filtered(&indicators, "k", &["select"]), ["select"]);
    }

    #[test]
    fn an_ipv6_network_is_one_source() {
        let learn = |addresses: [&str; 3]| {
            let indicators = indicators();
            for window in 0..10 {
                for address in addresses {
                    let source = indicators.source(&Sender { source_id: address, remote_addr: address, ..Sender::default() });
                    indicators.register_keywords("k", &BTreeSet::new(), &keywords(&["unknown"]), &source);
                    indicators.register_keywords("k", &keywords(&["select"]), &keywords(&["unknown"]), &source);
                }
                indicators.process_window(at(window));
            }
            filtered(&indicators, "k", &["select"])
        };
        assert!(learn(["2001:db8:1:2::1", "2001:db8:1:2::2", "2001:db8:1:2:ffff::3"]).is_empty());
        assert_eq!(learn(["2001:db8:1:1::1", "2001:db8:1:2::1", "2001:db8:1:3::1"]), ["select"]);
        assert_eq!(counted_as("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::/64");
        assert_eq!(counted_as("192.0.2.1"), "192.0.2.1");
    }

    fn trusting(networks: &[&str], num_of_sources: usize) -> Config {
        Config {
            trusted_sources: Some(TrustedSourcesPolicy {
                identifiers: networks.iter().map(|net| Identifier { source_identifier: "Source IP".into(), value: net.to_string() }).collect(),
                num_of_sources,
            }),
            ..Config::default()
        }
    }

    #[test]
    fn trusted_sources_teach_without_waiting() {
        let indicators = Indicators::new(trusting(&["10.0.0.0/8"], 2)).unwrap();
        let sender = |address: &'static str| Sender { source_id: address, remote_addr: address, ..Sender::default() };
        assert_eq!(indicators.source(&sender("10.0.0.1")).trusted.as_deref(), Some("10.0.0.1"));
        assert_eq!(indicators.source(&sender("8.8.8.8")).trusted, None);

        let html = keywords(&["html_input"]);
        for address in ["8.8.8.8", "10.0.0.1"] {
            indicators.register_keywords("body#text", &keywords(&["<script "]), &html, &indicators.source(&sender(address)));
        }
        assert!(filtered(&indicators, "body#text", &["<script "]).is_empty());
        assert!(indicators.parameter_types("body#text").is_empty());
        indicators.register_keywords("body#text", &keywords(&["<script "]), &html, &indicators.source(&sender("10.0.0.2")));
        // Trusted keywords are logged trimmed and looked up as they come
        assert_eq!(filtered(&indicators, "body#text", &["<script", "<script "]), ["<script"]);
        assert_eq!(indicators.parameter_types("body#text"), html);

        // Once the parameter is known to hold HTML, its keywords also count for HTML anywhere
        for address in ["10.0.0.1", "10.0.0.2"] {
            indicators.register_keywords("body#text", &keywords(&["<b"]), &html, &indicators.source(&sender(address)));
        }
        for key in ["body#other", "body#text"] {
            for address in ["10.0.0.1", "10.0.0.2"] {
                indicators.push_sample(key, &html, &indicators.source(&sender(address)));
            }
        }
        assert_eq!(filtered(&indicators, "body#other", &["<b", "<script"]), ["<b"]);
        let mut verbose = BTreeMap::new();
        indicators.filter_verbose("body#text", &["<b".to_string()], &KeywordTypes::default(), &mut verbose);
        assert_eq!(verbose[KEYWORDS_FILTER_NAME], ["body#text#<b", "body#text#html_input#<b"]);
        assert!(verbose[TYPE_FILTER_NAME].is_empty());

        // A different policy forgets what the old one's sources taught
        indicators.set_config(trusting(&["10.0.0.0/8"], 3)).unwrap();
        assert!(filtered(&indicators, "body#text", &["<script"]).is_empty());
        assert!(indicators.set_config(trusting(&["10.0.0.0/8"], 3)).is_ok());
        assert!(Indicators::new(Config {
            trusted_sources: Some(TrustedSourcesPolicy { identifiers: vec![Identifier { source_identifier: "Header:sm_user".into(), value: "(".into() }], num_of_sources: 1 }),
            ..Config::default()
        })
        .is_err());
    }

    #[test]
    fn parameter_types_are_learned_and_filter_by_kind() {
        let indicators = indicators();
        let sources: Vec<String> = (0..10).map(|i| format!("10.0.0.{i}")).collect();
        let keyword_types = KeywordTypes::from_model(&json!({"waap_kw_type_map": {"keywordsTypeMap": [{"key": "html_input", "value": ["<h1"]}]}})).unwrap();
        for window in 0..4 {
            assert!(indicators.parameter_types("body#comment").is_empty());
            for source in &sources {
                let source = Source::untrusted(source);
                indicators.register_keywords("body#comment", &BTreeSet::new(), &keywords(&["html_input"]), &source);
                indicators.register_keywords("body#note", &BTreeSet::new(), &keywords(&["free_text"]), &source);
                indicators.push_sample("cookie#list", &keywords(&["pipes"]), &source);
                indicators.register_keywords("url#/a", &BTreeSet::new(), &keywords(&["urls"]), &source);
            }
            indicators.process_window(at(window));
        }
        assert_eq!(indicators.parameter_types("body#comment"), keywords(&["html_input"]));
        assert_eq!(indicators.parameter_types("cookie#list"), keywords(&["pipes"]));
        // URL paths have no kind of content
        assert!(indicators.parameter_types("url#/a").is_empty());

        let none = BTreeSet::new();
        assert!(indicators.should_filter_keyword("body#comment", "<h1", &keyword_types, &none));
        assert!(!indicators.should_filter_keyword("body#comment", "select", &keyword_types, &none));
        assert!(indicators.should_filter_keyword("body#note", "select", &keyword_types, &none));
        assert!(!indicators.should_filter_keyword("cookie#list", "select", &keyword_types, &none));
        let mut verbose = BTreeMap::new();
        indicators.filter_verbose("body#comment", &["<h1".to_string()], &keyword_types, &mut verbose);
        assert_eq!(verbose[TYPE_FILTER_NAME], ["body#comment#<h1"]);
    }

    #[test]
    fn keywords_of_html_parameters_are_shared() {
        let indicators = indicators();
        let sources: Vec<String> = (0..10).map(|i| format!("10.0.0.{i}")).collect();
        let html = keywords(&["html_input"]);
        let teach = |key: &str, words: &[&str], windows: std::ops::Range<u64>| {
            for window in windows {
                for source in &sources {
                    let source = Source::untrusted(source);
                    indicators.register_keywords(key, &BTreeSet::new(), &html, &source);
                    indicators.register_keywords(key, &keywords(words), &html, &source);
                }
                indicators.process_window(at(window));
            }
        };
        teach("body#comment", &["<b"], 0..4);
        assert_eq!(indicators.parameter_types("body#comment"), html);
        // Learned for the parameter, which was not known to hold HTML while it was
        assert_eq!(filtered(&indicators, "body#comment", &["<b", "<i"]), ["<b"]);
        teach("body#bio", &[], 4..8);
        assert!(filtered(&indicators, "body#bio", &["<b", "<i"]).is_empty());
        // From now on what is seen in one HTML parameter is logged for all of them
        teach("body#comment", &["<i"], 8..12);
        assert_eq!(filtered(&indicators, "body#bio", &["<b", "<i"]), ["<i"]);
    }

    #[test]
    fn ignored_keywords_are_filtered() {
        let indicators = indicators();
        let mut set = keywords(&["select", "union"]);
        let mut out = Vec::new();
        indicators.filter_keywords("k", &mut set, &mut out, &KeywordTypes::default(), &keywords(&["union"]));
        assert_eq!((set, out), (keywords(&["select"]), vec!["union".to_string()]));
    }

    #[test]
    fn changed_thresholds_start_the_window_over() {
        let indicators = indicators();
        hits(&indicators, "k", &["select"], &THREE);
        indicators.set_config(Config::default()).unwrap();
        indicators.process_window(at(0));
        assert_eq!(indicators.save()["keywords"]["confidence"]["confidence_level"]["k"]["select"], json!("25"));

        hits(&indicators, "k", &["select"], &THREE);
        indicators.set_config(Config { keywords: FilterConfig { min_sources: Some(2), ..FilterConfig::default() }, ..Config::default() }).unwrap();
        indicators.process_window(at(1));
        assert_eq!(indicators.save()["keywords"]["confidence"]["confidence_level"]["k"]["select"], json!("25"));
    }

    #[test]
    fn reset_forgets_what_was_learned() {
        let indicators = indicators();
        for window in 0..4 {
            hits(&indicators, "k", &["select"], &THREE);
            indicators.process_window(at(window));
        }
        assert_eq!(filtered(&indicators, "k", &["select"]), ["select"]);
        indicators.reset();
        assert!(filtered(&indicators, "k", &["select"]).is_empty());
        // The levels were kept, so the next window brings it back
        indicators.process_window(at(4));
        assert_eq!(filtered(&indicators, "k", &["select"]), ["select"]);
    }

    #[test]
    fn save_and_load() {
        let indicators = Indicators::new(trusting(&["10.0.0.0/8"], 1)).unwrap();
        for window in 0..4 {
            hits(&indicators, "url_param#q", &["select"], &THREE);
            for key in ["a", "b", "c"] {
                hits(&indicators, key, &["union"], &["6.6.6.6"]);
            }
            indicators.process_window(at(window));
        }
        // A window in progress, three quarters of the way for another keyword
        for window in 4..7 {
            hits(&indicators, "url_param#q", &["union"], &THREE);
            indicators.process_window(at(window));
        }
        hits(&indicators, "url_param#q", &["union"], &THREE);
        let trusted = Source { id: "10.0.0.1".into(), trusted: Some("10.0.0.1".into()) };
        indicators.register_keywords("body#text", &keywords(&["<b"]), &keywords(&["html_input"]), &trusted);

        let text = indicators.save().to_string();
        let restored = Indicators::new(trusting(&["10.0.0.0/8"], 1)).unwrap();
        restored.load(&serde_json::from_str(&text).unwrap()).unwrap();
        assert_eq!(restored.save().to_string(), text);
        assert_eq!(filtered(&restored, "url_param#q", &["select", "union"]), ["select"]);
        assert_eq!(filtered(&restored, "body#text", &["<b"]), ["<b"]);
        assert_eq!(restored.parameter_types("body#text"), keywords(&["html_input"]));
        // The window in progress came along
        restored.process_window(at(7));
        assert_eq!(filtered(&restored, "url_param#q", &["select", "union"]), ["select", "union"]);

        // Other thresholds: what was learned stays, the window in progress does not
        let other = Indicators::new(Config { keywords: FilterConfig { min_sources: Some(2), ..FilterConfig::default() }, ..Config::default() }).unwrap();
        other.load(&serde_json::from_str(&text).unwrap()).unwrap();
        assert_eq!(filtered(&other, "url_param#q", &["select", "union"]), ["select"]);
        // No trusted sources policy here
        assert!(filtered(&other, "body#text", &["<b"]).is_empty());
        other.process_window(at(7));
        assert_eq!(filtered(&other, "url_param#q", &["select", "union"]), ["select"]);

        assert!(other.load(&json!({"version": 2})).is_err());
        assert!(other.load(&json!({"version": 1})).is_err());
    }

    #[test]
    fn transactions_know_their_keys() {
        let Some(document) = crate::model::test_model() else { return };
        let model = Model::from_json(&document).unwrap();
        let indicators = indicators();
        let context = KeyContext { uri: "/shop/42/buy?x=1", host: "example.com", referer: "" };
        for window in 0..4 {
            for address in THREE {
                let sender = Sender { source_id: address, remote_addr: address, ..Sender::default() };
                let transaction = indicators.transaction(&model, context, &sender);
                assert_eq!(transaction.key("url_param", "item.7"), "url_param#item._num");
                transaction.log_param_hit("url_param", "item.7", b"1 select 2");
                let mut set = keywords(&["select"]);
                let filtered = transaction.apply_learning("url_param", "item.7", b"1 select 2", &mut set);
                assert!(filtered.is_empty(), "window {window}");
            }
            indicators.process_window(at(window));
        }
        let sender = Sender { source_id: "9.9.9.9", remote_addr: "9.9.9.9", ..Sender::default() };
        let mut transaction = indicators.transaction(&model, context, &sender);
        assert_eq!(transaction.source(), &Source::untrusted("9.9.9.9"));
        transaction.ignored_keywords.insert("union".into());
        let mut set = keywords(&["select", "union", "<script"]);
        assert_eq!(transaction.apply_learning("url_param", "item.8", b"x", &mut set), ["select", "union"]);
        assert_eq!(set, keywords(&["<script"]));
        assert!(LearnedTypes::parameter_types(&transaction, b"url_param", b"item.8").is_empty());
        transaction.push_sample("url_param", "item.8", b"a|b|c");
        let mut verbose = BTreeMap::new();
        transaction.filter_verbose("url_param", "item.8", &["select".to_string()], &mut verbose);
        assert_eq!(verbose[KEYWORDS_FILTER_NAME], ["url_param#item._num#select"]);
    }
}
