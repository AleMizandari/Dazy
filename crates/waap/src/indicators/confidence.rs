//! Decides which values are normal for a key, from how many independent sources
//! sent them.
//!
//! Port of open-appsec's `waap_clib/ConfidenceCalculator.{h,cc}`, as it runs in
//! an agent that has no learning service to talk to: every window is processed
//! locally (`processData` -> `calculateInterval`), nothing is posted or pulled.
//!
//! How it works. During a window every (key, value, source) is logged, and every
//! source that touched the key is logged under the "null object" (`""` for
//! keywords, `"unknown"` for types). When the window closes, each value of a key
//! with enough sources gains confidence in proportion to the share of the key's
//! sources that sent it; a value that did not show up loses some. A value whose
//! confidence reaches 100 is learned.
//!
//! The arithmetic keeps the original's order of operations. The original stores
//! the levels in a JSON file between windows, and its JSON reader is off by the
//! last bit on some numbers; here they stay as computed.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Confidence at which a value is learned.
pub const SCORE_THRESHOLD: f64 = 100.0;
/// Bound of the estimated size of one window, in bytes.
pub const DEFAULT_MAX_MEMORY_USAGE: usize = 40 * 1024 * 1024;
/// Not in the original, where what outlives a window only grows: keys tracked,
/// keys with confidence levels and keys with learned values, at most this many
/// each. Past it, the keys furthest from being learned go first, and of the
/// learned ones the longest unchanged. A tracked key that goes is tracked again
/// at its next value.
pub const MAX_KEYS: usize = 100_000;

// What the original charges per entry: the size of its string and container
// objects plus the text. Only the point where a window spills depends on them.
const STRING_COST: usize = 32;
const SHORT_STRING_CAPACITY: usize = 15;
const CONTAINER_COST: usize = 56;

/// key -> value -> the sources that sent it.
pub type SourcesLog = HashMap<String, HashMap<String, HashSet<String>>>;
/// key -> the values learned for it.
pub type ConfidentValues = HashMap<String, BTreeSet<String>>;

/// The thresholds of one calculator.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Params {
    /// Sources a key needs within one window before anything is learned from it.
    pub min_sources: usize,
    /// Windows a value sent by exactly `min_sources` sources, which are at least
    /// `ratio_threshold` of the key's sources, needs to be learned. Not a hard
    /// minimum: more sources learn faster.
    pub min_intervals: usize,
    /// Length of a window. The calculator does not measure time itself; a change
    /// of the length starts the window over, as in the original.
    pub interval_minutes: u64,
    /// The share of a key's sources that have to send a value for it to gain
    /// confidence at the nominal pace; also the factor by which the confidence
    /// of an absent value shrinks.
    pub ratio_threshold: f64,
    /// Keep what was learned for good. Otherwise the learned set is rebuilt
    /// from the confidence levels at the end of every window.
    pub learn_permanently: bool,
    pub max_memory_usage: usize,
}

impl Params {
    /// The defaults of the keyword filter: 3 sources, 5 windows of 120 minutes,
    /// ratio 0.8.
    pub fn keywords() -> Self {
        Self {
            min_sources: 3,
            min_intervals: 5,
            interval_minutes: 120,
            ratio_threshold: 0.8,
            learn_permanently: true,
            max_memory_usage: DEFAULT_MAX_MEMORY_USAGE,
        }
    }

    /// The defaults of the type filter: as for keywords, but 10 sources.
    pub fn types() -> Self {
        Self { min_sources: 10, ..Self::keywords() }
    }
}

/// A log in the saved state: sorted, so that the same state is the same text.
pub(crate) type SavedLog = BTreeMap<String, BTreeMap<String, BTreeSet<String>>>;

pub(crate) fn to_saved(log: &SourcesLog) -> SavedLog {
    let sorted = |values: &HashMap<String, HashSet<String>>| values.iter().map(|(value, sources)| (value.clone(), sources.iter().cloned().collect())).collect();
    log.iter().map(|(key, values)| (key.clone(), sorted(values))).collect()
}

pub(crate) fn from_saved(log: SavedLog) -> SourcesLog {
    let hashed = |values: BTreeMap<String, BTreeSet<String>>| values.into_iter().map(|(value, sources)| (value, sources.into_iter().collect())).collect();
    log.into_iter().map(|(key, values)| (key, hashed(values))).collect()
}

#[derive(Serialize, Deserialize)]
struct Saved {
    params: Params,
    window: SavedLog,
    spilled: Option<SavedLog>,
    confident_sets: BTreeMap<String, (BTreeSet<String>, u64)>,
    /// Levels as text, which keeps every bit of them.
    confidence_level: BTreeMap<String, BTreeMap<String, String>>,
    last_indicators_update: u64,
    tracking_keys: BTreeSet<String>,
    tracking_keys_received: bool,
}

fn string_cost(text: &str) -> usize {
    STRING_COST + text.len().max(SHORT_STRING_CAPACITY)
}

fn window_cost(window: &SourcesLog) -> usize {
    let mut cost = 0;
    for (key, values) in window {
        cost += string_cost(key) + CONTAINER_COST;
        for (value, sources) in values {
            cost += string_cost(value) + CONTAINER_COST;
            cost += sources.iter().map(|source| string_cost(source)).sum::<usize>();
        }
    }
    cost
}

fn logn(x: f64, n: f64) -> f64 {
    x.ln() / n.ln()
}

/// Learns the values of keys. Not thread-safe by itself: `Indicators` keeps it
/// behind its learning lock.
pub struct ConfidenceCalculator {
    params: Params,
    /// The value that stands for "this source touched the key".
    null_obj: String,
    window: SourcesLog,
    /// A window that grew past the memory bound and was set aside. The original
    /// writes it to a file; it is what the next processing works on.
    spilled: Option<SourcesLog>,
    /// key -> learned values, and when the last one was added (seconds).
    confident_sets: HashMap<String, (BTreeSet<String>, u64)>,
    confidence_level: HashMap<String, HashMap<String, f64>>,
    /// When a value was last learned, in minutes.
    last_indicators_update: u64,
    /// Keys whose every source is counted. A key gets here with its first value
    /// that is not yet learned; before that, hits without a value are dropped.
    tracking_keys: HashSet<String>,
    tracking_keys_received: bool,
    estimated_memory_usage: usize,
}

impl ConfidenceCalculator {
    pub fn new(params: Params, null_obj: &str) -> Self {
        Self {
            params,
            null_obj: null_obj.to_string(),
            window: SourcesLog::new(),
            spilled: None,
            confident_sets: HashMap::new(),
            confidence_level: HashMap::new(),
            last_indicators_update: 0,
            tracking_keys: HashSet::new(),
            // The original's constructor ends with a pass over the (empty)
            // confidence levels that switches selective tracking on.
            tracking_keys_received: true,
            estimated_memory_usage: 0,
        }
    }

    pub fn params(&self) -> &Params {
        &self.params
    }

    /// Forgets the window, the learned values and the tracked keys. The
    /// confidence levels stay: the original keeps them in a file of their own
    /// that a reset does not remove, so learned values come back with the next
    /// window that is processed.
    pub fn hard_reset(&mut self) {
        self.window.clear();
        self.spilled = None;
        self.estimated_memory_usage = 0;
        self.confident_sets.clear();
        self.tracking_keys.clear();
        self.tracking_keys_received = false;
    }

    /// Starts the window over; forgets everything when learning is not permanent.
    pub fn reset(&mut self) {
        self.window.clear();
        self.estimated_memory_usage = 0;
        if !self.params.learn_permanently {
            self.hard_reset();
        }
    }

    /// Takes new thresholds. Returns whether they differ; if so the window
    /// starts over.
    pub fn reset_params(&mut self, params: &Params) -> bool {
        if *params == self.params {
            return false;
        }
        self.params = params.clone();
        self.reset();
        true
    }

    /// Whether `value` was learned for `key`.
    pub fn is_confident(&self, key: &str, value: &str) -> bool {
        self.confident_sets.get(key).is_some_and(|(values, _)| values.contains(value))
    }

    /// The values learned for `key`.
    pub fn confidence_values(&self, key: &str) -> BTreeSet<String> {
        self.confident_sets.get(key).map(|(values, _)| values.clone()).unwrap_or_default()
    }

    /// Everything learned, for the lock-free readers.
    pub fn confident_values(&self) -> ConfidentValues {
        self.confident_sets.iter().map(|(key, (values, _))| (key.clone(), values.clone())).collect()
    }

    /// When a value was last learned, in minutes since the epoch of `now`.
    pub fn last_confidence_update(&self) -> u64 {
        self.last_indicators_update
    }

    /// Estimated size of the current window, in bytes.
    pub fn estimated_memory_usage(&self) -> usize {
        self.estimated_memory_usage
    }

    /// Whether a (key, value) hit is worth logging. Not a pure question: a key
    /// seen with a value that is not learned yet becomes a tracked key.
    pub fn should_track_parameter(&mut self, key: &str, value: &str) -> bool {
        if !self.tracking_keys_received {
            return true;
        }
        if self.is_confident(key, value) {
            return !self.params.learn_permanently;
        }
        if !self.params.learn_permanently && self.confident_sets.contains_key(key) {
            self.track(key);
            return true;
        }
        let tracked = self.tracking_keys.contains(key);
        if !tracked && value == self.null_obj {
            return false;
        }
        if !tracked {
            self.track(key);
        }
        tracked || value != self.null_obj
    }

    fn track(&mut self, key: &str) {
        if self.tracking_keys.len() >= MAX_KEYS {
            let levels = &self.confidence_level;
            self.tracking_keys.retain(|key| levels.contains_key(key));
            if self.tracking_keys.len() >= MAX_KEYS / 4 * 3 {
                self.tracking_keys.clear();
            }
        }
        self.tracking_keys.insert(key.to_string());
    }

    /// Keeps what outlives a window within [`MAX_KEYS`].
    fn bound(&mut self) {
        if self.confidence_level.len() > MAX_KEYS {
            let closest = |levels: &HashMap<String, f64>| levels.values().copied().fold(f64::MIN, f64::max);
            let mut keys: Vec<_> = self.confidence_level.drain().collect();
            keys.select_nth_unstable_by(MAX_KEYS / 4 * 3, |a, b| closest(&b.1).total_cmp(&closest(&a.1)));
            keys.truncate(MAX_KEYS / 4 * 3);
            self.confidence_level.extend(keys);
        }
        if self.confident_sets.len() > MAX_KEYS {
            let mut keys: Vec<_> = self.confident_sets.drain().collect();
            keys.select_nth_unstable_by_key(MAX_KEYS / 4 * 3, |(_, (_, updated))| std::cmp::Reverse(*updated));
            keys.truncate(MAX_KEYS / 4 * 3);
            self.confident_sets.extend(keys);
        }
        if self.tracking_keys.len() > MAX_KEYS {
            let levels = &self.confidence_level;
            self.tracking_keys.retain(|key| levels.contains_key(key));
        }
    }

    fn log_one(&mut self, key: &str, value: &str, source: &str) {
        if !self.should_track_parameter(key, value) {
            return;
        }
        let values = self.window.entry(key.to_string()).or_default();
        let new_key = values.is_empty();
        let sources = values.entry(value.to_string()).or_default();
        if sources.insert(source.to_string()) {
            if sources.len() == 1 {
                self.estimated_memory_usage += string_cost(value) + CONTAINER_COST;
                if new_key {
                    self.estimated_memory_usage += string_cost(key) + CONTAINER_COST;
                }
            }
            self.estimated_memory_usage += string_cost(source);
        }
    }

    /// Records that `source` sent `value` in `key`, and that it touched `key`.
    pub fn log(&mut self, key: &str, value: &str, source: &str) {
        self.log_one(key, value, source);
        if value != self.null_obj {
            let null_obj = self.null_obj.clone();
            self.log_one(key, &null_obj, source);
        }
        // The original hands a window that grew too large to the remote service
        // and, failing that, works on the copy it wrote to disk when the window
        // closes; what is logged afterwards waits for the window after that.
        if self.estimated_memory_usage > self.params.max_memory_usage {
            if !self.window.is_empty() {
                self.spilled = Some(std::mem::take(&mut self.window));
            }
            self.estimated_memory_usage = 0;
        }
    }

    /// Records that `source` touched `key`.
    pub fn log_source_hit(&mut self, key: &str, source: &str) {
        let null_obj = self.null_obj.clone();
        self.log(key, &null_obj, source);
    }

    /// Closes the window: updates the confidence levels from it and learns the
    /// values that reached the threshold. Sources in `ignore` do not count.
    /// `now_secs` only stamps what is learned.
    pub fn process_window(&mut self, ignore: &[String], now_secs: u64) {
        let window = match self.spilled.take() {
            Some(spilled) => spilled,
            None => {
                self.estimated_memory_usage = 0;
                std::mem::take(&mut self.window)
            }
        };
        self.calculate_interval(&window, ignore, now_secs);
    }

    fn calculate_interval(&mut self, window: &SourcesLog, ignore: &[String], now_secs: u64) {
        let ignore: HashSet<&str> = ignore.iter().map(String::as_str).collect();
        let count = |sources: Option<&HashSet<String>>| sources.map_or(0, |set| set.iter().filter(|s| !ignore.contains(s.as_str())).count());
        let step = (SCORE_THRESHOLD / self.params.min_intervals as f64).ceil();

        for (key, counters) in window {
            let num_of_sources = count(counters.get(&self.null_obj));
            if num_of_sources < self.params.min_sources {
                continue;
            }
            for (value, sources) in counters {
                if *value == self.null_obj {
                    continue;
                }
                let current = count(Some(sources));
                let level = self.confidence_level.entry(key.clone()).or_default().entry(value.clone()).or_insert(0.0);
                if current == 0 {
                    *level -= step;
                    continue;
                }
                let ratio = current as f64 / num_of_sources as f64;
                *level += step * (ratio / self.params.ratio_threshold) * logn(current as f64, self.params.min_sources as f64);
            }
        }

        // A value that was not seen at all in a window where its key was loses confidence
        for (key, levels) in &mut self.confidence_level {
            let Some(seen) = window.get(key) else { continue };
            for (value, level) in levels {
                if !seen.contains_key(value) {
                    *level *= self.params.ratio_threshold;
                }
            }
        }

        self.calc_confident_values(now_secs);
        self.extract_low_confidence_keys();

        // Degenerate thresholds (one source, no windows) divide by zero. The
        // original keeps the levels in a JSON file between windows and cannot
        // read one with an infinity or a NaN back, so such a window leaves no
        // levels behind; what it taught stays learned.
        if self.confidence_level.values().flat_map(HashMap::values).any(|level| !level.is_finite()) {
            self.confidence_level.clear();
        }
        self.bound();
    }

    fn calc_confident_values(&mut self, now_secs: u64) {
        if !self.params.learn_permanently {
            self.confident_sets.clear();
        }
        for (key, levels) in &self.confidence_level {
            for (value, level) in levels {
                if *level >= SCORE_THRESHOLD {
                    let entry = self.confident_sets.entry(key.clone()).or_default();
                    if entry.0.insert(value.clone()) {
                        entry.1 = now_secs;
                        self.last_indicators_update = now_secs / 60;
                    }
                }
            }
        }
    }

    /// Keys that still have something to learn stay tracked.
    fn extract_low_confidence_keys(&mut self) {
        self.tracking_keys_received = true;
        for (key, levels) in &self.confidence_level {
            if !self.params.learn_permanently || levels.values().any(|level| *level < SCORE_THRESHOLD) {
                self.tracking_keys.insert(key.clone());
            }
        }
    }

    /// The confidence level of a value, if it has one.
    pub fn confidence_level(&self, key: &str, value: &str) -> Option<f64> {
        self.confidence_level.get(key)?.get(value).copied()
    }

    /// All confidence levels.
    pub fn confidence_levels(&self) -> &HashMap<String, HashMap<String, f64>> {
        &self.confidence_level
    }

    /// The tracked keys.
    pub fn tracking_keys(&self) -> &HashSet<String> {
        &self.tracking_keys
    }

    /// The whole state: thresholds, what was learned, the levels and the window
    /// in progress.
    pub fn save(&self) -> Value {
        let saved = Saved {
            params: self.params.clone(),
            window: to_saved(&self.window),
            spilled: self.spilled.as_ref().map(to_saved),
            confident_sets: self.confident_sets.iter().map(|(key, set)| (key.clone(), set.clone())).collect(),
            confidence_level: self
                .confidence_level
                .iter()
                .map(|(key, levels)| (key.clone(), levels.iter().map(|(value, level)| (value.clone(), level.to_string())).collect()))
                .collect(),
            last_indicators_update: self.last_indicators_update,
            tracking_keys: self.tracking_keys.iter().cloned().collect(),
            tracking_keys_received: self.tracking_keys_received,
        };
        serde_json::to_value(saved).unwrap_or(Value::Null)
    }

    /// Replaces the state with a saved one, thresholds included. On an error
    /// nothing changes.
    pub fn load(&mut self, saved: &Value) -> Result<(), String> {
        let saved: Saved = serde_json::from_value(saved.clone()).map_err(|e| format!("confidence state: {e}"))?;
        let mut confidence_level: HashMap<String, HashMap<String, f64>> = HashMap::new();
        for (key, levels) in saved.confidence_level {
            let levels = levels.into_iter().map(|(value, level)| Ok((value, level.parse::<f64>().map_err(|e| format!("confidence state: level '{level}': {e}"))?)));
            confidence_level.insert(key, levels.collect::<Result<_, String>>()?);
        }
        self.params = saved.params;
        self.window = from_saved(saved.window);
        self.estimated_memory_usage = window_cost(&self.window);
        self.spilled = saved.spilled.map(from_saved);
        self.confident_sets = saved.confident_sets.into_iter().collect();
        self.confidence_level = confidence_level;
        self.last_indicators_update = saved.last_indicators_update;
        self.tracking_keys = saved.tracking_keys.into_iter().collect();
        self.tracking_keys_received = saved.tracking_keys_received;
        self.bound();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn calculator() -> ConfidenceCalculator {
        ConfidenceCalculator::new(Params::keywords(), "")
    }

    /// One window in which `senders` of `total` sources send `value` in `key`.
    fn window(calc: &mut ConfidenceCalculator, key: &str, value: &str, senders: usize, total: usize) {
        for i in 0..total {
            let source = format!("10.0.0.{i}");
            if i < senders {
                calc.log(key, value, &source);
            } else {
                calc.log_source_hit(key, &source);
            }
        }
        calc.process_window(&[], 1_000_000);
    }

    #[test]
    fn nothing_is_known_at_first() {
        let mut calc = calculator();
        assert!(!calc.is_confident("url_param#q", "select"));
        assert!(calc.confidence_values("url_param#q").is_empty());
        calc.process_window(&[], 1);
        assert!(calc.confident_values().is_empty());
    }

    #[test]
    fn hits_without_a_value_count_only_for_tracked_keys() {
        let mut calc = calculator();
        calc.log_source_hit("url_param#q", "1.1.1.1");
        assert_eq!(calc.estimated_memory_usage(), 0);
        assert!(calc.tracking_keys().is_empty());

        calc.log("url_param#q", "select", "2.2.2.2");
        assert!(calc.tracking_keys().contains("url_param#q"));
        calc.log_source_hit("url_param#q", "1.1.1.1");
        calc.log_source_hit("url_param#q", "3.3.3.3");
        // Three sources now, one of which sent the keyword: ln(1) is 0, nothing gained
        calc.process_window(&[], 1);
        assert_eq!(calc.confidence_level("url_param#q", "select"), Some(0.0));
    }

    #[test]
    fn one_source_is_never_enough() {
        let mut calc = calculator();
        for _ in 0..50 {
            for _ in 0..100 {
                calc.log("url_param#q", "select", "1.1.1.1");
            }
            calc.process_window(&[], 1);
        }
        assert!(!calc.is_confident("url_param#q", "select"));
        assert_eq!(calc.confidence_level("url_param#q", "select"), None);
    }

    #[test]
    fn three_sources_learn_in_four_windows() {
        let mut calc = calculator();
        for round in 1..=4 {
            assert!(!calc.is_confident("url_param#q", "select"), "round {round}");
            window(&mut calc, "url_param#q", "select", 3, 3);
            assert_eq!(calc.confidence_level("url_param#q", "select"), Some(25.0 * round as f64));
        }
        assert!(calc.is_confident("url_param#q", "select"));
        assert_eq!(calc.confidence_values("url_param#q"), BTreeSet::from(["select".to_string()]));
        assert_eq!(calc.last_confidence_update(), 1_000_000 / 60);
        // Learned for good: no longer logged
        assert!(!calc.should_track_parameter("url_param#q", "select"));
    }

    #[test]
    fn many_sources_learn_faster_and_rare_values_slower() {
        let mut calc = calculator();
        window(&mut calc, "k", "v", 243, 243);
        assert!(calc.is_confident("k", "v"));

        // 3 of 30 sources: a tenth of the key's traffic, an eighth of the pace
        let mut calc = calculator();
        window(&mut calc, "k", "v", 3, 30);
        let level = calc.confidence_level("k", "v").unwrap();
        assert!((level - 2.5).abs() < 1e-9, "{level}");
    }

    #[test]
    fn absent_values_lose_confidence() {
        let mut calc = calculator();
        window(&mut calc, "k", "v", 3, 3);
        window(&mut calc, "k", "v", 3, 3);
        assert_eq!(calc.confidence_level("k", "v"), Some(50.0));
        // The key is seen, with another value
        window(&mut calc, "k", "other", 3, 3);
        assert_eq!(calc.confidence_level("k", "v"), Some(40.0));
        // The key is not seen at all: nothing changes
        calc.process_window(&[], 1);
        assert_eq!(calc.confidence_level("k", "v"), Some(40.0));
    }

    #[test]
    fn ignored_sources_do_not_count() {
        let mut calc = calculator();
        let ignore = ["10.0.0.0".to_string()];
        for i in 0..3 {
            calc.log("k", "v", &format!("10.0.0.{i}"));
        }
        calc.process_window(&ignore, 1);
        // Two sources are left: below the minimum, the key is skipped
        assert_eq!(calc.confidence_level("k", "v"), None);

        for i in 0..4 {
            calc.log("k", "v", &format!("10.0.0.{i}"));
        }
        calc.log("k", "w", "10.0.0.0");
        calc.process_window(&ignore, 1);
        assert_eq!(calc.confidence_level("k", "v"), Some(25.0));
        // Sent by ignored sources only: counts against the value
        assert_eq!(calc.confidence_level("k", "w"), Some(-20.0));
    }

    #[test]
    fn without_permanent_learning_values_can_be_forgotten() {
        let mut calc = ConfidenceCalculator::new(Params { learn_permanently: false, ..Params::keywords() }, "");
        for _ in 0..4 {
            window(&mut calc, "k", "v", 3, 3);
        }
        assert!(calc.is_confident("k", "v"));
        // Still logged, so that it can lose confidence
        assert!(calc.should_track_parameter("k", "v"));
        window(&mut calc, "k", "other", 3, 3);
        assert!(!calc.is_confident("k", "v"));

        let mut calc = calculator();
        for _ in 0..4 {
            window(&mut calc, "k", "v", 3, 3);
        }
        window(&mut calc, "k", "other", 3, 3);
        assert!(calc.is_confident("k", "v"));
    }

    #[test]
    fn new_thresholds_start_the_window_over() {
        let mut calc = calculator();
        window(&mut calc, "k", "v", 3, 3);
        calc.log("k", "v", "1.1.1.1");
        assert!(!calc.reset_params(&Params::keywords()));
        assert!(calc.estimated_memory_usage() > 0);
        assert!(calc.reset_params(&Params { min_sources: 2, ..Params::keywords() }));
        assert_eq!(calc.estimated_memory_usage(), 0);
        assert_eq!(calc.confidence_level("k", "v"), Some(25.0));
    }

    #[test]
    fn a_window_past_the_memory_bound_is_set_aside() {
        let mut calc = ConfidenceCalculator::new(Params { max_memory_usage: 600, ..Params::keywords() }, "");
        for i in 0..3 {
            calc.log("k", "v", &format!("10.0.0.{i}"));
        }
        // 2 * (47 + 56) for the key's two values, 47 + 56 for the key, 6 * 47 for the sources
        assert_eq!(calc.estimated_memory_usage(), 591);
        calc.log("k", "v", "10.0.0.3");
        assert_eq!(calc.estimated_memory_usage(), 0);
        calc.log("k", "late", "10.0.0.9");

        calc.process_window(&[], 1);
        assert_eq!(calc.confidence_level("k", "v").map(|l| l > 25.0), Some(true));
        assert_eq!(calc.confidence_level("k", "late"), None);
        // What came after the spill belongs to the next window
        assert!(calc.estimated_memory_usage() > 0);
    }

    #[test]
    fn a_learned_value_does_not_make_its_key_tracked() {
        // With a null object that is not the empty text, as in the type filter
        let mut calc = ConfidenceCalculator::new(Params::types(), "unknown");
        for _ in 0..4 {
            window(&mut calc, "k", "v", 10, 10);
        }
        calc.hard_reset();
        calc.process_window(&[], 1);
        assert!(calc.is_confident("k", "v"));
        assert!(calc.tracking_keys().is_empty());

        calc.log("k", "v", "1.1.1.1");
        calc.log("k", "unknown", "2.2.2.2");
        assert!(calc.tracking_keys().is_empty());
        assert_eq!(calc.estimated_memory_usage(), 0);
        calc.log("k", "w", "1.1.1.1");
        calc.log("k", "unknown", "2.2.2.2");
        assert!(calc.tracking_keys().contains("k"));
        assert_eq!(calc.estimated_memory_usage(), 6 * 47 + 3 * 56);
    }

    #[test]
    fn degenerate_thresholds_learn_within_a_window_and_keep_no_levels() {
        // One source as the minimum makes the logarithm's base 1
        let mut calc = ConfidenceCalculator::new(Params { min_sources: 1, ..Params::keywords() }, "");
        window(&mut calc, "k", "v", 2, 2);
        assert!(calc.is_confident("k", "v"));
        assert!(calc.confidence_levels().is_empty());
        window(&mut calc, "k", "w", 1, 2);
        assert!(!calc.is_confident("k", "w"));
        assert!(calc.confidence_levels().is_empty());
    }

    #[test]
    fn save_and_load() {
        let mut calc = calculator();
        for _ in 0..4 {
            window(&mut calc, "k", "v", 3, 3);
        }
        window(&mut calc, "k", "w", 5, 7);
        calc.log("k2", "x", "1.1.1.1");
        calc.log_source_hit("k", "2.2.2.2");

        let saved: Value = serde_json::from_str(&calc.save().to_string()).unwrap();
        let mut copy = ConfidenceCalculator::new(Params::types(), "");
        copy.load(&saved).unwrap();
        assert_eq!(copy.params(), calc.params());
        assert_eq!(copy.confident_values(), calc.confident_values());
        assert_eq!(copy.confidence_levels(), calc.confidence_levels());
        assert_eq!(copy.tracking_keys(), calc.tracking_keys());
        assert_eq!(copy.estimated_memory_usage(), calc.estimated_memory_usage());
        assert_eq!(copy.last_confidence_update(), calc.last_confidence_update());
        assert_eq!(copy.save(), calc.save());
        // The window in progress came along
        copy.process_window(&[], 1);
        calc.process_window(&[], 1);
        assert_eq!(copy.save(), calc.save());

        assert!(copy.load(&serde_json::json!({"params": 1})).is_err());
        let mut broken = saved.clone();
        broken["confidence_level"]["k"]["v"] = "much".into();
        assert!(copy.load(&broken).is_err());
        assert!(copy.is_confident("k", "v"));
    }

    #[test]
    fn made_up_keys_stay_within_the_limit() {
        let mut calc = calculator();
        window(&mut calc, "url_param#q", "select", 3, 3);
        for i in 0..MAX_KEYS * 2 {
            let key = format!("url_param#p{i}");
            assert!(calc.should_track_parameter(&key, "select"));
            // a few of them in front of enough sources to get confidence levels
            if i % 1000 == 0 {
                for source in 0..3 {
                    calc.log(&key, "select", &format!("10.1.0.{source}"));
                }
            }
        }
        calc.process_window(&[], 1_000_001);
        assert!(calc.tracking_keys().len() <= MAX_KEYS);
        assert!(calc.confidence_levels().len() <= MAX_KEYS);
        // what was being learned is still being learned
        assert!(calc.confidence_level("url_param#q", "select").is_some());
        assert!(calc.confidence_level("url_param#p1000", "select").is_some());
    }
}
