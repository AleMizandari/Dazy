//! Finds the sources that behave like scanners, so that nothing is learned from
//! them. Port of open-appsec's `waap_clib/ScannerDetector.cc` and
//! `ScannersDetector.h`, without the exchange with other agents.
//!
//! A source that sent attack keywords in three or more different keys within
//! the last two windows is a scanner: ordinary users trip over a keyword in one
//! field, a scanner sprays every field. The keyword filter leaves such sources
//! out when it closes a window.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

/// Sources watched at a time.
pub const DEFAULT_MAX_SOURCES: usize = 256;
/// Keys with keywords that make a source a scanner.
const SCANNER_KEY_THRESHOLD: usize = 3;
/// Windows a source is judged over.
const MAX_RETENTION: usize = 2;
/// How many of the least recently seen sources are considered for eviction.
const EVICTION_CANDIDATES: usize = 10;

/// source -> key -> the keywords it sent there.
pub type SourceKeyVals = BTreeMap<String, BTreeMap<String, BTreeSet<String>>>;

#[derive(Serialize, Deserialize)]
struct Saved {
    current: SourceKeyVals,
    monitor: VecDeque<SourceKeyVals>,
    sources: Vec<String>,
    /// Watched sources with their keys, least recently seen first.
    cache: Vec<(String, BTreeSet<String>)>,
}

pub struct ScannerDetector {
    max_sources: usize,
    /// The watched sources: their keys, and when they were last seen.
    cache: HashMap<String, (HashSet<String>, u64)>,
    /// Last-seen stamp -> source: the sources in order of recency.
    recency: BTreeMap<u64, String>,
    clock: u64,
    current: SourceKeyVals,
    /// The windows already closed, newest first.
    monitor: VecDeque<SourceKeyVals>,
    sources: Vec<String>,
}

impl ScannerDetector {
    pub fn new(max_sources: usize) -> Self {
        Self {
            max_sources,
            cache: HashMap::new(),
            recency: BTreeMap::new(),
            clock: 0,
            current: SourceKeyVals::new(),
            monitor: VecDeque::new(),
            sources: Vec::new(),
        }
    }

    pub fn set_max_sources(&mut self, max_sources: usize) {
        self.max_sources = max_sources;
    }

    /// The sources found to be scanners when the last window closed.
    pub fn sources_to_ignore(&self) -> &[String] {
        &self.sources
    }

    /// Sources watched at the moment.
    pub fn watched(&self) -> usize {
        self.cache.len()
    }

    fn touch(&mut self, source: &str) -> u64 {
        self.clock += 1;
        self.recency.insert(self.clock, source.to_string());
        self.clock
    }

    /// Records that `source` sent `keywords` in `key`.
    /// Keys past [`SCANNER_KEY_THRESHOLD`] change no verdict and are not kept.
    pub fn log(&mut self, source: &str, key: &str, keywords: &BTreeSet<String>) {
        let keys = self.current.entry(source.to_string()).or_default();
        if keys.len() < SCANNER_KEY_THRESHOLD || keys.contains_key(key) {
            keys.entry(key.to_string()).or_default().extend(keywords.iter().cloned());
        }

        if let Some((_, stamp)) = self.cache.get(source) {
            self.recency.remove(stamp);
            let stamp = self.touch(source);
            if let Some(entry) = self.cache.get_mut(source) {
                if entry.0.len() < SCANNER_KEY_THRESHOLD {
                    entry.0.insert(key.to_string());
                }
                entry.1 = stamp;
            }
            return;
        }
        if self.cache.len() >= self.max_sources {
            self.evict_least_important_source();
        }
        let stamp = self.touch(source);
        self.cache.insert(source.to_string(), (HashSet::from([key.to_string()]), stamp));
    }

    /// Makes room: of the sources not seen for the longest, the one with the
    /// fewest keys goes, and what it sent in this window with it.
    fn evict_least_important_source(&mut self) {
        let mut candidate: Option<(u64, &String, usize)> = None;
        for (stamp, source) in self.recency.iter().take(EVICTION_CANDIDATES) {
            let keys = self.cache.get(source).map_or(0, |(keys, _)| keys.len());
            if candidate.is_none_or(|(_, _, fewest)| keys < fewest) {
                candidate = Some((*stamp, source, keys));
            }
        }
        // A source without a name cannot be told from "none found" in the
        // original, which then takes the least recently seen one
        let chosen = match candidate {
            Some((stamp, source, _)) if !source.is_empty() => Some(stamp),
            _ => self.recency.keys().next().copied(),
        };
        let Some(stamp) = chosen else { return };
        if let Some(source) = self.recency.remove(&stamp) {
            self.cache.remove(&source);
            self.current.remove(&source);
        }
    }

    /// Closes the window and decides who is a scanner.
    pub fn process(&mut self) {
        if !self.current.is_empty() {
            self.monitor.push_front(std::mem::take(&mut self.current));
        }
        let mut merged: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for window in &self.monitor {
            for (source, keys) in window {
                merged.entry(source).or_default().extend(keys.keys().map(String::as_str));
            }
        }
        self.sources = merged.iter().filter(|(_, keys)| keys.len() >= SCANNER_KEY_THRESHOLD).map(|(source, _)| source.to_string()).collect();
        if self.monitor.len() == MAX_RETENTION {
            self.monitor.pop_back();
        }
    }

    /// The windows, the watched sources and the scanners found.
    pub fn save(&self) -> Value {
        let saved = Saved {
            current: self.current.clone(),
            monitor: self.monitor.clone(),
            sources: self.sources.clone(),
            cache: self.recency.values().filter_map(|source| Some((source.clone(), self.cache.get(source)?.0.iter().cloned().collect()))).collect(),
        };
        serde_json::to_value(saved).unwrap_or(Value::Null)
    }

    /// Replaces the state with a saved one. On an error nothing changes.
    pub fn load(&mut self, saved: &Value) -> Result<(), String> {
        let saved: Saved = serde_json::from_value(saved.clone()).map_err(|e| format!("scanner state: {e}"))?;
        self.current = saved.current;
        self.monitor = saved.monitor;
        self.sources = saved.sources;
        self.cache.clear();
        self.recency.clear();
        self.clock = 0;
        for (source, keys) in saved.cache {
            let stamp = self.touch(&source);
            self.cache.insert(source, (keys.into_iter().collect(), stamp));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keywords(words: &[&str]) -> BTreeSet<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    #[test]
    fn three_keys_make_a_scanner() {
        let mut detector = ScannerDetector::new(DEFAULT_MAX_SOURCES);
        for key in ["url_param#a", "url_param#b", "body#c"] {
            detector.log("6.6.6.6", key, &keywords(&["select"]));
        }
        for _ in 0..10 {
            detector.log("1.1.1.1", "url_param#a", &keywords(&["select", "union"]));
        }
        detector.log("2.2.2.2", "url_param#a", &keywords(&["select"]));
        detector.log("2.2.2.2", "url_param#b", &keywords(&["select"]));
        assert!(detector.sources_to_ignore().is_empty());
        detector.process();
        assert_eq!(detector.sources_to_ignore(), ["6.6.6.6"]);
    }

    #[test]
    fn two_windows_are_looked_at() {
        let mut detector = ScannerDetector::new(DEFAULT_MAX_SOURCES);
        detector.log("2.2.2.2", "a", &keywords(&["x"]));
        detector.log("2.2.2.2", "b", &keywords(&["x"]));
        detector.process();
        assert!(detector.sources_to_ignore().is_empty());
        detector.log("2.2.2.2", "c", &keywords(&["x"]));
        detector.process();
        assert_eq!(detector.sources_to_ignore(), ["2.2.2.2"]);
        // The first window is forgotten now
        detector.log("2.2.2.2", "d", &keywords(&["x"]));
        detector.process();
        assert!(detector.sources_to_ignore().is_empty());
        // An idle window keeps the last one
        detector.process();
        assert!(detector.sources_to_ignore().is_empty());
        detector.log("2.2.2.2", "e", &keywords(&["x"]));
        detector.log("2.2.2.2", "f", &keywords(&["x"]));
        detector.process();
        assert_eq!(detector.sources_to_ignore(), ["2.2.2.2"]);
    }

    #[test]
    fn the_number_of_watched_sources_is_bounded() {
        let mut detector = ScannerDetector::new(4);
        // The oldest source has the most keys, so the second oldest goes first
        for key in ["a", "b", "c"] {
            detector.log("old", key, &keywords(&["x"]));
        }
        for source in ["s1", "s2", "s3"] {
            detector.log(source, "a", &keywords(&["x"]));
        }
        detector.log("new", "a", &keywords(&["x"]));
        assert_eq!(detector.watched(), 4);
        detector.process();
        assert_eq!(detector.sources_to_ignore(), ["old"]);
        let saved = detector.save();
        let watched: Vec<&str> = saved["cache"].as_array().unwrap().iter().map(|e| e[0].as_str().unwrap()).collect();
        assert_eq!(watched, ["old", "s2", "s3", "new"]);

        for i in 0..1000 {
            detector.log(&format!("10.0.{}.{}", i / 250, i % 250), "a", &keywords(&["x"]));
        }
        assert_eq!(detector.watched(), 4);
    }

    #[test]
    fn a_source_spraying_keys_keeps_only_enough_to_judge_it() {
        let mut detector = ScannerDetector::new(DEFAULT_MAX_SOURCES);
        for i in 0..10_000 {
            detector.log("6.6.6.6", &format!("url_param#{i}"), &keywords(&["select"]));
        }
        let saved = detector.save();
        assert_eq!(saved["current"]["6.6.6.6"].as_object().unwrap().len(), SCANNER_KEY_THRESHOLD);
        assert_eq!(saved["cache"][0][1].as_array().unwrap().len(), SCANNER_KEY_THRESHOLD);
        detector.process();
        assert_eq!(detector.sources_to_ignore(), ["6.6.6.6"]);
    }

    #[test]
    fn save_and_load() {
        let mut detector = ScannerDetector::new(8);
        for key in ["a", "b", "c"] {
            detector.log("6.6.6.6", key, &keywords(&["x"]));
        }
        detector.process();
        detector.log("1.1.1.1", "a", &keywords(&["y"]));

        let saved: Value = serde_json::from_str(&detector.save().to_string()).unwrap();
        let mut copy = ScannerDetector::new(8);
        copy.load(&saved).unwrap();
        assert_eq!(copy.sources_to_ignore(), ["6.6.6.6"]);
        assert_eq!(copy.watched(), 2);
        assert_eq!(copy.save(), detector.save());
        assert!(copy.load(&Value::Null).is_err());
    }
}
