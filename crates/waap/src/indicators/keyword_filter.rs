//! Learns which attack keywords are ordinary in which parameter.
//!
//! Port of open-appsec's `waap_clib/KeywordIndicatorFilter.{h,cc}` and of the
//! part of `IndicatorsFilterBase.cc` it shares with the type filter
//! (`registerKeyword`). The decisions from the management server that the
//! original can weigh in (`TuningDecision`) are not available to a standalone
//! agent and are left out.
//!
//! The filter has two sides. `KeywordIndicatorFilter` is the learning side: it
//! owns the windows and is only touched under the learning lock.
//! `LearnedKeywords` is what was learned, a plain table the request threads
//! read.

use super::confidence::{ConfidenceCalculator, ConfidentValues, Params};
use super::trusted_sources::TrustedConfidence;
use std::collections::BTreeSet;

/// Strips what C's `isspace` calls space from both ends, as the original does
/// with a keyword before logging it.
pub(crate) fn trim(keyword: &str) -> &str {
    keyword.trim_matches(|c: char| c == ' ' || ('\t'..='\r').contains(&c))
}

/// Logs one value of a key, for all sources and for trusted ones. Returns
/// whether the trusted log changed.
pub(crate) fn register_keyword(
    calc: &mut ConfidenceCalculator,
    trusted_calc: &mut TrustedConfidence,
    key: &str,
    keyword: &str,
    source: &str,
    trusted_source: &str,
) -> bool {
    // Not properties of the value but of the sender's behaviour
    if keyword == "probing" || keyword == "repetition" {
        return false;
    }
    calc.log(key, keyword, source);
    !trusted_source.is_empty() && trusted_calc.log(key, keyword, trusted_source)
}

/// The learning side of the keyword filter.
pub struct KeywordIndicatorFilter {
    pub calc: ConfidenceCalculator,
    pub trusted: TrustedConfidence,
}

impl KeywordIndicatorFilter {
    pub fn new(params: Params) -> Self {
        Self { calc: ConfidenceCalculator::new(params, ""), trusted: TrustedConfidence::new() }
    }

    /// Whether a hit on `key` with these keywords would be logged at all.
    pub fn should_track(&mut self, key: &str, keywords: &BTreeSet<String>) -> bool {
        for keyword in keywords {
            if self.calc.should_track_parameter(key, keyword) {
                return true;
            }
        }
        self.calc.should_track_parameter(key, "")
    }

    /// Records the keywords `source` sent in `key`; with no keywords, that it
    /// touched the key. Returns whether the trusted log changed.
    pub fn register_keywords(&mut self, key: &str, keywords: &BTreeSet<String>, source: &str, trusted_source: &str) -> bool {
        if keywords.is_empty() {
            self.calc.log_source_hit(key, source);
        }
        let mut changed = false;
        for keyword in keywords {
            changed |= register_keyword(&mut self.calc, &mut self.trusted, key, trim(keyword), source, trusted_source);
        }
        changed
    }

    /// Forgets what was learned and what was logged.
    pub fn reset(&mut self) {
        self.calc.hard_reset();
        self.trusted.reset();
    }

    /// What the filter knows now. `trusted_min_sources` is the number of
    /// trusted sources the policy asks for, `None` without a policy.
    pub fn learned(&self, trusted_min_sources: Option<usize>) -> LearnedKeywords {
        LearnedKeywords {
            confident: self.calc.confident_values(),
            trusted: trusted_min_sources.map(|min| self.trusted.confident_values(min)).unwrap_or_default(),
        }
    }
}

/// Keywords learned per key: by all sources over time, and by trusted sources.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct LearnedKeywords {
    pub confident: ConfidentValues,
    pub trusted: ConfidentValues,
}

impl LearnedKeywords {
    /// Whether `keyword` is ordinary in `key` and should not count there.
    pub fn should_filter_keyword(&self, key: &str, keyword: &str) -> bool {
        let known = |table: &ConfidentValues, keyword: &str| table.get(key).is_some_and(|values| values.contains(keyword));
        // Keywords are logged trimmed; trusted ones are looked up as they come
        known(&self.confident, keyword) || known(&self.trusted, keyword) || known(&self.confident, trim(keyword))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keywords(words: &[&str]) -> BTreeSet<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    #[test]
    fn keys_are_tracked_from_their_first_keyword() {
        let mut filter = KeywordIndicatorFilter::new(Params::keywords());
        assert!(!filter.should_track("url_param#q", &keywords(&[])));
        assert!(filter.should_track("url_param#q", &keywords(&["select"])));
        assert!(filter.should_track("url_param#q", &keywords(&[])));
    }

    #[test]
    fn learned_keywords_are_filtered_trimmed_or_not() {
        let mut filter = KeywordIndicatorFilter::new(Params::keywords());
        for _ in 0..4 {
            for source in ["1.1.1.1", "2.2.2.2", "3.3.3.3"] {
                filter.register_keywords("url_param#q", &keywords(&["select ", "probing"]), source, "");
            }
            assert!(!filter.learned(None).should_filter_keyword("url_param#q", "select"));
            filter.calc.process_window(&[], 1);
        }
        let learned = filter.learned(None);
        assert!(learned.should_filter_keyword("url_param#q", "select"));
        assert!(learned.should_filter_keyword("url_param#q", "select "));
        assert!(!learned.should_filter_keyword("url_param#q", "union"));
        assert!(!learned.should_filter_keyword("url_param#q", "probing"));
        assert!(!learned.should_filter_keyword("url_param#other", "select"));

        filter.reset();
        assert_eq!(filter.learned(None), LearnedKeywords::default());
    }

    #[test]
    fn trusted_sources_teach_at_once() {
        let mut filter = KeywordIndicatorFilter::new(Params::keywords());
        assert!(filter.register_keywords("body#text", &keywords(&["<script"]), "10.0.0.1", "alice"));
        assert!(!filter.register_keywords("body#text", &keywords(&["<script"]), "10.0.0.1", "alice"));
        assert!(!filter.register_keywords("body#text", &keywords(&["<script"]), "10.0.0.9", ""));
        assert!(!filter.learned(Some(2)).should_filter_keyword("body#text", "<script"));
        assert!(filter.register_keywords("body#text", &keywords(&["<script"]), "10.0.0.2", "bob"));
        assert!(filter.learned(Some(2)).should_filter_keyword("body#text", "<script"));
        // Without a policy trusted sources mean nothing
        assert!(!filter.learned(None).should_filter_keyword("body#text", "<script"));
    }
}
