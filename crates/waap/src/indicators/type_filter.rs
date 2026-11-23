//! Learns which kind of content a parameter normally holds, and which keywords
//! mean nothing in content of that kind.
//!
//! Port of open-appsec's `waap_clib/TypeIndicatorsFilter.{h,cc}` and
//! `KeywordTypeValidator.{h,cc}` (the model's `waap_kw_type_map`: which keywords
//! belong to which kind of content). The kinds are the names of the model's
//! `params_type` patterns (`html_input`, `free_text`, `urls`, ...) plus
//! `binary_input`; `unknown` stands for "none of them".
//!
//! As with keywords there is a learning side, `TypeIndicatorFilter`, and a
//! table the request threads read, `LearnedParamTypes`.

use super::confidence::{ConfidenceCalculator, ConfidentValues, Params};
use super::key::location_from_key;
use super::keyword_filter::register_keyword;
use super::trusted_sources::TrustedConfidence;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap, HashSet};

/// The kinds of content the original knows by name. Any other name is the
/// same as `unknown` to it.
const PARAM_TYPES: [&str; 15] = [
    "unknown",
    "administration_config",
    "base64",
    "free_text",
    "free_text_french",
    "html_input",
    "long_random_text",
    "pipes",
    "urls",
    "local_file_path",
    "semicolon_delimiter",
    "asterisk_delimiter",
    "comma_delimiter",
    "ampersand_delimiter",
    "binary_input",
];

fn known_type(name: &str) -> &str {
    if PARAM_TYPES.contains(&name) {
        name
    } else {
        "unknown"
    }
}

/// Which keywords are a normal part of which kind of content: `<h1` in HTML
/// input, for example. Read from the model's `waap_kw_type_map`.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct KeywordTypes {
    types_of: HashMap<String, HashSet<String>>,
}

impl KeywordTypes {
    /// Reads the map from the whole model document. A model without one has no
    /// such keywords.
    pub fn from_model(model: &Value) -> Result<Self, String> {
        let mut types_of: HashMap<String, HashSet<String>> = HashMap::new();
        let map = &model["waap_kw_type_map"]["keywordsTypeMap"];
        if map.is_null() {
            return Ok(Self { types_of });
        }
        let entries = map.as_array().ok_or("model: 'keywordsTypeMap' is not a list")?;
        for entry in entries {
            let kind = entry["key"].as_str().ok_or("model: 'keywordsTypeMap' entry without a key")?;
            let keywords = entry["value"].as_array().ok_or("model: 'keywordsTypeMap' entry without values")?;
            for keyword in keywords {
                let keyword = keyword.as_str().ok_or("model: 'keywordsTypeMap' keyword is not a string")?;
                types_of.entry(keyword.to_string()).or_default().insert(known_type(kind).to_string());
            }
        }
        Ok(Self { types_of })
    }

    /// Whether `keyword` is a normal part of content of the kind `param_type`.
    pub fn is_keyword_of_type(&self, keyword: &str, param_type: &str) -> bool {
        self.types_of.get(keyword).is_some_and(|types| types.contains(known_type(param_type)))
    }

    pub fn is_empty(&self) -> bool {
        self.types_of.is_empty()
    }
}

/// The learning side of the type filter.
pub struct TypeIndicatorFilter {
    pub calc: ConfidenceCalculator,
    pub trusted: TrustedConfidence,
}

impl TypeIndicatorFilter {
    pub fn new(params: Params) -> Self {
        Self { calc: ConfidenceCalculator::new(params, "unknown"), trusted: TrustedConfidence::new() }
    }

    /// Whether a value of these kinds in `key` would be logged at all.
    pub fn should_track(&mut self, key: &str, sample_types: &BTreeSet<String>) -> bool {
        if sample_types.len() == 1 && sample_types.contains("long_random_text") {
            return false;
        }
        for sample_type in sample_types {
            if self.calc.should_track_parameter(key, sample_type) {
                return true;
            }
        }
        false
    }

    /// Records that `source` sent a value of these kinds in `key`. Returns
    /// whether the trusted log changed.
    pub fn register(&mut self, key: &str, sample_types: &BTreeSet<String>, source: &str, trusted_source: &str) -> bool {
        let mut changed = false;
        for sample_type in sample_types {
            // Random text says nothing about a parameter, and every URL looks like a path
            if sample_type == "long_random_text" {
                continue;
            }
            if sample_type == "local_file_path" && matches!(location_from_key(key), "url" | "referer") {
                continue;
            }
            changed |= register_keyword(&mut self.calc, &mut self.trusted, key, sample_type, source, trusted_source);
        }
        changed
    }

    /// The kinds of content learned for `key`.
    pub fn param_types(&self, key: &str, trusted_min_sources: Option<usize>) -> BTreeSet<String> {
        let mut types = self.calc.confidence_values(key);
        if let Some(min) = trusted_min_sources {
            types.extend(self.trusted.confidence_values(key, min));
        }
        types
    }

    /// Forgets what was learned and what was logged.
    pub fn reset(&mut self) {
        self.calc.hard_reset();
        self.trusted.reset();
    }

    /// What the filter knows now. `trusted_min_sources` is the number of
    /// trusted sources the policy asks for, `None` without a policy.
    pub fn learned(&self, trusted_min_sources: Option<usize>) -> LearnedParamTypes {
        LearnedParamTypes {
            confident: self.calc.confident_values(),
            trusted: trusted_min_sources.map(|min| self.trusted.confident_values(min)).unwrap_or_default(),
        }
    }
}

/// Kinds of content learned per key: by all sources over time, and by trusted
/// sources.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct LearnedParamTypes {
    pub confident: ConfidentValues,
    pub trusted: ConfidentValues,
}

impl LearnedParamTypes {
    /// The kinds of content learned for `key`.
    pub fn param_types(&self, key: &str) -> BTreeSet<String> {
        let mut types = self.confident.get(key).cloned().unwrap_or_default();
        types.extend(self.trusted.get(key).into_iter().flatten().cloned());
        types
    }

    /// Whether `keyword` means nothing in `key` because of the kind of content
    /// the key holds: anything goes in free text (unless it is HTML), and each
    /// kind has keywords that are part of it.
    pub fn should_filter_keyword(&self, key: &str, keyword: &str, keyword_types: &KeywordTypes) -> bool {
        let key_types = self.param_types(key);
        let is_html_input = key_types.contains("html_input") || (key.len() > ".html".len() && key.ends_with(".html"));
        key_types.iter().any(|key_type| (key_type.starts_with("free_text") && !is_html_input) || keyword_types.is_keyword_of_type(keyword, key_type))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn types(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    fn keyword_types() -> KeywordTypes {
        KeywordTypes::from_model(&json!({"waap_kw_type_map": {"keywordsTypeMap": [
            {"key": "html_input", "value": ["<h1", "<table"]},
            {"key": "made_up", "value": ["zzz"]},
        ]}}))
        .unwrap()
    }

    /// Enough windows for ten sources to teach `sample_types` for `key`.
    fn learn(filter: &mut TypeIndicatorFilter, key: &str, sample_types: &[&str]) {
        for _ in 0..4 {
            for i in 0..10 {
                filter.register(key, &types(sample_types), &format!("10.0.0.{i}"), "");
            }
            filter.calc.process_window(&[], 1);
        }
    }

    #[test]
    fn keyword_type_map() {
        let map = keyword_types();
        assert!(map.is_keyword_of_type("<h1", "html_input"));
        assert!(!map.is_keyword_of_type("<h1", "free_text"));
        assert!(!map.is_keyword_of_type("select", "html_input"));
        // Names the original does not know are all "unknown" to it
        assert!(map.is_keyword_of_type("zzz", "unknown"));
        assert!(map.is_keyword_of_type("zzz", "another_made_up"));

        assert!(KeywordTypes::from_model(&json!({})).unwrap().is_empty());
        assert!(KeywordTypes::from_model(&json!({"waap_kw_type_map": {"keywordsTypeMap": 3}})).is_err());
    }

    #[test]
    fn model_file_has_a_keyword_type_map() {
        let Some(model) = crate::model::test_model() else { return };
        let map = KeywordTypes::from_model(&model).unwrap();
        assert!(map.is_keyword_of_type("<h1", "html_input"));
    }

    #[test]
    fn types_are_learned_from_ten_sources() {
        let mut filter = TypeIndicatorFilter::new(Params::types());
        assert!(filter.param_types("body#comment", None).is_empty());
        for round in 0..4 {
            assert!(filter.param_types("body#comment", None).is_empty(), "round {round}");
            for i in 0..10 {
                filter.register("body#comment", &types(&["html_input"]), &format!("10.0.0.{i}"), "");
            }
            filter.calc.process_window(&[], 1);
        }
        assert_eq!(filter.param_types("body#comment", None), types(&["html_input"]));
        assert_eq!(filter.learned(None).param_types("body#comment"), types(&["html_input"]));

        // Nine sources never get there
        let mut filter = TypeIndicatorFilter::new(Params::types());
        for _ in 0..20 {
            for i in 0..9 {
                filter.register("body#comment", &types(&["html_input"]), &format!("10.0.0.{i}"), "");
            }
            filter.calc.process_window(&[], 1);
        }
        assert!(filter.param_types("body#comment", None).is_empty());
    }

    #[test]
    fn unknown_values_only_count_once_a_key_is_tracked() {
        let mut filter = TypeIndicatorFilter::new(Params::types());
        assert!(!filter.should_track("body#a", &types(&["unknown"])));
        assert!(!filter.should_track("body#a", &types(&["long_random_text"])));
        assert!(filter.should_track("body#a", &types(&["long_random_text", "urls"])));
        assert!(filter.should_track("body#a", &types(&["unknown"])));

        // Half of the sources send plain values: the kind gains at half the pace
        let mut filter = TypeIndicatorFilter::new(Params::types());
        for i in 0..20 {
            let kind = if i < 10 { "urls" } else { "unknown" };
            filter.register("body#link", &types(&[kind]), &format!("10.0.0.{i}"), "");
        }
        filter.calc.process_window(&[], 1);
        assert_eq!(filter.calc.confidence_level("body#link", "urls"), Some(12.5));
    }

    #[test]
    fn some_kinds_are_not_logged() {
        let mut filter = TypeIndicatorFilter::new(Params::types());
        filter.register("url#/a/b", &types(&["local_file_path", "long_random_text"]), "1.1.1.1", "");
        assert_eq!(filter.calc.estimated_memory_usage(), 0);
        filter.register("body#path", &types(&["local_file_path", "long_random_text"]), "1.1.1.1", "");
        filter.calc.process_window(&[], 1);
        assert!(filter.calc.tracking_keys().contains("body#path"));
        assert!(!filter.calc.tracking_keys().contains("url#/a/b"));
    }

    #[test]
    fn keywords_of_the_learned_kind_are_filtered() {
        let map = keyword_types();
        let mut filter = TypeIndicatorFilter::new(Params::types());
        learn(&mut filter, "body#comment", &["html_input"]);
        learn(&mut filter, "body#note", &["free_text"]);
        learn(&mut filter, "body#page", &["free_text", "html_input"]);
        learn(&mut filter, "body#index.html", &["free_text_french"]);
        let learned = filter.learned(None);

        assert!(learned.should_filter_keyword("body#comment", "<h1", &map));
        assert!(!learned.should_filter_keyword("body#comment", "select", &map));
        assert!(!learned.should_filter_keyword("body#other", "<h1", &map));
        // Free text: everything is filtered
        assert!(learned.should_filter_keyword("body#note", "select", &map));
        // ... unless the parameter also holds HTML, or is named like a page
        assert!(!learned.should_filter_keyword("body#page", "select", &map));
        assert!(learned.should_filter_keyword("body#page", "<table", &map));
        assert!(!learned.should_filter_keyword("body#index.html", "select", &map));
    }

    #[test]
    fn trusted_sources_teach_types_at_once() {
        let mut filter = TypeIndicatorFilter::new(Params::types());
        assert!(filter.register("body#comment", &types(&["html_input"]), "10.0.0.1", "alice"));
        assert!(filter.param_types("body#comment", None).is_empty());
        assert!(filter.param_types("body#comment", Some(2)).is_empty());
        assert_eq!(filter.param_types("body#comment", Some(1)), types(&["html_input"]));
        assert_eq!(filter.learned(Some(1)).param_types("body#comment"), types(&["html_input"]));
        filter.reset();
        assert!(filter.param_types("body#comment", Some(1)).is_empty());
    }
}
