//! Scoring of the keywords found in a value.
//!
//! Port of open-appsec's `waap_clib/WaapScores.{h,cc}` and of the read side of
//! `waap_clib/ScoreBuilder.{h,cc}`: the keyword table loaded from the `waap_scores`
//! object of `waap.data`, the snapshot lookups, and the arithmetic that turns the
//! keywords of one value into a score. A [`Scores`] never changes once built; the
//! learning half of ScoreBuilder, in `score_learning`, builds new ones with
//! [`Scores::snap`] from the live pools defined here.
//!
//! The numbers are meant to equal the original's bit for bit, so the lookups keep
//! its quirks (which ones fall back to the base pool, which do not) and the
//! arithmetic keeps its order of operations.

use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};

/// The pool every model has, and the one other pools fall back to.
pub const KEYWORDS_SCORE_POOL_BASE: &str = "base_scores";
/// The pool used for values found in request headers.
pub const KEYWORDS_SCORE_POOL_HEADERS: &str = "headers_scores";

// The original writes two of these as `float` literals stored in `double`s, so
// they carry the float rounding: 0.30000001192092896 and 0.800000011920929.

/// Coefficient of a keyword the model does not know.
pub const DEFAULT_KEYWORD_COEF: f64 = 0.3f32 as f64;
/// Score of a keyword the model does not know.
pub const DEFAULT_KEYWORD_SCORE: f64 = 2.0;
/// Coefficient of a keyword pair the model does not know.
pub const DEFAULT_COMBI_COEF: f64 = 0.8f32 as f64;
/// Upper bound (and, outside the base pool, the value) of the score of a keyword
/// pair the model does not know.
pub const DEFAULT_COMBI_SCORE: f64 = 1.0;

/// What a model entry describes. The discriminants are the integers in the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeywordType {
    #[default]
    Unknown = 0,
    Keyword = 1,
    /// Two keywords next to each other, joined by one space.
    Combination = 2,
    /// A pair that also counts when its keywords are not adjacent.
    SpecialCombination = 3,
}

impl KeywordType {
    pub(crate) fn from_model(n: i64) -> Self {
        match n {
            1 => Self::Keyword,
            2 => Self::Combination,
            3 => Self::SpecialCombination,
            _ => Self::Unknown,
        }
    }
}

/// Per-pool statistics. `is_lin_model` selects how the final score is computed:
/// logistic regression over the coefficients, or [`calc_array_score`] over the scores.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct KeywordsStats {
    pub true_positives: u32,
    pub false_positives: u32,
    pub lin_model_intercept: f64,
    pub lin_model_nnz_coef: f64,
    /// True when the pool carries both `intercept` and `log_nnz_coef`.
    pub is_lin_model: bool,
}

#[derive(Clone)]
struct KeywordData {
    score: f64,
    coef: f64,
    kind: KeywordType,
    /// Sorted keywords that form a special combination with this one.
    special_links: Vec<String>,
}

#[derive(Clone, Default)]
struct Pool {
    /// Keyed by bytes: url-decoding a key of the file may not leave valid UTF-8.
    keywords: HashMap<Vec<u8>, KeywordData>,
    stats: KeywordsStats,
}

/// The keyword table of a model: what ScoreBuilder holds after `restore()` and `snap()`.
///
/// This is the snapshot that scoring reads. Learning (see `score_learning`) keeps
/// its own live pools and copies them in here with [`Scores::snap`].
#[derive(Clone, Default)]
pub struct Scores {
    pools: HashMap<String, Pool>,
}

impl Scores {
    /// Builds the table from the whole parsed `waap.data` document.
    ///
    /// Without a `version` the `waap_scores` object is itself the base pool and its
    /// keys are url-encoded; with `version` 1 it holds named pools under `scorePools`.
    pub fn from_model(model: &Value) -> Result<Self, String> {
        let mut scores = Self::default();
        scores.snap(&live_pools_from_model(model)?);
        Ok(scores)
    }

    /// Copies live pools into the table, as the original's `snap()`: entries are
    /// added or overwritten, never removed, so a keyword that learning dropped from
    /// a live pool keeps its last value here.
    pub(crate) fn snap(&mut self, live: &LivePools) {
        for (name, live_pool) in live {
            let pool = self.pools.entry(name.clone()).or_default();
            pool.stats = if live_pool.keywords.is_empty() { KeywordsStats::default() } else { live_pool.stats };
            for (key, kw) in &live_pool.keywords {
                // A linear model keeps its scores in `new_score`.
                let score = if live_pool.stats.is_lin_model { kw.new_score } else { kw.score };
                match pool.keywords.get_mut(key) {
                    Some(entry) => {
                        entry.score = score;
                        entry.coef = kw.coef;
                        entry.kind = kw.kind;
                        // Links are only ever set, so stale ones survive an empty list.
                        if !kw.special_links.is_empty() {
                            entry.special_links.clone_from(&kw.special_links);
                        }
                    }
                    None => {
                        let entry = KeywordData { score, coef: kw.coef, kind: kw.kind, special_links: kw.special_links.clone() };
                        pool.keywords.insert(key.clone(), entry);
                    }
                }
            }
        }
    }

    fn pool(&self, name: &str) -> Option<&Pool> {
        self.pools.get(name)
    }

    fn pool_or_base(&self, name: &str) -> Option<&Pool> {
        self.pool(name).or_else(|| self.pool(KEYWORDS_SCORE_POOL_BASE))
    }

    /// Score of `keyword`, from `pool_name` or, when there is no such pool, from
    /// the base pool. `default_score` when the keyword is not in that pool.
    pub fn get_snapshot_keyword_score(&self, keyword: &str, default_score: f64, pool_name: &str) -> f64 {
        self.pool_or_base(pool_name)
            .and_then(|p| p.keywords.get(keyword.as_bytes()))
            .map_or(default_score, |k| k.score)
    }

    /// Coefficient of `keyword`, with the same fallbacks as the score. A keyword
    /// the model lists without a coefficient has 0, not the default.
    pub fn get_snapshot_keyword_coef(&self, keyword: &str, default_coef: f64, pool_name: &str) -> f64 {
        self.pool_or_base(pool_name)
            .and_then(|p| p.keywords.get(keyword.as_bytes()))
            .map_or(default_coef, |k| k.coef)
    }

    /// Type of `keyword` in `pool_name`. Unlike the other lookups this one does
    /// not fall back to the base pool, as in the original.
    pub fn get_snapshot_keyword_type(&self, keyword: &str, pool_name: &str) -> KeywordType {
        self.pool(pool_name)
            .and_then(|p| p.keywords.get(keyword.as_bytes()))
            .map_or(KeywordType::Unknown, |k| k.kind)
    }

    /// The keywords that form a special combination with `keyword`; empty for most.
    pub fn get_snapshot_special_links(&self, keyword: &str, pool_name: &str) -> &[String] {
        self.pool_or_base(pool_name)
            .and_then(|p| p.keywords.get(keyword.as_bytes()))
            .map_or(&[], |k| k.special_links.as_slice())
    }

    /// Every entry of `pool_name` with its score: the keywords, and the pairs.
    pub fn entries(&self, pool_name: &str) -> impl Iterator<Item = (&[u8], f64, KeywordType)> {
        self.pool(pool_name).into_iter().flat_map(|p| p.keywords.iter().map(|(key, k)| (key.as_slice(), k.score, k.kind)))
    }

    /// Statistics of `pool_name`, or of the base pool when there is no such pool.
    pub fn get_snapshot_stats(&self, pool_name: &str) -> KeywordsStats {
        self.pool_or_base(pool_name).map(|p| p.stats).unwrap_or_default()
    }
}

/// A keyword as the original keeps it in a live pool: everything the model file
/// holds for it, including the counters learning moves.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct LiveKeyword {
    pub true_positives: u32,
    pub false_positives: u32,
    pub score: f64,
    pub coef: f64,
    pub new_score: f64,
    pub kind: KeywordType,
    pub special_links: Vec<String>,
}

/// One live pool, the original's `KeywordsScorePool`.
#[derive(Debug, Clone, Default)]
pub(crate) struct LivePool {
    /// Keyed by bytes, as [`Scores`].
    pub keywords: HashMap<Vec<u8>, LiveKeyword>,
    pub stats: KeywordsStats,
}

/// The live pools by name, the original's `m_keywordsScorePools`.
pub(crate) type LivePools = BTreeMap<String, LivePool>;

/// How a pool is written.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum KeyForm {
    /// As in a model: keys and numbers as they are.
    Plain,
    /// As in a model without a version: keys url-encoded.
    UrlEncoded,
    /// As learning saves it: a key that is not UTF-8 is a list of bytes, and a
    /// float may be a string, which unlike a JSON number reads back exactly.
    Saved,
}

fn float(v: Option<&Value>, form: KeyForm) -> Option<f64> {
    match v? {
        Value::String(text) if form == KeyForm::Saved => text.parse().ok(),
        v => v.as_f64(),
    }
}

/// The live pools of a parsed `waap.data` document, as the original's `restore()`
/// leaves them.
pub(crate) fn live_pools_from_model(model: &Value) -> Result<LivePools, String> {
    let root = model
        .get("waap_scores")
        .filter(|v| v.is_object())
        .ok_or("waap_scores: missing or not an object")?;
    let version = match root.get("version") {
        None => 0,
        Some(v) => v.as_u64().ok_or("waap_scores.version: not an unsigned integer")?,
    };

    let mut pools = LivePools::new();
    match version {
        0 => {
            pools.insert(KEYWORDS_SCORE_POOL_BASE.to_string(), LivePool::from_json(root, KeyForm::UrlEncoded)?);
        }
        1 => pools = live_pools_from_list(root, KeyForm::Plain)?,
        // The original loads nothing for a version it does not know, which
        // leaves every lookup on its default.
        _ => log::warn!("waap_scores: unknown version {version}, no scores loaded"),
    }
    Ok(pools)
}

/// Reads the `scorePools` list of `root`. The first of two pools with one name wins.
pub(crate) fn live_pools_from_list(root: &Value, keys: KeyForm) -> Result<LivePools, String> {
    let mut pools = LivePools::new();
    for (name, pool) in pairs(root, "scorePools")? {
        let name = c_string(name.as_str().ok_or("scorePools: key is not a string")?);
        if !pools.contains_key(name) {
            pools.insert(name.to_string(), LivePool::from_json(pool, keys)?);
        }
    }
    Ok(pools)
}

impl LivePool {
    pub(crate) fn from_json(pool: &Value, keys: KeyForm) -> Result<Self, String> {
        let stats = KeywordsStats::from_model(
            pool.get("keyword_stats").ok_or("keyword_stats: missing")?,
            keys,
        )?;

        let mut keywords = HashMap::new();
        for (key, value) in pairs(pool, "keyword_data")? {
            let key = match (key, keys) {
                (Value::Array(bytes), KeyForm::Saved) => bytes
                    .iter()
                    .map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok()))
                    .collect::<Option<Vec<u8>>>()
                    .ok_or("keyword_data: key is not a list of bytes")?,
                (key, _) => {
                    let key = c_string(key.as_str().ok_or("keyword_data: key is not a string")?);
                    if keys == KeyForm::UrlEncoded { unquote_plus(key.as_bytes()) } else { key.as_bytes().to_vec() }
                }
            };
            let data = LiveKeyword::from_model(value, keys).map_err(|e| format!("keyword_data {:?}: {e}", String::from_utf8_lossy(&key)))?;
            keywords.entry(key).or_insert(data);
        }
        Ok(Self { keywords, stats })
    }
}

impl KeywordsStats {
    fn from_model(v: &Value, form: KeyForm) -> Result<Self, String> {
        let counter = |name: &str| {
            v.get(name)
                .and_then(Value::as_u64)
                .map(|n| n as u32)
                .ok_or(format!("keyword_stats.{name}: missing or not an unsigned integer"))
        };
        let mut stats = Self {
            false_positives: counter("false_positives")?,
            true_positives: counter("true_positives")?,
            ..Self::default()
        };
        // Both must be there for the pool to be a linear model.
        let lin = (
            float(v.get("intercept"), form),
            float(v.get("log_nnz_coef"), form),
        );
        if let (Some(intercept), Some(nnz_coef)) = lin {
            stats.lin_model_intercept = intercept;
            stats.lin_model_nnz_coef = nnz_coef;
            stats.is_lin_model = true;
        }
        Ok(stats)
    }
}

impl LiveKeyword {
    fn from_model(v: &Value, form: KeyForm) -> Result<Self, String> {
        let counter = |name: &str| v.get(name).and_then(Value::as_u64).map(|n| n as u32);
        let score = float(v.get("score"), form).ok_or("score: missing or not a number")?;
        let kind = v.get("type").and_then(Value::as_i64).ok_or("type: missing or not an integer")?;

        // `coef` and `new_score` come as a pair: one without the other is dropped.
        let lin = (
            float(v.get("coef"), form),
            float(v.get("new_score"), form),
        );
        let (coef, new_score) = match lin {
            (Some(coef), Some(new_score)) => (coef, new_score),
            _ => (0.0, 0.0),
        };

        let special_links = match v.get("special_links").and_then(Value::as_array) {
            Some(links) => links
                .iter()
                .map(|l| l.as_str().map(|l| c_string(l).to_string()).ok_or("special_links: not a string"))
                .collect::<Result<_, _>>()?,
            None => Vec::new(),
        };

        Ok(Self {
            true_positives: counter("true_positives").unwrap_or(0),
            false_positives: counter("false_positives").unwrap_or(0),
            score,
            coef,
            new_score,
            kind: KeywordType::from_model(kind),
            special_links,
        })
    }
}

/// A model string as the original reads it: its JSON reader stops at the first
/// zero byte, so keys that differ only after one become the same key, and the
/// first of them wins.
fn c_string(text: &str) -> &str {
    text.split('\0').next().unwrap_or("")
}

/// Iterates a map stored the way the model stores them: a list of `{key, value}`.
fn pairs<'a>(obj: &'a Value, name: &str) -> Result<impl Iterator<Item = (&'a Value, &'a Value)>, String> {
    let list = obj
        .get(name)
        .and_then(Value::as_array)
        .ok_or(format!("{name}: missing or not a list"))?;
    let mut out = Vec::with_capacity(list.len());
    for item in list {
        match (item.get("key"), item.get("value")) {
            (Some(k), Some(v)) => out.push((k, v)),
            _ => return Err(format!("{name}: entry without key or value")),
        }
    }
    Ok(out.into_iter())
}

fn from_hex(ch: u8) -> Option<u8> {
    match ch {
        b'0'..=b'9' => Some(ch - b'0'),
        b'a'..=b'f' => Some(ch - b'a' + 10),
        b'A'..=b'F' => Some(ch - b'A' + 10),
        _ => None,
    }
}

/// Url-decodes a model key: `+` is a space and `%xx` a byte. A `%` that is not
/// followed by two hex digits stays as written, so keywords such as `%u00` and
/// `encoded_%` survive.
fn unquote_plus(input: &[u8]) -> Vec<u8> {
    enum State {
        Copy,
        FirstDigit,
        /// Holds the first digit: its value, and the character in case it has to
        /// be written back.
        SecondDigit(u8, u8),
    }

    let mut out = Vec::with_capacity(input.len());
    let mut state = State::Copy;
    for &ch in input {
        state = match state {
            State::Copy => match ch {
                b'+' => {
                    out.push(b' ');
                    State::Copy
                }
                b'%' => State::FirstDigit,
                _ => {
                    out.push(ch);
                    State::Copy
                }
            },
            State::FirstDigit => match from_hex(ch) {
                Some(high) => State::SecondDigit(high, ch),
                None => {
                    out.push(b'%');
                    // In `%%xx` the second percent may still start an escape.
                    if ch == b'%' {
                        State::FirstDigit
                    } else {
                        out.push(ch);
                        State::Copy
                    }
                }
            },
            State::SecondDigit(high, first) => match from_hex(ch) {
                Some(low) => {
                    out.push((high << 4) | low);
                    State::Copy
                }
                None => {
                    out.extend([b'%', first]);
                    if ch == b'%' {
                        State::FirstDigit
                    } else {
                        out.push(ch);
                        State::Copy
                    }
                }
            },
        };
    }
    match state {
        State::Copy => {}
        State::FirstDigit => out.push(b'%'),
        State::SecondDigit(_, first) => out.extend([b'%', first]),
    }
    out
}

/// The pool to score a value with, given where in the request it was found
/// (`"header"`, `"body"`, `"url_param"`, ...).
pub fn get_score_pool_name_by_location(location: &str) -> &'static str {
    if location == "header" {
        KEYWORDS_SCORE_POOL_HEADERS
    } else {
        KEYWORDS_SCORE_POOL_BASE
    }
}

/// Appends the score and coefficient of one keyword (or pair), using the given
/// defaults when the model does not know it.
pub fn add_keyword_score(
    scores: &Scores,
    pool_name: &str,
    keyword: &str,
    default_score: f64,
    default_coef: f64,
    scores_array: &mut Vec<f64>,
    coef_array: &mut Vec<f64>,
) {
    scores_array.push(scores.get_snapshot_keyword_score(keyword, default_score, pool_name));
    coef_array.push(scores.get_snapshot_keyword_coef(keyword, default_coef, pool_name));
}

/// Appends the score and coefficient of each keyword, in sorted order.
pub fn calc_individual_keywords(
    scores: &Scores,
    pool_name: &str,
    keyword_matches: &[String],
    scores_array: &mut Vec<f64>,
    coef_array: &mut Vec<f64>,
) {
    let mut keywords: Vec<&String> = keyword_matches.iter().collect();
    keywords.sort();
    for keyword in keywords {
        add_keyword_score(
            scores,
            pool_name,
            keyword,
            DEFAULT_KEYWORD_SCORE,
            DEFAULT_KEYWORD_COEF,
            scores_array,
            coef_array,
        );
    }
}

/// Score of a pair the model has no usable score for: the average of its two
/// keywords, capped. Only the base pool averages.
fn calc_default_combination_score(scores: &Scores, pool_name: &str, keyword1: &str, keyword2: &str) -> f64 {
    if pool_name != KEYWORDS_SCORE_POOL_BASE {
        return DEFAULT_COMBI_SCORE;
    }
    let score1 = scores.get_snapshot_keyword_score(keyword1, DEFAULT_KEYWORD_SCORE, pool_name);
    let score2 = scores.get_snapshot_keyword_score(keyword2, DEFAULT_KEYWORD_SCORE, pool_name);
    ((score1 + score2) / 2.0).min(DEFAULT_COMBI_SCORE)
}

/// Pairs `keyword` with each of its special links found at or after `start_index`.
/// Links and keywords are both sorted, so one forward pass over each is enough.
#[allow(clippy::too_many_arguments)]
fn process_special_links_for_keyword(
    scores: &Scores,
    pool_name: &str,
    keyword: &str,
    keyword_matches: &[String],
    start_index: usize,
    processed_combinations: &mut HashSet<String>,
    scores_array: &mut Vec<f64>,
    coef_array: &mut Vec<f64>,
    keyword_combinations: &mut Vec<String>,
) {
    let mut j = start_index;
    for link in scores.get_snapshot_special_links(keyword, pool_name) {
        while j < keyword_matches.len() && keyword_matches[j] < *link {
            j += 1;
        }
        if j >= keyword_matches.len() || keyword_matches[j] > *link {
            continue;
        }

        let combo_key = format!("{keyword} {}", keyword_matches[j]);
        j += 1;
        // The adjacent pair, or an earlier link, already counted this one.
        if !processed_combinations.insert(combo_key.clone()) {
            continue;
        }

        let score = scores.get_snapshot_keyword_score(&combo_key, 0.0, pool_name);
        let coef = scores.get_snapshot_keyword_coef(&combo_key, DEFAULT_COMBI_COEF, pool_name);
        add_keyword_score(scores, pool_name, &combo_key, score, coef, scores_array, coef_array);
        keyword_combinations.push(combo_key);
    }
}

/// Appends the score and coefficient of each pair of neighbouring keywords, and of
/// each special (non-adjacent) pair, and lists the pairs in `keyword_combinations`,
/// which is cleared first. `keyword_matches` must be sorted.
pub fn calc_combinations(
    scores: &Scores,
    pool_name: &str,
    keyword_matches: &[String],
    scores_array: &mut Vec<f64>,
    coef_array: &mut Vec<f64>,
    keyword_combinations: &mut Vec<String>,
) {
    keyword_combinations.clear();
    let mut processed_combinations = HashSet::new();

    for (i, pair) in keyword_matches.windows(2).enumerate() {
        let (current, next) = (&pair[0], &pair[1]);
        let combo_key = format!("{current} {next}");
        processed_combinations.insert(combo_key.clone());

        if scores.get_snapshot_keyword_type(&combo_key, pool_name) == KeywordType::SpecialCombination {
            // The model's score of a special pair is meant for the non-adjacent
            // case; neighbours get the default.
            scores_array.push(calc_default_combination_score(scores, pool_name, current, next));
            coef_array.push(DEFAULT_COMBI_COEF);
        } else {
            let mut score = scores.get_snapshot_keyword_score(&combo_key, 0.0, pool_name);
            let mut coef = scores.get_snapshot_keyword_coef(&combo_key, 0.0, pool_name);
            if score == 0.0 && coef == 0.0 {
                score = calc_default_combination_score(scores, pool_name, current, next);
                coef = DEFAULT_COMBI_COEF;
            }
            add_keyword_score(scores, pool_name, &combo_key, score, coef, scores_array, coef_array);
        }
        keyword_combinations.push(combo_key);

        process_special_links_for_keyword(
            scores,
            pool_name,
            current,
            keyword_matches,
            i + 1,
            &mut processed_combinations,
            scores_array,
            coef_array,
            keyword_combinations,
        );
    }
}

/// Folds the scores into one value in [1, 10): each score closes part of the
/// remaining distance to 10, a larger score a larger part.
pub fn calc_array_score(score_array: &[f64]) -> f64 {
    let mut score = 1.0;
    for s in score_array {
        let left = 10.0 - score;
        let divisor = s / 3.0 + 10.0;
        score = 10.0 - left * 10.0 / divisor;
    }
    score
}

/// Score of a linear-model pool, in [0, 10]: the logistic function of the summed
/// coefficients, plus the intercept and a term for how many coefficients there are.
pub fn calc_logistic_regression_score(coef_array: &[f64], intercept: f64, nnz_coef: f64) -> f64 {
    let mut log_odds = intercept + nnz_coef * (coef_array.len() as f64 + 1.0).ln();
    for coef in coef_array {
        log_odds += coef;
    }
    1.0 / (1.0 + (-log_odds).exp()) * 10.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const BASE: &str = KEYWORDS_SCORE_POOL_BASE;
    const HEADERS: &str = KEYWORDS_SCORE_POOL_HEADERS;

    fn kw(key: &str, score: f64, kind: u8) -> Value {
        json!({"key": key, "value": {"false_positives": 0, "true_positives": 1, "score": score, "type": kind}})
    }

    /// Three keywords, one ordinary pair, and two special pairs of which one
    /// ("a c") is reachable through a special link.
    fn tiny() -> Scores {
        let mut a = kw("a", 4.0, 1);
        a["value"]["special_links"] = json!(["c"]);
        let model = json!({"waap_scores": {
            "keyword_data": [
                a,
                kw("b", 0.5, 1),
                kw("c", 0.25, 1),
                kw("a+b", 6.0, 2),
                kw("b%20c", 9.0, 3),
                kw("a c", 7.0, 3),
            ],
            "keyword_stats": {"false_positives": 3, "true_positives": 5}
        }});
        Scores::from_model(&model).unwrap()
    }

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// The call sequence of the original's `Scanner::getScoreFromPool`.
    fn score(scores: &Scores, pool: &str, keywords: &[&str]) -> (Vec<f64>, Vec<f64>, Vec<String>, f64) {
        let keywords = strings(keywords);
        let (mut score_array, mut coef_array, mut combinations) = (Vec::new(), Vec::new(), Vec::new());
        let stats = scores.get_snapshot_stats(pool);
        if !keywords.is_empty() {
            calc_individual_keywords(scores, pool, &keywords, &mut score_array, &mut coef_array);
            calc_combinations(scores, pool, &keywords, &mut score_array, &mut coef_array, &mut combinations);
        }
        let total = if stats.is_lin_model {
            calc_logistic_regression_score(&coef_array, stats.lin_model_intercept, stats.lin_model_nnz_coef)
        } else {
            calc_array_score(&score_array)
        };
        (score_array, coef_array, combinations, total)
    }

    #[test]
    fn scores_is_shareable() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Scores>();
    }

    #[test]
    fn scores_constants_keep_float_rounding() {
        assert_eq!(DEFAULT_KEYWORD_COEF, 0.30000001192092896);
        assert_eq!(DEFAULT_COMBI_COEF, 0.800000011920929);
        assert_eq!(DEFAULT_KEYWORD_SCORE, 2.0);
        assert_eq!(DEFAULT_COMBI_SCORE, 1.0);
    }

    #[test]
    fn scores_unquote_plus() {
        let decode = |s: &str| String::from_utf8(unquote_plus(s.as_bytes())).unwrap();
        assert_eq!(decode("a+b%20c"), "a b c");
        assert_eq!(decode("%41%4a%4A"), "AJJ");
        // not escapes: left as written
        assert_eq!(decode("%u00 %uff0f"), "%u00 %uff0f");
        assert_eq!(decode("encoded_%"), "encoded_%");
        assert_eq!(decode("encoded_% encoded_\x18"), "encoded_% encoded_\x18");
        assert_eq!(decode("%4"), "%4");
        assert_eq!(decode("%4g"), "%4g");
        // a percent that interrupts an escape starts a new one
        assert_eq!(decode("%%41"), "%A");
        assert_eq!(decode("%4%41"), "%4A");
        assert_eq!(unquote_plus(b"%ff"), [0xff]);
    }

    #[test]
    fn scores_lookups_and_pool_fallback() {
        let s = tiny();
        assert_eq!(s.get_snapshot_keyword_score("a", 2.0, BASE), 4.0);
        assert_eq!(s.get_snapshot_keyword_score("zz", 2.0, BASE), 2.0);
        // keys of the file are url-decoded
        assert_eq!(s.get_snapshot_keyword_score("a b", 0.0, BASE), 6.0);
        assert_eq!(s.get_snapshot_keyword_score("a+b", 0.0, BASE), 0.0);
        assert_eq!(s.get_snapshot_keyword_type("b c", BASE), KeywordType::SpecialCombination);
        // a known keyword without a coefficient has 0, not the default
        assert_eq!(s.get_snapshot_keyword_coef("a", 0.3, BASE), 0.0);
        assert_eq!(s.get_snapshot_keyword_coef("zz", 0.3, BASE), 0.3);
        assert_eq!(s.get_snapshot_special_links("a", BASE), ["c".to_string()]);
        assert!(s.get_snapshot_special_links("b", BASE).is_empty());

        // a missing pool falls back to the base pool, except for the type
        assert_eq!(s.get_snapshot_keyword_score("a", 2.0, HEADERS), 4.0);
        assert_eq!(s.get_snapshot_keyword_coef("a", 0.3, HEADERS), 0.0);
        assert_eq!(s.get_snapshot_special_links("a", HEADERS), ["c".to_string()]);
        assert_eq!(s.get_snapshot_keyword_type("a", HEADERS), KeywordType::Unknown);

        let stats = s.get_snapshot_stats(HEADERS);
        assert_eq!((stats.false_positives, stats.true_positives, stats.is_lin_model), (3, 5, false));
    }

    #[test]
    fn scores_tiny_base_pool() {
        let (score_array, coef_array, combinations, total) = score(&tiny(), BASE, &["a", "b", "c"]);
        // keywords a, b, c; then "a b" from the model, "a c" through the special
        // link of a, and "b c": special but adjacent, so min((0.5 + 0.25) / 2, 1)
        assert_eq!(score_array, [4.0, 0.5, 0.25, 6.0, 7.0, 0.375]);
        assert_eq!(coef_array, [0.0, 0.0, 0.0, 0.0, 0.0, DEFAULT_COMBI_COEF]);
        assert_eq!(combinations, ["a b", "a c", "b c"]);
        assert_eq!(total, 4.830537479787941);
    }

    #[test]
    fn scores_tiny_headers_pool() {
        // No such pool: scores come from the base pool but types are unknown, so
        // "b c" is not recognised as special and takes its model score.
        let (score_array, coef_array, combinations, _) = score(&tiny(), HEADERS, &["a", "b", "c"]);
        assert_eq!(score_array, [4.0, 0.5, 0.25, 6.0, 7.0, 9.0]);
        assert_eq!(coef_array, [0.0; 6]);
        assert_eq!(combinations, ["a b", "a c", "b c"]);
    }

    #[test]
    fn scores_special_link_not_counted_twice() {
        // "a c" is adjacent here, and the link of a must not add it again. The
        // average (4 + 0.25) / 2 is capped at 1.
        let (score_array, coef_array, combinations, _) = score(&tiny(), BASE, &["a", "c"]);
        assert_eq!(score_array, [4.0, 0.25, 1.0]);
        assert_eq!(coef_array, [0.0, 0.0, DEFAULT_COMBI_COEF]);
        assert_eq!(combinations, ["a c"]);
    }

    #[test]
    fn scores_unknown_keywords_take_defaults() {
        let s = tiny();
        let (score_array, coef_array, combinations, total) = score(&s, BASE, &["x", "y"]);
        assert_eq!(score_array, [2.0, 2.0, 1.0]);
        assert_eq!(coef_array, [DEFAULT_KEYWORD_COEF, DEFAULT_KEYWORD_COEF, DEFAULT_COMBI_COEF]);
        assert_eq!(combinations, ["x y"]);
        assert_eq!(total, 2.345010080645162);

        // one known keyword: (0.25 + 2) / 2 is above the cap, (0.25 + 0.5) / 2 is not
        assert_eq!(score(&s, BASE, &["c", "x"]).0, [0.25, 2.0, 1.0]);
        assert_eq!(score(&s, BASE, &["b", "c"]).0, [0.5, 0.25, 0.375]);
    }

    #[test]
    fn scores_individual_keywords_are_sorted() {
        let (mut score_array, mut coef_array) = (Vec::new(), Vec::new());
        calc_individual_keywords(&tiny(), BASE, &strings(&["c", "a", "b"]), &mut score_array, &mut coef_array);
        assert_eq!(score_array, [4.0, 0.5, 0.25]);
    }

    #[test]
    fn scores_no_pairs_without_two_keywords() {
        let s = tiny();
        assert_eq!(score(&s, BASE, &[]), (vec![], vec![], vec![], 1.0));
        let (score_array, _, combinations, total) = score(&s, BASE, &["a"]);
        assert_eq!(score_array, [4.0]);
        assert!(combinations.is_empty());
        // 10 - 9 * 10 / (4 / 3 + 10)
        assert!((total - (10.0 - 90.0 / (34.0 / 3.0))).abs() < 1e-12);
    }

    #[test]
    fn scores_array_score() {
        assert_eq!(calc_array_score(&[]), 1.0);
        // 10 - 9 * 10 / 10
        assert_eq!(calc_array_score(&[0.0]), 1.0);
        // 10 - 9 * 10 / 20, then 10 - 4.5 * 10 / 20
        assert_eq!(calc_array_score(&[30.0]), 5.5);
        assert_eq!(calc_array_score(&[30.0, 30.0]), 7.75);
        assert_eq!(calc_array_score(&[10.0]), 3.25);
    }

    #[test]
    fn scores_logistic_regression() {
        assert_eq!(calc_logistic_regression_score(&[], 0.0, 0.0), 5.0);
        // log-odds ln(3) + 1 - 1, so odds of 3 to 1
        assert!((calc_logistic_regression_score(&[1.0, -1.0], 0.0, 1.0) - 7.5).abs() < 1e-12);
        // log-odds -1.5 + 0.25 * ln(4) + 0.5 + 1.25 + 0.8f
        let got = calc_logistic_regression_score(&[0.5, 1.25, DEFAULT_COMBI_COEF], -1.5, 0.25);
        assert!((got - 8.016396079582126).abs() < 1e-12);
    }

    #[test]
    fn scores_linear_model_pool() {
        let model = json!({"waap_scores": {
            "keyword_data": [
                {"key": "a", "value": {"false_positives": 0, "true_positives": 0, "score": 4.0, "type": 1,
                    "coef": 1.0, "new_score": 8.0}},
                // a coefficient without new_score is dropped
                {"key": "b", "value": {"false_positives": 0, "true_positives": 0, "score": 3.0, "type": 1,
                    "coef": 2.0}},
                {"key": "a b", "value": {"false_positives": 0, "true_positives": 0, "score": 5.0, "type": 2,
                    "coef": -1.0, "new_score": 6.0}},
            ],
            "keyword_stats": {"false_positives": 0, "true_positives": 0, "intercept": 0.0, "log_nnz_coef": 1.0}
        }});
        let s = Scores::from_model(&model).unwrap();
        assert!(s.get_snapshot_stats(BASE).is_lin_model);

        let (score_array, coef_array, _, total) = score(&s, BASE, &["a", "b"]);
        // a linear model reads its scores from new_score
        assert_eq!(score_array, [8.0, 0.0, 6.0]);
        assert_eq!(coef_array, [1.0, 0.0, -1.0]);
        // log-odds 0 + 1 * ln(4) + 1 + 0 - 1, so odds of 4 to 1
        assert!((total - 8.0).abs() < 1e-12);
    }

    #[test]
    fn scores_versioned_model_has_named_pools() {
        let pool = |key: &str, score: f64| {
            json!({"keyword_data": [kw(key, score, 1)], "keyword_stats": {"false_positives": 0, "true_positives": 0}})
        };
        let model = json!({"waap_scores": {"version": 1, "scorePools": [
            {"key": BASE, "value": pool("a+b", 3.0)},
            {"key": HEADERS, "value": pool("h", 5.0)},
        ]}});
        let s = Scores::from_model(&model).unwrap();
        assert_eq!(s.get_snapshot_keyword_score("h", 2.0, HEADERS), 5.0);
        assert_eq!(s.get_snapshot_keyword_score("h", 2.0, BASE), 2.0);
        assert_eq!(s.get_snapshot_keyword_type("h", HEADERS), KeywordType::Keyword);
        // keys of named pools are not url-decoded
        assert_eq!(s.get_snapshot_keyword_score("a+b", 2.0, BASE), 3.0);
        // an existing pool does not fall back to the base pool
        assert_eq!(s.get_snapshot_keyword_score("a+b", 2.0, HEADERS), 2.0);
    }

    #[test]
    fn scores_malformed_model_is_an_error() {
        assert!(Scores::from_model(&json!({})).is_err());
        assert!(Scores::from_model(&json!({"waap_scores": {"keyword_data": []}})).is_err());
        let no_score = json!({"waap_scores": {
            "keyword_data": [{"key": "a", "value": {"type": 1}}],
            "keyword_stats": {"false_positives": 0, "true_positives": 0}
        }});
        assert!(Scores::from_model(&no_score).is_err());
    }

    #[test]
    fn scores_pool_name_by_location() {
        assert_eq!(get_score_pool_name_by_location("header"), "headers_scores");
        assert_eq!(get_score_pool_name_by_location("body"), "base_scores");
        assert_eq!(get_score_pool_name_by_location("url_param"), "base_scores");
    }

    use crate::model::test_basic_model as real_model;

    #[test]
    fn scores_real_model_loads() {
        let Some(model) = real_model() else { return };
        let s = Scores::from_model(&model).unwrap();

        let stats = s.get_snapshot_stats(BASE);
        assert_eq!((stats.false_positives, stats.true_positives), (22021, 84579));
        assert!(!stats.is_lin_model);
        assert_eq!(s.get_snapshot_stats(HEADERS), stats);

        // Every key is found as written (url-decoding changes none), except the 29
        // that hold a zero byte: those are cut there, as the original reads them,
        // and become one key, the first of them.
        let data = model["waap_scores"]["keyword_data"].as_array().unwrap();
        assert_eq!(data.len(), 3714);
        assert_eq!(s.pools[BASE].keywords.len(), 3714 - 29 + 1);
        let first_cut = data.iter().find(|item| item["key"].as_str().unwrap().contains('\0')).unwrap();
        for item in data {
            let key = item["key"].as_str().unwrap();
            let expected = if key.contains('\0') { first_cut } else { item };
            let score = expected["value"]["score"].as_f64().unwrap();
            assert_eq!(s.get_snapshot_keyword_score(c_string(key), -1.0, BASE), score, "{key:?}");
        }

        assert_eq!(s.get_snapshot_keyword_type("union", BASE), KeywordType::Keyword);
        assert_eq!(s.get_snapshot_keyword_type("select union", BASE), KeywordType::Combination);
        assert_eq!(s.get_snapshot_keyword_score("%u00", 2.0, BASE), 8.722409154916669);
    }

    #[test]
    fn scores_real_model_values() {
        let Some(model) = real_model() else { return };
        let s = Scores::from_model(&model).unwrap();

        // select 1, union 10, and the pair "select union" 10, all from the model
        let (score_array, coef_array, combinations, total) = score(&s, BASE, &["select", "union"]);
        assert_eq!(score_array, [1.0, 10.0, 10.0]);
        assert_eq!(coef_array, [0.0, 0.0, 0.0]);
        assert_eq!(combinations, ["select union"]);
        assert_eq!(total, 5.100806451612904);

        let (score_array, _, combinations, total) = score(&s, BASE, &["'", "or"]);
        assert_eq!(score_array, [1.0, 1.0, 6.691713738257465]);
        assert_eq!(combinations, ["' or"]);
        assert_eq!(total, 3.108482086685787);

        // The model has no headers pool, so the numbers are the base pool's.
        assert_eq!(score(&s, HEADERS, &["select", "union"]).3, 5.100806451612904);

        let (score_array, coef_array, _, total) = score(&s, BASE, &["no_such_kw_1", "no_such_kw_2"]);
        assert_eq!(score_array, [2.0, 2.0, 1.0]);
        assert_eq!(coef_array, [DEFAULT_KEYWORD_COEF, DEFAULT_KEYWORD_COEF, DEFAULT_COMBI_COEF]);
        assert_eq!(total, 2.345010080645162);
    }
}
