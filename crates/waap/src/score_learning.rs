//! Keyword scores learned from a site's own traffic.
//!
//! Port of the learning half of open-appsec's `waap_clib/ScoreBuilder.{h,cc}`
//! (`analyzeFalseTruePositive`, `pumpKeywordScore`, `calcScore`,
//! `checkBadSourcesForLearning`, `FalsePoisitiveStore`, `mergeScores`, `snap`),
//! of `Waf2Transaction::learnScore` (`Waf2Engine.cc`), and of the way
//! `WaapAssetState` gives each asset its own copy of the model's pools.
//!
//! The original keeps two copies of the scores. The live pools move with every
//! learned finding; scoring reads only a snapshot of them, taken when the asset
//! state is built and again each time the scores are recalculated, which is after
//! [`SCORE_CALCULATION_THRESHOLD`] keywords have been learned. Here the snapshot is
//! an immutable [`Scores`] behind an `Arc`, so a request clones the `Arc` once and
//! never waits for learning.
//!
//! What is learned, for each keyword and each pair of keywords of a finding:
//!
//! * a true positive (a sender of bad reputation) adds to its true-positive
//!   counter, unless its score is already 8 or more;
//! * a false positive (a sender of good reputation) only records the keyword
//!   against the sender's address and User-Agent. Once
//!   [`GENERATE_FALSE_POSITIVES_LIST_THRESHOLD`] requests have been passed to
//!   [`ScoreLearning::learn_score`] (with findings or not) since the last new
//!   record, the keywords still recorded (senders that fell below a reputation of
//!   2 meanwhile are struck off) are queued, once per address, and the next
//!   recalculation adds them to the false-positive counters.
//!
//! A recalculation turns the counters into new scores, and drops pairs whose
//! score fell to 1 or below after ten false positives. A pool that is a linear
//! model (the advanced model's) is scored from `new_score` and the coefficients,
//! which learning never changes: there only the keywords learning adds, with
//! zero for score and coefficient, and the types it rewrites reach the snapshot.
//!
//! The arithmetic, the unsigned counters and the order of the original are kept,
//! including its quirks: the snapshot never forgets an entry, a recalculation
//! only touches the pool of the finding that triggered it while the snapshot
//! copies every pool, and a pool that does not exist is created on first use.
//! Nothing here reads a clock; the original has no timer for any of this.

use crate::reputation::{PolicyCounterType, MAX_RELATIVE_REPUTATION};
use crate::scores::{self, KeyForm, KeywordType, KeywordsStats, LiveKeyword, LivePool, LivePools, Scores};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

/// Learned requests without a new false positive after which the recorded false
/// positives are queued for the next recalculation.
pub const GENERATE_FALSE_POSITIVES_LIST_THRESHOLD: u32 = 100;
/// Learned keywords (and pairs) after which the scores are recalculated and a
/// new snapshot is taken.
pub const SCORE_CALCULATION_THRESHOLD: u32 = 5000;

/// Senders, and User-Agents, the false positive store holds at most. Both are
/// whatever a client sends, so a flood of new ones evicts old ones.
const MAX_FALSE_POSITIVE_SENDERS: usize = 4096;
/// Keywords recorded per sender or User-Agent.
const MAX_FALSE_POSITIVE_KEYWORDS: usize = 64;
/// Bytes of a User-Agent the store keys by.
const MAX_USER_AGENT_KEY: usize = 256;
/// False positives that may wait for the next recalculation.
const MAX_QUEUED_FALSE_POSITIVES: usize = 65_536;
/// Keywords a pool holds at most, the model's included: findings bring in
/// keywords of their own.
const MAX_POOL_KEYWORDS: usize = 50_000;

/// One finding to learn from, as the original's `ScoreBuilderData`.
#[derive(Debug, Clone, Copy)]
pub struct ScoreData<'a> {
    /// Who sent the request.
    pub source_identifier: &'a str,
    /// The User-Agent header, empty when absent.
    pub user_agent: &'a str,
    /// The value the finding is in, as scanned (`ScanResult::unescaped_line`).
    pub sample: &'a [u8],
    /// The sender's relative reputation from stage 2.
    pub relative_reputation: f64,
    /// What stage 2 took the finding for.
    pub fp_classification: PolicyCounterType,
    /// The keywords of the finding (`ScanResult::keyword_matches`).
    pub keywords_matches: &'a [String],
    /// The pairs that were scored (`Finding::combinations`).
    pub keywords_combinations: &'a [String],
}

/// The score pools of a model, parsed once and shared by every site.
#[derive(Debug, Clone)]
pub struct ScorePools {
    pools: LivePools,
}

impl ScorePools {
    /// Reads the `waap_scores` object of a parsed `waap.data`.
    pub fn from_model(model: &Value) -> Result<Self, String> {
        Ok(Self { pools: scores::live_pools_from_model(model)? })
    }
}

/// Keywords of false positives, by sender address and by User-Agent: the
/// original's `FalsePoisitiveStore`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct FalsePositiveStore {
    /// 0 while nothing is recorded; set to 1 by each new record and raised by
    /// each learned request.
    count: u32,
    // Ordered so that a saved state reads the same each time; nothing depends
    // on the order otherwise.
    ip_items: BTreeMap<String, BTreeSet<String>>,
    ua_items: BTreeMap<String, BTreeSet<String>>,
}

impl FalsePositiveStore {
    fn put_false_positive(&mut self, ip: &str, user_agent: &str, keyword: &str) {
        self.count = 1;
        record_false_positive(&mut self.ip_items, ip, keyword);
        record_false_positive(&mut self.ua_items, user_agent_key(user_agent), keyword);
    }

    fn remove(&mut self, ip: &str, user_agent: &str) {
        self.ua_items.remove(user_agent_key(user_agent));
        self.ip_items.remove(ip);
    }

    /// Appends each keyword of each address that some User-Agent also has: a
    /// keyword recorded from three addresses is appended three times.
    fn append_keywords_sets_intersection_to_list(&self, list: &mut Vec<String>) {
        let ua_keywords: HashSet<&String> = self.ua_items.values().flatten().collect();
        for keywords in self.ip_items.values() {
            let room = MAX_QUEUED_FALSE_POSITIVES.saturating_sub(list.len());
            list.extend(keywords.iter().filter(|k| ua_keywords.contains(k)).take(room).cloned());
        }
    }
}

fn record_false_positive(items: &mut BTreeMap<String, BTreeSet<String>>, sender: &str, keyword: &str) {
    if !items.contains_key(sender) && items.len() >= MAX_FALSE_POSITIVE_SENDERS {
        items.pop_first();
    }
    let keywords = items.entry(sender.to_owned()).or_default();
    if keywords.len() < MAX_FALSE_POSITIVE_KEYWORDS {
        keywords.insert(keyword.to_owned());
    }
}

fn user_agent_key(user_agent: &str) -> &str {
    let mut end = user_agent.len().min(MAX_USER_AGENT_KEY);
    while !user_agent.is_char_boundary(end) {
        end -= 1;
    }
    &user_agent[..end]
}

/// Everything that moves while learning.
#[derive(Debug, Clone, Default)]
struct Learner {
    pools: LivePools,
    /// Keywords learned since the last recalculation, over all pools.
    score_trigger: u32,
    fp_store: FalsePositiveStore,
    /// False positives waiting for the next recalculation, of whichever pool.
    fp_sets_intersection: Vec<String>,
}

impl Learner {
    /// Returns true when the scores were recalculated, which calls for a snapshot.
    fn analyze_false_true_positive(&mut self, data: &ScoreData, pool_name: &str, do_backup: bool, base: &LivePools) -> bool {
        if data.fp_classification == PolicyCounterType::Unknown {
            return false;
        }
        self.pump_keyword_score(data, pool_name, do_backup, base)
    }

    fn pump_keyword_score(&mut self, data: &ScoreData, pool_name: &str, do_backup: bool, base: &LivePools) -> bool {
        let pool = self.pools.entry(pool_name.to_owned()).or_default();
        if is_html_content(data.sample) {
            return false;
        }
        let (trigger, store) = (&mut self.score_trigger, &mut self.fp_store);
        for keyword in data.keywords_matches {
            pump_keyword_score_per_keyword(trigger, store, pool, data, keyword, KeywordType::Keyword);
        }
        for keyword in data.keywords_combinations {
            pump_keyword_score_per_keyword(trigger, store, pool, data, keyword, KeywordType::Combination);
        }

        if do_backup && self.score_trigger >= SCORE_CALCULATION_THRESHOLD {
            self.calc_score(pool_name, base);
            return true;
        }
        false
    }

    /// Unlike the original, a keyword the model scores keeps the model's score
    /// until the site shows evidence about it: true positives may raise it, false
    /// positives lower it. The original rebuilds every score from counters that
    /// start at zero for a site, so one recalculation takes most of the model's
    /// knowledge away.
    fn calc_score(&mut self, pool_name: &str, base: &LivePools) {
        let modelled = base.get(pool_name);
        let LivePool { keywords, stats } = self.pools.entry(pool_name.to_owned()).or_default();
        self.score_trigger = 0;

        for keyword in self.fp_sets_intersection.drain(..) {
            let data = keywords.entry(keyword.into_bytes()).or_default();
            data.false_positives = data.false_positives.wrapping_add(1);
            stats.false_positives = stats.false_positives.wrapping_add(1);
        }

        // Integer division, as between the original's unsigned counters.
        let size = keywords.len().max(1) as u64;
        let tp_average_log = ((u64::from(stats.true_positives) / size + 101) as f64).ln();
        let fp_share = |false_positives: u32| 3.0 / (3.0 + 5.0 * f64::from(false_positives));
        keywords.retain(|key, kw| {
            let tp_log = f64::from(kw.true_positives.wrapping_add(1)).ln();
            let tp_score = 10.0 * tp_log / (tp_log + tp_average_log / 4.0 + 1.0) * 2.0 / 3.0;
            kw.score = match modelled.and_then(|pool| pool.keywords.get(key)) {
                Some(model) => {
                    let supported = if kw.true_positives > model.true_positives { tp_score.max(model.score) } else { model.score };
                    supported * fp_share(kw.false_positives.saturating_sub(model.false_positives))
                }
                None => tp_score * fp_share(kw.false_positives),
            };
            kw.score > 1.0 || kw.false_positives < 10 || kw.kind == KeywordType::Keyword
        });
    }

    fn check_bad_sources_for_learning(&mut self, reputation: f64, source: &str, user_agent: &str) {
        let store = &mut self.fp_store;
        if store.count == 0 {
            return;
        }
        store.count = store.count.wrapping_add(1);

        if reputation < 2.0 {
            store.remove(source, user_agent);
        }

        if store.count >= GENERATE_FALSE_POSITIVES_LIST_THRESHOLD {
            store.append_keywords_sets_intersection_to_list(&mut self.fp_sets_intersection);
            *store = FalsePositiveStore::default();
        }
    }

    /// The original's `ScoreBuilder::mergeScores`: keeps only the keywords the base
    /// still has, adds the ones it lacks, and takes the base's linear model. The
    /// counters of the pool stay as they were (zero for a new pool).
    fn merge_scores(&mut self, base: &LivePools) {
        for (name, base_pool) in base {
            let pool = self.pools.entry(name.clone()).or_default();
            pool.keywords.retain(|key, _| base_pool.keywords.contains_key(key));
            for (key, data) in &base_pool.keywords {
                if !pool.keywords.contains_key(key) {
                    pool.keywords.insert(key.clone(), data.clone());
                }
            }
            pool.stats.lin_model_intercept = base_pool.stats.lin_model_intercept;
            pool.stats.lin_model_nnz_coef = base_pool.stats.lin_model_nnz_coef;
            pool.stats.is_lin_model = base_pool.stats.is_lin_model;
        }
    }
}

fn pump_keyword_score_per_keyword(
    trigger: &mut u32,
    store: &mut FalsePositiveStore,
    pool: &mut LivePool,
    data: &ScoreData,
    keyword: &str,
    kind: KeywordType,
) {
    *trigger = trigger.wrapping_add(1);
    if data.fp_classification == PolicyCounterType::Unknown {
        return;
    }

    let key = keyword.as_bytes();
    if !pool.keywords.contains_key(key) {
        if pool.keywords.len() >= MAX_POOL_KEYWORDS {
            return;
        }
        pool.keywords.insert(key.to_vec(), LiveKeyword::default());
    }
    let Some(entry) = pool.keywords.get_mut(key) else { return };
    entry.kind = kind;

    match data.fp_classification {
        PolicyCounterType::TruePositive if entry.score < 8.0 => {
            entry.true_positives = entry.true_positives.wrapping_add(1);
            pool.stats.true_positives = pool.stats.true_positives.wrapping_add(1);
        }
        PolicyCounterType::FalsePositive if entry.score > 0.1 || entry.true_positives < 10 => {
            store.put_false_positive(data.source_identifier, data.user_agent, keyword);
        }
        _ => {}
    }
}

/// Whether a value looks like HTML: more than three closing tags, or, in a value
/// longer than 30 bytes, more than five of a few common opening tags. Findings in
/// such values are not learned from.
pub fn is_html_content(sample: &[u8]) -> bool {
    let closing = sample.windows(2).filter(|w| *w == b"</").count();
    if closing > 3 {
        return true;
    }
    if sample.len() <= 30 {
        return false;
    }
    // The original's regex `<html|<p|<div|<img|<ul|<li|<body|<a`. Every match
    // starts at a `<` and holds no other, so counting the `<` that start one
    // counts its non-overlapping matches.
    const OPENING: [&[u8]; 8] = [b"<html", b"<p", b"<div", b"<img", b"<ul", b"<li", b"<body", b"<a"];
    let opening = (0..sample.len())
        .filter(|&i| sample[i] == b'<' && OPENING.iter().any(|tag| sample[i..].starts_with(tag)))
        .count();
    opening > 5
}

/// The learned scores of one site: the live pools, and the snapshot scoring reads.
pub struct ScoreLearning {
    /// The model's pools, for [`ScoreLearning::merge_model`].
    base: Arc<ScorePools>,
    learner: Mutex<Learner>,
    snapshot: RwLock<Arc<Scores>>,
}

impl ScoreLearning {
    /// The state of one asset, as `WaapAssetState` builds it: no pools of its own
    /// yet, the model's pools merged in (keyword data with their counters, the
    /// linear model, but pool counters at zero), then a snapshot.
    pub fn for_asset(base: Arc<ScorePools>) -> Self {
        let this = Self::with_pools(base, LivePools::new());
        this.merge_model();
        this
    }

    /// The global state, used by the original when a request has no asset: the
    /// model's pools as they are, counters included, then a snapshot.
    pub fn global(base: Arc<ScorePools>) -> Self {
        let pools = base.pools.clone();
        Self::with_pools(base, pools)
    }

    fn with_pools(base: Arc<ScorePools>, pools: LivePools) -> Self {
        let this = Self { base, learner: Mutex::new(Learner::default()), snapshot: RwLock::new(Arc::new(Scores::default())) };
        this.reset_to(Learner { pools, ..Learner::default() });
        this
    }

    /// Replaces the whole state, with a snapshot built from scratch.
    fn reset_to(&self, learner: Learner) {
        let mut guard = self.lock();
        let mut snapshot = Scores::default();
        snapshot.snap(&learner.pools);
        *guard = learner;
        *self.snapshot.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = Arc::new(snapshot);
    }

    /// Merges the model's pools into the live ones and takes a snapshot, as the
    /// original does when it builds an asset's state over the scores it restored:
    /// keywords the model no longer has are dropped (learned ones included), the
    /// ones it has and the pools lack come back with the model's data, and the
    /// linear model is the model's. Their last values stay in the snapshot.
    pub fn merge_model(&self) {
        let mut learner = self.lock();
        learner.merge_scores(&self.base.pools);
        self.snap_locked(&learner);
    }

    /// The scores to judge requests with until the next snapshot.
    pub fn snapshot(&self) -> Arc<Scores> {
        self.snapshot.read().unwrap_or_else(|poisoned| poisoned.into_inner()).clone()
    }

    /// Learns from one request, as `Waf2Transaction::learnScore`: its finding,
    /// then the sender's reputation against the recorded false positives. The
    /// original calls this for every request it decides on, with or without a
    /// finding: the ones without still advance the false-positive count.
    /// `ignore_score` is the transaction's `m_ignoreScore`, false in production;
    /// when set, nothing is recalculated and the sender counts as trusted.
    pub fn learn_score(&self, data: &ScoreData, pool_name: &str, ignore_score: bool) {
        let mut learner = self.lock();
        if learner.analyze_false_true_positive(data, pool_name, !ignore_score, &self.base.pools) {
            self.snap_locked(&learner);
        }
        let reputation = if ignore_score { MAX_RELATIVE_REPUTATION } else { data.relative_reputation };
        learner.check_bad_sources_for_learning(reputation, data.source_identifier, data.user_agent);
    }

    /// The original's `analyzeFalseTruePositive`: learns the keywords of one
    /// finding into `pool_name` (created if missing). With `do_backup`, a
    /// recalculation and a snapshot follow once enough keywords were learned.
    pub fn analyze_false_true_positive(&self, data: &ScoreData, pool_name: &str, do_backup: bool) {
        let mut learner = self.lock();
        if learner.analyze_false_true_positive(data, pool_name, do_backup, &self.base.pools) {
            self.snap_locked(&learner);
        }
    }

    /// The original's `checkBadSourcesForLearning`: strikes a sender of bad
    /// reputation off the recorded false positives, and queues those recorded
    /// once nothing new has come for a while.
    pub fn check_bad_sources_for_learning(&self, reputation: f64, source: &str, user_agent: &str) {
        self.lock().check_bad_sources_for_learning(reputation, source, user_agent);
    }

    /// The original's `calcScore`: recalculates the scores of one pool from its
    /// counters. Takes no snapshot.
    pub fn calc_score(&self, pool_name: &str) {
        self.lock().calc_score(pool_name, &self.base.pools);
    }

    /// The original's `snap`: copies every live pool into a new snapshot.
    pub fn snap(&self) {
        let learner = self.lock();
        self.snap_locked(&learner);
    }

    fn snap_locked(&self, learner: &Learner) {
        let mut next = (*self.snapshot()).clone();
        next.snap(&learner.pools);
        *self.snapshot.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = Arc::new(next);
    }

    /// The original's `getFpStoreCount`.
    pub fn fp_store_count(&self) -> u32 {
        self.lock().fp_store.count
    }

    /// Keywords recorded as false positives from `ip` (`getIpItemKeywordsSet`).
    pub fn ip_item_keywords(&self, ip: &str) -> BTreeSet<String> {
        self.lock().fp_store.ip_items.get(ip).cloned().unwrap_or_default()
    }

    /// Keywords recorded as false positives from `user_agent` (`getUaItemKeywordsSet`).
    pub fn ua_item_keywords(&self, user_agent: &str) -> BTreeSet<String> {
        self.lock().fp_store.ua_items.get(user_agent_key(user_agent)).cloned().unwrap_or_default()
    }

    /// Everything learned: the live pools in the layout of the model's
    /// `waap_scores` (version 1, with floats written as strings), plus what is
    /// pending.
    pub fn save(&self) -> Value {
        let learner = self.lock();
        let pools: Vec<Value> = learner
            .pools
            .iter()
            .map(|(name, pool)| json!({"key": name, "value": pool_to_json(pool)}))
            .collect();
        let mut intersection = learner.fp_sets_intersection.clone();
        // Only the multiset matters; sorted so that equal states save equally.
        intersection.sort();
        json!({
            "version": 1,
            "scorePools": pools,
            "score_trigger": learner.score_trigger,
            "fp_store": learner.fp_store,
            "fp_sets_intersection": intersection,
        })
    }

    /// Replaces the state with a saved one, as it was saved. The snapshot is
    /// rebuilt from the live pools, so it lacks the entries a recalculation dropped
    /// from them. To start as the original would over restored scores, follow
    /// with [`ScoreLearning::merge_model`]. A bare `waap_scores` object of version
    /// 1 is accepted too.
    pub fn load(&self, saved: &Value) -> Result<(), String> {
        if saved.get("version").and_then(Value::as_u64) != Some(1) {
            return Err("saved scores: version is not 1".into());
        }
        let pools = scores::live_pools_from_list(saved, KeyForm::Saved).map_err(|e| format!("saved scores: {e}"))?;
        let score_trigger = match saved.get("score_trigger") {
            None => 0,
            Some(v) => v.as_u64().and_then(|n| u32::try_from(n).ok()).ok_or("saved scores: bad score_trigger")?,
        };
        let fp_store = match saved.get("fp_store") {
            None => FalsePositiveStore::default(),
            Some(v) => serde_json::from_value(v.clone()).map_err(|e| format!("saved scores: fp_store: {e}"))?,
        };
        let fp_sets_intersection = match saved.get("fp_sets_intersection") {
            None => Vec::new(),
            Some(v) => serde_json::from_value(v.clone()).map_err(|e| format!("saved scores: fp_sets_intersection: {e}"))?,
        };
        self.reset_to(Learner { pools, score_trigger, fp_store, fp_sets_intersection });
        Ok(())
    }

    fn lock(&self) -> MutexGuard<'_, Learner> {
        // Plain counters and maps, usable even if a holder of the lock panicked.
        self.learner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

fn pool_to_json(pool: &LivePool) -> Value {
    let mut keys: Vec<&Vec<u8>> = pool.keywords.keys().collect();
    keys.sort();
    let data: Vec<Value> = keys
        .into_iter()
        .map(|key| {
            let kw = &pool.keywords[key];
            let key = match std::str::from_utf8(key) {
                Ok(text) => json!(text),
                Err(_) => json!(key),
            };
            json!({"key": key, "value": {
                "false_positives": kw.false_positives,
                "true_positives": kw.true_positives,
                "score": exact(kw.score),
                "type": kw.kind as i64,
                "coef": exact(kw.coef),
                "new_score": exact(kw.new_score),
                "special_links": kw.special_links,
            }})
        })
        .collect();
    json!({"keyword_data": data, "keyword_stats": stats_to_json(&pool.stats)})
}

fn stats_to_json(stats: &KeywordsStats) -> Value {
    let mut out = json!({"false_positives": stats.false_positives, "true_positives": stats.true_positives});
    // Their presence is what makes a pool a linear model when it is read back.
    if stats.is_lin_model {
        out["intercept"] = exact(stats.lin_model_intercept);
        out["log_nnz_coef"] = exact(stats.lin_model_nnz_coef);
    }
    out
}

/// A float as the shortest text that reads back to it: serde_json may read a
/// JSON number one bit off.
fn exact(x: f64) -> Value {
    Value::String(format!("{x:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{test_basic_model, test_model};
    use crate::scores::{KEYWORDS_SCORE_POOL_BASE as BASE, KEYWORDS_SCORE_POOL_HEADERS as HEADERS};

    fn kw(key: &str, score: f64, kind: u8, tp: u32, fp: u32) -> Value {
        json!({"key": key, "value": {"false_positives": fp, "true_positives": tp, "score": score, "type": kind}})
    }

    /// A pool scored by `calc_array_score`: "a" and "b" are keywords, "a b" a pair
    /// one false positive away from being dropped.
    fn tiny() -> Arc<ScorePools> {
        let model = json!({"waap_scores": {"version": 1, "scorePools": [{"key": BASE, "value": {
            "keyword_data": [kw("a", 4.0, 1, 0, 0), kw("b", 9.0, 1, 3, 0), kw("a b", 0.5, 2, 0, 9)],
            "keyword_stats": {"false_positives": 9, "true_positives": 3}
        }}]}});
        Arc::new(ScorePools::from_model(&model).unwrap())
    }

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// Learns one finding with the given keywords from `source` (also its User-Agent).
    fn learn(s: &ScoreLearning, class: PolicyCounterType, source: &str, reputation: f64, keywords: &[&str], pairs: &[&str]) {
        learn_in(s, BASE, class, source, reputation, keywords, pairs, b"x");
    }

    #[allow(clippy::too_many_arguments)]
    fn learn_in(s: &ScoreLearning, pool: &str, class: PolicyCounterType, source: &str, reputation: f64, keywords: &[&str], pairs: &[&str], sample: &[u8]) {
        let (keywords, pairs) = (strings(keywords), strings(pairs));
        let data = ScoreData {
            source_identifier: source,
            user_agent: source,
            sample,
            relative_reputation: reputation,
            fp_classification: class,
            keywords_matches: &keywords,
            keywords_combinations: &pairs,
        };
        s.learn_score(&data, pool, false);
    }

    fn live(s: &ScoreLearning, pool: &str, key: &str) -> Option<LiveKeyword> {
        s.lock().pools.get(pool)?.keywords.get(key.as_bytes()).cloned()
    }

    /// The original's formula, for one keyword.
    fn expected_score(tp: u32, fp: u32, pool_tp: u64, pool_size: u64) -> f64 {
        let tp_average_log = ((pool_tp / pool_size + 101) as f64).ln();
        let tp_log = f64::from(tp + 1).ln();
        let tp_score = tp_log / (tp_log + tp_average_log / 4.0 + 1.0);
        10.0 * tp_score * 2.0 / f64::from(1 + fp * 5 + 2)
    }

    #[test]
    fn learning_is_shareable() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ScoreLearning>();
    }

    #[test]
    fn html_content() {
        assert!(!is_html_content(b""));
        assert!(!is_html_content(b"</a></b></c>"));
        assert!(is_html_content(b"</a></b></c></d>"));
        // opening tags count only past 30 bytes, and only more than five of them
        assert!(!is_html_content(b"<p<p<p<p<p<p"));
        assert!(!is_html_content(b"<a<a<a<a<a<azzzzzzzzzzzzzzzzzz"));
        assert!(is_html_content(b"<a<a<a<a<a<azzzzzzzzzzzzzzzzzzz"));
        assert!(!is_html_content(b"<p<p<p<p<pzzzzzzzzzzzzzzzzzzzzzzzzz"));
        // prefixes count (`<pre` is a `<p`), case does
        assert!(is_html_content(b"<pre<abbr<li<ul<html<body<div<img"));
        assert!(!is_html_content(b"<P<P<P<P<P<P<P<P<P<P<P<P<P<P<P<P"));
    }

    #[test]
    fn fresh_state_is_the_model() {
        let Some(model) = test_model() else { return };
        let reference = Scores::from_model(&model).unwrap();
        let base = Arc::new(ScorePools::from_model(&model).unwrap());
        for learning in [ScoreLearning::for_asset(base.clone()), ScoreLearning::global(base.clone())] {
            let snap = learning.snapshot();
            for (name, pool) in &base.pools {
                for key in pool.keywords.keys() {
                    let Ok(key) = std::str::from_utf8(key) else { continue };
                    assert_eq!(snap.get_snapshot_keyword_score(key, -1.0, name), reference.get_snapshot_keyword_score(key, -1.0, name));
                    assert_eq!(snap.get_snapshot_keyword_coef(key, -1.0, name), reference.get_snapshot_keyword_coef(key, -1.0, name));
                    assert_eq!(snap.get_snapshot_keyword_type(key, name), reference.get_snapshot_keyword_type(key, name));
                    assert_eq!(snap.get_snapshot_special_links(key, name), reference.get_snapshot_special_links(key, name));
                }
                let (got, want) = (snap.get_snapshot_stats(name), reference.get_snapshot_stats(name));
                assert_eq!((got.is_lin_model, got.lin_model_intercept, got.lin_model_nnz_coef), (want.is_lin_model, want.lin_model_intercept, want.lin_model_nnz_coef));
            }
        }
        // an asset copies the keywords with their counters but not the pool counters
        let asset = ScoreLearning::for_asset(base.clone()).snapshot().get_snapshot_stats(BASE);
        assert_eq!((asset.true_positives, asset.false_positives), (0, 0));
        assert_eq!(ScoreLearning::global(base.clone()).snapshot().get_snapshot_stats(BASE), reference.get_snapshot_stats(BASE));
    }

    #[test]
    fn unknown_classification_learns_nothing() {
        let s = ScoreLearning::for_asset(tiny());
        learn(&s, PolicyCounterType::Unknown, "1.1.1.1", 9.0, &["a", "new"], &["a b"]);
        let learner = s.lock();
        assert_eq!(learner.score_trigger, 0);
        assert!(!learner.pools[BASE].keywords.contains_key(b"new".as_slice()));
    }

    #[test]
    fn true_positives_count_until_the_score_reaches_8() {
        let s = ScoreLearning::for_asset(tiny());
        learn(&s, PolicyCounterType::TruePositive, "1.1.1.1", 0.5, &["a", "b", "new"], &["a b"]);
        assert_eq!(live(&s, BASE, "a").unwrap().true_positives, 1);
        // b scores 9: not counted
        assert_eq!(live(&s, BASE, "b").unwrap().true_positives, 3);
        let new = live(&s, BASE, "new").unwrap();
        assert_eq!((new.true_positives, new.score, new.kind), (1, 0.0, KeywordType::Keyword));
        assert_eq!(live(&s, BASE, "a b").unwrap().true_positives, 1);
        let learner = s.lock();
        assert_eq!((learner.score_trigger, learner.pools[BASE].stats.true_positives), (4, 3));
    }

    #[test]
    fn scores_move_only_at_the_recalculation() {
        let s = ScoreLearning::for_asset(tiny());
        let before = s.snapshot();
        // one keyword per finding: the 5000th triggers the recalculation
        for _ in 0..SCORE_CALCULATION_THRESHOLD - 1 {
            learn(&s, PolicyCounterType::TruePositive, "1.1.1.1", 0.5, &["a"], &[]);
        }
        assert!(Arc::ptr_eq(&before, &s.snapshot()));
        assert_eq!(s.snapshot().get_snapshot_keyword_score("a", 2.0, BASE), 4.0);

        learn(&s, PolicyCounterType::TruePositive, "1.1.1.1", 0.5, &["a"], &[]);
        let after = s.snapshot();
        assert_eq!(s.lock().score_trigger, 0);
        // pool counters start at zero in an asset: 5000 true positives over 3 keywords
        let want = expected_score(5000, 0, 5000, 3);
        assert_eq!(after.get_snapshot_keyword_score("a", 2.0, BASE), want);
        assert!((want - 4.98677).abs() < 1e-5, "{want}");
        // b showed nothing here: it keeps the model's score
        assert_eq!(after.get_snapshot_keyword_score("b", 2.0, BASE), 9.0);
        // a request that took the old snapshot keeps it
        assert_eq!(before.get_snapshot_keyword_score("a", 2.0, BASE), 4.0);
    }

    #[test]
    fn without_backup_nothing_is_recalculated() {
        let s = ScoreLearning::for_asset(tiny());
        let keywords = strings(&["a"]);
        let data = ScoreData {
            source_identifier: "1.1.1.1",
            user_agent: "ua",
            sample: b"x",
            relative_reputation: 0.5,
            fp_classification: PolicyCounterType::TruePositive,
            keywords_matches: &keywords,
            keywords_combinations: &[],
        };
        for _ in 0..SCORE_CALCULATION_THRESHOLD + 10 {
            s.learn_score(&data, BASE, true);
        }
        assert_eq!(s.lock().score_trigger, SCORE_CALCULATION_THRESHOLD + 10);
        assert_eq!(s.snapshot().get_snapshot_keyword_score("a", 2.0, BASE), 4.0);
    }

    #[test]
    fn false_positives_from_many_sources() {
        let s = ScoreLearning::for_asset(tiny());
        for source in ["1.1.1.1", "2.2.2.2", "3.3.3.3"] {
            learn(&s, PolicyCounterType::FalsePositive, source, 9.0, &["a"], &["a b"]);
        }
        // each learned request after the last record raises the count
        assert_eq!(s.fp_store_count(), 2);
        assert_eq!(s.ip_item_keywords("2.2.2.2"), BTreeSet::from(["a".to_string(), "a b".to_string()]));
        // a sender of bad reputation is struck off
        learn(&s, PolicyCounterType::Unknown, "3.3.3.3", 1.0, &[], &[]);
        assert!(s.ip_item_keywords("3.3.3.3").is_empty());
        while s.fp_store_count() != 0 {
            learn(&s, PolicyCounterType::Unknown, "4.4.4.4", 5.0, &[], &[]);
        }
        let mut queued = s.lock().fp_sets_intersection.clone();
        queued.sort();
        assert_eq!(queued, ["a", "a", "a b", "a b"]);

        s.calc_score(BASE);
        assert_eq!(live(&s, BASE, "a").unwrap().false_positives, 2);
        // the model's score, lowered by the two false positives
        let lowered = 4.0 * 3.0 / 13.0;
        assert_eq!(live(&s, BASE, "a").unwrap().score, lowered);
        // the pair reached 11 false positives with a score of at most 1: dropped
        assert!(live(&s, BASE, "a b").is_none());
        assert_eq!(s.lock().pools[BASE].stats.false_positives, 4);

        // nothing reaches the snapshot before a snap, and the snap keeps the pair
        assert_eq!(s.snapshot().get_snapshot_keyword_score("a", 2.0, BASE), 4.0);
        s.snap();
        assert_eq!(s.snapshot().get_snapshot_keyword_score("a", 2.0, BASE), lowered);
        assert_eq!(s.snapshot().get_snapshot_keyword_score("a b", 2.0, BASE), 0.5);
    }

    #[test]
    fn a_new_false_positive_restarts_the_count() {
        let s = ScoreLearning::for_asset(tiny());
        learn(&s, PolicyCounterType::FalsePositive, "1.1.1.1", 9.0, &["a"], &[]);
        for _ in 0..50 {
            learn(&s, PolicyCounterType::Unknown, "9.9.9.9", 5.0, &[], &[]);
        }
        assert_eq!(s.fp_store_count(), 52);
        learn(&s, PolicyCounterType::FalsePositive, "2.2.2.2", 9.0, &["b"], &[]);
        assert_eq!(s.fp_store_count(), 2);
    }

    #[test]
    fn false_positives_of_confident_keywords_are_ignored() {
        // a keyword with a score of at most 0.1 and 10 true positives is not recorded
        let model = json!({"waap_scores": {"keyword_data": [kw("z", 0.05, 1, 10, 0)], "keyword_stats": {"false_positives": 0, "true_positives": 10}}});
        let s = ScoreLearning::for_asset(Arc::new(ScorePools::from_model(&model).unwrap()));
        learn(&s, PolicyCounterType::FalsePositive, "1.1.1.1", 9.0, &["z"], &[]);
        assert_eq!(s.fp_store_count(), 0);
    }

    #[test]
    fn html_content_and_spam() {
        let s = ScoreLearning::for_asset(tiny());
        // a finding in HTML is not learned, but the pool is created first
        learn_in(&s, "fresh_pool", PolicyCounterType::TruePositive, "1.1.1.1", 0.5, &["a"], &[], b"</a></b></c></d>");
        assert!(s.lock().pools["fresh_pool"].keywords.is_empty());
        assert_eq!(s.lock().score_trigger, 0);

        // the classifications that are neither positive create entries and count
        for class in [PolicyCounterType::HtmlContent, PolicyCounterType::Spam] {
            learn(&s, class, "1.1.1.1", 9.0, &["new"], &["a"]);
        }
        let new = live(&s, BASE, "new").unwrap();
        assert_eq!((new.true_positives, new.false_positives, new.kind), (0, 0, KeywordType::Keyword));
        // a keyword learned as a pair takes the pair's type
        assert_eq!(live(&s, BASE, "a").unwrap().kind, KeywordType::Combination);
        assert_eq!(s.fp_store_count(), 0);
        assert_eq!(s.lock().score_trigger, 4);
    }

    #[test]
    fn a_new_pool_replaces_the_fallback_after_a_snap() {
        let s = ScoreLearning::for_asset(tiny());
        assert_eq!(s.snapshot().get_snapshot_keyword_score("a", 2.0, HEADERS), 4.0);
        learn_in(&s, HEADERS, PolicyCounterType::Spam, "1.1.1.1", 9.0, &["b"], &[], b"x");
        assert_eq!(s.snapshot().get_snapshot_keyword_score("a", 2.0, HEADERS), 4.0);
        s.snap();
        let snap = s.snapshot();
        assert_eq!(snap.get_snapshot_keyword_score("a", 2.0, HEADERS), 2.0);
        assert_eq!(snap.get_snapshot_keyword_score("b", 2.0, HEADERS), 0.0);
        assert!(!snap.get_snapshot_stats(HEADERS).is_lin_model);
    }

    #[test]
    fn advanced_model_learns_only_new_keywords() {
        let Some(model) = test_model() else { return };
        let base = Arc::new(ScorePools::from_model(&model).unwrap());
        if !base.pools.get(BASE).is_some_and(|p| p.stats.is_lin_model) {
            return;
        }
        let s = ScoreLearning::for_asset(base);
        let before = s.snapshot();
        for i in 0..SCORE_CALCULATION_THRESHOLD {
            let source = format!("10.0.{}.{}", i / 256, i % 256);
            learn(&s, PolicyCounterType::FalsePositive, &source, 9.0, &["union", "no_such_keyword"], &[]);
            learn(&s, PolicyCounterType::Unknown, "10.9.9.9", 5.0, &[], &[]);
        }
        let after = s.snapshot();
        assert!(!Arc::ptr_eq(&before, &after));
        // a linear pool reads new_score and coef, which learning leaves alone
        for key in ["union", "select union"] {
            assert_eq!(after.get_snapshot_keyword_score(key, 2.0, BASE), before.get_snapshot_keyword_score(key, 2.0, BASE));
            assert_eq!(after.get_snapshot_keyword_coef(key, 0.3, BASE), before.get_snapshot_keyword_coef(key, 0.3, BASE));
        }
        // a keyword the model does not know loses the default coefficient
        assert_eq!(before.get_snapshot_keyword_coef("no_such_keyword", scores::DEFAULT_KEYWORD_COEF, BASE), scores::DEFAULT_KEYWORD_COEF);
        assert_eq!(after.get_snapshot_keyword_coef("no_such_keyword", scores::DEFAULT_KEYWORD_COEF, BASE), 0.0);
    }

    #[test]
    fn a_recalculation_without_evidence_keeps_the_models_scores() {
        for model in [test_basic_model(), test_model()].into_iter().flatten() {
            let base = Arc::new(ScorePools::from_model(&model).unwrap());
            let s = ScoreLearning::for_asset(base.clone());
            let before = s.snapshot();
            for name in base.pools.keys() {
                s.calc_score(name);
            }
            s.snap();
            let after = s.snapshot();
            for (name, pool) in &base.pools {
                for key in pool.keywords.keys().filter_map(|key| std::str::from_utf8(key).ok()) {
                    assert_eq!(after.get_snapshot_keyword_score(key, -1.0, name), before.get_snapshot_keyword_score(key, -1.0, name), "{name} {key}");
                }
            }
        }
    }

    #[test]
    fn evidence_moves_a_models_score_only_its_way() {
        let s = ScoreLearning::for_asset(tiny());
        // a few true positives do not pull a confident keyword down to what they alone say
        learn(&s, PolicyCounterType::TruePositive, "1.1.1.1", 0.5, &["a"], &[]);
        s.calc_score(BASE);
        assert_eq!(live(&s, BASE, "a").unwrap().score, 4.0);
        assert_eq!(live(&s, BASE, "b").unwrap().score, 9.0);
    }

    #[test]
    fn a_flood_of_senders_stays_within_the_false_positive_store() {
        let s = ScoreLearning::for_asset(tiny());
        let long = "x".repeat(10_000);
        for i in 0..MAX_FALSE_POSITIVE_SENDERS * 3 {
            let (source, user_agent) = (format!("10.{}.{}.{}", i >> 16, (i >> 8) & 255, i & 255), format!("{long}{i}"));
            let keywords: Vec<String> = (0..4).map(|k| format!("kw{}", i * 4 + k)).collect();
            let data = ScoreData {
                source_identifier: &source,
                user_agent: &user_agent,
                sample: b"x",
                relative_reputation: 9.0,
                fp_classification: PolicyCounterType::FalsePositive,
                keywords_matches: &keywords,
                keywords_combinations: &[],
            };
            s.learn_score(&data, BASE, true);
        }
        let learner = s.lock();
        let store = &learner.fp_store;
        assert_eq!(store.ip_items.len(), MAX_FALSE_POSITIVE_SENDERS);
        assert!(store.ua_items.len() <= MAX_FALSE_POSITIVE_SENDERS);
        assert!(store.ua_items.keys().all(|ua| ua.len() <= MAX_USER_AGENT_KEY));
        assert!(store.ip_items.values().chain(store.ua_items.values()).all(|keywords| keywords.len() <= MAX_FALSE_POSITIVE_KEYWORDS));
        assert!(learner.pools[BASE].keywords.len() <= MAX_POOL_KEYWORDS);
    }

    #[test]
    fn save_and_load() {
        let s = ScoreLearning::for_asset(tiny());
        for source in ["1.1.1.1", "2.2.2.2"] {
            learn(&s, PolicyCounterType::FalsePositive, source, 9.0, &["a", "ünï"], &["a b"]);
        }
        learn(&s, PolicyCounterType::TruePositive, "3.3.3.3", 0.5, &["b", "new"], &[]);
        s.calc_score(BASE);
        learn_in(&s, HEADERS, PolicyCounterType::Spam, "1.1.1.1", 9.0, &["h"], &[], b"x");
        s.snap();
        let saved = s.save();

        let text = serde_json::to_string(&saved).unwrap();
        let loaded = ScoreLearning::for_asset(tiny());
        loaded.load(&serde_json::from_str(&text).unwrap()).unwrap();
        assert_eq!(loaded.save(), saved);
        assert_eq!(loaded.fp_store_count(), s.fp_store_count());
        assert_eq!(loaded.ip_item_keywords("1.1.1.1"), s.ip_item_keywords("1.1.1.1"));
        let (a, b) = (s.snapshot(), loaded.snapshot());
        for key in ["a", "b", "a b", "new", "h", "ünï"] {
            for pool in [BASE, HEADERS] {
                assert_eq!(a.get_snapshot_keyword_score(key, 2.0, pool), b.get_snapshot_keyword_score(key, 2.0, pool));
                assert_eq!(a.get_snapshot_keyword_type(key, pool), b.get_snapshot_keyword_type(key, pool));
            }
        }

        // learning goes on the same way
        for t in [&s, &loaded] {
            learn(t, PolicyCounterType::TruePositive, "4.4.4.4", 0.5, &["a"], &[]);
            t.calc_score(BASE);
        }
        assert_eq!(loaded.save(), s.save());
    }

    #[test]
    fn merge_model_after_load() {
        let s = ScoreLearning::for_asset(tiny());
        // a keyword the model dropped since the state was saved
        let mut saved = s.save();
        saved["scorePools"][0]["value"]["keyword_data"].as_array_mut().unwrap().push(kw("gone", 3.0, 1, 1, 0));
        // and one the saved state lacks
        saved["scorePools"][0]["value"]["keyword_data"].as_array_mut().unwrap().retain(|e| e["key"] != "b");
        s.load(&saved).unwrap();
        assert_eq!(live(&s, BASE, "gone").unwrap().score, 3.0);
        assert!(live(&s, BASE, "b").is_none());
        s.merge_model();
        assert!(live(&s, BASE, "gone").is_none());
        assert_eq!(live(&s, BASE, "b").unwrap().score, 9.0);
        // the snapshot taken before the merge still has it, as in the original
        assert_eq!(s.snapshot().get_snapshot_keyword_score("gone", 2.0, BASE), 3.0);

        assert!(s.load(&json!({})).is_err());
        assert!(s.load(&json!({"version": 1, "scorePools": [{"key": BASE}]})).is_err());
    }

    #[test]
    fn save_and_load_the_real_model_exactly() {
        let Some(model) = test_model() else { return };
        let base = Arc::new(ScorePools::from_model(&model).unwrap());
        let s = ScoreLearning::global(base.clone());
        let text = serde_json::to_string(&s.save()).unwrap();
        let loaded = ScoreLearning::global(base);
        loaded.load(&serde_json::from_str(&text).unwrap()).unwrap();
        let (a, b) = (s.lock().pools.clone(), loaded.lock().pools.clone());
        assert_eq!(a.len(), b.len());
        for (name, pool) in &a {
            assert_eq!(pool.stats, b[name].stats);
            assert_eq!(pool.keywords, b[name].keywords, "{name}");
        }
    }
}
