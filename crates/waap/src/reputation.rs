//! Turns the raw score of a suspicious value into the final score, using what
//! has been learned about the sender and about the URL and parameter.
//!
//! Port of open-appsec's "stage 2": `waap_clib/D2Main.{h,cc}`,
//! `waap_clib/BehaviorAnalysis.{h,cc}`, `waap_clib/FpMitigation.{h,cc}`, the
//! per-asset map of `waap_clib/DeepAnalyzer.cc` and `normalize_uri` of
//! `waap_clib/Waf2Util.cc`.
//!
//! Two things are learned from traffic:
//!
//! * the reputation of the sender, kept three times over (per source identifier,
//!   per User-Agent, per the two together). Clean requests raise it, attacks in
//!   the URL, a URL parameter or the body lower it. What scales the score is the
//!   reputation relative to the running mean and variance of all reputations seen.
//! * how often findings on a URL and on a parameter name came from senders of
//!   good reputation, which marks the place as prone to false positives and
//!   scales its scores down.
//!
//! The original calls this for every request, with or without findings, and so
//! must the caller here: a request without findings is what earns reputation.
//!
//! The numbers are meant to equal the original's, so its arithmetic is kept as
//! written: the truncations to `int`, the integer division in the false-positive
//! score, the rounding of the probability to three decimals, and the fact that an
//! attack updates the running mean twice. Nothing here reads a clock: the one
//! periodic job, the clean-up of senders, is driven by a counter of observations.
//! Saving to disk and syncing between agents are not ported; the state derives
//! serde so that it can be added (the original saves only the false-positive
//! counters, every ten minutes).
//!
//! Not in the original, which keeps whatever traffic brings: every collection
//! here has a size limit ([`MAX_SENDERS`], [`MAX_PLACES`], [`MAX_HISTORY`]), so
//! a flood of new addresses or of made-up URLs cannot grow memory, or the saved
//! state, without end. Below the limits the numbers are the original's.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

// Keyed by what senders send, so seeded at random: collisions cannot be planned.
pub type Map<V> = HashMap<String, V, ahash::RandomState>;
type Texts = HashSet<String, ahash::RandomState>;

/// Declared next to the counters in the original and never used there: the
/// number of senders is not limited by it, but by [`MAX_SENDERS`].
pub const MAX_NUM_OF_KEYS_IN_COUNTER: usize = 100;
/// Senders of each kind kept per site id. When a new one would go past it, the
/// quarter with the least to their name is forgotten: those with the fewest
/// clean requests, and those held responsible for attacks last of all.
pub const MAX_SENDERS: usize = 100_000;
/// URLs, and as many parameter names, with learned counts per asset. When a new
/// one would go past it, the quarter with the least evidence is forgotten,
/// those with false positives (the only ones whose score moves) last of all.
pub const MAX_PLACES: usize = 50_000;
/// What was counted once, per asset. Kept in two halves: when the newer is
/// full, the older is forgotten, and something forgotten can be counted again.
pub const MAX_HISTORY: usize = 100_000;
/// Bytes kept of each name the client chooses (User-Agent, source, URL,
/// parameter): with the limits above, what one site can hold. A client that
/// collides with another by a shared prefix could have sent the same value.
pub const MAX_KEY: usize = 160;
/// The senders are cleaned up whenever the number of reputation observations is
/// a multiple of this.
pub const COUNTER_BACKUP_THRESHOLD: u64 = 200_000;
/// The best relative reputation there is.
pub const MAX_RELATIVE_REPUTATION: f64 = 10.0;
/// Declared in the original and never used there.
pub const BUCKET_SIZE: i32 = 300;
/// The running mean and variance start as if this many observations had been made.
pub const INITIAL_COUNT: u64 = 1000;
/// Variance of the reputations before anything has been seen.
pub const INITIAL_VARIANCE: f64 = 100.0;
/// Mean of the reputations before anything has been seen.
pub const INITIAL_MEAN: f64 = 40.0;
/// The false-positive scores are recomputed once per this many classified findings.
pub const FP_SCORE_CALCULATION_INTERVALS: usize = 20;
/// Score of a URL or parameter nothing is known about.
pub const DEFAULT_SCORE: f64 = 10.0;
/// A finding from a sender whose relative reputation is below this is a true positive.
pub const TRUE_POSITIVE_REPUTATION_THRESHOLD: f64 = 1.5;
/// A finding from a sender whose relative reputation is above this is a false positive.
pub const FALSE_POSITIVE_REPUTATION_THRESHOLD: f64 = 5.0;

/// The keyword that marks a value as probing rather than attacking.
const PROBING: &str = "probing";

/// What a finding was taken for, given who sent it. The discriminants are the
/// original's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum PolicyCounterType {
    #[default]
    Unknown = 0,
    FalsePositive = 1,
    HtmlContent = 2,
    TruePositive = 3,
    Spam = 4,
}

/// One request, as the original's `D2InputData`.
#[derive(Debug, Clone, Copy)]
pub struct Input<'a> {
    /// The asset the request belongs to. Each asset learns on its own.
    pub site_id: &'a str,
    /// Who sent the request: the client address, or whatever the policy names
    /// as the identifier of the source.
    pub source_identifier: &'a str,
    /// The User-Agent header, empty when absent.
    pub user_agent: &'a str,
    /// The request URI after [`normalize_uri`].
    pub uri: &'a str,
    /// Name of the parameter the finding is in, empty when there is no finding.
    pub param: &'a str,
    /// The keywords found; empty for a request without findings.
    pub keyword_matches: &'a [String],
    /// The raw score of the finding, 0 when there is none.
    pub score: f64,
    /// Where the finding is: `url`, `url_param`, `body`, `header`, `cookie`, ...
    pub location: &'a str,
}

/// The verdict on one request, as the original's `D2OutputData`.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct Output {
    /// The score to decide on, 0 to 10. Stays 0 for a request without findings.
    pub final_score: f64,
    /// Reputation of the sender on its own, roughly 0 to 100.
    pub absolute_reputation: f64,
    /// Reputation of the sender against everybody else's, 0 (worst) to 10.
    pub relative_reputation: f64,
    /// How much the URL and parameter are trusted not to give false positives,
    /// 1.089 to 8.649. Stays 0 for a request without findings.
    pub fp_mitigation_score: f64,
    /// What the finding was taken for.
    pub fp_classification: PolicyCounterType,
    /// Running mean of all reputations seen, after this request.
    pub reputation_mean: f64,
    /// Running variance of all reputations seen, after this request.
    pub variance: f64,
    /// Not in the original: whether the sender had attacks held against it
    /// before this request.
    pub attacked_before: bool,
}

/// The shared stage 2 state of all assets. One call per request, from any thread.
#[derive(Debug, Default)]
pub struct Reputation {
    sites: Mutex<Map<D2Main>>,
}

impl Reputation {
    /// An empty state: nobody is known, nothing has been learned.
    pub fn new() -> Self {
        Self::default()
    }

    /// Scores one request and learns from it. Requests without findings must be
    /// passed too, with no keywords and a score of 0.
    pub fn analyze(&self, input: &Input) -> Output {
        let input = &Input {
            source_identifier: bounded(input.source_identifier),
            user_agent: bounded(input.user_agent),
            uri: bounded(input.uri),
            param: bounded(input.param),
            ..*input
        };
        let mut sites = self.lock();
        // Looked up first so that the common case does not copy the site id.
        if !sites.contains_key(input.site_id) {
            sites.insert(input.site_id.to_owned(), D2Main::new());
        }
        sites.get_mut(input.site_id).map(|site| site.analyze_data(input)).unwrap_or_default()
    }

    /// A copy of everything learned, per asset, for saving.
    pub fn snapshot(&self) -> Map<D2Main> {
        self.lock().clone()
    }

    /// Replaces everything learned with a saved copy.
    pub fn restore(&self, mut sites: Map<D2Main>) {
        for site in sites.values_mut() {
            site.fp_mitigation.bound();
            for bucket in site.behavior_analyzer.buckets.values_mut() {
                for senders in [&mut bucket.ips, &mut bucket.user_agents, &mut bucket.ip_user_agents] {
                    if senders.sources.len() > MAX_SENDERS {
                        senders.shrink();
                    }
                }
            }
        }
        *self.lock() = sites;
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Map<D2Main>> {
        // The state is plain counters, usable even if a holder of the lock panicked.
        self.sites.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Stage 2 of one asset.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct D2Main {
    fp_mitigation: FpMitigationScore,
    behavior_analyzer: BehaviorAnalyzer,
}

impl D2Main {
    /// An empty state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Scores one request and learns from it; see [`Reputation::analyze`].
    pub fn analyze_data(&mut self, input: &Input) -> Output {
        let mut output = Output::default();
        let has_findings = !input.keyword_matches.is_empty();
        output.attacked_before = self.behavior_analyzer.has_attacked(input.site_id, input.source_identifier);

        if has_findings {
            output.fp_mitigation_score = self.fp_mitigation.calculate_fp_mitigation_score(input.uri, input.param);
        }

        let reputation = self.behavior_analyzer.analyze_behavior(input, output.fp_mitigation_score);
        output.relative_reputation = reputation.relative_reputation;
        output.absolute_reputation = reputation.absolute_reputation;
        output.reputation_mean = self.behavior_analyzer.reputation_mean;
        output.variance = self.behavior_analyzer.variance;

        if has_findings {
            // Unlike the key of the sender's counters, this one has no space in it.
            let user_agent_source = format!("{}{}", input.user_agent, input.source_identifier);
            output.fp_classification = self.fp_mitigation.identify_false_true_positive(
                reputation.relative_reputation,
                input.uri,
                input.param,
                &user_agent_source,
            );
            self.fp_mitigation.learn_false_positive(input.keyword_matches, output.fp_classification, input.uri, input.param);

            let score = input.score * (10.0 - reputation.relative_reputation * 0.8) / 10.0 * output.fp_mitigation_score / 10.0;
            let doubled = score * 2.0;
            // Written as std::min is, so that a NaN score stays NaN.
            output.final_score = if 10.0 < doubled { 10.0 } else { doubled };
        }

        output
    }
}

/// Counters of one sender.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Counters {
    count_legit: u32,
    attacks_score_sum: f64,
    missed_urls: i64,
    /// Set by one clean-up, acted on by the next.
    to_remove: bool,
}

/// The senders of one kind: by source identifier, by User-Agent or by both.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Source {
    sources: Map<Counters>,
}

impl Source {
    fn counters(&mut self, source: &str) -> &mut Counters {
        if !self.sources.contains_key(source) {
            if self.sources.len() >= MAX_SENDERS {
                self.shrink();
            }
            self.sources.insert(source.to_owned(), Counters::default());
        }
        self.sources.get_mut(source).expect("inserted above")
    }

    fn shrink(&mut self) {
        keep_heaviest(&mut self.sources, MAX_SENDERS / 4 * 3, |c| if c.attacks_score_sum > 0.0 { 1e12 + c.attacks_score_sum } else { f64::from(c.count_legit) });
    }

    /// Drops the senders marked by the previous clean-up and marks the rest.
    /// Nothing but [`Source::get_info`] on a key containing `to_remove` clears
    /// the mark, so every sender is forgotten at its second clean-up however
    /// active it is.
    fn clean_sources(&mut self) {
        self.sources.retain(|_, counters| !std::mem::replace(&mut counters.to_remove, true));
    }

    fn get_sources_avg(&self) -> f64 {
        if self.sources.is_empty() {
            return 0.0;
        }
        // Summed in an unsigned int in the original.
        let sum = self.sources.values().fold(0u32, |sum, counters| sum.wrapping_add(counters.count_legit));
        sum as f64 / self.sources.len() as f64
    }

    fn put_attack(&mut self, score: f64, source: &str) {
        // A larger value makes attacks cost more of the absolute reputation.
        const VELOCITY: f64 = 8.0;
        let counters = self.counters(source);
        counters.missed_urls = counters.missed_urls.wrapping_add(1);
        counters.attacks_score_sum += round_to(score, 100_000.0) * VELOCITY;
    }

    fn add_keys(&mut self, source: &str) {
        let counters = self.counters(source);
        counters.count_legit = counters.count_legit.wrapping_add(1);
    }

    /// How far `count` outweighs `param`, as a whole number: 100 when `count` is
    /// negligible, towards 0 as it grows.
    fn calc_diff(count: f64, param: f64) -> f64 {
        (((param + 1.0) * 100.0) / (param + count + 1.0)) as i32 as f64
    }

    /// Reputation of one sender, created with empty counters when unknown.
    fn get_info(&mut self, source: &str, avg_count: f64) -> f64 {
        let counters = self.counters(source);
        // The original dereferences a missing entry here and crashes when the
        // sender is unknown; this creates it instead.
        if source.contains("to_remove") {
            counters.to_remove = false;
        }

        let missed_urls = 100.0 - Self::calc_diff(5.0, counters.missed_urls as f64);
        let coverage = ((100.0 - Self::calc_diff(4.0, 40.0)) * 4.0 / 5.0 + 60.0) as i32 as f64;

        // Unsigned arithmetic in the original. A sender needs fewer clean
        // requests to be trusted when the average sender has many.
        let head_start = (40i32.wrapping_sub(avg_count as i32)).max(1);
        let legit = counters.count_legit.wrapping_add(head_start as u32).wrapping_add(20);
        let spc_diff = Self::calc_diff(legit as f64, counters.attacks_score_sum * 4.0);
        let legit_vs_attacks = (100.0 - spc_diff) * 4.0 / 5.0 + 20.0;

        let coverage = ((coverage + missed_urls) / 2.0) as i32 as f64;

        coverage * legit_vs_attacks * missed_urls / 100.0 / 100.0
    }
}

/// The senders of one site id.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct TopBucket {
    ips: Source,
    user_agents: Source,
    ip_user_agents: Source,
    /// Average number of clean requests per sender, as of the last clean-up.
    avg_count: f64,
}

impl Default for TopBucket {
    fn default() -> Self {
        Self { ips: Source::default(), user_agents: Source::default(), ip_user_agents: Source::default(), avg_count: 20.0 }
    }
}

impl TopBucket {
    fn add_keys(&mut self, ip: &str, ua: &str, ua_ip: &str) {
        self.ips.add_keys(ip);
        self.user_agents.add_keys(ua);
        self.ip_user_agents.add_keys(ua_ip);
    }

    /// Counts an attack against the sender, if it scores above 1 and sits in
    /// the URL, a URL parameter or the body: headers, cookies and the referer
    /// are too easily not the sender's doing.
    fn put_attack(&mut self, score: f64, ip: &str, ua: &str, ua_ip: &str, location: &str) {
        if score > 1.0 && matches!(location, "url" | "url_param" | "body") {
            self.ips.put_attack(score, ip);
            self.user_agents.put_attack(score, ua);
            self.ip_user_agents.put_attack(score, ua_ip);
        }
    }

    fn clean_sources(&mut self) {
        self.ips.clean_sources();
        self.user_agents.clean_sources();
        self.ip_user_agents.clean_sources();
    }

    fn evaluate_avg(&mut self) {
        self.avg_count = self.ip_user_agents.get_sources_avg();
    }

    fn absolute_reputation(&mut self, ip: &str, ua: &str, ua_ip: &str) -> f64 {
        let avg_count = self.avg_count;
        let ip = self.ips.get_info(ip, avg_count);
        let ua = self.user_agents.get_info(ua, avg_count);
        let ua_ip = self.ip_user_agents.get_info(ua_ip, avg_count);
        (ip + ua + ua_ip) / 3.0
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct ReputationData {
    relative_reputation: f64,
    absolute_reputation: f64,
}

/// The senders of all site ids of one asset, and the running statistics of
/// their reputations.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct BehaviorAnalyzer {
    count: u64,
    variance: f64,
    reputation_mean: f64,
    buckets: Map<TopBucket>,
}

impl Default for BehaviorAnalyzer {
    fn default() -> Self {
        Self { count: INITIAL_COUNT, variance: INITIAL_VARIANCE, reputation_mean: INITIAL_MEAN, buckets: Map::default() }
    }
}

impl BehaviorAnalyzer {
    fn analyze_behavior(&mut self, input: &Input, fp_mitigation_score: f64) -> ReputationData {
        // The count only moves on reputations above 1, so while senders of
        // worse reputation keep it on a multiple, every request cleans up.
        if self.count.is_multiple_of(COUNTER_BACKUP_THRESHOLD) {
            for bucket in self.buckets.values_mut() {
                bucket.evaluate_avg();
            }
            for bucket in self.buckets.values_mut() {
                bucket.clean_sources();
            }
        }

        if !self.buckets.contains_key(input.site_id) {
            self.buckets.insert(input.site_id.to_owned(), TopBucket::default());
        }

        let source = input.source_identifier;
        let user_agent = input.user_agent;
        let user_agent_source = format!("{user_agent} {source}");
        let keywords = input.keyword_matches;

        if keywords.is_empty() {
            if let Some(bucket) = self.buckets.get_mut(input.site_id) {
                bucket.add_keys(source, user_agent, &user_agent_source);
            }
        } else if keywords.len() > 2 || !keywords.iter().any(|k| k == PROBING) {
            // Probing alone is not held against the sender; probing with more
            // than two keywords is.
            if let Some(bucket) = self.buckets.get_mut(input.site_id) {
                let score = input.score * fp_mitigation_score / 10.0;
                bucket.put_attack(score, source, user_agent, &user_agent_source, input.location);
            }
            // The original looks the sender up here and discards the answer,
            // which still feeds the running mean and variance a first time.
            self.get_info(input.site_id, source, user_agent, &user_agent_source);
        }

        self.get_info(input.site_id, source, user_agent, &user_agent_source)
    }

    fn get_info(&mut self, site_id: &str, ip: &str, ua: &str, ua_ip: &str) -> ReputationData {
        let absolute_reputation = self.buckets.get_mut(site_id).map(|bucket| bucket.absolute_reputation(ip, ua, ua_ip)).unwrap_or_default();
        self.update_average_and_variance(absolute_reputation);
        ReputationData { relative_reputation: self.get_relative_reputation(absolute_reputation), absolute_reputation }
    }

    /// Whether attacks were held against `source` on the site, as far as the
    /// counters still remember.
    fn has_attacked(&self, site_id: &str, source: &str) -> bool {
        self.buckets.get(site_id).and_then(|bucket| bucket.ips.sources.get(source)).is_some_and(|counters| counters.attacks_score_sum > 0.0)
    }

    fn get_relative_reputation(&self, reputation: f64) -> f64 {
        // A larger value makes the relative reputation fall more slowly under attack.
        const VISCOSITY: f64 = 0.15;
        let mean = (self.reputation_mean + 100.0) / 2.0;
        let standard_deviation = (self.variance.sqrt() / VISCOSITY + 5.0) / 2.0;
        10.0 * error_probability_score((reputation - mean) / standard_deviation)
    }

    fn update_average_and_variance(&mut self, reputation: f64) {
        if reputation > 1.0 {
            let prev_mean = self.reputation_mean;
            let count = self.count as f64;
            let next = self.count.wrapping_add(1) as f64;
            self.reputation_mean = (self.reputation_mean * count + reputation) / next;
            self.variance = (self.variance * count + (reputation - prev_mean).powi(2)) / next - (self.reputation_mean - prev_mean).powi(2);
            self.count = self.count.wrapping_add(1);
        }
    }
}

/// Probability, to three decimals, that a normally distributed value is below
/// `score` standard deviations (of a deviation widened by the square root of two).
fn error_probability_score(score: f64) -> f64 {
    round_to(0.5 + 0.5 * erf(score / 2.0), 1000.0)
}

/// Rounds to the decimals `factor` stands for, halves away from zero.
fn round_to(val: f64, factor: f64) -> f64 {
    (val * factor).round() / factor
}

/// The error function, which std does not have. This is the fdlibm algorithm
/// (`s_erf.c`, Sun Microsystems, freely usable with its notice kept) that glibc
/// and musl also use, so that the three-decimal rounding above falls the same way.
/// The coefficients are kept digit for digit as published.
#[allow(clippy::excessive_precision)]
fn erf(x: f64) -> f64 {
    const ERX: f64 = 8.45062911510467529297e-01;
    const EFX: f64 = 1.28379167095512586316e-01;
    const EFX8: f64 = 1.02703333676410069053e+00;
    const PP: [f64; 5] =
        [1.28379167095512558561e-01, -3.25042107247001499370e-01, -2.84817495755985104766e-02, -5.77027029648944159157e-03, -2.37630166566501626084e-05];
    const QQ: [f64; 5] =
        [3.97917223959155352819e-01, 6.50222499887672944485e-02, 5.08130628187576562776e-03, 1.32494738004321644526e-04, -3.96022827877536812320e-06];
    const PA: [f64; 7] = [
        -2.36211856075265944077e-03,
        4.14856118683748331666e-01,
        -3.72207876035701323847e-01,
        3.18346619901161753674e-01,
        -1.10894694282396677476e-01,
        3.54783043256182359371e-02,
        -2.16637559486879084300e-03,
    ];
    const QA: [f64; 6] = [
        1.06420880400844228286e-01,
        5.40397917702171048937e-01,
        7.18286544141962662868e-02,
        1.26171219808761642112e-01,
        1.36370839120290507362e-02,
        1.19844998467991074170e-02,
    ];
    const RA: [f64; 8] = [
        -9.86494403484714822705e-03,
        -6.93858572707181764372e-01,
        -1.05586262253232909814e+01,
        -6.23753324503260060396e+01,
        -1.62396669462573470355e+02,
        -1.84605092906711035994e+02,
        -8.12874355063065934246e+01,
        -9.81432934416914548592e+00,
    ];
    const SA: [f64; 8] = [
        1.96512716674392571292e+01,
        1.37657754143519042600e+02,
        4.34565877475229228821e+02,
        6.45387271733267880336e+02,
        4.29008140027567833386e+02,
        1.08635005541779435134e+02,
        6.57024977031928170135e+00,
        -6.04244152148580987438e-02,
    ];
    const RB: [f64; 7] = [
        -9.86494292470009928597e-03,
        -7.99283237680523006574e-01,
        -1.77579549177547519889e+01,
        -1.60636384855821916062e+02,
        -6.37566443368389627722e+02,
        -1.02509513161107724954e+03,
        -4.83519191608651397019e+02,
    ];
    const SB: [f64; 7] = [
        3.03380607434824582924e+01,
        3.25792512996573918826e+02,
        1.53672958608443695994e+03,
        3.19985821950859553908e+03,
        2.55305040643316442583e+03,
        4.74528541206955367215e+02,
        -2.24409524465858183362e+01,
    ];
    const VERY_TINY: f64 = 2.848094538889218e-306;
    const SMALL: f64 = 1.0 / (1u64 << 28) as f64;

    // Highest power first, Horner's scheme, the constant term last.
    fn poly(z: f64, coefficients: &[f64]) -> f64 {
        coefficients.iter().rev().fold(0.0, |acc, c| c + z * acc)
    }
    // The denominators all have a constant term of 1 that the tables leave out.
    fn poly1(z: f64, coefficients: &[f64]) -> f64 {
        1.0 + z * poly(z, coefficients)
    }

    if x.is_nan() {
        return f64::NAN;
    }
    let negative = x < 0.0;
    let x = x.abs();
    let sign = if negative { -1.0 } else { 1.0 };

    if x < 0.84375 {
        let value = if x < SMALL {
            if x < VERY_TINY {
                0.125 * (8.0 * x + EFX8 * x)
            } else {
                x + EFX * x
            }
        } else {
            let z = x * x;
            x + x * (poly(z, &PP) / poly1(z, &QQ))
        };
        return sign * value;
    }
    if x < 1.25 {
        let s = x - 1.0;
        return sign * (ERX + poly(s, &PA) / poly1(s, &QA));
    }
    if x >= 6.0 {
        return sign;
    }
    let s = 1.0 / (x * x);
    let (r, big_s) = if x < 1.0 / 0.35 { (poly(s, &RA), poly1(s, &SA)) } else { (poly(s, &RB), poly1(s, &SB)) };
    // x with the low half of its mantissa cleared, so that z * z is exact.
    let z = f64::from_bits(x.to_bits() & 0xffff_ffff_0000_0000);
    let tail = (-z * z - 0.5625).exp() * ((z - x) * (z + x) + r / big_s).exp();
    sign * (1.0 - tail / x)
}

/// How findings on one URL, or on one parameter name, turned out.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PolicyDataCounter {
    false_positive: usize,
    true_positive: usize,
    /// 10 while nothing speaks against the place, towards 0 as false positives
    /// pile up. Only recomputed every [`FP_SCORE_CALCULATION_INTERVALS`] findings.
    score: f64,
}

impl Default for PolicyDataCounter {
    fn default() -> Self {
        Self { false_positive: 0, true_positive: 0, score: DEFAULT_SCORE }
    }
}

impl PolicyDataCounter {
    fn increment_counter(&mut self, counter_type: PolicyCounterType) {
        match counter_type {
            PolicyCounterType::Unknown => {}
            PolicyCounterType::FalsePositive | PolicyCounterType::HtmlContent => self.false_positive = self.false_positive.wrapping_add(1),
            PolicyCounterType::TruePositive | PolicyCounterType::Spam => self.true_positive = self.true_positive.wrapping_add(1),
        }
    }

    /// How much was learned about the place. Only false positives move its
    /// score, so those count first.
    fn evidence(&self) -> f64 {
        self.false_positive as f64 * 1e12 + self.true_positive as f64
    }

    fn evaluate_score(&mut self) {
        // A place starts with 51 true positives to its name, so that a few
        // false positives do not silence it.
        let tp = self.true_positive.wrapping_add(50 + 1) as f64;
        let fp = self.false_positive as f64;
        self.score = (10.0 * tp) / (10.0 * fp + tp);
    }
}

/// False-positive mitigation of one asset.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct FpMitigationScore {
    policy_data_url: Map<PolicyDataCounter>,
    policy_data_param: Map<PolicyDataCounter>,
    /// What has already been counted once: URL+parameter pairs as true
    /// positives, User-Agent+source pairs as false positives. Both kinds of key
    /// share the one set, as in the original, where it only grows; here it is
    /// the newer half of [`MAX_HISTORY`], and `history_before` the older.
    history: Texts,
    #[serde(default)]
    history_before: Texts,
    counter: usize,
}

impl FpMitigationScore {
    fn calculate_fp_mitigation_score(&self, short_uri: &str, canonised_param: &str) -> f64 {
        let url_score = self.policy_data_url.get(short_uri).map_or(DEFAULT_SCORE, |c| c.score);
        let param_score = self.policy_data_param.get(canonised_param).map_or(DEFAULT_SCORE, |c| c.score);
        // The division by 3 is between integers in the original: a score of 10
        // gives 6 + 3.3, and both at 10 give 8.649 rather than 10.
        let part = |score: f64| ((score * 2.0) as i32 / 3) as f64 + 3.3;
        part(param_score) * part(url_score) / 10.0
    }

    fn identify_false_true_positive(&mut self, relative_reputation: f64, short_uri: &str, canonised_param: &str, user_agent_ip: &str) -> PolicyCounterType {
        if relative_reputation < TRUE_POSITIVE_REPUTATION_THRESHOLD && self.remember(&format!("{short_uri}{canonised_param}")) {
            return PolicyCounterType::TruePositive;
        }
        if relative_reputation > FALSE_POSITIVE_REPUTATION_THRESHOLD && self.remember(user_agent_ip) {
            return PolicyCounterType::FalsePositive;
        }
        PolicyCounterType::Unknown
    }

    /// Adds `key` to what was counted once; false if it was there already.
    fn remember(&mut self, key: &str) -> bool {
        if self.history.contains(key) || self.history_before.contains(key) {
            return false;
        }
        if self.history.len() >= MAX_HISTORY / 2 {
            self.history_before = std::mem::take(&mut self.history);
        }
        self.history.insert(key.to_owned());
        true
    }

    /// Brings a state saved without limits within them.
    fn bound(&mut self) {
        for places in [&mut self.policy_data_url, &mut self.policy_data_param] {
            if places.len() > MAX_PLACES {
                keep_heaviest(places, MAX_PLACES, PolicyDataCounter::evidence);
            }
        }
        if self.history.len() + self.history_before.len() > MAX_HISTORY {
            self.history_before.clear();
            let newer = std::mem::take(&mut self.history);
            self.history = newer.into_iter().take(MAX_HISTORY / 2).collect();
        }
    }

    fn learn_false_positive(&mut self, keyword_matches: &[String], rep: PolicyCounterType, short_uri: &str, canonised_param: &str) {
        if keyword_matches.len() > 3 && keyword_matches.iter().any(|k| k == PROBING) {
            return;
        }
        if rep == PolicyCounterType::Unknown {
            return;
        }
        for (places, place) in [(&mut self.policy_data_url, short_uri), (&mut self.policy_data_param, canonised_param)] {
            if !places.contains_key(place) && places.len() >= MAX_PLACES {
                keep_heaviest(places, MAX_PLACES / 4 * 3, PolicyDataCounter::evidence);
            }
            places.entry(place.to_owned()).or_default().increment_counter(rep);
        }
        self.counter = self.counter.wrapping_add(1);

        if self.counter.is_multiple_of(FP_SCORE_CALCULATION_INTERVALS) {
            self.policy_data_url.values_mut().for_each(PolicyDataCounter::evaluate_score);
            self.policy_data_param.values_mut().for_each(PolicyDataCounter::evaluate_score);
        }
    }
}

/// At most [`MAX_KEY`] bytes of `name`, cut at a character boundary.
fn bounded(name: &str) -> &str {
    let mut end = name.len().min(MAX_KEY);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    &name[..end]
}

/// Keeps the `keep` entries of `map` that weigh most.
fn keep_heaviest<V>(map: &mut Map<V>, keep: usize, weight: impl Fn(&V) -> f64) {
    if map.len() <= keep {
        return;
    }
    let mut entries: Vec<(String, V)> = map.drain().collect();
    entries.select_nth_unstable_by(keep, |a, b| weight(&b.1).total_cmp(&weight(&a.1)));
    entries.truncate(keep);
    map.extend(entries);
}

/// The form of the request URI that stage 2 keys on: the path without the
/// query, with every path segment made only of digits replaced by `_num`, so
/// that `/user/17/edit` and `/user/18/edit` are one URL.
pub fn normalize_uri(uri: &str) -> String {
    let path = uri.split('?').next().unwrap_or_default();
    let mut result = String::with_capacity(path.len());
    for (i, segment) in path.split('/').enumerate() {
        if i > 0 {
            result.push('/');
        }
        // What precedes the first slash is copied as it is, digits or not.
        if i > 0 && !segment.is_empty() && segment.bytes().all(|b| b.is_ascii_digit()) {
            result.push_str("_num");
        } else {
            result.push_str(segment);
        }
    }
    result
}

// The expected numbers are written as the reference printed them, with 17 digits.
#[cfg(test)]
#[allow(clippy::excessive_precision)]
mod tests {
    use super::*;

    // The expected numbers come from the original sources compiled as they are
    // (with -ffp-contract=off, as on x86-64) and fed the same requests.

    struct Request<'a> {
        ip: &'a str,
        ua: &'a str,
        uri: &'a str,
        param: &'a str,
        location: &'a str,
        score: f64,
        keywords: &'a [&'a str],
    }

    const CLEAN: Request = Request { ip: "1.1.1.1", ua: "ua", uri: "/a", param: "p", location: "", score: 0.0, keywords: &[] };

    fn attack(score: f64) -> Request<'static> {
        Request { location: "url_param", score, keywords: &["select", "union"], ..CLEAN }
    }

    fn send(rep: &Reputation, r: &Request) -> Output {
        let keywords: Vec<String> = r.keywords.iter().map(|k| k.to_string()).collect();
        rep.analyze(&Input {
            site_id: "s",
            source_identifier: r.ip,
            user_agent: r.ua,
            uri: r.uri,
            param: r.param,
            keyword_matches: &keywords,
            score: r.score,
            location: r.location,
        })
    }

    /// final, absolute, relative, fp score, classification, mean, variance
    type Expected = (f64, f64, f64, f64, PolicyCounterType, f64, f64);

    #[track_caller]
    fn check(out: Output, want: Expected) {
        let got = [out.final_score, out.absolute_reputation, out.relative_reputation, out.fp_mitigation_score, out.reputation_mean, out.variance];
        let want_numbers = [want.0, want.1, want.2, want.3, want.5, want.6];
        for (i, (g, w)) in got.iter().zip(want_numbers).enumerate() {
            assert!((g - w).abs() <= 1e-9, "number {i}: got {g}, want {w} ({out:?})");
        }
        assert_eq!(out.fp_classification, want.4);
    }

    use PolicyCounterType::{FalsePositive, TruePositive, Unknown};

    #[test]
    fn fresh_sender() {
        let fresh = |score| send(&Reputation::new(), &attack(score));
        check(fresh(5.0), (7.5557664000000013, 19.077119999999997, 1.58, 8.649, Unknown, 39.958237764471065, 100.67244135978424));
        check(fresh(8.0), (10.0, 16.29504, 1.46, 8.649, TruePositive, 39.952684710578836, 100.91976750810076));
        check(fresh(10.0), (10.0, 15.10272, 1.41, 8.649, TruePositive, 39.950304830339327, 101.03520414539862));
        // without findings nothing is scored, and the sender starts near the top
        check(send(&Reputation::new(), &CLEAN), (0.0, 61.992, 4.37, 0.0, Unknown, 40.021970029970028, 100.3827821169839));
    }

    #[test]
    fn clean_history_then_attack() {
        let after_clean = |score| {
            let rep = Reputation::new();
            for _ in 0..1000 {
                send(&rep, &CLEAN);
            }
            send(&rep, &attack(score))
        };
        check(after_clean(5.0), (6.4002600000000012, 45.308160000000008, 3.25, 8.649, Unknown, 51.476695464535439, 181.72286705905211));
        check(after_clean(8.0), (10.0, 42.923519999999996, 3.12, 8.649, Unknown, 51.474313206793177, 181.75793229374023));
        check(after_clean(10.0), (10.0, 41.333760000000005, 3.04, 8.649, Unknown, 51.472725034965002, 181.78761484125513));
    }

    #[test]
    fn sender_that_only_attacks() {
        let rep = Reputation::new();
        let outs: Vec<Output> = (0..30).map(|_| send(&rep, &attack(8.0))).collect();
        check(outs[0], (10.0, 16.29504, 1.46, 8.649, TruePositive, 39.952684710578836, 100.91976750810076));
        // the URL and parameter are only counted as a true positive once
        check(outs[8], (10.0, 3.6719999999999993, 1.13, 8.649, Unknown, 39.423057917485274, 116.98785675248996));
        // the relative reputation recovers a little as the attacker drags the mean down
        check(outs[28], (10.0, 1.2792000000000001, 1.44, 8.649, Unknown, 38.00786782608693, 163.54984588187818));
        check(outs[29], (10.0, 1.1648000000000001, 1.46, 8.649, Unknown, 37.938352603773559, 165.79758295151046));
    }

    #[test]
    fn many_senders_are_all_kept() {
        let rep = Reputation::new();
        let senders: Vec<(String, String)> = (0..150).map(|i| (format!("10.0.0.{i}"), format!("ua{}", i % 7))).collect();
        for (ip, ua) in &senders {
            send(&rep, &Request { ip, ua, ..CLEAN });
        }
        let out = send(&rep, &Request { ip: "10.0.0.0", ua: "ua0", ..attack(8.0) });
        check(out, (10.0, 17.089920000000003, 1.82, 8.649, Unknown, 42.836454722222385, 143.20650270185007));

        // MAX_NUM_OF_KEYS_IN_COUNTER limits nothing, as in the original; MAX_SENDERS does
        let sites = rep.snapshot();
        let bucket = &sites["s"].behavior_analyzer.buckets["s"];
        assert_eq!(bucket.ips.sources.len(), 150);
        assert_eq!(bucket.user_agents.sources.len(), 7);
        assert_eq!(bucket.ip_user_agents.sources.len(), 150);
        assert!(bucket.ips.sources.len() > MAX_NUM_OF_KEYS_IN_COUNTER);
    }

    #[test]
    fn probing_location_and_low_scores() {
        let rep = Reputation::new();
        check(send(&rep, &CLEAN), (0.0, 61.992, 4.37, 0.0, Unknown, 40.021970029970028, 100.3827821169839));
        // probing with one more keyword is scored but not held against the sender
        let probing = Request { keywords: &["probing", "select"], ..attack(8.0) };
        check(send(&rep, &probing), (9.00049536, 61.992, 4.37, 8.649, Unknown, 40.043896207584829, 100.76383772176204));
        let probing = Request { keywords: &["probing", "select", "union"], ..attack(8.0) };
        check(send(&rep, &probing), (10.0, 16.29504, 1.47, 8.649, TruePositive, 39.996587729083657, 101.68439710660955));
        // neither is a finding in a header, nor one whose scaled score is not above 1
        let header = Request { location: "header", ..attack(8.0) };
        check(send(&rep, &header), (10.0, 16.29504, 1.48, 8.649, Unknown, 39.949467355864797, 102.59684669283732));
        check(send(&rep, &attack(1.0)), (1.5236078400000002, 16.29504, 1.49, 8.649, Unknown, 39.902533968253948, 103.50126118576043));
        let probing = Request { keywords: &["probing", "a", "b", "c"], ..attack(8.0) };
        check(send(&rep, &probing), (10.0, 11.138399999999999, 1.28, 8.649, Unknown, 39.845575287128703, 104.93143103649976));

        // a probing value with more than three keywords is classified but teaches nothing
        let probing = Request { uri: "/new", keywords: &["probing", "a", "b", "c"], ..attack(8.0) };
        assert_eq!(send(&rep, &probing).fp_classification, TruePositive);
        let sites = rep.snapshot();
        let fp = &sites["s"].fp_mitigation;
        assert!(fp.policy_data_url.contains_key("/a") && !fp.policy_data_url.contains_key("/new"));
        assert_eq!(fp.counter, 1);
    }

    #[test]
    fn false_positives_are_learned_per_url_and_parameter() {
        let rep = Reputation::new();
        // Nobody can be a false positive while the mean is where it starts: the
        // best absolute reputation is 63 and the bar is (mean + 100) / 2. It
        // takes a crowd of attackers to lower it.
        for i in 0..600 {
            let (ip, ua) = (format!("10.2.{}.{}", i / 256, i % 256), format!("bad{i}"));
            for _ in 0..6 {
                send(&rep, &Request { ip: &ip, ua: &ua, ..attack(8.0) });
            }
        }
        let finding_scored = |i: usize, score: f64| {
            let (ip, ua) = (format!("10.1.0.{i}"), format!("good{i}"));
            send(&rep, &Request { ip: &ip, ua: &ua, uri: "/f", param: "q", location: "header", ..attack(score) })
        };
        let finding = |i: usize| finding_scored(i, 3.0);
        check(finding(0), (2.95173072, 61.992, 5.39, 8.649, FalsePositive, 12.781040721775211, 128.43738685186506));
        for i in 1..18 {
            assert_eq!(finding(i).fp_classification, FalsePositive);
        }
        // the twentieth classified finding (one true positive came first) recomputes the scores
        check(finding(18), (2.96003376, 61.992, 5.37, 8.649, FalsePositive, 12.996092255401823, 138.41276150867739));
        check(finding(19), (0.63280175999999977, 61.992, 5.37, 1.849, FalsePositive, 13.007984466019444, 138.96169440784104));
        check(finding(20), (0.63280175999999977, 61.992, 5.37, 1.849, FalsePositive, 13.019870905120143, 139.51007825591381));

        let other = |ip: &str, uri: &str, param: &str| send(&rep, &Request { ip, ua: "other", uri, param, ..attack(8.0) });
        check(other("9.9.9.9", "/f", "q"), (2.21051648, 28.218239999999994, 3.16, 1.849, Unknown, 13.023558039786538, 139.53225785476266));
        check(other("9.9.9.8", "/g", "q"), (5.0470579199999994, 19.066079999999999, 2.64, 3.999, Unknown, 13.025023604171748, 139.50726900151986));
        check(other("9.9.9.7", "/f", "z"), (5.0931264000000009, 17.595519999999997, 2.55, 3.999, Unknown, 13.026131871968991, 139.4785049624725));
        // a sender is only counted as a false positive once
        check(finding_scored(0, 8.0), (1.68747136, 61.992, 5.37, 1.849, Unknown, 13.038002385454574, 140.02580108042918));
    }

    #[test]
    fn clean_up_forgets_every_sender_at_its_second_round() {
        let rep = Reputation::new();
        let other = Request { ip: "2.2.2.2", ..CLEAN };
        let count_legit = |ip: &str| rep.snapshot()["s"].behavior_analyzer.buckets["s"].ips.sources.get(ip).map(|c| c.count_legit);

        for _ in 0..198_999 {
            send(&rep, &CLEAN);
        }
        check(send(&rep, &CLEAN), (0.0, 63.0, 0.6, 0.0, Unknown, 62.884828640000016, 3.1318447847157262));
        assert_eq!(rep.snapshot()["s"].behavior_analyzer.count, COUNTER_BACKUP_THRESHOLD);

        // First round: the average of clean requests per sender is taken, which
        // costs a newcomer its head start, and the known sender is marked.
        check(send(&rep, &other), (0.0, 61.656, 0.48, 0.0, Unknown, 62.884822495887541, 3.1318366755937301));
        assert_eq!(count_legit("1.1.1.1"), Some(199_000));
        for _ in 0..199_998 {
            send(&rep, &CLEAN);
        }
        check(send(&rep, &other), (0.0, 61.656, 0.18, 0.0, Unknown, 62.942407599999967, 1.5692467605822231));

        // Second round: the marked sender is gone however busy it was, and
        // starts again; the newcomer of the first round is marked now.
        check(send(&rep, &CLEAN), (0.0, 60.984, 0.15, 0.0, Unknown, 62.94240270399321, 1.5692524258280069));
        assert_eq!(count_legit("1.1.1.1"), Some(1));
        assert_eq!(count_legit("2.2.2.2"), Some(2));
    }

    #[test]
    fn a_sender_named_to_remove_survives_and_does_not_crash() {
        let mut site = D2Main::new();
        let keywords = ["select".to_string()];
        let input = Input {
            site_id: "s",
            source_identifier: "1.1.1.1",
            user_agent: "to_remove",
            uri: "/a",
            param: "p",
            keyword_matches: &keywords,
            score: 8.0,
            location: "header",
        };
        // unknown sender with a finding: the original crashes here
        assert_eq!(site.analyze_data(&input).absolute_reputation, 61.992);

        let bucket = site.behavior_analyzer.buckets.get_mut("s").unwrap();
        bucket.clean_sources();
        bucket.absolute_reputation("1.1.1.1", "to_remove", "to_remove 1.1.1.1");
        bucket.clean_sources();
        assert!(bucket.ips.sources.is_empty());
        assert_eq!(bucket.user_agents.sources.len(), 1);
        assert_eq!(bucket.ip_user_agents.sources.len(), 1);
    }

    #[test]
    fn sites_learn_apart() {
        let rep = Reputation::new();
        for _ in 0..1000 {
            send(&rep, &CLEAN);
        }
        let keywords = ["select".to_string(), "union".to_string()];
        let out = rep.analyze(&Input {
            site_id: "another",
            source_identifier: "1.1.1.1",
            user_agent: "ua",
            uri: "/a",
            param: "p",
            keyword_matches: &keywords,
            score: 5.0,
            location: "url_param",
        });
        check(out, (7.5557664000000013, 19.077119999999997, 1.58, 8.649, Unknown, 39.958237764471065, 100.67244135978424));
    }

    #[test]
    fn state_survives_a_round_trip() {
        let rep = Reputation::new();
        for _ in 0..50 {
            send(&rep, &CLEAN);
        }
        send(&rep, &attack(8.0));
        let saved = serde_json::to_string(&rep.snapshot()).unwrap();

        let restored = Reputation::new();
        restored.restore(serde_json::from_str(&saved).unwrap());
        assert_eq!(send(&rep, &attack(4.0)), send(&restored, &attack(4.0)));
    }

    #[test]
    fn many_threads() {
        let rep = Reputation::new();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..500 {
                        send(&rep, &CLEAN);
                    }
                });
            }
        });
        let sites = rep.snapshot();
        assert_eq!(sites["s"].behavior_analyzer.count, INITIAL_COUNT + 4000);
        assert_eq!(sites["s"].behavior_analyzer.buckets["s"].ips.sources["1.1.1.1"].count_legit, 4000);
    }

    #[test]
    fn error_function() {
        let cases = [
            (0.0, 0.0),
            (1e-10, 1.1283791670955125e-10),
            (0.3, 0.32862675945912734),
            (0.84375, 0.7672256612323416),
            (1.0, 0.8427007929497148),
            (1.25, 0.9229001282564582),
            (2.0, 0.9953222650189527),
            (3.0, 0.9999779095030015),
            (5.9, 1.0),
            (7.0, 1.0),
        ];
        for (x, want) in cases {
            assert!((erf(x) - want).abs() < 1e-15, "erf({x}) = {}", erf(x));
            assert!((erf(-x) + want).abs() < 1e-15, "erf(-{x}) = {}", erf(-x));
        }
        assert!(erf(f64::NAN).is_nan());
        assert_eq!(error_probability_score(0.0), 0.5);
        assert_eq!(error_probability_score(-100.0), 0.0);
    }

    #[test]
    fn uri_normalisation() {
        assert_eq!(normalize_uri("/user/17/edit?id=5"), "/user/_num/edit");
        assert_eq!(normalize_uri("/a/123"), "/a/_num");
        assert_eq!(normalize_uri("/a/123/"), "/a/_num/");
        assert_eq!(normalize_uri("/a//12b/"), "/a//12b/");
        assert_eq!(normalize_uri("123/456"), "123/_num");
        assert_eq!(normalize_uri("?x=/1"), "");
        assert_eq!(normalize_uri(""), "");
        assert_eq!(normalize_uri("/"), "/");
    }

    #[test]
    fn a_flood_of_new_senders_stays_within_the_limit() {
        let rep = Reputation::new();
        let regular = Request { ip: "7.7.7.7", ..CLEAN };
        let attacker = Request { ip: "6.6.6.6", ..attack(8.0) };
        for _ in 0..50 {
            send(&rep, &regular);
        }
        send(&rep, &attacker);
        for i in 0..MAX_SENDERS as u32 * 3 {
            let ip = std::net::Ipv4Addr::from(i).to_string();
            send(&rep, &Request { ip: &ip, ..CLEAN });
        }
        let sites = rep.snapshot();
        let bucket = &sites["s"].behavior_analyzer.buckets["s"];
        for senders in [&bucket.ips, &bucket.ip_user_agents] {
            assert!(senders.sources.len() <= MAX_SENDERS, "{}", senders.sources.len());
        }
        // what the counters are for is still there: who attacked, who is regular
        assert_eq!(bucket.ips.sources["7.7.7.7"].count_legit, 50);
        assert!(send(&rep, &Request { ip: "6.6.6.6", ..CLEAN }).attacked_before);
    }

    #[test]
    fn a_flood_of_made_up_urls_stays_within_the_limits() {
        let rep = Reputation::new();
        let mut site = D2Main::new();
        let keywords = ["select".to_string(), "union".to_string()];
        // a place that learned false positives, which is what moves scores
        site.fp_mitigation.learn_false_positive(&keywords, PolicyCounterType::FalsePositive, "/search", "q");
        for i in 0..MAX_PLACES * 2 {
            let (ip, uri) = (format!("10.{}.{}.{}", i >> 16, (i >> 8) & 255, i & 255), format!("/x{i}"));
            let param = format!("p{i}");
            send(&rep, &Request { ip: &ip, uri: &uri, param: &param, ..attack(8.0) });
            let class = site.fp_mitigation.identify_false_true_positive(1.0, &uri, &param, &ip);
            site.fp_mitigation.learn_false_positive(&keywords, class, &uri, &param);
        }
        let sites = rep.snapshot();
        for fp in [&sites["s"].fp_mitigation, &site.fp_mitigation] {
            assert!(fp.policy_data_url.len() <= MAX_PLACES && fp.policy_data_param.len() <= MAX_PLACES);
            assert!(fp.history.len() + fp.history_before.len() <= MAX_HISTORY);
        }
        assert_eq!(site.fp_mitigation.policy_data_url["/search"].false_positive, 1);
        assert_eq!(site.fp_mitigation.policy_data_param["q"].false_positive, 1);
    }

    #[test]
    fn long_names_are_kept_short() {
        let rep = Reputation::new();
        let ua = "é".repeat(5_000);
        let uri = format!("/{}", "a".repeat(10_000));
        for i in 0..100 {
            let ip = format!("{i}{}", "1".repeat(10_000));
            send(&rep, &Request { ip: &ip, ua: &ua, uri: &uri, param: &uri, ..attack(8.0) });
            send(&rep, &Request { ip: &ip, ua: &ua, ..CLEAN });
        }
        let sites = rep.snapshot();
        let site = &sites["s"];
        let bucket = &site.behavior_analyzer.buckets["s"];
        let keys = [&bucket.ips, &bucket.user_agents, &bucket.ip_user_agents].into_iter().flat_map(|s| s.sources.keys());
        let fp = &site.fp_mitigation;
        let places = fp.policy_data_url.keys().chain(fp.policy_data_param.keys()).chain(&fp.history).chain(&fp.history_before);
        for key in keys.chain(places) {
            assert!(key.len() <= 2 * MAX_KEY + 1, "{}", key.len());
        }
        assert_eq!(bucket.user_agents.sources.len(), 1);
    }

    #[test]
    fn a_state_saved_without_limits_is_brought_within_them() {
        let mut site = D2Main::new();
        for i in 0..MAX_PLACES + 10 {
            site.fp_mitigation.policy_data_url.insert(format!("/u{i}"), PolicyDataCounter::default());
        }
        site.fp_mitigation.history = (0..MAX_HISTORY + 10).map(|i| i.to_string()).collect();
        let bucket = site.behavior_analyzer.buckets.entry("s".into()).or_default();
        bucket.ips.sources = (0..MAX_SENDERS + 10).map(|i| (i.to_string(), Counters::default())).collect();

        let rep = Reputation::new();
        rep.restore(Map::from_iter([("s".to_string(), site)]));
        let sites = rep.snapshot();
        let fp = &sites["s"].fp_mitigation;
        assert!(fp.policy_data_url.len() <= MAX_PLACES);
        assert!(fp.history.len() + fp.history_before.len() <= MAX_HISTORY);
        assert!(sites["s"].behavior_analyzer.buckets["s"].ips.sources.len() <= MAX_SENDERS);
    }
}
