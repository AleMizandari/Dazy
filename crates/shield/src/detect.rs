//! Attack detection for one scope (a site, or all of them): a slow baseline, a fast
//! current rate, and a small state machine with hysteresis on top.
//!
//! Only `Shield::tick` touches a detector, once a second, so it is plain data.

use crate::config::AttackConfig;

/// The thresholds of one scope, in milliseconds and requests per second.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Thresholds {
    pub baseline_secs: f64,
    pub fast_secs: f64,
    pub multiple: f64,
    pub floor: f64,
    pub ceiling: f64,
    pub trigger_ms: u64,
    pub exit_fraction: f64,
    pub calm_ms: u64,
    pub min_ms: u64,
    pub warmup_ms: u64,
}

impl Thresholds {
    pub fn site(c: &AttackConfig) -> Self {
        Self::new(c, c.floor, c.ceiling)
    }

    pub fn global(c: &AttackConfig) -> Self {
        Self::new(c, c.global_floor, c.global_ceiling)
    }

    pub fn connections(c: &AttackConfig) -> Self {
        Self::new(c, c.connection_floor, c.connection_ceiling)
    }

    fn new(c: &AttackConfig, floor: f64, ceiling: f64) -> Self {
        let ms = |s: f64| (s * 1000.0) as u64;
        Self {
            baseline_secs: c.baseline_secs,
            fast_secs: c.fast_secs,
            multiple: c.multiple,
            floor,
            ceiling,
            trigger_ms: ms(c.trigger_secs),
            exit_fraction: c.exit_fraction,
            calm_ms: ms(c.calm_secs),
            min_ms: ms(c.min_duration_secs),
            warmup_ms: ms(c.warmup_secs),
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct Detector {
    pub fast: f64,
    pub baseline: f64,
    seen: bool,
    above_since: Option<u64>,
    below_since: Option<u64>,
    pub attack_since: Option<u64>,
    /// The threshold the current attack started at; the exit is measured against it.
    attack_threshold: f64,
    /// How long the warm-up has stood still for traffic not worth learning from.
    warmup_paused_ms: u64,
    /// The usual load was carried over from before a restart: no warm-up.
    resumed: bool,
}

/// What changed in one update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change {
    None,
    Started,
    Ended,
}

impl Detector {
    /// Current threshold: a multiple of the baseline, at least the floor, at most the
    /// ceiling. During an attack, the one it started at.
    pub fn threshold(&self, t: &Thresholds) -> f64 {
        if self.attack_since.is_some() {
            return self.attack_threshold;
        }
        let th = (self.baseline * t.multiple).max(t.floor);
        if t.ceiling > 0.0 {
            th.min(t.ceiling)
        } else {
            th
        }
    }

    /// Near or above the threshold: worth watching closely, not worth learning from.
    pub fn elevated(&self, t: &Thresholds) -> bool {
        self.attack_since.is_some() || self.above_since.is_some() || self.fast > 0.5 * self.threshold(t)
    }

    /// Takes the usual load learned before a restart, in place of the warm-up.
    pub fn resume(&mut self, baseline: f64) {
        self.baseline = baseline;
        self.resumed = true;
    }

    /// Feeds the requests counted over the last `dt_secs`. `now_ms` is time since the
    /// shield started, which is also what the warm-up is measured from. It stands still
    /// during an attack: that is not the load a restart has to learn.
    pub fn update(&mut self, count: u64, dt_secs: f64, now_ms: u64, t: &Thresholds) -> Change {
        let rate = count as f64 / dt_secs;
        if !self.seen {
            self.seen = true;
            self.fast = rate;
        } else {
            self.fast += (rate - self.fast) * smoothing(dt_secs, t.fast_secs);
        }
        let warming = !self.resumed && now_ms.saturating_sub(self.warmup_paused_ms) < t.warmup_ms;
        let too_much = warming && t.ceiling > 0.0 && self.fast > t.ceiling;
        // An attack, or what may be the start of one, must not become the new normal
        if self.attack_since.is_some() || self.above_since.is_some() || too_much {
            if warming {
                self.warmup_paused_ms += (dt_secs * 1000.0) as u64;
            }
        } else if warming {
            self.baseline = self.fast;
        } else {
            self.baseline += (rate - self.baseline) * smoothing(dt_secs, t.baseline_secs);
        }
        let threshold = if warming { t.ceiling } else { self.threshold(t) };

        match self.attack_since {
            None => {
                let over = if warming { too_much } else { self.fast > threshold };
                if !over {
                    self.above_since = None;
                    return Change::None;
                }
                let since = *self.above_since.get_or_insert(now_ms);
                if now_ms - since >= t.trigger_ms {
                    self.above_since = None;
                    self.below_since = None;
                    self.attack_since = Some(now_ms);
                    self.attack_threshold = threshold;
                    return Change::Started;
                }
                Change::None
            }
            Some(started) => {
                if self.fast >= self.attack_threshold * t.exit_fraction {
                    self.below_since = None;
                    return Change::None;
                }
                let calm_since = *self.below_since.get_or_insert(now_ms);
                if now_ms - started >= t.min_ms && now_ms - calm_since >= t.calm_ms {
                    self.attack_since = None;
                    self.below_since = None;
                    return Change::Ended;
                }
                Change::None
            }
        }
    }
}

/// Weight of a new sample in an exponentially weighted average with time constant `tau`.
fn smoothing(dt: f64, tau: f64) -> f64 {
    1.0 - (-dt / tau).exp()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn thresholds() -> Thresholds {
        Thresholds::site(&AttackConfig::default())
    }

    /// Runs `secs` one-second ticks at `rate(second)`, starting at second `from`.
    fn run(d: &mut Detector, from: u64, secs: u64, rate: impl Fn(u64) -> u64) -> Vec<(u64, Change)> {
        let t = thresholds();
        (from..from + secs)
            .filter_map(|s| match d.update(rate(s), 1.0, s * 1000, &t) {
                Change::None => None,
                c => Some((s, c)),
            })
            .collect()
    }

    #[test]
    fn enters_and_leaves_with_hysteresis() {
        let mut d = Detector::default();
        assert!(run(&mut d, 0, 900, |_| 50).is_empty());
        assert!((d.baseline - 50.0).abs() < 1.0);
        // threshold: max(4 x 50, 100) = 200
        let changes = run(&mut d, 900, 60, |_| 1000);
        assert_eq!(changes.len(), 1);
        let (at, change) = changes[0];
        assert_eq!(change, Change::Started);
        assert!(at <= 905, "slow to detect: {at}");
        // between the exit level (140) and the threshold: still an attack
        assert!(run(&mut d, 960, 300, |s| if s % 2 == 0 { 150 } else { 190 }).is_empty());
        assert!(d.attack_since.is_some());
        // back to normal: ends after 30 calm seconds, not before
        let changes = run(&mut d, 1260, 120, |_| 50);
        assert_eq!(changes.len(), 1);
        let (at, change) = changes[0];
        assert_eq!(change, Change::Ended);
        assert!((1290..1310).contains(&at), "ended at {at}");
        // the baseline did not learn the attack
        assert!(d.baseline < 60.0);
    }

    #[test]
    fn short_spikes_do_not_trigger() {
        let mut d = Detector::default();
        run(&mut d, 0, 900, |_| 50);
        // one-second bursts every ten seconds: the fast average never stays up for 3 s
        assert!(run(&mut d, 900, 600, |s| if s % 10 == 0 { 600 } else { 50 }).is_empty());
    }

    #[test]
    fn attacks_last_the_minimum_duration() {
        let mut d = Detector::default();
        run(&mut d, 0, 900, |_| 50);
        let changes = run(&mut d, 900, 5, |_| 2000);
        assert_eq!(changes[0].1, Change::Started);
        let started = changes[0].0;
        let changes = run(&mut d, 905, 120, |_| 0);
        assert_eq!(changes.len(), 1);
        assert!(changes[0].0 >= started + 60);
    }

    #[test]
    fn steady_busy_site_is_never_under_attack() {
        let mut d = Detector::default();
        // 2000 rps with +-25% noise for six hours
        let noisy = |s: u64| 2000 + (s * 7919 % 1000) - 500;
        assert!(run(&mut d, 0, 6 * 3600, noisy).is_empty());
    }

    #[test]
    fn daily_ramp_is_not_an_attack() {
        let mut d = Detector::default();
        // a day: from 20 rps at night up to 400 in the evening and back, with noise
        let day = |s: u64| {
            let phase = (s as f64 / 86400.0) * std::f64::consts::TAU;
            let base = 210.0 - 190.0 * phase.cos();
            (base * (0.85 + (s * 7919 % 300) as f64 / 1000.0)) as u64
        };
        assert!(run(&mut d, 0, 86400, day).is_empty());
    }

    #[test]
    fn start_up_learns_the_load_instead_of_alarming() {
        let mut d = Detector::default();
        // a restart in the middle of a busy, normal day
        assert!(run(&mut d, 0, 600, |_| 3000).is_empty());
        // but the ceiling holds from the first second
        let mut d = Detector::default();
        assert_eq!(run(&mut d, 0, 10, |_| 50_000)[0].1, Change::Started);
    }

    #[test]
    fn an_attack_right_after_a_restart_is_not_learned() {
        for calm in [0, 10, 55] {
            let mut d = Detector::default();
            run(&mut d, 0, calm, |_| 5);
            assert_eq!(run(&mut d, calm, 120, |_| 56_000)[0].1, Change::Started);
            assert!(d.baseline <= 5.0, "learned {} from an attack {calm} s after the start", d.baseline);
            assert_eq!(run(&mut d, calm + 120, 200, |_| 5)[0].1, Change::Ended);
            // a smaller one later is seen as if there had been no restart
            assert_eq!(run(&mut d, calm + 320, 30, |_| 400)[0].1, Change::Started);
        }
    }

    #[test]
    fn a_flood_right_after_a_restart_is_measured_against_the_load_before() {
        let mut d = Detector::default();
        d.resume(50.0);
        // well below the ceiling, but eight times the usual load
        let changes = run(&mut d, 0, 30, |_| 400);
        assert_eq!(changes[0].1, Change::Started);
        assert!(changes[0].0 <= 5, "slow to detect: {}", changes[0].0);
        assert!(d.baseline < 51.0, "learned {} from the flood", d.baseline);
        // and the usual load is no attack
        let mut d = Detector::default();
        d.resume(50.0);
        assert!(run(&mut d, 0, 600, |_| 60).is_empty());
    }

    #[test]
    fn a_busy_site_restarted_in_an_attack_finds_back_to_its_usual_load() {
        let mut d = Detector::default();
        run(&mut d, 0, 120, |_| 56_000);
        let changes = run(&mut d, 120, 1800, |_| 2000);
        assert_eq!(changes.len(), 1, "over once, and its own load is not another: {changes:?}");
        assert_eq!(changes[0].1, Change::Ended);
        assert!((d.baseline - 2000.0).abs() < 1.0);
    }

    #[test]
    fn ceiling_triggers_whatever_the_baseline() {
        let mut d = Detector::default();
        run(&mut d, 0, 3600, |_| 2000);
        // 4 x 2000 = 8000, but the ceiling is 5000
        let changes = run(&mut d, 3600, 30, |_| 6000);
        assert_eq!(changes.len(), 1);
    }
}
