//! Heavy hitters: which addresses, networks, TLS fingerprints, User-Agents and paths
//! carry the traffic, so that the one behind a surge can be throttled by itself.
//!
//! A botnet rotating through thousands of addresses stays under every per-address limit,
//! but its members share something: the TLS stack (JA4), the User-Agent, the target path.
//! Each dimension is counted with Space-Saving (a fixed number of counters; any value with
//! more than 1/slots of the traffic is guaranteed to hold one), over sampled requests.
//! Counters are split into stripes by thread and only ever `try_lock`ed: a sample that
//! finds its stripe busy is skipped, so the request path never waits.
//!
//! Every window, the counts are compared with what is normal for each value. A value is
//! throttled only while its scope is under attack, and only when it explains a large part
//! of the surge *and* its share of traffic grew well beyond its usual share. The most
//! common browser fingerprint on a normal day has a large share, but in a flash crowd its
//! share stays the same, so it is never singled out.

use crate::config::HeavyHitterConfig;
use std::collections::HashMap;
use std::sync::Mutex;

/// What a request is counted by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dimension {
    Ip,
    Network,
    Ja4,
    UserAgent,
    Path,
}

impl Dimension {
    pub const ALL: [Dimension; 5] = [Self::Ip, Self::Network, Self::Ja4, Self::UserAgent, Self::Path];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::Network => "network",
            Self::Ja4 => "ja4",
            Self::UserAgent => "user-agent",
            Self::Path => "path",
        }
    }
}

pub(crate) const STRIPES: usize = 8;
const LABEL_LEN: usize = 39;
/// Weight of a calm window in the learned normal rates: about a minute of memory with
/// five-second windows.
const LEARNING: f64 = 0.1;

/// The start of a value, kept for logs and status; counting goes by hash.
#[derive(Clone, Copy)]
pub(crate) struct Label {
    len: u8,
    bytes: [u8; LABEL_LEN],
}

impl Label {
    pub fn new(value: &[u8]) -> Self {
        let len = value.len().min(LABEL_LEN);
        let mut bytes = [0; LABEL_LEN];
        bytes[..len].copy_from_slice(&value[..len]);
        Self { len: len as u8, bytes }
    }

    /// The start of `a` followed by `b`.
    pub fn joined(a: &[u8], b: &[u8]) -> Self {
        let mut label = Self::new(a);
        let len = label.len as usize;
        let more = b.len().min(LABEL_LEN - len);
        label.bytes[len..len + more].copy_from_slice(&b[..more]);
        label.len += more as u8;
        label
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
}

#[derive(Clone, Copy)]
struct Counter {
    key: u64,
    count: u64,
    /// Overestimation inherited from the counter this value replaced.
    error: u64,
    label: Label,
}

/// Space-Saving over a fixed number of counters.
#[derive(Default)]
struct SpaceSaving {
    counters: Vec<Counter>,
    total: u64,
}

impl SpaceSaving {
    fn add(&mut self, slots: usize, key: u64, weight: u64, label: Label) {
        self.total += weight;
        if let Some(c) = self.counters.iter_mut().find(|c| c.key == key) {
            c.count += weight;
            return;
        }
        if self.counters.len() < slots {
            self.counters.push(Counter {
                key,
                count: weight,
                error: 0,
                label,
            });
            return;
        }
        let min = self
            .counters
            .iter_mut()
            .min_by_key(|c| c.count)
            .expect("slots is at least 4");
        let floor = min.count;
        *min = Counter {
            key,
            count: floor + weight,
            error: floor,
            label,
        };
    }
}

/// One sampled request, by dimension: a hash, and the label kept if the value is new.
pub(crate) type Sample = [(u64, Label); 5];

/// The live counters of one scope.
pub(crate) struct Tracker {
    stripes: [[Mutex<SpaceSaving>; STRIPES]; 5],
}

impl Default for Tracker {
    fn default() -> Self {
        Self {
            stripes: std::array::from_fn(|_| std::array::from_fn(|_| Mutex::default())),
        }
    }
}

impl Tracker {
    /// Counts one sample standing for `weight` requests. Never blocks.
    pub fn record(&self, stripe: usize, slots: usize, sample: &Sample, weight: u64) {
        for (dim, &(key, label)) in sample.iter().enumerate() {
            if let Ok(mut ss) = self.stripes[dim][stripe % STRIPES].try_lock() {
                ss.add(slots, key, weight, label);
            }
        }
    }

    /// Takes the counts of the window that just ended, merged over stripes, largest first.
    /// Counts are lower bounds (count minus error), so a value is never credited with
    /// traffic that may have belonged to the values it displaced.
    fn drain(&self, slots: usize) -> [Window; 5] {
        std::array::from_fn(|dim| {
            let mut merged: HashMap<u64, (u64, Label)> = HashMap::new();
            let mut total = 0;
            for stripe in &self.stripes[dim] {
                let ss = std::mem::take(&mut *stripe.lock().unwrap_or_else(|e| e.into_inner()));
                total += ss.total;
                for c in ss.counters {
                    let e = merged.entry(c.key).or_insert((0, c.label));
                    e.0 += c.count - c.error;
                }
            }
            let mut top: Vec<_> = merged.into_iter().filter(|(_, (n, _))| *n > 0).collect();
            top.sort_unstable_by_key(|&(_, (n, _))| std::cmp::Reverse(n));
            top.truncate(slots);
            Window {
                total,
                top: top.into_iter().map(|(key, (count, label))| (key, count, label)).collect(),
            }
        })
    }
}

/// One dimension over one window.
#[derive(Default, Clone)]
struct Window {
    total: u64,
    top: Vec<(u64, u64, Label)>,
}

/// What one dimension normally looks like: requests per second, overall and per value.
#[derive(Default)]
struct Normal {
    total: f64,
    rates: HashMap<u64, f64>,
    learned: bool,
}

impl Normal {
    fn learn(&mut self, w: &Window, secs: f64, keep: usize) {
        let total = w.total as f64 / secs;
        if !self.learned {
            self.learned = true;
            self.total = total;
            self.rates = w.top.iter().map(|&(k, n, _)| (k, n as f64 / secs)).collect();
            return;
        }
        self.total += (total - self.total) * LEARNING;
        for r in self.rates.values_mut() {
            *r *= 1.0 - LEARNING;
        }
        for &(k, n, _) in &w.top {
            *self.rates.entry(k).or_default() += n as f64 / secs * LEARNING;
        }
        if self.rates.len() > keep {
            let mut rates: Vec<_> = self.rates.drain().collect();
            rates.sort_unstable_by(|a, b| b.1.total_cmp(&a.1));
            rates.truncate(keep);
            self.rates = rates.into_iter().collect();
        }
    }
}

/// A value being throttled.
#[derive(Clone, Copy)]
pub(crate) struct Flag {
    pub dim: Dimension,
    pub key: u64,
    /// Share of the value's requests still let through, scaled to `u32::MAX`.
    pub admit: u32,
    pub rate: f64,
    pub share: f64,
    pub label: Label,
}

/// One entry of the last window's report.
#[derive(Clone, Copy)]
pub(crate) struct Top {
    pub dim: Dimension,
    pub key: u64,
    pub rate: f64,
    pub share: f64,
    pub label: Label,
}

/// The tick-side state of one scope's heavy hitters.
#[derive(Default)]
pub(crate) struct Analysis {
    normal: [Normal; 5],
    pub last: Vec<Top>,
}

impl Analysis {
    /// Closes a window of `secs`. Learns from it when the scope is calm; returns what to
    /// throttle when it is under attack.
    pub fn roll(&mut self, tracker: &Tracker, cfg: &HeavyHitterConfig, secs: f64, calm: bool, attack: bool) -> Vec<Flag> {
        let windows = tracker.drain(cfg.slots);
        let mut flags = Vec::new();
        self.last.clear();
        for (i, w) in windows.iter().enumerate() {
            let dim = Dimension::ALL[i];
            let total = w.total as f64 / secs;
            for &(key, n, label) in w.top.iter().take(5) {
                let rate = n as f64 / secs;
                self.last.push(Top {
                    dim,
                    key,
                    rate,
                    share: rate / total.max(f64::MIN_POSITIVE),
                    label,
                });
            }
            let normal = &mut self.normal[i];
            if attack {
                flags.extend(throttled(dim, w, normal, cfg, secs));
            } else if calm {
                normal.learn(w, secs, cfg.slots * 4);
            }
        }
        flags
    }
}

fn throttled<'a>(
    dim: Dimension,
    w: &'a Window,
    normal: &'a Normal,
    cfg: &'a HeavyHitterConfig,
    secs: f64,
) -> impl Iterator<Item = Flag> + 'a {
    let total = w.total as f64 / secs;
    let surge = total - normal.total;
    w.top.iter().filter_map(move |&(key, n, label)| {
        let rate = n as f64 / secs;
        let usual = normal.rates.get(&key).copied().unwrap_or(0.0);
        if surge <= 0.0 || rate < cfg.min_rate || rate - usual < cfg.surge_share * surge {
            return None;
        }
        let share = rate / total;
        let usual_share = if normal.total > 0.0 { usual / normal.total } else { 0.0 };
        if share < cfg.min_lift * usual_share {
            return None;
        }
        let allowed = (usual * cfg.headroom).max(cfg.min_rate);
        let admit = (allowed / rate).min(1.0);
        Some(Flag {
            dim,
            key,
            admit: (admit * u32::MAX as f64) as u32,
            rate,
            share,
            label,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn space_saving_keeps_the_heavy_value_among_many() {
        let mut ss = SpaceSaving::default();
        for i in 0..100_000u64 {
            // one value in three is the heavy one, the rest are all different
            let key = if i % 3 == 0 { 7 } else { 1000 + i };
            ss.add(16, key, 1, Label::new(b"x"));
        }
        let heavy = ss.counters.iter().find(|c| c.key == 7).unwrap();
        assert!(heavy.count - heavy.error >= 33_000);
        assert_eq!(ss.total, 100_000);
        assert!(ss.counters.len() <= 16);
    }

    #[test]
    fn labels_are_truncated() {
        let long = [b'a'; 100];
        assert_eq!(Label::new(&long).as_bytes().len(), LABEL_LEN);
        assert_eq!(Label::new(b"/path").as_bytes(), b"/path");
    }
}
