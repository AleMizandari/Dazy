//! What the analytics read: a site's (or every site's) traffic over a stretch
//! of time, in a form that adds up. Each server makes its own and the API adds
//! them together, so nothing in it is a percentile or an estimate yet: times
//! are kept as buckets and distinct addresses as their registers, and
//! [`Report::view`] works those out at the end.

use crate::{Count, Dim, Distinct, Kind, Point, Quantiles, Tally, Times, BOUNDS_US, HLL_REGISTERS, KINDS, OTHER};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A breakdown as kept: its largest values, and what the rest counted.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Kept {
    pub counts: Vec<(String, u64)>,
    pub other: u64,
}

/// A site's few numbers, for the list of sites and for comparing with the
/// stretch before.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Totals {
    pub requests: u64,
    pub bytes: u64,
    pub pages: u64,
    pub cached_bytes: u64,
    pub kinds: [u64; KINDS],
    /// The whole request's time, by bucket.
    pub took: Vec<u64>,
}

impl Totals {
    pub fn add(&mut self, other: &Totals) {
        self.requests += other.requests;
        self.bytes += other.bytes;
        self.pages += other.pages;
        self.cached_bytes += other.cached_bytes;
        add_all(&mut self.kinds, &other.kinds);
        add_buckets(&mut self.took, &other.took);
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Report {
    /// Unix times the report covers, and the length of each point.
    pub from: u64,
    pub to: u64,
    pub step: u64,
    pub points: Vec<Point>,
    pub requests: u64,
    pub bytes: u64,
    pub pages: u64,
    pub handshakes: u64,
    pub refused: u64,
    pub cached_bytes: u64,
    pub kinds: [u64; KINDS],
    pub top: BTreeMap<String, Kept>,
    /// Time buckets: "took", "origin", "cached" and "sent".
    pub times: BTreeMap<String, Vec<u64>>,
    /// Registers counting distinct addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ips: Vec<u8>,
    /// Each site's totals, when the report is for every site.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sites: BTreeMap<String, Totals>,
    /// The same stretch just before, when it is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<Totals>,
    /// Requests by server, filled in where the servers' reports are added up.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub servers: BTreeMap<String, u64>,
}

fn add_all(a: &mut [u64; KINDS], b: &[u64; KINDS]) {
    for (a, b) in a.iter_mut().zip(b) {
        *a += b;
    }
}

fn add_buckets(a: &mut Vec<u64>, b: &[u64]) {
    if a.len() < b.len() {
        a.resize(b.len(), 0);
    }
    for (a, b) in a.iter_mut().zip(b) {
        *a += b;
    }
}

fn times_of(buckets: &[u64]) -> Times {
    let mut t = Times::default();
    for (a, b) in t.0.iter_mut().zip(buckets) {
        *a = *b;
    }
    t
}

impl Report {
    pub(crate) fn of(t: &Tally, points: Vec<Point>, from: u64, to: u64, step: u64, keep: usize) -> Self {
        let top = Dim::ALL
            .iter()
            .filter(|dim| !t.dims[**dim as usize].counts.is_empty() || t.dims[**dim as usize].other > 0)
            .map(|&dim| {
                let all = &t.dims[dim as usize];
                let mut counts: Vec<(String, u64)> = all.counts.iter().map(|(k, v)| (k.to_string(), *v)).collect();
                counts.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                let other = all.other + counts.iter().skip(keep).map(|(_, n)| n).sum::<u64>();
                counts.truncate(keep);
                (dim.name().to_string(), Kept { counts, other })
            })
            .collect();
        let times = [("took", &t.took), ("origin", &t.origin), ("cached", &t.took_cached), ("sent", &t.took_sent)]
            .into_iter()
            .filter(|(_, times)| times.0.iter().any(|n| *n > 0))
            .map(|(name, times)| (name.to_string(), times.0.to_vec()))
            .collect();
        Self {
            from,
            to,
            step,
            points,
            requests: t.requests,
            bytes: t.bytes,
            pages: t.pages,
            handshakes: t.handshakes,
            refused: t.refused,
            cached_bytes: t.cached_bytes,
            kinds: t.kinds,
            top,
            times,
            ips: t.ips.0.as_ref().map(|r| r.to_vec()).unwrap_or_default(),
            ..Self::default()
        }
    }

    pub fn totals(&self) -> Totals {
        Totals {
            requests: self.requests,
            bytes: self.bytes,
            pages: self.pages,
            cached_bytes: self.cached_bytes,
            kinds: self.kinds,
            took: self.times.get("took").cloned().unwrap_or_default(),
        }
    }

    /// Adds `other` in: its points into the points at the same times, its
    /// breakdowns keeping the `keep` largest values.
    pub fn merge(&mut self, other: Report, keep: usize) {
        if self.step == 0 {
            self.step = other.step;
        }
        if other.step != 0 {
            self.from = if self.from == 0 { other.from } else { self.from.min(other.from) };
            self.to = self.to.max(other.to);
        }
        let step = self.step.max(1);
        let mut points: BTreeMap<u64, Point> = std::mem::take(&mut self.points).into_iter().map(|p| (p.at, p)).collect();
        for p in other.points {
            let at = p.at / step * step;
            points.entry(at).or_insert_with(|| Point { at, ..Point::default() }).add(&p);
        }
        self.points = points.into_values().collect();
        self.requests += other.requests;
        self.bytes += other.bytes;
        self.pages += other.pages;
        self.handshakes += other.handshakes;
        self.refused += other.refused;
        self.cached_bytes += other.cached_bytes;
        add_all(&mut self.kinds, &other.kinds);
        for (dim, theirs) in other.top {
            let ours = self.top.entry(dim).or_default();
            let mut all: BTreeMap<String, u64> = std::mem::take(&mut ours.counts).into_iter().collect();
            for (value, n) in theirs.counts {
                *all.entry(value).or_default() += n;
            }
            let mut counts: Vec<(String, u64)> = all.into_iter().collect();
            counts.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            ours.other += theirs.other + counts.iter().skip(keep).map(|(_, n)| n).sum::<u64>();
            counts.truncate(keep);
            ours.counts = counts;
        }
        for (name, buckets) in other.times {
            add_buckets(self.times.entry(name).or_default(), &buckets);
        }
        if other.ips.len() == HLL_REGISTERS {
            if self.ips.len() != HLL_REGISTERS {
                self.ips = vec![0; HLL_REGISTERS];
            }
            for (a, b) in self.ips.iter_mut().zip(other.ips) {
                *a = (*a).max(b);
            }
        }
        for (site, totals) in other.sites {
            self.sites.entry(site).or_default().add(&totals);
        }
        if let Some(previous) = other.previous {
            self.previous.get_or_insert_with(Totals::default).add(&previous);
        }
        for (server, n) in other.servers {
            *self.servers.entry(server).or_default() += n;
        }
    }

    /// The points put together into steps of `step` seconds.
    pub fn coarser(&mut self, step: u64) {
        if step <= self.step {
            return;
        }
        let mut points: BTreeMap<u64, Point> = BTreeMap::new();
        for mut p in std::mem::take(&mut self.points) {
            if p.busiest.is_empty() && p.requests > 0 {
                // written before its seconds were kept: its average is what is known
                p.busiest.push(p.peak(self.step));
            }
            let at = p.at / step * step;
            points.entry(at).or_insert_with(|| Point { at, ..Point::default() }).add(&p);
        }
        self.points = points.into_values().collect();
        self.step = step;
    }

    /// As the dashboard shows it: percentiles worked out, distinct addresses
    /// counted, each breakdown cut to its `largest` values.
    pub fn view(&self, largest: usize) -> View {
        let quantiles = |name: &str| self.times.get(name).map(|b| times_of(b).summary()).unwrap_or(Quantiles { p50: None, p95: None, p99: None });
        let mut ips = Distinct::default();
        if self.ips.len() == HLL_REGISTERS {
            let mut registers = Box::new([0u8; HLL_REGISTERS]);
            registers.copy_from_slice(&self.ips);
            ips.0 = Some(registers);
        }
        let top = self
            .top
            .iter()
            .map(|(dim, kept)| {
                let mut counts: Vec<Count> = kept.counts.iter().take(largest).map(|(value, count)| Count { value: value.clone(), count: *count }).collect();
                let rest = kept.other + kept.counts.iter().skip(largest).map(|(_, n)| n).sum::<u64>();
                if rest > 0 {
                    counts.push(Count { value: OTHER.to_string(), count: rest });
                }
                (dim.clone(), counts)
            })
            .collect();
        let sites = self
            .sites
            .iter()
            .map(|(site, t)| {
                let view = SiteView {
                    requests: t.requests,
                    bytes: t.bytes,
                    mitigated: t.kinds[Kind::Mitigated as usize],
                    cached: t.kinds[Kind::Cached as usize],
                    cacheable: t.kinds[Kind::Cached as usize] + t.kinds[Kind::Uncached as usize],
                    took_p95: times_of(&t.took).quantile(0.95),
                };
                (site.clone(), view)
            })
            .collect();
        View {
            from: self.from,
            to: self.to,
            step: self.step,
            kinds: Kind::ALL.iter().map(|k| k.name()).collect(),
            points: self.points.iter().map(|p| Point { busiest: Vec::new(), ..p.clone() }).collect(),
            peak: self.points.iter().map(|p| p.peak(self.step)).max_by_key(|(at, requests)| (*requests, std::cmp::Reverse(*at))).filter(|(_, requests)| *requests > 0).map(|(at, requests)| Peak { at, requests }),
            requests: self.requests,
            bytes: self.bytes,
            pages: self.pages,
            handshakes: self.handshakes,
            refused: self.refused,
            cached_bytes: self.cached_bytes,
            counts: Kind::ALL.iter().map(|k| (k.name(), self.kinds[*k as usize])).collect(),
            unique_ips: ips.estimate(),
            took_ms: quantiles("took"),
            origin_ms: quantiles("origin"),
            cached_ms: quantiles("cached"),
            sent_ms: quantiles("sent"),
            top,
            sites,
            previous: self.previous.clone(),
            servers: self.servers.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Peak {
    pub at: u64,
    pub requests: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SiteView {
    pub requests: u64,
    pub bytes: u64,
    pub mitigated: u64,
    pub cached: u64,
    pub cacheable: u64,
    pub took_p95: Option<f64>,
}

/// A report as the dashboard reads it.
#[derive(Debug, Clone, Serialize)]
pub struct View {
    pub from: u64,
    pub to: u64,
    pub step: u64,
    /// What each point's `kinds` count, in order.
    pub kinds: Vec<&'static str>,
    pub points: Vec<Point>,
    /// The second with the most requests.
    pub peak: Option<Peak>,
    pub requests: u64,
    pub bytes: u64,
    pub pages: u64,
    pub handshakes: u64,
    pub refused: u64,
    pub cached_bytes: u64,
    pub counts: BTreeMap<&'static str, u64>,
    pub unique_ips: u64,
    pub took_ms: Quantiles,
    pub origin_ms: Quantiles,
    pub cached_ms: Quantiles,
    pub sent_ms: Quantiles,
    pub top: BTreeMap<String, Vec<Count>>,
    pub sites: BTreeMap<String, SiteView>,
    pub previous: Option<Totals>,
    pub servers: BTreeMap<String, u64>,
}

/// Buckets' upper bounds, in milliseconds, for whoever reads `times`.
pub fn bounds_ms() -> Vec<f64> {
    BOUNDS_US.iter().map(|us| *us as f64 / 1000.0).collect()
}
