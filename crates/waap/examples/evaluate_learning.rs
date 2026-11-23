//! Measures detection and false alarms with learning on, against the same
//! requests without it.
//!
//!     cargo run --release -p waf-waap --example evaluate_learning -- \
//!         <model> --ordinary <dir> --attacks <dir> [--users 20] [--copies 3] [--windows 5]
//!
//! Recorded traffic carries no client addresses, so senders are simulated.
//! For each ordinary site, the first half of its requests is replayed in every
//! learning window, each request by `--copies` of `--users` simulated visitors
//! (a recording is one visitor's session; on a live site the same pages are
//! requested by many), and the windows are closed between replays. The second half is then judged, sent by
//! visitors the site has never seen. Attacks are judged on a fresh state, sent
//! by a handful of attacking addresses.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use waf_waap::engine::{self, Hit, Learning, Origin, Part, Tuning};
use waf_waap::indicators::Config;
use waf_waap::model::{Model, ThreatLevel};

struct Request {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: String,
}

fn load(file: &PathBuf) -> Vec<Request> {
    let text = std::fs::read_to_string(file).unwrap_or_default();
    let list: Vec<serde_json::Value> = serde_json::from_str(&text).unwrap_or_default();
    list.iter()
        .map(|r| Request {
            method: r["method"].as_str().unwrap_or("GET").to_string(),
            url: r["url"].as_str().unwrap_or("/").to_string(),
            headers: r["headers"]
                .as_object()
                .into_iter()
                .flatten()
                .filter_map(|(n, v)| Some((n.clone(), v.as_str()?.to_string())))
                .collect(),
            body: r["data"].as_str().unwrap_or("").to_string(),
        })
        .collect()
}

/// Judges a request as the proxy does: headers first, then the body, each on
/// its own, and the worse of the two counts.
fn judge(model: &Model, tuning: &Tuning, learning: Option<&Learning>, site: &str, source: &str, r: &Request) -> Option<Hit> {
    let header = |name: &str| r.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map_or("", |(_, v)| v.as_str());
    let origin = Origin {
        site,
        source,
        user_agent: header("user-agent"),
        uri: &r.url,
        host: header("host"),
        referer: header("referer"),
        cookie: header("cookie"),
        ..Default::default()
    };
    let headers: Vec<(&[u8], &[u8])> = r.headers.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())).collect();
    let head = engine::inspect(model, tuning, learning, &origin, Part::Head { headers: headers.iter().copied() });
    if r.body.is_empty() || r.method == "GET" {
        return head;
    }
    let content_type = Some(header("content-type").as_bytes()).filter(|c| !c.is_empty());
    let part: Part<'_, std::iter::Empty<(&[u8], &[u8])>> = Part::Body { content_type, data: r.body.as_bytes() };
    let body = engine::inspect(model, tuning, learning, &origin, part);
    match (head, body) {
        (Some(h), Some(b)) => Some(if b.final_score > h.final_score { b } else { h }),
        (h, b) => h.or(b),
    }
}

#[derive(Default, Clone, Copy)]
struct Count {
    requests: usize,
    /// Refused at low, medium, high sensitivity.
    refused: [usize; 3],
}

impl Count {
    fn add(&mut self, hit: &Option<Hit>) {
        let threat = hit.as_ref().map_or(ThreatLevel::None, |h| h.threat);
        self.requests += 1;
        for (i, needed) in [ThreatLevel::High, ThreatLevel::Medium, ThreatLevel::Low].into_iter().enumerate() {
            self.refused[i] += usize::from(threat >= needed);
        }
    }

    fn merge(&mut self, other: Count) {
        self.requests += other.requests;
        (0..3).for_each(|i| self.refused[i] += other.refused[i]);
    }

    fn line(&self, label: &str) {
        let share = |n: usize| format!("{:.2}%", 100.0 * n as f64 / self.requests.max(1) as f64);
        println!("{label:<34} {:>9} {:>10} {:>10} {:>10}", self.requests, share(self.refused[0]), share(self.refused[1]), share(self.refused[2]));
    }
}

fn files(path: &PathBuf, out: &mut Vec<PathBuf>) {
    if path.is_dir() {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(path).into_iter().flatten().flatten().map(|e| e.path()).collect();
        entries.sort();
        entries.iter().for_each(|e| files(e, out));
    } else if path.extension().is_some_and(|e| e == "json") {
        out.push(path.clone());
    }
}

/// A fixed pseudo-random choice, so runs are repeatable.
fn pick(seed: u64, n: usize) -> usize {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    x ^= x >> 31;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    (x ^ (x >> 29)) as usize % n
}

fn parallel<T: Send>(items: &[PathBuf], work: impl Fn(&PathBuf) -> T + Sync) -> Vec<T> {
    let next = AtomicUsize::new(0);
    let out: Mutex<Vec<Option<T>>> = Mutex::new((0..items.len()).map(|_| None).collect());
    std::thread::scope(|scope| {
        for _ in 0..std::thread::available_parallelism().map_or(4, |n| n.get()) {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(item) = items.get(i) else { break };
                let result = work(item);
                out.lock().unwrap()[i] = Some(result);
            });
        }
    });
    out.into_inner().unwrap().into_iter().map(|r| r.expect("every item done")).collect()
}

fn main() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let model = Model::load(&args.next().ok_or("usage: evaluate_learning <model> --ordinary <dir> --attacks <dir> [--users N] [--windows N]")?)?;
    let (mut ordinary, mut attacks, mut users, mut windows, mut copies) = (Vec::new(), Vec::new(), 20usize, 5u32, 3usize);
    while let Some(arg) = args.next() {
        let value = args.next().ok_or(format!("{arg} needs a value"))?;
        match arg.as_str() {
            "--ordinary" => files(&PathBuf::from(value), &mut ordinary),
            "--attacks" => files(&PathBuf::from(value), &mut attacks),
            "--users" => users = value.parse().map_err(|_| "--users needs a number")?,
            "--windows" => windows = value.parse().map_err(|_| "--windows needs a number")?,
            "--copies" => copies = value.parse().map_err(|_| "--copies needs a number")?,
            other => return Err(format!("unknown option {other}")),
        }
    }
    let tuning = Tuning::default();
    let window = Duration::from_secs(120 * 60);
    eprintln!("model: {}; {} ordinary sites, {} attack files; {users} visitors, {copies} per request, {windows} windows", model.version, ordinary.len(), attacks.len());

    // Ordinary traffic: (without learning, with learning) on each site's second half
    let per_site = parallel(&ordinary, |file| {
        let requests = load(file);
        let (train, test) = requests.split_at(requests.len() / 2);
        let learning = Learning::new(&model, Config::default()).expect("default config");
        learning.tick(Duration::ZERO);
        for w in 1..=windows {
            for (i, r) in train.iter().enumerate() {
                let first = pick(i as u64 * 7919 + w as u64, users);
                for copy in 0..copies.min(users) {
                    let visitor = (first + copy) % users;
                    judge(&model, &tuning, Some(&learning), "site", &format!("198.18.{}.{}", visitor / 250, visitor % 250 + 1), r);
                }
            }
            learning.tick(window * w);
        }
        let (mut raw, mut learned) = (Count::default(), Count::default());
        for (i, r) in test.iter().enumerate() {
            raw.add(&judge(&model, &tuning, None, "site", "", r));
            let visitor = format!("203.0.{}.{}", i / 250 % 250, i % 250 + 1);
            learned.add(&judge(&model, &tuning, Some(&learning), "site", &visitor, r));
        }
        (raw, learned)
    });

    // Attacks: (without learning, with learning) per file
    let per_attack = parallel(&attacks, |file| {
        let learning = Learning::new(&model, Config::default()).expect("default config");
        learning.tick(Duration::ZERO);
        let (mut raw, mut learned) = (Count::default(), Count::default());
        for (i, r) in load(file).iter().enumerate() {
            raw.add(&judge(&model, &tuning, None, "site", "", r));
            learned.add(&judge(&model, &tuning, Some(&learning), "site", &format!("192.0.2.{}", i % 10 + 1), r));
        }
        (raw, learned)
    });

    println!("{:<34} {:>9} {:>10} {:>10} {:>10}", "", "requests", "low", "medium", "high");
    let (mut raw, mut learned) = (Count::default(), Count::default());
    per_site.iter().for_each(|(r, l)| {
        raw.merge(*r);
        learned.merge(*l);
    });
    println!("ORDINARY TRAFFIC (refused = false alarm)");
    raw.line("  without learning");
    learned.line("  with learning");
    println!("ATTACKS (refused = detected)");
    let (mut raw, mut learned) = (Count::default(), Count::default());
    for (file, (r, l)) in attacks.iter().zip(&per_attack) {
        let name = file.file_stem().unwrap_or_default().to_string_lossy();
        r.line(&format!("  {name} without learning"));
        l.line(&format!("  {name} with learning"));
        raw.merge(*r);
        learned.merge(*l);
    }
    raw.line("  ALL without learning");
    learned.line("  ALL with learning");
    Ok(())
}
