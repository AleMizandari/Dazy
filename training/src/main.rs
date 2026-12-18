//! Fits the keyword scores of a detection model to recorded traffic, and
//! measures a model on it.
//!
//!     waf-train score MODEL [--monitoring=dynatrace,tealeaf] [--trees=FILE] --legit DIR... --attacks DIR...
//!     waf-train fit BASE_MODEL OUT_MODEL --legit DIR... --attacks DIR...
//!     waf-train bench MODEL BENCH_DIR [--check FILE] [--record FILE]
//!     waf-train dump MODEL OUT.jsonl --legit DIR... --attacks DIR...
//!
//! The inputs are JSON lists of requests, `{"method", "url", "headers", "data"}`
//! (see `data.rs`). One part in five is held out: `fit` never reads it, and
//! `score` reports it apart from the rest.
//!
//! A model has two halves. The signatures say what to look for in a value; they
//! are taken from the base model as they are. The scores say how much each
//! thing found counts; those are what `fit` learns.

mod data;
mod dump;
mod fit;
mod patch;

use data::{Request, Source};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use waf_waap::engine::{Inspector, Scored, Tuning};
use waf_waap::model::{Model, ThreatLevel};

/// What the engine made of one request.
pub struct Seen {
    /// The level the request is refused from, with this model.
    pub threat: ThreatLevel,
    /// The score of a detection that does not come from the score table, or 0.
    pub certain: f64,
    pub scored: Vec<Scored>,
}

pub fn inspect(model: &Model, tuning: &Tuning, request: &Request, collect: bool) -> Seen {
    let headers: Vec<(&[u8], &[u8])> = request
        .headers
        .iter()
        .map(|(n, v)| (n.as_bytes(), v.as_bytes()))
        .collect();
    let path = request.url.split(['?', ';']).next().unwrap_or("");
    let mut inspector = Inspector::new(model, tuning, path);
    if collect {
        inspector.collect_scored();
    }
    inspector.head(request.url.as_bytes(), headers.iter().copied());
    if !request.body.is_empty() {
        inspector.body(&request.body);
        inspector.end_body();
    }
    let scored = inspector.take_scored();
    let worst = inspector.into_worst();
    Seen {
        threat: worst.as_ref().map_or(ThreatLevel::None, |hit| hit.threat),
        // only a detection made without the score table has no pattern group
        certain: worst
            .as_ref()
            .filter(|hit| hit.finding.patterns.is_empty())
            .map_or(0.0, |hit| hit.finding.score),
        scored,
    }
}

/// Runs `work` on every source, a file per thread at a time, and returns the
/// results in the order of `sources`.
pub fn each_source<T: Send>(
    sources: &[Source],
    work: impl Fn(&Source) -> Result<T, String> + Sync,
) -> Result<Vec<T>, String> {
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<Result<T, String>>>> =
        Mutex::new((0..sources.len()).map(|_| None).collect());
    std::thread::scope(|scope| {
        for _ in 0..std::thread::available_parallelism().map_or(4, |n| n.get()) {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some(source) = sources.get(index) else {
                    break;
                };
                let result = work(source);
                results.lock().unwrap()[index] = Some(result);
            });
        }
    });
    results
        .into_inner()
        .unwrap()
        .into_iter()
        .map(|r| r.expect("every source was worked on"))
        .collect()
}

#[derive(Default, Clone, Copy)]
struct Tally {
    requests: usize,
    /// Refused at low, medium and high sensitivity.
    refused: [usize; 3],
}

impl Tally {
    fn add(&mut self, other: &Tally) {
        self.requests += other.requests;
        (0..3).for_each(|i| self.refused[i] += other.refused[i]);
    }
}

fn score(model_path: &str, sources: &[Source]) -> Result<(), String> {
    let model = load_model(model_path)?;
    let tuning = tuning();
    eprintln!("model: {}", model.version);
    // per source: [rest, held out]
    let tallies = each_source(sources, |source| {
        let mut tally = [Tally::default(); 2];
        let requests = source.read()?;
        for (request, held_out) in requests.iter().zip(source.held_out(&requests)) {
            let seen = inspect(&model, &tuning, request, false);
            let t = &mut tally[usize::from(held_out)];
            t.requests += 1;
            for (i, needed) in [ThreatLevel::High, ThreatLevel::Medium, ThreatLevel::Low]
                .into_iter()
                .enumerate()
            {
                t.refused[i] += usize::from(seen.threat >= needed);
            }
        }
        Ok(tally)
    })?;

    println!(
        "{:<34} {:>8} {:>15} {:>15} {:>15}",
        "", "requests", "low sens.", "medium sens.", "high sens."
    );
    let mut totals = [[Tally::default(); 2]; 2];
    for (source, tally) in sources.iter().zip(&tallies) {
        (0..2).for_each(|held| totals[usize::from(source.attacks)][held].add(&tally[held]));
        if source.attacks {
            print_line(&format!("{} (held out)", source.label()), &tally[1]);
        }
    }
    for (attacks, label) in [
        (true, "ATTACKS detected"),
        (false, "ORDINARY refused (false alarms)"),
    ] {
        let total = &totals[usize::from(attacks)];
        if total[0].requests + total[1].requests > 0 {
            print_line(&format!("{label}, fitted part"), &total[0]);
            print_line(&format!("{label}, held out"), &total[1]);
        }
    }
    Ok(())
}

/// What the refused ordinary requests were refused for: the false alarms at
/// medium sensitivity, counted by site, by place in the request and by the
/// keywords that scored.
fn alarms(model_path: &str, sources: &[Source]) -> Result<(), String> {
    let model = load_model(model_path)?;
    let tuning = tuning();
    let found = each_source(sources, |source| {
        let mut hits = Vec::new();
        // requests and refusals by what the browser said of the request's
        // target (Sec-Fetch-Site): [fitted part, held out]
        let mut by_target: std::collections::BTreeMap<String, [[usize; 2]; 2]> = Default::default();
        if source.attacks {
            return Ok((hits, by_target));
        }
        let requests = source.read()?;
        for (request, held_out) in requests.iter().zip(source.held_out(&requests)) {
            let headers: Vec<(&[u8], &[u8])> = request.headers.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())).collect();
            let path = request.url.split(['?', ';']).next().unwrap_or("");
            let mut inspector = Inspector::new(&model, &tuning, path);
            inspector.head(request.url.as_bytes(), headers.iter().copied());
            if !request.body.is_empty() {
                inspector.body(&request.body);
                inspector.end_body();
            }
            let target = request.headers.iter().find(|(name, _)| name.eq_ignore_ascii_case("sec-fetch-site")).map_or("not said", |(_, v)| v.as_str());
            let counts = &mut by_target.entry(target.to_string()).or_default()[usize::from(held_out)];
            counts[0] += 1;
            let worst = inspector.into_worst().filter(|hit| hit.threat >= ThreatLevel::Medium);
            counts[1] += usize::from(worst.is_some());
            if let Some(hit) = worst {
                let types: Vec<&str> = hit.finding.attack_types.iter().map(String::as_str).collect();
                let sample: String = String::from_utf8_lossy(&hit.finding.scan.unescaped_line).chars().take(260).collect();
                let host = request.headers.iter().find(|(name, _)| name.eq_ignore_ascii_case("host")).map_or("", |(_, v)| v.as_str());
                let place: String = format!("{host}{path}").chars().take(70).collect();
                let hit_place = format!("{place}  {}:{}", hit.location, hit.param.chars().take(40).collect::<String>());
                hits.push((held_out, hit.location, hit.param, hit.finding.keywords.join(" "), types.join("+"), hit.finding.scan.unescaped_line.len(), sample, hit_place));
            }
        }
        Ok((hits, by_target))
    })?;
    let mut by_target: std::collections::BTreeMap<String, [[usize; 2]; 2]> = Default::default();
    for (_, counts) in &found {
        for (target, n) in counts {
            let total = by_target.entry(target.clone()).or_default();
            (0..2).for_each(|part| (0..2).for_each(|i| total[part][i] += n[part][i]));
        }
    }
    println!("by the request's target, as the browser named it: requests and refused, fitted part; the same, held out");
    for (target, n) in &by_target {
        let share = |part: [usize; 2]| format!("{:>7} {:>5} ({:.2}%)", part[0], part[1], 100.0 * part[1] as f64 / part[0].max(1) as f64);
        println!("  {target:<12} {}   {}", share(n[0]), share(n[1]));
    }
    let found: Vec<_> = found.into_iter().map(|(hits, _)| hits).collect();
    // the two terms of a value that add most to its score
    let pool = waf_waap::scores::KEYWORDS_SCORE_POOL_BASE;
    let blame = |keywords: &str| {
        let keywords: Vec<&str> = keywords.split(' ').collect();
        let pairs = keywords.windows(2).map(|pair| format!("{} {}", pair[0], pair[1]));
        let mut terms: Vec<(f64, String)> = keywords.iter().map(|k| k.to_string()).chain(pairs).map(|t| (model.scores.get_snapshot_keyword_coef(&t, 0.3, pool), t)).collect();
        terms.sort_by(|a, b| b.0.total_cmp(&a.0));
        terms.iter().take(2).map(|(coef, term)| format!("{term} ({coef:.1})")).collect::<Vec<_>>().join("  +  ")
    };
    let mut by: [std::collections::HashMap<String, [usize; 2]>; 6] = Default::default();
    for (source, hits) in sources.iter().zip(&found) {
        for (held_out, location, param, keywords, types, length, _, _) in hits {
            let size = match length { 0..=63 => "under 64 bytes", 64..=511 => "64 to 511 bytes", 512..=4095 => "512 to 4095 bytes", _ => "4096 bytes and more" };
            let keys = [source.name(), format!("{location}  {types}"), format!("{location}:{param}"), keywords.clone(), size.to_string(), blame(keywords)];
            for (table, key) in by.iter_mut().zip(keys) {
                table.entry(key).or_default()[usize::from(*held_out)] += 1;
            }
        }
    }
    for (table, title) in by.iter().zip(["by site", "by place and kind", "by parameter", "by keywords", "by length of the value", "by the two terms that weigh most"]) {
        let mut rows: Vec<(&String, &[usize; 2])> = table.iter().collect();
        rows.sort_by_key(|(key, n)| (std::cmp::Reverse(n[0] + n[1]), (*key).clone()));
        println!("\n{title} ({} distinct): fitted part, held out", rows.len());
        for (key, n) in rows.iter().take(40) {
            let key: String = key.chars().take(110).collect();
            println!("{:>7} {:>6}  {key}", n[0], n[1]);
        }
    }
    // where the refused requests were going, with a value of each
    let mut places: std::collections::HashMap<&String, (usize, &String, usize)> = Default::default();
    for hit in found.iter().flatten() {
        let place = places.entry(&hit.7).or_insert((0, &hit.6, hit.5));
        place.0 += 1;
    }
    let mut rows: Vec<_> = places.into_iter().collect();
    rows.sort_by_key(|(place, (n, _, _))| (std::cmp::Reverse(*n), (*place).clone()));
    println!("\nby address and parameter ({} distinct)", rows.len());
    for (place, (n, sample, length)) in rows.iter().take(45) {
        println!("{n:>6}  {place}  [{length} bytes]\n          {sample:?}");
    }

    // a few values for each of the commonest causes, to see what they are
    let mut rows: Vec<(&String, &[usize; 2])> = by[5].iter().collect();
    rows.sort_by_key(|(key, n)| (std::cmp::Reverse(n[0] + n[1]), (*key).clone()));
    println!("\nexamples of the commonest causes");
    for (cause, n) in rows.iter().take(22) {
        println!("  {} {}  {cause}", n[0], n[1]);
        let of_cause = found.iter().flatten().filter(|hit| &blame(&hit.3) == *cause);
        // spread over the list: neighbours are often the same request again
        for hit in of_cause.step_by((n[0] + n[1]) / 4 + 1).take(4) {
            println!("      [{}:{} {} bytes] {:?}", hit.1, hit.2, hit.5, hit.6);
        }
    }
    Ok(())
}

/// A file's name in a benchmark: its path in the folder, without `.json`.
fn bench_label(root: &std::path::Path, source: &Source) -> String {
    let within = source.path.strip_prefix(root).unwrap_or(&source.path);
    within.with_extension("").to_string_lossy().into_owned()
}

/// The model at `path`, with the trees of `--trees=FILE` scoring in place of
/// its score table when given.
pub fn load_model(path: &str) -> Result<Model, String> {
    let mut model = Model::load(path)?;
    if let Some(file) = std::env::args().find_map(|arg| arg.strip_prefix("--trees=").map(str::to_string)) {
        let trees = waf_waap::trees::Trees::load(&file)?;
        eprintln!("trees: {}, line {}", trees.version, trees.line);
        model.trees = Some(trees);
    }
    Ok(model)
}

/// The engine's settings for a measurement: its defaults, with the monitoring
/// products named in `--monitoring=a,b`.
pub fn tuning() -> Tuning {
    let named = std::env::args().find_map(|arg| arg.strip_prefix("--monitoring=").map(str::to_string)).unwrap_or_default();
    Tuning { monitoring: named.split(',').filter(|name| !name.is_empty()).map(str::to_string).collect(), ..Tuning::default() }
}

fn print_line(name: &str, tally: &Tally) {
    let share = |n: usize| {
        format!(
            "{n} ({:.2}%)",
            100.0 * n as f64 / tally.requests.max(1) as f64
        )
    };
    println!(
        "{name:<34} {:>8} {:>15} {:>15} {:>15}",
        tally.requests,
        share(tally.refused[0]),
        share(tally.refused[1]),
        share(tally.refused[2])
    );
}

/// Measures a model on a benchmark: a folder of `attacks/`, `evasions/` and
/// `legit/` request files that nothing is ever fitted to, as the hand-written
/// one of `training/bench/generate.py` or a part of `training/data/eval`. Per file, at medium
/// sensitivity, with no part held out. `--record FILE` writes the counts down;
/// `--check FILE` fails when a file of attacks has fewer caught than written
/// there, or a file of ordinary requests more refused.
fn bench(model_path: &str, dir: &str, check: Option<&str>, record: Option<&str>) -> Result<(), String> {
    let root = std::path::Path::new(dir);
    let mut sources = Vec::new();
    for (folder, attacks) in [("attacks", true), ("evasions", true), ("legit", false)] {
        data::sources(&root.join(folder), attacks, &mut sources);
    }
    if sources.is_empty() {
        return Err(format!("no request files under {dir}: run training/bench/generate.py, or see training/README.md"));
    }
    let model = load_model(model_path)?;
    let tuning = tuning();
    eprintln!("model: {}", model.version);
    let tallies = each_source(&sources, |source| {
        let mut tally = Tally::default();
        for request in &source.read()? {
            let seen = inspect(&model, &tuning, request, false);
            tally.requests += 1;
            for (i, needed) in [ThreatLevel::High, ThreatLevel::Medium, ThreatLevel::Low]
                .into_iter()
                .enumerate()
            {
                tally.refused[i] += usize::from(seen.threat >= needed);
            }
        }
        Ok(tally)
    })?;

    println!(
        "{:<34} {:>8} {:>15} {:>15} {:>15}",
        "", "requests", "low sens.", "medium sens.", "high sens."
    );
    // totals per folder, and per set of files in it when there are sets
    let mut totals: Vec<(String, Tally)> = Vec::new();
    let mut lines = String::new();
    for (source, tally) in sources.iter().zip(&tallies) {
        let label = bench_label(root, source);
        let within = source.path.strip_prefix(root).unwrap_or(&source.path);
        let mut parts = within.components().map(|c| c.as_os_str().to_string_lossy().into_owned());
        let folder = parts.next().unwrap_or_default();
        let set = parts.next().filter(|_| within.components().count() > 2);
        for name in std::iter::once(folder.clone()).chain(set.map(|set| format!("{folder}/{set}"))) {
            match totals.iter_mut().find(|(n, _)| *n == name) {
                Some((_, total)) => total.add(tally),
                None => totals.push((name, *tally)),
            }
        }
        print_line(&label, tally);
        lines.push_str(&format!("{label}\t{}\t{}\n", tally.requests, tally.refused[1]));
    }
    totals.sort_by_key(|(name, _)| (name.contains('/'), name.starts_with("legit"), name.clone()));
    for (name, total) in &totals {
        let what = if name.starts_with("legit") { "refused" } else { "caught" };
        print_line(&format!("{name} {what}"), total);
    }

    if let Some(path) = record {
        std::fs::write(path, &lines).map_err(|e| format!("{path}: {e}"))?;
        eprintln!("wrote {path}");
    }
    let Some(path) = check else {
        return Ok(());
    };
    let before = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let mut worse = Vec::new();
    for (source, tally) in sources.iter().zip(&tallies) {
        let label = bench_label(root, source);
        let was = before.lines().find_map(|line| {
            let mut fields = line.split('\t');
            (fields.next() == Some(label.as_str()))
                .then(|| Some((fields.next()?.parse::<usize>().ok()?, fields.next()?.parse::<usize>().ok()?)))
                .flatten()
        });
        match was {
            // a file that changed size is a new measurement, not a regression
            Some((requests, _)) if requests != tally.requests => {
                worse.push(format!("{label}: {} requests, {requests} when recorded: record anew", tally.requests))
            }
            Some((_, caught)) if source.attacks && tally.refused[1] < caught => {
                worse.push(format!("{label}: {} caught, {caught} before", tally.refused[1]))
            }
            Some((_, refused)) if !source.attacks && tally.refused[1] > refused => {
                worse.push(format!("{label}: {} refused, {refused} before", tally.refused[1]))
            }
            Some(_) => {}
            None => worse.push(format!("{label}: not in {path}: record anew")),
        }
    }
    if worse.is_empty() {
        eprintln!("no worse than {path}");
        Ok(())
    } else {
        Err(format!("worse than {path}:\n  {}", worse.join("\n  ")))
    }
}

const USAGE: &str = "usage: waf-train score MODEL --legit DIR... --attacks DIR...\n       waf-train fit BASE_MODEL OUT_MODEL --legit DIR... --attacks DIR...\n       waf-train bench MODEL BENCH_DIR [--check FILE] [--record FILE]\n       waf-train dump MODEL OUT.jsonl --legit DIR... --attacks DIR...";

fn main() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let command = args.next().ok_or(USAGE)?;
    let mut plain = Vec::new();
    let mut sources = Vec::new();
    let mut attacks = None;
    let (mut check, mut record) = (None, None);
    while let Some(arg) = args.next() {
        match (arg.as_str(), attacks) {
            (named, _) if named.starts_with("--monitoring=") || named.starts_with("--trees=") => {}
            ("--check", _) => check = Some(args.next().ok_or(USAGE)?),
            ("--record", _) => record = Some(args.next().ok_or(USAGE)?),
            ("--legit", _) => attacks = Some(false),
            ("--attacks", _) => attacks = Some(true),
            (path, Some(attacks)) => {
                data::sources(std::path::Path::new(path), attacks, &mut sources)
            }
            (_, None) => plain.push(arg),
        }
    }
    if let ("bench", [model, dir]) = (command.as_str(), plain.as_slice()) {
        return bench(model, dir, check.as_deref(), record.as_deref());
    }
    if sources.is_empty() {
        return Err(format!("no request files given\n{USAGE}"));
    }
    // the benchmark measures what a model does with requests it was not fitted
    // to, and is worth nothing once one was
    if let Some(source) = sources.iter().find(|s| command == "fit" && s.path.components().any(|c| c.as_os_str() == "bench" || c.as_os_str() == "eval")) {
        return Err(format!("{}: the benchmark is never fitted to", source.path.display()));
    }
    match (command.as_str(), plain.as_slice()) {
        ("score", [model]) => score(model, &sources),
        ("alarms", [model]) => alarms(model, &sources),
        ("fit", [base, out]) => fit::fit(base, out, &sources),
        ("dump", [model, out]) => dump::dump(model, out, &sources),
        _ => Err(USAGE.to_string()),
    }
}
