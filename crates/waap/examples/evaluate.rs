//! Measures detection on recorded requests.
//!
//!     cargo run --release -p waf-waap --example evaluate -- <model> <dir-or-file>... [--show N]
//!
//! Each input file is a JSON list of requests in the format of open-appsec's WAF
//! comparison project: `{"method", "url", "headers": {..}, "data"}`; a binary
//! body can be given as `"data_hex"` in place of `"data"`. For every
//! file it prints how many requests would be refused at each sensitivity, so a
//! folder of attacks gives the detection rate and a folder of ordinary traffic
//! the false-alarm rate. `--show N` also prints up to N requests per file that
//! were refused at medium sensitivity (for ordinary traffic) or let through (for
//! files given after `--attacks`).

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use waf_waap::engine::{Inspector, Tuning};
use waf_waap::model::{Model, ThreatLevel};

#[derive(Default, Clone)]
struct Tally {
    requests: usize,
    /// Refused at low, medium and high sensitivity.
    refused: [usize; 3],
    time: Duration,
    bytes: usize,
    examples: Vec<String>,
}

fn files(path: &PathBuf, out: &mut Vec<PathBuf>) {
    if path.is_dir() {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(path).into_iter().flatten().flatten().map(|e| e.path()).collect();
        entries.sort();
        entries.iter().for_each(|entry| files(entry, out));
    } else if path.extension().is_some_and(|e| e == "json") {
        out.push(path.clone());
    }
}

fn evaluate(model: &Model, tuning: &Tuning, file: &PathBuf, attacks: bool, show: usize) -> Result<Tally, String> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let requests: Vec<serde_json::Value> = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", file.display()))?;
    let mut tally = Tally::default();
    for request in &requests {
        let url = request["url"].as_str().unwrap_or("/");
        let hex = request["data_hex"].as_str().map(from_hex);
        let body = hex.as_deref().unwrap_or(request["data"].as_str().unwrap_or("").as_bytes());
        let headers: Vec<(&[u8], &[u8])> = request["headers"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(name, value)| Some((name.as_bytes(), value.as_str()?.as_bytes())))
            .collect();
        let path = url.split(['?', ';']).next().unwrap_or("");

        let started = Instant::now();
        let mut inspector = Inspector::new(model, tuning, path);
        inspector.head(url.as_bytes(), headers.iter().copied());
        if !body.is_empty() {
            inspector.body(body);
            inspector.end_body();
        }
        let worst = inspector.into_worst();
        tally.time += started.elapsed();
        tally.bytes += url.len() + body.len() + headers.iter().map(|(n, v)| n.len() + v.len()).sum::<usize>();

        let threat = worst.as_ref().map_or(ThreatLevel::None, |hit| hit.threat);
        tally.requests += 1;
        for (i, needed) in [ThreatLevel::High, ThreatLevel::Medium, ThreatLevel::Low].into_iter().enumerate() {
            tally.refused[i] += usize::from(threat >= needed);
        }
        let refused = threat >= ThreatLevel::Medium;
        if refused != attacks && tally.examples.len() < show {
            let what = match &worst {
                Some(hit) => format!("{:.1} {}:{} {:?} {:?}", hit.finding.score, hit.location, hit.param, hit.finding.attack_types, hit.finding.keywords),
                None => "nothing found".to_string(),
            };
            let shown: String = format!("{} {url} {}", request["method"].as_str().unwrap_or(""), String::from_utf8_lossy(body)).chars().take(300).collect();
            tally.examples.push(format!("      {what}\n        {shown}"));
        }
    }
    Ok(tally)
}

fn main() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let model_path = args.next().ok_or("usage: evaluate <model> <dir-or-file>... [--attacks <dir-or-file>...] [--show N]")?;
    let (mut inputs, mut attacks, mut show) = (Vec::new(), false, 0);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--attacks" => attacks = true,
            "--show" => show = args.next().and_then(|n| n.parse().ok()).ok_or("--show needs a number")?,
            path => {
                let mut found = Vec::new();
                files(&PathBuf::from(path), &mut found);
                inputs.extend(found.into_iter().map(|file| (file, attacks)));
            }
        }
    }
    let model = Model::load(&model_path)?;
    let tuning = Tuning::default();
    eprintln!("model: {} ({} files)", model.version, inputs.len());

    // One file per thread at a time; the model is shared, as it is in the proxy
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<Result<Tally, String>>>> = Mutex::new(vec![None; inputs.len()]);
    let started = Instant::now();
    std::thread::scope(|scope| {
        for _ in 0..std::thread::available_parallelism().map_or(4, |n| n.get()) {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some((file, attacks)) = inputs.get(index) else { break };
                let tally = evaluate(&model, &tuning, file, *attacks, show);
                results.lock().unwrap()[index] = Some(tally);
            });
        }
    });
    let wall = started.elapsed();

    println!("{:<44} {:>8} {:>16} {:>16} {:>16} {:>9}", "file", "requests", "low sens.", "medium sens.", "high sens.", "us/req");
    let mut totals = [Tally::default(), Tally::default()];
    let results = results.into_inner().unwrap();
    for ((file, attacks), result) in inputs.iter().zip(results) {
        let tally = result.expect("every file was evaluated")?;
        let total = &mut totals[usize::from(*attacks)];
        total.requests += tally.requests;
        total.time += tally.time;
        total.bytes += tally.bytes;
        (0..3).for_each(|i| total.refused[i] += tally.refused[i]);
        // per-file lines only where they say something: attack sets, and ordinary sites with alarms
        if *attacks || tally.refused[1] > 0 && show > 0 {
            print_line(&file.file_name().unwrap_or_default().to_string_lossy(), &tally);
            tally.examples.iter().for_each(|example| println!("{example}"));
        }
    }
    for (label, total) in ["ALL ORDINARY TRAFFIC (refused = false alarm)", "ALL ATTACKS (refused = detected)"].iter().zip(&totals) {
        if total.requests > 0 {
            print_line(label, total);
            println!(
                "      {:.1} MB inspected in {:.1} s of CPU time: {:.0} MB/s per core",
                total.bytes as f64 / 1e6,
                total.time.as_secs_f64(),
                total.bytes as f64 / 1e6 / total.time.as_secs_f64().max(1e-9)
            );
        }
    }
    eprintln!("wall time {:.1} s", wall.as_secs_f64());
    Ok(())
}

fn print_line(name: &str, tally: &Tally) {
    let share = |n: usize| format!("{n} ({:.2}%)", 100.0 * n as f64 / tally.requests.max(1) as f64);
    let per_request = tally.time.as_secs_f64() * 1e6 / tally.requests.max(1) as f64;
    let name: String = name.chars().take(44).collect();
    println!(
        "{name:<44} {:>8} {:>16} {:>16} {:>16} {per_request:>9.0}",
        tally.requests,
        share(tally.refused[0]),
        share(tally.refused[1]),
        share(tally.refused[2])
    );
}

fn from_hex(text: &str) -> Vec<u8> {
    let digit = |c: u8| (c as char).to_digit(16).unwrap_or(0) as u8;
    text.as_bytes().as_chunks::<2>().0.iter().map(|[high, low]| digit(*high) << 4 | digit(*low)).collect()
}
