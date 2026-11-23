//! Lists what content inspection would refuse in recorded ordinary traffic, one
//! JSON object per line, for working out where false alarms come from.
//!
//!     cargo run --release -p waf-waap --example false_alarms -- <model> <dir-or-file>... > alarms.jsonl
//!
//! Each line holds the site file, the request, and the worst finding: its
//! score, threat level, location, parameter, attack types, keywords and the
//! value that was judged.

use std::path::PathBuf;
use waf_waap::engine::{self, Origin, Part, Tuning};
use waf_waap::model::{Model, ThreatLevel};

fn files(path: &PathBuf, out: &mut Vec<PathBuf>) {
    if path.is_dir() {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(path).into_iter().flatten().flatten().map(|e| e.path()).collect();
        entries.sort();
        entries.iter().for_each(|e| files(e, out));
    } else if path.extension().is_some_and(|e| e == "json") {
        out.push(path.clone());
    }
}

fn main() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let model = Model::load(&args.next().ok_or("usage: false_alarms <model> <dir-or-file>...")?)?;
    let mut inputs = Vec::new();
    args.for_each(|path| files(&PathBuf::from(path), &mut inputs));
    let tuning = Tuning::default();
    let out = std::sync::Mutex::new(std::io::BufWriter::new(std::io::stdout()));
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..std::thread::available_parallelism().map_or(4, |n| n.get()) {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(file) = inputs.get(i) else { break };
                let site = file.file_stem().unwrap_or_default().to_string_lossy().to_string();
                let list: Vec<serde_json::Value> = serde_json::from_str(&std::fs::read_to_string(file).unwrap_or_default()).unwrap_or_default();
                for r in &list {
                    let url = r["url"].as_str().unwrap_or("/");
                    let method = r["method"].as_str().unwrap_or("GET");
                    let body = r["data"].as_str().unwrap_or("");
                    let headers: Vec<(&[u8], &[u8])> = r["headers"].as_object().into_iter().flatten().filter_map(|(n, v)| Some((n.as_bytes(), v.as_str()?.as_bytes()))).collect();
                    let header = |name: &str| r["headers"].as_object().and_then(|h| h.iter().find(|(n, _)| n.eq_ignore_ascii_case(name))).and_then(|(_, v)| v.as_str()).unwrap_or("");
                    let origin = Origin { uri: url, host: header("host"), ..Default::default() };
                    let mut hits = vec![engine::inspect(&model, &tuning, None, &origin, Part::Head { headers: headers.iter().copied() })];
                    if !body.is_empty() && method != "GET" {
                        let content_type = Some(header("content-type").as_bytes()).filter(|c| !c.is_empty());
                        let part: Part<'_, std::iter::Empty<(&[u8], &[u8])>> = Part::Body { content_type, data: body.as_bytes() };
                        hits.push(engine::inspect(&model, &tuning, None, &origin, part));
                    }
                    let Some(hit) = hits.into_iter().flatten().max_by(|a, b| a.final_score.total_cmp(&b.final_score)) else { continue };
                    if hit.threat < ThreatLevel::Low {
                        continue;
                    }
                    let line = serde_json::json!({
                        "site": site,
                        "method": method,
                        "url": url.chars().take(300).collect::<String>(),
                        "content_type": header("content-type"),
                        "score": hit.final_score,
                        "threat": hit.threat.name(),
                        "location": hit.location,
                        "param": hit.param,
                        "attack_types": hit.finding.attack_types,
                        "keywords": hit.finding.keywords,
                        "value": String::from_utf8_lossy(&hit.finding.scan.unescaped_line).chars().take(400).collect::<String>(),
                    });
                    use std::io::Write;
                    writeln!(out.lock().unwrap(), "{line}").ok();
                }
            });
        }
    });
    Ok(())
}
