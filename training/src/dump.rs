//! Writes what the engine saw in each request, one JSON object per line, for
//! models fitted outside this crate (`training/trees`).

use crate::data::Source;
use crate::{each_source, inspect, load_model, tuning};
use std::io::Write;
use waf_waap::model::ThreatLevel;

/// The longest part of a value written out.
const LINE_LIMIT: usize = 2048;

pub fn dump(model_path: &str, out: &str, sources: &[Source]) -> Result<(), String> {
    let model = load_model(model_path)?;
    let tuning = tuning();
    let file = std::fs::File::create(out).map_err(|e| format!("{out}: {e}"))?;
    let file = std::sync::Mutex::new(std::io::BufWriter::new(file));
    each_source(sources, |source| {
        let requests = source.read()?;
        let mut lines = String::new();
        for (request, held_out) in requests.iter().zip(source.held_out(&requests)) {
            let seen = inspect(&model, &tuning, request, true);
            let threat = match seen.threat {
                ThreatLevel::None => 0,
                ThreatLevel::Info => 1,
                ThreatLevel::Low => 2,
                ThreatLevel::Medium => 3,
                ThreatLevel::High => 4,
            };
            let values: Vec<serde_json::Value> = seen
                .scored
                .iter()
                .map(|v| {
                    let line = &v.line[..v.line.len().min(LINE_LIMIT)];
                    serde_json::json!({
                        "loc": v.location, "param": v.param, "kw": v.keywords, "pat": v.patterns,
                        "line": String::from_utf8_lossy(line), "len": v.line.len(),
                        "score": v.score, "floor": v.floor,
                    })
                })
                .collect();
            let row = serde_json::json!({
                "src": source.label(), "attack": source.attacks, "held": held_out,
                "threat": threat, "certain": seen.certain, "values": values,
            });
            lines.push_str(&row.to_string());
            lines.push('\n');
        }
        file.lock().unwrap().write_all(lines.as_bytes()).map_err(|e| format!("{out}: {e}"))
    })?;
    file.into_inner().unwrap().flush().map_err(|e| format!("{out}: {e}"))
}
