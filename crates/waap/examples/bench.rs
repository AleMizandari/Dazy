//! Speed of content inspection on recorded traffic.
//!
//!     cargo run --release -p waf-waap --example bench -- <model> [<dir-or-file>...] [--synthetic N] [--threads N] [--rounds N] [--learning]
//!
//! Every request is judged as the proxy judges it: the headers, then the body
//! on its own. With several threads, all of them share one model and, with
//! `--learning`, one learned state, as the proxy's worker threads do.

use std::path::PathBuf;

// the proxy's allocator, so the numbers are the proxy's
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use waf_waap::engine::{self, Learning, Origin, Part, Tuning};
use waf_waap::indicators::Config;
use waf_waap::model::Model;

struct Request {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: String,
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

fn load(file: &PathBuf) -> Vec<Request> {
    let list: Vec<serde_json::Value> = serde_json::from_str(&std::fs::read_to_string(file).unwrap_or_default()).unwrap_or_default();
    list.iter()
        .map(|r| Request {
            method: r["method"].as_str().unwrap_or("GET").to_string(),
            url: r["url"].as_str().unwrap_or("/").to_string(),
            headers: r["headers"].as_object().into_iter().flatten().filter_map(|(n, v)| Some((n.clone(), v.as_str()?.to_string()))).collect(),
            body: r["data"].as_str().unwrap_or("").to_string(),
        })
        .collect()
}

/// Traffic in which no request part repeats, as an attacker would send it, so
/// the clean cache cannot help; one request in twenty carries an attack.
fn synthetic(count: usize) -> Vec<Request> {
    const ATTACKS: [&str; 5] = [
        "1' OR '1'='1' -- ",
        "<script>alert(document.cookie)</script>",
        "../../../../etc/passwd",
        "1;cat /etc/shadow",
        "%27%20UNION%20SELECT%20password%20FROM%20users--",
    ];
    (0..count)
        .map(|i| {
            let attack = (i % 20 == 0).then(|| ATTACKS[i / 20 % ATTACKS.len()]);
            let headers = vec![
                ("Host".into(), "shop.example".into()),
                ("User-Agent".into(), format!("Mozilla/5.0 (X11; Linux x86_64) Gecko/{i} Firefox/{}", 100 + i % 40)),
                ("Accept".into(), "text/html,application/json;q=0.9".into()),
                ("Cookie".into(), format!("session={:016x}; cart={}", i.wrapping_mul(0x9e3779b97f4a7c15), i % 977)),
            ];
            if i % 4 == 0 {
                let note = attack.unwrap_or("leave at the door");
                let body = serde_json::json!({ "product": i, "quantity": i % 9, "note": format!("{note} {i}") }).to_string();
                let mut headers = headers;
                headers.push(("Content-Type".into(), "application/json".into()));
                Request { method: "POST".into(), url: format!("/cart/items/{i}"), headers, body }
            } else {
                let search = attack.map_or_else(|| format!("blue+shirt+{i}"), |a| format!("{a}{i}"));
                Request { method: "GET".into(), url: format!("/catalog/{i}?q={search}&page={}", i % 50), headers, body: String::new() }
            }
        })
        .collect()
}

fn judge(model: &Model, tuning: &Tuning, learning: Option<&Learning>, source: &str, r: &Request) -> bool {
    let header = |name: &str| r.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map_or("", |(_, v)| v.as_str());
    let origin = Origin { site: "site", source, user_agent: header("user-agent"), uri: &r.url, host: header("host"), cookie: header("cookie"), ..Default::default() };
    let headers: Vec<(&[u8], &[u8])> = r.headers.iter().map(|(n, v)| (n.as_bytes(), v.as_bytes())).collect();
    let mut found = engine::inspect(model, tuning, learning, &origin, Part::Head { headers: headers.iter().copied() }).is_some();
    if !r.body.is_empty() && r.method != "GET" {
        let content_type = Some(header("content-type").as_bytes()).filter(|c| !c.is_empty());
        let part: Part<'_, std::iter::Empty<(&[u8], &[u8])>> = Part::Body { content_type, data: r.body.as_bytes() };
        found |= engine::inspect(model, tuning, learning, &origin, part).is_some();
    }
    found
}

fn main() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let model = Model::load(&args.next().ok_or("usage: bench <model> [<dir-or-file>...] [--synthetic N] [--threads N] [--rounds N] [--learning]")?)?;
    let (mut inputs, mut threads, mut rounds, mut learn, mut generated) = (Vec::new(), 1usize, 1usize, false, 0usize);
    let number = |args: &mut dyn Iterator<Item = String>, flag: &str| args.next().and_then(|n| n.parse().ok()).ok_or(format!("{flag} needs a number"));
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--threads" => threads = number(&mut args, "--threads")?,
            "--rounds" => rounds = number(&mut args, "--rounds")?,
            "--synthetic" => generated = number(&mut args, "--synthetic")?,
            "--learning" => learn = true,
            path if std::path::Path::new(path).exists() => files(&PathBuf::from(path), &mut inputs),
            path => return Err(format!("no such file: {path}")),
        }
    }
    let mut requests: Vec<Request> = inputs.iter().flat_map(load).collect();
    requests.extend(synthetic(generated));
    if requests.is_empty() {
        return Err("no requests: give recorded traffic or --synthetic N".into());
    }
    let bytes: usize = requests.iter().map(|r| r.url.len() + r.body.len() + r.headers.iter().map(|(n, v)| n.len() + v.len()).sum::<usize>()).sum();
    let tuning = Tuning::default();
    let learning = learn.then(|| Learning::new(&model, Config::default()).expect("default config"));
    if let Some(l) = &learning {
        l.tick(Duration::ZERO);
    }

    let next = AtomicUsize::new(0);
    let flagged = AtomicUsize::new(0);
    let total = requests.len() * rounds;
    let started = Instant::now();
    std::thread::scope(|scope| {
        for t in 0..threads {
            let (requests, model, tuning, learning, next, flagged) = (&requests, &model, &tuning, learning.as_ref(), &next, &flagged);
            scope.spawn(move || loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= total {
                    break;
                }
                let source = format!("198.18.{}.{}", t, i % 200 + 1);
                if judge(model, tuning, learning, &source, &requests[i % requests.len()]) {
                    flagged.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });
    let wall = started.elapsed().as_secs_f64();
    println!(
        "{} requests ({:.1} MB) x{rounds}, {threads} thread(s), learning {}: {:.2} s, {:.0} req/s, {:.1} us/req/thread, {:.0} MB/s, {} flagged",
        requests.len(),
        bytes as f64 / 1e6,
        if learn { "on" } else { "off" },
        wall,
        total as f64 / wall,
        wall * 1e6 * threads as f64 / total as f64,
        bytes as f64 * rounds as f64 / 1e6 / wall,
        flagged.load(Ordering::Relaxed)
    );
    Ok(())
}
