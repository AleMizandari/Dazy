//! Times content inspection on requests built to be expensive: deep nesting,
//! input that makes regular expressions backtrack, chains of encodings and
//! thousands of parameters. Prints the time each one takes, worst first, so a
//! single request that costs far more than ordinary traffic shows up.
//!
//!     cargo run --release -p waf-waap --example worst_case -- <model> [size in KB, default 64]

use std::time::Instant;
use waf_waap::engine::{Inspector, Tuning};
use waf_waap::model::Model;

fn repeat(unit: &str, size: usize) -> Vec<u8> {
    unit.as_bytes().iter().copied().cycle().take(size).collect()
}

fn nested(open: &str, close: &str, size: usize) -> Vec<u8> {
    let depth = size / (open.len() + close.len());
    let mut out = open.repeat(depth).into_bytes();
    out.extend_from_slice(close.repeat(depth).as_bytes());
    out
}

fn main() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let model = Model::load(&args.next().ok_or("usage: worst_case <model> [size in KB]")?)?;
    let size = args.next().and_then(|kb| kb.parse::<usize>().ok()).unwrap_or(64) * 1024;
    let tuning = Tuning::default();
    let base64_chain = {
        let mut value = b"' OR 1=1--".to_vec();
        while value.len() < size / 2 {
            value = base64(&value);
        }
        value
    };
    let cases: Vec<(&str, &str, Vec<u8>)> = vec![
        ("parentheses", "text/plain", repeat("((((", size)),
        ("open tags", "text/html", repeat("<a <a <a ", size)),
        ("quotes and pipes", "text/plain", repeat("'||'", size)),
        ("backslashes", "text/plain", repeat("\\\\\\", size)),
        ("percent chains", "text/plain", repeat("%25%25%25", size)),
        ("html entities", "text/plain", repeat("&amp;&#x26;&lt;", size)),
        ("lookups", "text/plain", repeat("${${${${", size)),
        ("sql words", "text/plain", repeat("select union or and from where ", size)),
        ("long word", "text/plain", repeat("a", size)),
        ("random printable", "text/plain", (0..size).map(|i| (33 + (i * 7919 + i / 13) % 94) as u8).collect()),
        ("nested json arrays", "application/json", nested("[", "]", size)),
        ("nested json objects", "application/json", nested("{\"a\":", "}", size)),
        ("nested xml", "application/xml", nested("<a>", "</a>", size)),
        ("xml attributes", "application/xml", { let mut x = b"<a ".to_vec(); x.extend(repeat("b=\"c\" ", size)); x.extend_from_slice(b"/>"); x }),
        ("many form fields", "application/x-www-form-urlencoded", repeat("a=1&", size)),
        ("many json keys", "application/json", { let mut x = b"{".to_vec(); x.extend(repeat("\"a\":1,", size)); x.extend_from_slice(b"\"z\":0}"); x }),
        ("multipart parts", "multipart/form-data; boundary=XyZ", repeat("--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nb\r\n", size)),
        ("base64 chain", "text/plain", base64_chain),
        ("nested protobuf", "application/x-protobuf", nested_protobuf(size)),
        ("semicolons", "text/plain", repeat("a;b|c;", size)),
        // what ordinary uploads look like
        ("random bytes (a file)", "application/octet-stream", (0..size).map(|i| ((i as u64).wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407) >> 56) as u8).collect()),
        ("plain text (a document)", "text/plain", repeat("The quick brown fox jumps over the lazy dog. ", size)),
        ("csv rows", "text/csv", repeat("2024-10-01,ACME Corp,1200.50,paid\n", size)),
    ];
    let mut timings = Vec::new();
    for (name, content_type, body) in &cases {
        let started = Instant::now();
        let mut inspector = Inspector::new(&model, &tuning, "/");
        let headers = [(&b"Content-Type"[..], content_type.as_bytes())];
        inspector.head(b"/", headers.iter().copied());
        body.chunks(16 * 1024).for_each(|chunk| inspector.body(chunk));
        inspector.end_body();
        let verdict = inspector.into_worst().map_or("clean".to_string(), |hit| format!("{:?} {:.1}", hit.threat, hit.final_score));
        timings.push((started.elapsed(), *name, body.len(), verdict));
    }
    // the same values in the URL and in a cookie, where they are read differently
    for (name, _, body) in cases.iter().take(10) {
        let value: String = body.iter().take(8 * 1024).map(|c| format!("%{c:02X}")).collect();
        let uri = format!("/?q={value}");
        let cookie = format!("c={}", String::from_utf8_lossy(&body[..body.len().min(8 * 1024)]).replace(';', "%3B"));
        let started = Instant::now();
        let mut inspector = Inspector::new(&model, &tuning, "/");
        let headers = [(&b"Cookie"[..], cookie.as_bytes())];
        inspector.head(uri.as_bytes(), headers.iter().copied());
        let verdict = inspector.into_worst().map_or("clean".to_string(), |hit| format!("{:?} {:.1}", hit.threat, hit.final_score));
        timings.push((started.elapsed(), Box::leak(format!("{name} (url + cookie)").into_boxed_str()), uri.len() + cookie.len(), verdict));
    }
    timings.sort_by_key(|t| std::cmp::Reverse(t.0));
    println!("{:<38} {:>9} {:>11}  verdict", "request", "bytes", "time");
    for (elapsed, name, bytes, verdict) in timings {
        println!("{name:<38} {bytes:>9} {:>9.1}ms  {verdict}", elapsed.as_secs_f64() * 1000.0);
    }
    Ok(())
}

fn base64(data: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(data.len() * 4 / 3 + 4);
    for chunk in data.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..4 {
            out.push(if i <= chunk.len() { ALPHABET[(n >> (18 - 6 * i) & 63) as usize] } else { b'=' });
        }
    }
    out
}

fn nested_protobuf(size: usize) -> Vec<u8> {
    let mut message = b"\x12\x0a' or 1=1--\x00\x00".to_vec();
    while message.len() < size {
        let mut outer = vec![0x1a];
        let mut len = message.len();
        while len >= 0x80 {
            outer.push((len as u8 & 0x7f) | 0x80);
            len >>= 7;
        }
        outer.push(len as u8);
        outer.extend_from_slice(&message);
        message = outer;
    }
    message
}
