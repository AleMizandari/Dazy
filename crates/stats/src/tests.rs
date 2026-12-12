use super::*;

fn stats() -> Stats {
    Stats::new(StatsConfig { file: None, minutes: 10, top: 5 })
}

fn top<'a>(summary: &'a Summary, dim: &str) -> Vec<(&'a str, u64)> {
    summary.top.get(dim).map_or(Vec::new(), |counts| counts.iter().map(|c| (c.value.as_str(), c.count)).collect())
}

fn request<'a>(site: &'a str, ip: &str, path: &'a str) -> Request<'a> {
    Request {
        site,
        host: "shop.example",
        method: "GET",
        path,
        status: 200,
        protocol: "https/h2",
        bytes: 1000,
        page: true,
        ip: Some(ip.parse().unwrap()),
        country: "DE",
        asn: 3320,
        visitor: "likely-human",
        action: "passed",
        took: Some(Duration::from_millis(3)),
        ..Default::default()
    }
}

#[test]
fn requests_are_counted_by_site_and_broken_down() {
    let s = stats();
    s.record(&request("shop", "203.0.113.1", "/product/123"));
    s.record(&request("shop", "203.0.113.1", "/product/456"));
    s.record(&Request { rules: "r1,r2", attacks: &["SQL Injection".to_string()], action: "waf-blocked", status: 403, bot_name: "GPTBot", bot_category: "ai-crawler", ..request("shop", "198.51.100.7", "/search") });
    s.record(&request("", "198.51.100.7", "/"));
    s.handshake("shop", None);
    s.handshake("shop", Some("handshake-rate"));
    s.connection_refused("banned");
    s.tick(600);

    let snap = s.snapshot(10);
    let names: Vec<&str> = snap.sites.iter().map(|site| site.site.as_str()).collect();
    assert_eq!(names, [NETWORK, NO_SITE, "shop"]);
    let shop = &snap.sites[2];
    let minute = &shop.windows[0];
    assert_eq!((minute.requests, minute.bytes, minute.pages, minute.unique_ips), (3, 3000, 3, 2));
    assert_eq!((minute.handshakes, minute.refused), (2, 1));
    assert_eq!(top(minute, "path"), [("/product/{id}", 2), ("/search", 1)]);
    assert_eq!(top(minute, "status"), [("200", 2), ("403", 1)]);
    assert_eq!(top(minute, "asn"), [("AS3320", 3)]);
    assert_eq!(top(minute, "rule"), [("r1", 1), ("r2", 1)]);
    assert_eq!(top(minute, "attack"), [("SQL Injection", 1)]);
    assert_eq!(top(minute, "refused"), [("handshake-rate", 1)]);
    assert_eq!(top(minute, "bot_name"), [("GPTBot", 1)]);
    assert_eq!(top(minute, "bot_category"), [("ai-crawler", 1)]);
    assert!(!minute.top.contains_key("ja4"), "empty values are left out");
    assert_eq!(minute.took_ms.p50, Some(5.0));
    assert_eq!(shop.seconds.last().unwrap().actions.get("waf-blocked"), Some(&1));
    assert_eq!(top(&snap.sites[0].windows[0], "refused"), [("banned", 1)]);
}

#[test]
fn a_flood_of_new_values_stays_within_bounds_and_the_heavy_hitter_shows() {
    let s = stats();
    let paths: Vec<String> = (0..50_000).map(|i| format!("/x{i}")).collect();
    for second in 0..3u64 {
        for (i, path) in paths.iter().enumerate() {
            let ip = format!("10.{}.{}.{}", i >> 16, (i >> 8) & 255, i & 255);
            s.record(&Request { user_agent: path, ..request("shop", &ip, path) });
            if i % 10 == 0 {
                s.record(&request("shop", "203.0.113.66", "/"));
            }
        }
        s.tick(600 + second);
    }
    let history = lock(&s.history);
    let shop = history.sites.get("shop").unwrap();
    for top in &shop.current.tally.dims {
        assert!(top.counts.len() <= 2 * LIVE, "{}", top.counts.len());
    }
    drop(history);
    let minute = &s.snapshot(3).sites[0].windows[0];
    assert_eq!(minute.requests, 165_000);
    assert_eq!(top(minute, "ip")[0], ("203.0.113.66", 15_000));
    let counted: u64 = top(minute, "path").iter().map(|(_, n)| n).sum();
    assert_eq!(counted, 165_000, "what is let go is still counted, as other");
    let ips = minute.unique_ips as f64;
    // the estimate's standard error is 1.04 / sqrt(registers); the hash is seeded
    // at random, so the bound has to hold for every seed and not for most
    let tolerance = 5.0 * 1.04 / (HLL_REGISTERS as f64).sqrt();
    assert!((ips - 50_001.0).abs() / 50_001.0 < tolerance, "{ips}");
}

#[test]
fn minutes_roll_into_windows_and_old_ones_are_forgotten() {
    let s = stats();
    // 15 minutes, a request each; only 10 are kept
    for minute in 0..15u64 {
        s.record(&request("shop", "203.0.113.1", "/"));
        s.tick(6000 + minute * 60);
    }
    let snap = s.snapshot(3);
    let windows: Vec<(usize, u64)> = snap.sites[0].windows.iter().map(|w| (w.minutes, w.requests)).collect();
    // the history keeps 10 minutes, so there is no hour window
    assert_eq!(windows, [(1, 1), (10, 10)]);
    assert!(lock(&s.history).sites.get("shop").unwrap().finished.len() <= 10);
    // a quiet stretch longer than the history leaves nothing behind
    s.tick(6000 + 40 * 60);
    assert_eq!(s.snapshot(3).sites[0].windows[1].requests, 0);
}

#[test]
fn the_live_seconds_are_capped() {
    let s = stats();
    for second in 0..300 {
        s.record(&request("shop", "203.0.113.1", "/"));
        s.tick(second);
    }
    let seconds = &s.snapshot(3).sites[0].seconds;
    assert_eq!(seconds.len(), SECONDS);
    assert_eq!(seconds.last().unwrap().at, 299);
}

#[test]
fn ids_in_paths_are_collapsed() {
    let mut buf = [0u8; 128];
    for (path, shaped) in [
        ("/", "/"),
        ("/product/123", "/product/{id}"),
        ("/u/550e8400-e29b-41d4-a716-446655440000/edit", "/u/{id}/edit"),
        ("/static/app.3f9a2c1b.js", "/static/app.3f9a2c1b.js"),
        ("/t/dGhpc2lzYXRva2VuMTIzNDU2Nzg5", "/t/{id}"),
        ("/search", "/search"),
    ] {
        assert_eq!(shape(path, &mut buf), shaped);
    }
    let long = "/é".repeat(100);
    let shaped = shape(&long, &mut buf);
    assert!(shaped.len() <= 128 && long.starts_with(shaped));
}

#[test]
fn quantiles_come_from_the_buckets() {
    let mut t = Times::default();
    assert_eq!(t.quantile(0.5), None);
    for _ in 0..90 {
        t.add(Duration::from_micros(800));
    }
    for _ in 0..10 {
        t.add(Duration::from_secs(120));
    }
    let q = t.summary();
    assert_eq!((q.p50, q.p95), (Some(1.0), Some(60_000.0)));
}

#[test]
fn the_snapshot_is_json() {
    let s = stats();
    s.record(&request("shop", "203.0.113.1", "/"));
    s.tick(60);
    let json = serde_json::to_string(&s.snapshot(5)).unwrap();
    assert!(json.contains("\"site\":\"shop\"") && json.contains("\"unique_ips\":1"), "{json}");
}
