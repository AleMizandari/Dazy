use super::*;

fn stats() -> Stats {
    Stats::new(StatsConfig { minutes: 10, top: 5, ..StatsConfig::default() })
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
    assert!(minute.took_ms.p50.is_some_and(|p| (2.5..=5.0).contains(&p)), "{:?}", minute.took_ms);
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
    // the median is within the bucket from 0.5 to 1 ms; the slow tail past the last bound
    assert!(q.p50.is_some_and(|p| (0.5..=1.0).contains(&p)), "{q:?}");
    assert_eq!(q.p95, Some(60_000.0));
}

#[test]
fn the_snapshot_is_json() {
    let s = stats();
    s.record(&request("shop", "203.0.113.1", "/"));
    s.tick(60);
    let json = serde_json::to_string(&s.snapshot(5)).unwrap();
    assert!(json.contains("\"site\":\"shop\"") && json.contains("\"unique_ips\":1"), "{json}");
}

#[test]
fn user_agents_come_down_to_a_browser_or_a_program() {
    let mut buf = [0u8; 64];
    for (ua, seen) in [
        ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "Chrome 131 · macOS"),
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1", "Safari 18 · iOS"),
        ("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0", "Firefox 133 · Windows"),
        ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0", "Edge 131 · Windows"),
        ("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "Googlebot"),
        ("curl/8.5.0", "curl/8.5"),
        ("python-requests/2.32.3", "python-requests/2.32"),
        ("", ""),
    ] {
        assert_eq!(browser(ua, &mut buf), seen);
    }
}

#[test]
fn what_the_charts_count_and_the_breakdowns_of_what_was_stopped() {
    let s = stats();
    s.record(&Request { action: "waf-blocked", attacks: &["SQL Injection".to_string()], found_in: "query", ..request("shop", "198.51.100.7", "/search") });
    s.record(&Request { action: "shield-throttled", shield: "ip-rate", ja4: "t13d", ..request("shop", "198.51.100.8", "/") });
    s.record(&Request { rules: "log-old", visitor: "automated", client: "Python requests", bot_score: Some(4), ..request("shop", "203.0.113.1", "/") });
    s.record(&Request { cache: "hit", bytes: 500, ..request("shop", "203.0.113.1", "/app.js") });
    s.record(&Request { cache: "miss", origin: Some(Duration::from_millis(9)), ..request("shop", "203.0.113.1", "/product/7") });
    s.tick(600);
    let r = s.report(Some("shop"), Range::Hour);
    let kind = |k: Kind| r.kinds[k as usize];
    assert_eq!((kind(Kind::Mitigated), kind(Kind::Waf), kind(Kind::Shield), kind(Kind::Logged)), (2, 1, 1, 1));
    assert_eq!((kind(Kind::Cached), kind(Kind::Uncached), kind(Kind::Automated), kind(Kind::Human)), (1, 1, 1, 4));
    assert_eq!(r.cached_bytes, 500);
    let top = |dim: &str| r.top.get(dim).map(|k| k.counts.clone()).unwrap_or_default();
    assert_eq!(top("attack_ip"), [("198.51.100.7".to_string(), 1)]);
    assert_eq!(top("attack_path"), [("/search".to_string(), 1)]);
    assert_eq!(top("found_in"), [("query".to_string(), 1)]);
    assert_eq!(top("shield_ja4"), [("t13d".to_string(), 1)]);
    assert_eq!(top("auto_client"), [("Python requests".to_string(), 1)]);
    assert_eq!(top("score"), [("1-9".to_string(), 1)]);
    assert_eq!(top("hit_path"), [("/app.js".to_string(), 1)]);
    assert_eq!(top("miss_path"), [("/product/{id}".to_string(), 1)]);
    assert_eq!(r.points.last().unwrap().requests, 5);
    let view = r.view(5);
    assert_eq!(view.unique_ips, 3);
    assert!(view.sent_ms.p50.is_some() && view.cached_ms.p50.is_some());
}

#[test]
fn hours_go_to_disk_and_come_back_for_the_day() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = StatsConfig { top: 5, dir: Some(dir.path().to_string_lossy().into()), ..StatsConfig::default() };
    let s = Stats::new(cfg.clone());
    let start = 1_000 * 3600;
    // three hours, a request every 18 minutes: ten in all
    for minute in 0..180u64 {
        if minute % 18 == 0 {
            s.record(&request("shop", "203.0.113.1", "/"));
        }
        s.tick(start + minute * 60);
    }
    s.tick(start + 180 * 60);
    let done = s.take_hours();
    assert_eq!(done.iter().map(|h| h.at).collect::<Vec<_>>(), [start, start + 3600, start + 7200]);
    hours::write(&cfg, done, start + 180 * 60).unwrap();
    s.record(&request("shop", "203.0.113.2", "/"));
    s.tick(start + 181 * 60);
    let day = s.report(Some("shop"), Range::Day);
    assert_eq!(day.requests, 11, "three hours from disk and the hour under way");
    assert_eq!(day.step, 600);
    let all = s.report(None, Range::Day);
    assert_eq!(all.sites.get("shop").map(|t| t.requests), Some(11));
    assert_eq!(hours::totals(&cfg, start, start + 3 * 3600).get(hours::ALL).map(|t| t.requests), Some(10));
}

#[test]
fn a_restart_keeps_the_hour_under_way() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = StatsConfig { top: 5, dir: Some(dir.path().to_string_lossy().into()), ..StatsConfig::default() };
    let start = 1_000 * 3600;
    let stopping = Stats::new(cfg.clone());
    for minute in [5u64, 20] {
        stopping.record(&request("shop", "203.0.113.1", "/"));
        stopping.tick(start + minute * 60);
    }
    // counted in the second the proxy stops, and not yet ticked
    stopping.record(&request("shop", "203.0.113.1", "/"));
    stopping.finish(start + 20 * 60 + 30);
    hours::write(&cfg, stopping.take_hours(), start + 20 * 60 + 30).unwrap();

    let started = Stats::new(cfg.clone());
    started.record(&request("shop", "203.0.113.2", "/"));
    started.tick(start + 21 * 60);
    assert_eq!(started.report(Some("shop"), Range::Day).requests, 4, "what the stopped instance saw of the hour, and since");
    assert_eq!(started.report(None, Range::Day).sites.get("shop").map(|t| t.requests), Some(4));
    started.tick(start + 3600);
    hours::write(&cfg, started.take_hours(), start + 3600).unwrap();
    assert_eq!(hours::totals(&cfg, start, start + 3600).get(hours::ALL).map(|t| t.requests), Some(4));
    assert_eq!(started.report(Some("shop"), Range::Day).requests, 4, "the hour is not counted twice once it is over");
}

#[test]
fn reports_of_two_servers_add_up() {
    let a = stats();
    let b = stats();
    a.record(&request("shop", "203.0.113.1", "/a"));
    b.record(&request("shop", "203.0.113.1", "/b"));
    b.record(&request("shop", "203.0.113.2", "/b"));
    a.tick(600);
    b.tick(600);
    let mut sum = a.report(Some("shop"), Range::Hour);
    sum.merge(b.report(Some("shop"), Range::Hour), 5);
    let view = sum.view(5);
    assert_eq!((view.requests, view.unique_ips), (3, 2), "the same address on two servers counts once");
    assert_eq!(view.top["path"][0].value, "/b");
    assert_eq!(view.points.iter().map(|p| p.requests).sum::<u64>(), 3);
}

#[test]
fn the_busiest_second_is_the_same_in_every_range() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = StatsConfig { dir: Some(dir.path().to_string_lossy().into()), ..StatsConfig::default() };
    let (a, b) = (Stats::new(cfg.clone()), stats());
    let start = 1_000 * 3600;
    let peak = |r: &Report| r.view(5).peak.map(|p| (p.at, p.requests));
    // a burst within a quiet minute: 40 on one server and 30 on the other in
    // the same second, and 50 on one alone in another
    let burst = |s: &Stats, at: u64, n: usize| {
        for _ in 0..n {
            s.record(&request("shop", "203.0.113.1", "/"));
        }
        s.tick(at);
    };
    for second in 0..60 {
        burst(&a, start + second, match second { 20 => 40, 30 => 50, _ => 1 });
        burst(&b, start + second, if second == 20 { 30 } else { 1 });
    }
    for range in [Range::Live, Range::Hour, Range::Day, Range::Week] {
        let mut sum = a.report(Some("shop"), range);
        assert_eq!(peak(&sum), Some((start + 30, 50)), "{range:?}");
        sum.merge(b.report(Some("shop"), range), 5);
        assert_eq!(peak(&sum), Some((start + 20, 70)), "{range:?}: added up second by second");
        assert!(sum.view(5).points.iter().all(|p| p.busiest.is_empty()), "the dashboard gets the peak alone");
    }
    // and once the hour is on disk
    a.tick(start + 2 * 3600);
    hours::write(&cfg, a.take_hours(), start + 2 * 3600).unwrap();
    assert_eq!(peak(&a.report(Some("shop"), Range::Day)), Some((start + 30, 50)));
    assert_eq!(peak(&a.report(None, Range::Week)), Some((start + 30, 50)));
    assert_eq!(peak(&a.report(Some("shop"), Range::Live)), None);
}

#[test]
fn a_late_tick_is_no_peak() {
    let s = stats();
    for (at, n) in [(600, 10), (601, 10), (604, 31)] {
        for _ in 0..n {
            s.record(&request("shop", "203.0.113.1", "/"));
        }
        s.tick(at);
    }
    let live = s.report(Some("shop"), Range::Live);
    assert_eq!(live.points.iter().map(|p| (p.at, p.requests)).collect::<Vec<_>>(), [(600, 10), (601, 10), (602, 10), (603, 10), (604, 11)]);
    assert_eq!(s.report(Some("shop"), Range::Hour).view(5).peak.map(|p| p.requests), Some(11));
}

#[test]
fn hours_written_before_peaks_were_kept_give_their_busiest_minute() {
    let old = r#"{"at":600,"requests":600,"bytes":0,"kinds":[0,0,0,0,0,0,0,0,0,0,0,0]}"#;
    let mut report = Report { step: 60, points: vec![serde_json::from_str(old).unwrap()], ..Report::default() };
    assert_eq!(report.view(5).peak.map(|p| (p.at, p.requests)), Some((600, 10)));
    report.coarser(600);
    assert_eq!(report.view(5).peak.map(|p| (p.at, p.requests)), Some((600, 10)));
}
