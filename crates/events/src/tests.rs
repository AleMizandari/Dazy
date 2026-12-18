use super::*;

/// A folder of its own, removed when the test is done.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("waf-events-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        Self(path)
    }

    fn config(&self) -> EventsConfig {
        EventsConfig { dir: self.0.to_string_lossy().into_owned(), node: "test".into(), ..EventsConfig::default() }
    }

    fn read(&self) -> Vec<Record> {
        let mut records = Vec::new();
        for path in files(&self.0).unwrap() {
            let mut reader = Reader::open(&path).unwrap();
            while let Some(record) = reader.read().unwrap() {
                records.push(record);
            }
        }
        records
    }

    fn size(&self) -> u64 {
        files(&self.0).unwrap().iter().map(|f| std::fs::metadata(f).unwrap().len()).sum()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn passed(path: &str) -> Event<'_> {
    Event { site: "shop", host: "shop.test", method: "GET", path, status: 200, action: "passed", ..Event::default() }
}

#[test]
fn a_request_is_read_back_as_it_was_recorded() {
    let dir = Dir::new("round-trip");
    let events = Events::start(dir.config()).unwrap();
    let attacks = ["sql injection".to_string(), "xss".to_string()];
    let keywords = ["select".to_string(), "union".to_string()];
    events.record(&Event {
        site: "shop",
        host: "shop.test",
        method: "POST",
        path: "/api/cart",
        status: 403,
        tls: true,
        http2: true,
        page: false,
        received: 512,
        sent: 1024,
        ip: Some("192.0.2.7".parse().unwrap()),
        country: "GE",
        asn: 64500,
        threat: 80,
        ja3: "ja3",
        ja4: "t13d1516h2_8daaf6152771_02713d6af862",
        h2: "1:65536;4:6291456|15663105|0|m,a,s,p",
        client: "Chromium",
        user_agent: "Mozilla/5.0",
        referer: "https://shop.test/",
        visitor: "likely-automated",
        bot_score: Some(12),
        bot: "tls-mismatch",
        bot_name: "GPTBot",
        bot_category: "ai-crawler",
        signals: "tls-mismatch,datacenter",
        action: "waf-blocked",
        shield: "rate",
        rules: "r1,r2",
        attacks: &attacks,
        waf_score: 91,
        waf_location: "body",
        waf_param: "q",
        behaviour: "scan",
        sensor: "automation",
        sensor_findings: "webdriver+signals-missing",
        cache: "dynamic",
        challenge: "abc123",
        error: "refused",
        took: Some(Duration::from_micros(1500)),
        origin: None,
        query: "q=shoes&Token=abc&flag&api_key=1",
        content_type: "application/json",
        accept: "*/*",
        accept_language: "en-GB,en;q=0.9",
        accept_encoding: "gzip, br",
        fetch: ["same-origin", "", "empty"],
        headers: Some(&["host", "user-agent", "accept"]),
        cookie: "sid=abc123; theme=dark;  cart=a=b",
        waf_keywords: &keywords,
        waf_value: "1 union select",
        response_type: "text/html",
    });
    events.record(&Event { ip: Some("2001:db8::1".parse().unwrap()), ..passed("/") });
    events.flush();

    let records = dir.read();
    assert_eq!(records.len(), 2);
    let r = &records[0];
    assert_eq!((r.node.as_str(), r.weight, r.status, r.tls, r.http2, r.page), ("test", 1, 403, true, true, false));
    assert_eq!((r.site.as_str(), r.host.as_str(), r.method.as_str(), r.path.as_str()), ("shop", "shop.test", "POST", "/api/cart"));
    assert_eq!((r.received, r.sent, r.asn, r.threat, r.country.as_str()), (512, 1024, 64500, 80, "GE"));
    assert_eq!(r.ip, Some("192.0.2.7".parse().unwrap()));
    assert_eq!((r.ja3.as_str(), r.ja4.as_str(), r.client.as_str()), ("ja3", "t13d1516h2_8daaf6152771_02713d6af862", "Chromium"));
    assert_eq!(r.h2, "1:65536;4:6291456|15663105|0|m,a,s,p");
    assert_eq!((r.user_agent.as_str(), r.referer.as_str(), r.visitor.as_str()), ("Mozilla/5.0", "https://shop.test/", "likely-automated"));
    assert_eq!((r.bot_score, r.bot.as_str(), r.signals.as_str()), (Some(12), "tls-mismatch", "tls-mismatch,datacenter"));
    assert_eq!((r.bot_name.as_str(), r.bot_category.as_str()), ("GPTBot", "ai-crawler"));
    assert_eq!((r.action.as_str(), r.shield.as_str(), r.rules.as_str()), ("waf-blocked", "rate", "r1,r2"));
    assert_eq!((r.attacks.as_str(), r.waf_score, r.waf_location.as_str(), r.waf_param.as_str()), ("sql injection,xss", 91, "body", "q"));
    assert_eq!((r.behaviour.as_str(), r.sensor.as_str(), r.sensor_findings.as_str()), ("scan", "automation", "webdriver+signals-missing"));
    assert_eq!((r.cache.as_str(), r.challenge.as_str(), r.error.as_str()), ("dynamic", "abc123", "refused"));
    assert_eq!((r.took_us, r.origin_us), (Some(1500), None));
    assert_eq!((r.query.as_str(), r.content_type.as_str(), r.accept.as_str()), ("q=shoes&Token=*&flag&api_key=*", "application/json", "*/*"));
    assert_eq!((r.accept_language.as_str(), r.accept_encoding.as_str(), r.fetch.as_str()), ("en-GB,en;q=0.9", "gzip, br", "same-origin/-/empty"));
    assert_eq!((r.headers.as_str(), r.cookies.as_str(), r.response_type.as_str()), ("host,user-agent,accept", "sid,theme,cart", "text/html"));
    assert_eq!((r.waf_keywords.as_str(), r.waf_value.as_str()), ("select union", "1 union select"));
    assert!(r.time > 1_700_000_000_000);

    let r = &records[1];
    assert_eq!((r.path.as_str(), r.bot_score, r.took_us, r.bot_name.as_str()), ("/", None, None, ""));
    assert_eq!(r.ip, Some("2001:db8::1".parse().unwrap()));
    assert_eq!(events.counts().written, 2);
}

#[test]
fn a_record_from_before_bots_were_named_reads_with_no_bot() {
    let mut buf = Vec::new();
    encode(&mut buf, &Event { bot_name: "GPTBot", bot_category: "ai-crawler", response_type: "text/html", ..passed("/") }, 1, 1);
    let r = decode(&buf[2..], "test");
    assert_eq!((r.bot_name.as_str(), r.bot_category.as_str()), ("GPTBot", "ai-crawler"));
    // as an older proxy wrote it: the record ends with the response's type
    let older = &buf[2..buf.len() - 2 - "GPTBot".len() - "ai-crawler".len()];
    let r = decode(older, "test");
    assert_eq!((r.response_type.as_str(), r.bot_name.as_str(), r.bot_category.as_str()), ("text/html", "", ""));
}

#[test]
fn long_values_are_cut_not_refused() {
    let dir = Dir::new("long");
    let events = Events::start(dir.config()).unwrap();
    let path = format!("/{}", "é".repeat(5000));
    let agent = "a".repeat(5000);
    let attacks: Vec<String> = (0..100).map(|i| format!("attack-{i}")).collect();
    // every string past its limit: the record must still fit a buffer
    let long = Event {
        site: &agent,
        host: &agent,
        h2: &agent,
        client: &agent,
        signals: &agent,
        rules: &agent,
        waf_param: &agent,
        behaviour: &agent,
        sensor_findings: &agent,
        user_agent: &agent,
        attacks: &attacks,
        error: &agent,
        referer: &agent,
        query: &agent,
        content_type: &agent,
        accept: &agent,
        accept_language: &agent,
        accept_encoding: &agent,
        fetch: [&agent, &agent, &agent],
        headers: Some(&[agent.as_str(), agent.as_str()]),
        cookie: &agent,
        waf_keywords: &attacks,
        waf_value: &agent,
        response_type: &agent,
        ..passed(&path)
    };
    let mut buf = Vec::new();
    encode(&mut buf, &long, 1, 1);
    assert!(buf.len() <= MAX_RECORD, "{}", buf.len());
    events.record(&long);
    events.flush();
    let records = dir.read();
    let r = &records[0];
    assert_eq!((r.query.len(), r.headers.len(), r.waf_value.len(), r.response_type.len()), (1024, 512, 512, 64));
    assert!(r.fetch.len() <= 64 && r.cookies.len() <= 256 && r.waf_keywords.len() <= 512);
    assert!(r.path.len() <= 1024 && r.path.len() > 1000 && r.path.starts_with("/é"), "{}", r.path.len());
    assert_eq!((r.user_agent.len(), r.referer.len(), r.error.len()), (512, 512, 256));
    assert!(r.attacks.len() <= 256 && r.attacks.starts_with("attack-0,attack-1,"));
}

#[test]
fn a_shorter_record_of_an_older_version_still_reads() {
    let mut buf = Vec::new();
    encode(&mut buf, &Event { cache: "hit", error: "late", response_type: "text/css", ..passed("/old") }, 5, 1);
    let whole = decode(&buf[2..], "n");
    assert_eq!((whole.cache.as_str(), whole.error.as_str(), whole.response_type.as_str()), ("hit", "late", "text/css"));
    // as it was written before the query and the fields after it were kept
    let before = decode(&buf[2..buf.len() - 24], "n");
    assert_eq!((before.error.as_str(), before.query.as_str(), before.response_type.as_str()), ("late", "", ""));
    // and without its last two strings before those ("" for the challenge, then the error)
    let older = decode(&buf[2..buf.len() - 30], "n");
    assert_eq!((older.path.as_str(), older.cache.as_str(), older.error.as_str()), ("/old", "hit", ""));
    // and a longer one, from a newer version, by its first fields
    buf.extend_from_slice(b"\x05later");
    assert_eq!(decode(&buf[2..], "n"), whole);
}

#[test]
fn ordinary_requests_are_sampled_and_the_rest_always_kept() {
    let dir = Dir::new("sample");
    let events = Events::start(EventsConfig { sample: 10, ..dir.config() }).unwrap();
    for i in 0..1000 {
        events.record(&passed("/"));
        if i % 100 == 0 {
            events.record(&Event { action: "blocked", status: 403, ..passed("/admin") });
        }
    }
    events.flush();
    let records = dir.read();
    let blocked: Vec<_> = records.iter().filter(|r| r.action == "blocked").collect();
    let ordinary: Vec<_> = records.iter().filter(|r| r.action == "passed").collect();
    assert_eq!(blocked.len(), 10);
    assert!(blocked.iter().all(|r| r.weight == 1));
    assert_eq!(ordinary.len(), 100);
    // each stands for ten, so the total is still right
    assert_eq!(ordinary.iter().map(|r| u64::from(r.weight)).sum::<u64>(), 1000);
    assert_eq!(events.counts().sampled_out, 900);
}

#[test]
fn the_files_never_take_more_disk_than_allowed() {
    let dir = Dir::new("cap");
    // incompressible paths, so the files really grow
    let cfg = EventsConfig { file_bytes: 256 << 10, max_bytes: 1 << 20, ..dir.config() };
    let events = Events::start(cfg).unwrap();
    let mut seed = 0x9e3779b97f4a7c15u64;
    let mut path = String::new();
    for i in 0..60_000u32 {
        path.clear();
        path.push('/');
        for _ in 0..12 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            path.push_str(&format!("{seed:016x}"));
        }
        events.record(&passed(&path));
        if i % 2000 == 0 {
            events.flush();
            assert!(dir.size() <= (1 << 20) + (128 << 10), "{} bytes on disk", dir.size());
        }
    }
    events.flush();
    let counts = events.counts();
    assert_eq!((counts.written, counts.dropped, counts.failed), (60_000, 0, 0));
    assert!(counts.bytes > 4 << 20, "the flood was larger than the cap: {}", counts.bytes);
    assert!(dir.size() <= (1 << 20) + (128 << 10), "{} bytes on disk", dir.size());
    // the newest events are the ones still there
    let records = dir.read();
    assert!(records.len() < 60_000 && records.last().unwrap().path == path);
}

#[test]
fn a_writer_that_cannot_keep_up_costs_events_not_time() {
    let dir = Dir::new("slow");
    let events = Events::start_with(dir.config(), 4).unwrap();
    let agent = "a".repeat(512);
    let total = 400_000u64;
    let started = Instant::now();
    {
        // the writer stands still for as long as this is held
        let _held = lock(&events.shared.gate);
        for _ in 0..total {
            events.record(&Event { user_agent: &agent, ..passed("/") });
        }
    }
    let took = started.elapsed();
    events.flush();
    let c = events.counts();
    assert_eq!(c.recorded, total, "{c:?}");
    assert_eq!(c.written + c.dropped, total, "{c:?}");
    // all but the few buffers the queue and the threads hold
    assert!(c.dropped > total * 9 / 10, "{c:?}");
    assert!(took < Duration::from_secs(5), "recording waited: {took:?}");
    // memory held is the buffers in use and a bounded few to spare
    assert!(lock(&events.shared.spare).len() <= events.shared.shards.len() * 2);
}

#[test]
fn a_failed_write_is_reported_and_writing_resumes() {
    let dir = Dir::new("failed");
    // a new file for every block, so a missing folder is noticed at once
    let events = Events::start(EventsConfig { file_bytes: 1, ..dir.config() }).unwrap();
    events.record(&passed("/one"));
    events.flush();
    std::fs::remove_dir_all(&dir.0).unwrap();
    events.record(&passed("/two"));
    events.flush();
    assert_eq!((events.counts().written, events.counts().failed), (1, 1));
    assert!(events.take_error().is_some());
    assert_eq!(events.take_error(), None);

    std::fs::create_dir_all(&dir.0).unwrap();
    std::thread::sleep(SWEEP + Duration::from_millis(200));
    events.record(&passed("/three"));
    events.flush();
    assert_eq!(dir.read().iter().map(|r| r.path.as_str()).collect::<Vec<_>>(), ["/three"]);
    assert_eq!(events.counts().failed, 1);
}

#[test]
fn a_reader_stops_at_a_half_written_block_and_goes_on_when_it_is_whole() {
    let dir = Dir::new("follow");
    let events = Events::start(dir.config()).unwrap();
    events.record(&passed("/one"));
    events.flush();
    let path = files(&dir.0).unwrap().pop().unwrap();
    let mut reader = Reader::open(&path).unwrap();
    assert_eq!(reader.read().unwrap().unwrap().path, "/one");
    assert!(reader.read().unwrap().is_none());

    events.record(&passed("/two"));
    events.flush();
    let whole = std::fs::read(&path).unwrap();
    // as a reader would find it part-way through the write
    std::fs::write(&path, &whole[..whole.len() - 5]).unwrap();
    assert!(reader.read().unwrap().is_none());
    std::fs::write(&path, &whole).unwrap();
    assert_eq!(reader.read().unwrap().unwrap().path, "/two");
    assert!(reader.read().unwrap().is_none());
}

#[test]
fn files_of_an_earlier_run_count_towards_the_limit() {
    let dir = Dir::new("restart");
    for path in ["/first", "/second"] {
        let events = Events::start(dir.config()).unwrap();
        events.record(&passed(path));
        events.flush();
    }
    assert_eq!(files(&dir.0).unwrap().len(), 2);
    assert_eq!(dir.read().iter().map(|r| r.path.as_str()).collect::<Vec<_>>(), ["/first", "/second"]);
}

#[test]
fn settings_are_checked() {
    assert!(EventsConfig::default().validate().is_ok());
    let bad = [
        EventsConfig { dir: String::new(), ..Default::default() },
        EventsConfig { file_bytes: 1000, ..Default::default() },
        EventsConfig { max_bytes: 64 << 20, ..Default::default() },
        EventsConfig { sample: 0, ..Default::default() },
        EventsConfig { node: "x".repeat(65), ..Default::default() },
    ];
    for cfg in bad {
        assert!(cfg.validate().is_err(), "{cfg:?}");
    }
}

#[test]
fn a_search_pages_through_what_matches_newest_first() {
    let dir = Dir::new("search");
    let events = Events::start(dir.config()).unwrap();
    for i in 0..30 {
        let action = if i % 3 == 0 { "blocked" } else { "passed" };
        events.record(&Event { action, rules: if i % 3 == 0 { "block-admin" } else { "" }, ..passed(if i % 2 == 0 { "/a" } else { "/admin/x" }) });
    }
    events.record(&Event { site: "other", ..passed("/a") });
    events.flush();
    let all = dir.read();
    let (from, to) = (all.iter().map(|r| r.time).min().unwrap(), all.iter().map(|r| r.time).max().unwrap() + 1);
    let q = |filters: &[&str], before: Option<u64>| query::Query {
        site: Some("shop".into()),
        from,
        to,
        before,
        filters: filters.iter().map(|f| query::Filter::parse(f).unwrap()).collect(),
        limit: 4,
        step: 60_000,
    };
    let blocked = query::search(&dir.0, &q(&["action:!passed"], None)).unwrap();
    assert_eq!((blocked.total, blocked.events.len(), blocked.more), (10, 4, true));
    assert!(blocked.events.windows(2).all(|w| w[0].time >= w[1].time), "newest first");
    assert_eq!(blocked.steps.iter().sum::<u64>(), 10);
    let under = query::search(&dir.0, &q(&["path:/admin/*", "rule:block-admin"], None)).unwrap();
    assert_eq!(under.total, 5);
    let site = query::search(&dir.0, &q(&[], None)).unwrap();
    assert_eq!(site.total, 30, "the other site's event is not counted");
    let older = query::search(&dir.0, &q(&["action:blocked"], Some(blocked.events[3].time))).unwrap();
    assert!(older.events.iter().all(|r| r.time < blocked.events[3].time));
    assert!(query::Filter::parse("password:x").is_err());
}

fn refused(ip: &str) -> Event<'_> {
    Event { ip: Some(ip.parse().unwrap()), action: "shield-throttled", shield: "ip-rate", status: 429, ..passed("/") }
}

fn weight_of(record: &[u8]) -> u32 {
    u32::from_le_bytes(record[10..14].try_into().unwrap())
}

#[test]
fn a_flood_is_kept_as_one_event_a_window_for_each_network_and_the_rest_counted() {
    let floods = Floods::new(10);
    let (a, a_too, b) = (refused("198.51.100.7"), refused("198.51.100.200"), refused("203.0.113.9"));
    let Flood::Opens(key, None) = floods.see(&a, 0) else { panic!("the first opens a window") };
    let mut first = Vec::new();
    encode(&mut first, &a, 0, 1);
    assert!(floods.open(key, 0, first).is_empty());
    // the same /24 in the same window: only counted
    for ms in 1..1000 {
        assert!(matches!(floods.see(if ms % 2 == 0 { &a } else { &a_too }, ms), Flood::Counted));
    }
    // another network has its own window
    assert!(matches!(floods.see(&b, 500), Flood::Opens(_, None)));
    // what the shield did not refuse is kept as itself
    assert!(matches!(floods.see(&passed("/"), 600), Flood::No));
    // the next one after the window brings the summary of those counted
    let Flood::Opens(_, Some(summary)) = floods.see(&a, 10_000) else { panic!("a new window, after a summary") };
    assert_eq!(weight_of(&summary), 999);
    assert!(matches!(Floods::new(0).see(&a, 0), Flood::No));
}

#[test]
fn a_window_that_ends_quietly_is_summed_up_all_the_same() {
    let floods = Floods::new(10);
    let a = refused("198.51.100.7");
    let Flood::Opens(key, None) = floods.see(&a, 0) else { panic!() };
    let mut first = Vec::new();
    encode(&mut first, &a, 0, 1);
    floods.open(key, 0, first);
    for ms in 1..=41 {
        floods.see(&a, ms);
    }
    assert!(floods.ended(9_999).is_empty());
    let summaries = floods.ended(10_000);
    assert_eq!(summaries.iter().map(|s| weight_of(s)).collect::<Vec<_>>(), [41]);
    assert_eq!(floods.len(), 0);
}

#[test]
fn a_flood_cannot_push_out_the_events_that_matter_and_its_total_stays_exact() {
    let dir = Dir::new("flood");
    let events = Events::start(EventsConfig { flood_window_secs: 1, ..dir.config() }).unwrap();
    for i in 0..50_000u32 {
        let ip = format!("10.{}.{}.{}", i % 7, (i / 7) % 256, i % 250);
        events.record(&refused(&ip));
        if i % 5000 == 0 {
            events.record(&Event { action: "waf-blocked", status: 403, ..passed("/search") });
        }
    }
    // the windows end, and the writer writes what they counted
    std::thread::sleep(std::time::Duration::from_millis(1100));
    events.flush();
    let records = dir.read();
    assert_eq!(records.iter().filter(|r| r.action == "waf-blocked").count(), 10);
    let refusals: Vec<_> = records.iter().filter(|r| r.action == "shield-throttled").collect();
    assert!(refusals.len() <= 2 * 7 * 256, "{} refusals kept", refusals.len());
    assert_eq!(refusals.iter().map(|r| u64::from(r.weight)).sum::<u64>(), 50_000);
    assert!(events.flood_networks() <= FLOOD_NETWORKS);
}

#[test]
fn the_networks_followed_stay_within_their_cap_and_give_back_their_counts() {
    let floods = Floods::new(3600);
    let mut written = 0u64;
    for i in 0..100_000u32 {
        let ip = std::net::Ipv4Addr::from(i << 8);
        let e = Event { ip: Some(ip.into()), action: "shield-dropped", shield: "banned", ..passed("/") };
        for _ in 0..2 {
            match floods.see(&e, u64::from(i)) {
                Flood::Opens(key, summary) => {
                    written += summary.map_or(0, |s| u64::from(weight_of(&s)));
                    let mut record = Vec::new();
                    encode(&mut record, &e, u64::from(i), 1);
                    written += 1;
                    written += floods.open(key, u64::from(i), record).iter().map(|s| u64::from(weight_of(s))).sum::<u64>();
                }
                Flood::Counted => {}
                Flood::No => panic!(),
            }
        }
        assert!(floods.len() <= FLOOD_NETWORKS);
    }
    written += floods.ended(u64::MAX / 2).iter().map(|s| u64::from(weight_of(s))).sum::<u64>();
    assert_eq!(written, 200_000);
}
