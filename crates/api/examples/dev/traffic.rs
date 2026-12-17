//! Made-up traffic for the dev server's analytics: a week of it counted at
//! once, then more every second, with its events, through the same counters
//! and event log a proxy uses.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use waf_events::{Event, Events, EventsConfig};
use waf_stats::{Request, Stats, StatsConfig};

/// A small, quick random number source: what the traffic looks like does not need more.
struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.below(1000) < percent * 10
    }

    /// One of `weighted`, as often as its weight says.
    fn pick<T: Copy>(&mut self, weighted: &[(T, u64)]) -> T {
        let total: u64 = weighted.iter().map(|(_, w)| w).sum();
        let mut n = self.below(total);
        for (value, w) in weighted {
            if n < *w {
                return *value;
            }
            n -= w;
        }
        weighted[0].0
    }
}

const SITES: [(&str, &[&str], u64); 4] = [
    ("example.com", &["example.com", "www.example.com", "static.example.com"], 60),
    ("shop.example.com", &["shop.example.com"], 20),
    ("api-other", &["api.other.org"], 10),
    ("blog.example.net", &["blog.example.net"], 3),
];
const PATHS: [(&str, u64); 10] =
    [("/", 30), ("/product/8812", 20), ("/api/cart", 12), ("/static/app.js", 10), ("/static/app.css", 9), ("/search", 6), ("/login", 3), ("/blog/winter-sale", 4), ("/images/logo.svg", 6), ("/fonts/inter.woff2", 5)];
const COUNTRIES: [(&str, u64); 8] = [("US", 34), ("DE", 17), ("GE", 10), ("NL", 8), ("GB", 5), ("FR", 4), ("RU", 3), ("SG", 2)];
const ASNS: [(u32, u64); 8] = [(7922, 20), (3320, 13), (16509, 9), (16010, 8), (14061, 5), (24940, 4), (16276, 3), (49505, 2)];
const AGENTS: [(&str, &str, u64); 7] = [
    ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "Chrome", 35),
    ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1", "Safari", 26),
    ("Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36", "Chrome", 20),
    ("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0", "Firefox", 8),
    ("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "Go HTTP client", 4),
    ("curl/8.5.0", "curl", 3),
    ("python-requests/2.32.3", "Python requests", 4),
];
const ATTACKS: [(&str, &str, &str, u64); 5] = [
    ("SQL Injection", "url_param", "/search", 40),
    ("Cross Site Scripting", "body", "/api/cart", 25),
    ("Path Traversal", "url", "/static/../../etc/passwd", 16),
    ("Vulnerability Scanning", "url", "/.env", 12),
    ("Remote Code Execution", "body", "/wp-login.php", 4),
];
const SHIELD: [(&str, u64); 5] = [("ip-rate", 14), ("attack-ja4", 8), ("net-rate", 5), ("cache-busting", 2), ("slow-body", 1)];

/// What one made-up request was, kept long enough for both the counters and the event log.
struct Made {
    site: &'static str,
    host: &'static str,
    path: &'static str,
    method: &'static str,
    status: u16,
    ip: IpAddr,
    country: &'static str,
    asn: u32,
    agent: &'static str,
    client: &'static str,
    visitor: &'static str,
    score: u8,
    bot_name: &'static str,
    bot_category: &'static str,
    action: &'static str,
    shield: &'static str,
    rules: &'static str,
    attacks: Vec<String>,
    found_in: &'static str,
    cache: &'static str,
    inspection: &'static str,
    bytes: u64,
    took: Duration,
    origin: Option<Duration>,
}

fn make(d: &mut Dice, surge: bool) -> Made {
    let (site, hosts, _) = SITES[d.pick(&[(0, 60), (1, 20), (2, 10), (3, 3)])];
    let host = hosts[d.pick(&[(0, 75), (1, 23), (2, 2)]).min(hosts.len() - 1)];
    let mut path = d.pick(&PATHS);
    let country = d.pick(&COUNTRIES);
    let asn = d.pick(&ASNS);
    let (agent, client, _) = AGENTS[d.pick(&[(0, 35), (1, 26), (2, 20), (3, 8), (4, 4), (5, 3), (6, 4)])];
    let ip: IpAddr = format!("{}.{}.{}.{}", 20 + d.below(180), d.below(255), d.below(255), 1 + d.below(250)).parse().unwrap();
    let bot = agent.contains("bot");
    let program = agent.starts_with("curl") || agent.starts_with("python");
    let (visitor, score) = if bot {
        ("verified-bot", 90)
    } else if program {
        ("automated", 1 + d.below(8) as u8)
    } else if d.chance(10) {
        ("likely-automated", 10 + d.below(19) as u8)
    } else if d.chance(30) {
        ("likely-human", 30 + d.below(39) as u8)
    } else {
        ("human", 70 + d.below(29) as u8)
    };
    let (mut action, mut shield, mut rules, mut attacks, mut found_in, mut status, mut inspection) = ("passed", "", "", Vec::new(), "", 200, "inspected");
    if surge && d.chance(70) {
        action = d.pick(&[("shield-throttled", 8), ("shield-dropped", 2)]);
        shield = d.pick(&SHIELD);
        status = 429;
    } else if d.chance(2) {
        let (attack, location, at, _) = ATTACKS[d.pick(&[(0, 40), (1, 25), (2, 16), (3, 12), (4, 4)])];
        attacks = vec![attack.to_string()];
        found_in = location;
        path = at;
        action = "waf-blocked";
        status = 403;
    } else if d.chance(1) {
        (action, rules, status) = d.pick(&[(("blocked", "admin-from-abroad", 403), 5), (("rate-limited", "login-attempts", 429), 3), (("blocked", "high-threat", 403), 2)]);
    } else if d.chance(1) {
        (action, status) = d.pick(&[(("challenge", 403), 6), (("challenge-passed", 200), 4), (("challenge-denied", 403), 1)]);
    } else if d.chance(1) {
        rules = "old-api-clients";
    } else if d.chance(1) {
        inspection = d.pick(&[("busy", 4), ("over-time", 3), ("too-large", 2), ("partly-read", 1)]);
    }
    if status == 200 && d.chance(4) {
        status = d.pick(&[(304, 8), (404, 3), (502, 1)]);
    }
    let cacheable = path.starts_with("/static") || path.starts_with("/images") || path.starts_with("/fonts") || path.starts_with("/product");
    let cache = if action != "passed" {
        ""
    } else if cacheable {
        d.pick(&[("hit", 60), ("miss", 25), ("expired", 8), ("revalidated", 4), ("stale", 3)])
    } else {
        d.pick(&[("dynamic", 80), ("bypass", 20)])
    };
    let origin = (action == "passed" && !matches!(cache, "hit" | "stale")).then(|| Duration::from_micros(4_000 + d.below(80_000)));
    let took = origin.map_or(Duration::from_micros(300 + d.below(4_000)), |o| o + Duration::from_micros(500 + d.below(3_000)));
    Made {
        site,
        host,
        path,
        method: if path == "/api/cart" || path == "/login" { "POST" } else { d.pick(&[("GET", 95), ("HEAD", 3), ("OPTIONS", 2)]) },
        status,
        ip,
        country,
        asn,
        agent,
        client,
        visitor,
        score,
        bot_name: if bot { "Googlebot" } else { "" },
        bot_category: if bot { "search-engine" } else { "" },
        action,
        shield,
        rules,
        attacks,
        found_in,
        cache,
        inspection,
        bytes: if path.contains('.') { 40_000 + d.below(200_000) } else { 8_000 + d.below(40_000) },
        took,
        origin,
    }
}

fn count(stats: &Stats, m: &Made) {
    stats.record(&Request {
        site: m.site,
        host: m.host,
        method: m.method,
        path: m.path,
        status: m.status,
        protocol: "https/2",
        bytes: m.bytes,
        page: !m.path.contains('.') && m.method == "GET",
        ip: Some(m.ip),
        country: m.country,
        asn: m.asn,
        ja4: if m.visitor == "automated" { "t13d1516h2_8daaf6152771_02713d6af862" } else { "t13d1517h2_8daaf6152771_b0da82dd1658" },
        client: m.client,
        user_agent: m.agent,
        visitor: m.visitor,
        bot_name: m.bot_name,
        bot_category: m.bot_category,
        action: m.action,
        shield: m.shield,
        rules: m.rules,
        attacks: &m.attacks,
        cache: m.cache,
        took: Some(m.took),
        origin: m.origin,
        inspection: m.inspection,
        found_in: m.found_in,
        bot_score: Some(m.score),
        sensor: if m.visitor == "human" { "clean" } else { "" },
        ..Request::default()
    });
}

fn log(events: &Events, m: &Made) {
    events.record(&Event {
        site: m.site,
        host: m.host,
        method: m.method,
        path: m.path,
        status: m.status,
        tls: true,
        http2: true,
        ip: Some(m.ip),
        country: m.country,
        asn: m.asn,
        threat: if m.action == "passed" { 5 } else { 82 },
        ja4: "t13d1516h2_8daaf6152771_02713d6af862",
        client: m.client,
        user_agent: m.agent,
        visitor: m.visitor,
        bot_score: Some(m.score),
        bot_name: m.bot_name,
        bot_category: m.bot_category,
        signals: if m.visitor == "automated" { "tls+headers" } else { "" },
        action: m.action,
        shield: m.shield,
        rules: m.rules,
        attacks: &m.attacks,
        waf_score: if m.attacks.is_empty() { 0 } else { 96 },
        waf_location: m.found_in,
        waf_param: if m.found_in == "url_param" { "q" } else { "" },
        waf_value: if m.found_in == "url_param" { "' OR '1'='1" } else { "" },
        query: if m.path == "/search" { "q=1%27%20OR%20%271%27%3D%271" } else { "" },
        cache: m.cache,
        took: Some(m.took),
        origin: m.origin,
        sent: m.bytes,
        ..Event::default()
    });
}

/// Connections and handshakes turned away before a site was known: a few
/// always, many during a surge.
fn refuse(stats: &Stats, d: &mut Dice, surge: bool) {
    for _ in 0..d.below(if surge { 400 } else { 6 }) {
        let reason = d.pick(&[("handshake-timeout", 19), ("conn-rate", 12), ("handshake-rate", 6), ("banned", 3), ("too-many-connections", 1)]);
        if reason == "handshake-rate" {
            stats.handshake("", Some(reason));
        } else {
            stats.connection_refused(reason);
        }
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// Requests in a minute at `at`: more by day than by night, and a surge now and then.
fn per_minute(at: u64) -> (u64, bool) {
    let hour = (at % 86_400) as f64 / 3600.0;
    let day = 1.0 + 0.8 * ((hour - 8.0) / 24.0 * std::f64::consts::TAU).sin();
    let surge = at % 86_400 / 60 % 360 < 4;
    ((40.0 * day) as u64 + if surge { 200 } else { 0 }, surge)
}

/// Counts a week up to now, then keeps the traffic coming, every second.
pub fn start(dir: &Path) -> (Arc<Stats>, std::path::PathBuf) {
    let cfg = StatsConfig { top: 100, dir: Some(dir.join("stats").to_string_lossy().into()), ..StatsConfig::default() };
    let stats = Arc::new(Stats::new(cfg.clone()));
    let events_dir = dir.join("events");
    let events = Arc::new(Events::start(EventsConfig { dir: events_dir.to_string_lossy().into(), node: "fra-1".into(), sample: 20, ..EventsConfig::default() }).unwrap());
    let mut d = Dice(0x9e37_79b9_7f4a_7c15);
    let end = now();
    let mut at = (end - 7 * 86_400) / 60 * 60;
    // up to the minute under way, which the live traffic goes on with
    while at + 60 <= end {
        let (n, surge) = per_minute(at);
        for _ in 0..n {
            count(&stats, &make(&mut d, surge));
        }
        refuse(&stats, &mut d, surge);
        at += 60;
        stats.tick(at);
        let hours = stats.take_hours();
        if !hours.is_empty() {
            waf_stats::hours::write(&cfg, hours, at).unwrap();
        }
    }
    for _ in 0..400 {
        let m = make(&mut d, false);
        if m.action != "passed" || !m.rules.is_empty() {
            log(&events, &m);
        }
    }
    let (live, writer) = (stats.clone(), events.clone());
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(1));
        let second = now();
        let (n, surge) = per_minute(second);
        for _ in 0..n.div_ceil(60) {
            let m = make(&mut d, surge);
            count(&live, &m);
            log(&writer, &m);
        }
        if second.is_multiple_of(60) {
            refuse(&live, &mut d, surge);
        }
        live.tick(second);
        let hours = live.take_hours();
        if !hours.is_empty() {
            let _ = waf_stats::hours::write(&cfg, hours, second);
        }
    });
    (stats, events_dir)
}
