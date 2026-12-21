use super::*;
use crate::ipintel::IpInfo;
use serde_json::{json, Value};

const SCRIPT: &str = "(function(){var c='%%WAF_SENSOR_CONFIG%%';})()";
const CHROME_UA: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36";

/// The key baked into the one build of the script these tests use.
const VARIANT_KEY: [u8; 32] = [3; 32];

fn scripts() -> Vec<(String, [u8; 32])> {
    vec![(SCRIPT.to_string(), VARIANT_KEY)]
}

fn sensor() -> Sensor {
    let challenge = crate::challenge::ChallengeConfig { base_bits: 10, mobile_bits: 9, ..Default::default() };
    let cfg = SensorConfig { grace_secs: 0, challenge, ..Default::default() };
    Sensor::with(&cfg, &scripts(), [7; 32]).unwrap()
}

fn view() -> ServerView<'static> {
    ServerView {
        user_agent: CHROME_UA,
        accept_language: "en-US,en;q=0.9",
        ch_ua: r#""Not=A?Brand";v="99", "Google Chrome";v="151", "Chromium";v="151""#,
        ch_platform: r#""macOS""#,
        ch_mobile: "?0",
        ja4: "t13d1516h2_8daaf6152771_02713d6af862",
        ssl: true,
        ip: None,
        addr: "203.0.113.20".parse().ok(),
    }
}

/// A report captured from real Chrome on a Mac, with the traces of how it was
/// captured (headless, scripted events) taken out.
fn chrome_report() -> Value {
    let raw = include_str!("fixtures/chrome-mac.json").replace("HeadlessChrome", "Chrome");
    let mut report: Value = serde_json::from_str(&raw).unwrap();
    report["behaviour"] = json!({
        "counts": { "mousemove": 40, "click": 1, "keydown": 0, "wheel": 3, "touchstart": 0, "untrusted": 0 },
        "mouse": [], "clicks": [900, 200, 300, 1], "keys": [], "scroll": [], "touch": [],
    });
    report
}

fn names(report: &Value, view: &ServerView) -> Vec<&'static str> {
    analysis::analyze(report, view, false, false).findings.iter().map(|f| f.name).collect()
}

/// What the script does: read the config out of the script body.
fn config_of(script: &Script) -> Value {
    let text = script.text();
    let encoded = text.split('\'').nth(1).unwrap();
    serde_json::from_slice(&B64.decode(encoded).unwrap()).unwrap()
}

fn seal_layer(key: &[u8], aad: &str, plain: &[u8]) -> Vec<u8> {
    let nonce = random::<12>();
    let payload = Payload { msg: plain, aad: aad.as_bytes() };
    let mut sealed = nonce.to_vec();
    sealed.extend(ChaCha20Poly1305::new(Key::from_slice(key)).encrypt(Nonce::from_slice(&nonce), payload).unwrap());
    sealed
}

fn seal_with(variant_key: &[u8], key: &str, sid: &str, seq: u32, report: &Value) -> String {
    let aad = format!("{sid}.{seq}");
    let inner = seal_layer(variant_key, &aad, report.to_string().as_bytes());
    let outer = seal_layer(&B64.decode(key).unwrap(), &aad, &inner);
    format!("1.{sid}.{seq}.{}", B64.encode(outer))
}

/// What the script does: seal a report under its own key, then the session's.
fn seal(key: &str, sid: &str, seq: u32, report: &Value) -> String {
    seal_with(&VARIANT_KEY, key, sid, seq, report)
}

#[test]
fn opens_what_the_browser_script_seals() {
    // Produced by sensor/src/crypto.ts under the key derived for this session
    let sealed = B64.decode("AQIDBAUGBwgJCgsMKZv8rGZDXqWuytCt9QigBcyyeRp5tCZgj1CvYZnCnbr5de3ht4vYDn-Ho-w").unwrap();
    let key = sensor().report_key("fixture-sid-0001", "fixture-nonce", 1);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
    let payload = Payload { msg: &sealed[12..], aad: b"fixture-sid-0001.1" };
    let plain = cipher.decrypt(Nonce::from_slice(&sealed[..12]), payload).unwrap();
    assert_eq!(plain, br#"{"hello":"from the browser"}"#);
}

#[test]
fn cookies_are_signed() {
    let s = sensor();
    let (sid, cookie) = s.new_visitor();
    assert_eq!(s.visitor(&cookie), Some(sid.as_str()));
    assert_eq!(s.visitor(&format!("{sid}.AAAAAAAAAAAAAAAA")), None);
    assert_eq!(s.visitor("made-up-id"), None);
    assert_eq!(s.visitor(&cookie[..cookie.len() - 1]), None, "a cut tag is not the tag");
    // another deployment's cookie means nothing here
    let other = Sensor::with(&SensorConfig::default(), &scripts(), [8; 32]).unwrap();
    assert_eq!(other.visitor(&cookie), None);
}

#[test]
fn report_round_trip_with_key_rotation() {
    let s = sensor();
    let (sid, _) = s.new_visitor();
    let cfg = config_of(&s.script_for(&sid, &view()));
    let nonce = cfg["nonce"].as_str().unwrap();
    let key1 = cfg["key"].as_str().unwrap();
    assert_eq!(cfg["sid"], sid.as_str());
    assert!(cfg["challenge"]["seed"].is_u64());

    let mut report = chrome_report();
    report["seq"] = json!(1);
    report["nonce"] = json!(nonce);
    let reply: Value = serde_json::from_str(&s.receive(&seal(key1, &sid, 1, &report), &view()).unwrap().body).unwrap();
    let key2 = reply["key"].as_str().unwrap();
    assert_ne!(key1, key2);
    let got = s.assess(&sid, view().addr, view().ja4, CHROME_UA).unwrap();
    assert_eq!((got.outcome, got.human_input), (Outcome::Clean, true), "{:?}", got.findings);

    // the same report again
    assert_eq!(s.receive(&seal(key1, &sid, 1, &report), &view()), Err(Rejected::Replayed));
    // the next report under the old key
    let beat = json!({ "kind": "beat", "seq": 2, "nonce": nonce, "behaviour": {} });
    assert_eq!(s.receive(&seal(key1, &sid, 2, &beat), &view()), Err(Rejected::Unopenable));
    assert!(s.receive(&seal(key2, &sid, 2, &beat), &view()).is_ok());
    // sealed with the session key, but by code from some other build of the script
    assert_eq!(s.receive(&seal_with(&[9; 32], key2, &sid, 3, &beat), &view()), Err(Rejected::Unopenable));
    // a sequence number that does not match the envelope
    assert_eq!(s.receive(&seal(key2, &sid, 3, &beat), &view()), Err(Rejected::Unopenable));

    assert_eq!(s.receive("1.nobody.1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", &view()), Err(Rejected::UnknownSession));
    assert_eq!(s.receive("garbage", &view()), Err(Rejected::Malformed));
    assert_eq!(s.receive(&format!("1.{sid}.x.AAAA"), &view()), Err(Rejected::Malformed));
}

#[test]
fn each_open_tab_reports_under_its_own_key() {
    let s = sensor();
    let (sid, _) = s.new_visitor();
    let tabs: Vec<Value> = (0..2).map(|_| config_of(&s.script_for(&sid, &view()))).collect();
    for tab in tabs.iter().rev() {
        let report = json!({ "kind": "beat", "seq": 1, "nonce": tab["nonce"], "behaviour": {} });
        assert!(s.receive(&seal(tab["key"].as_str().unwrap(), &sid, 1, &report), &view()).is_ok());
    }
}

fn gate_request(s: &Sensor, sid: &str) -> crate::challenge::GateRequest {
    let client = s.challenge().client_key(None, view().ja4);
    crate::challenge::GateRequest { client, visitor: s.challenge().visitor_key(client, sid), score: 60, mode: crate::challenge::Mode::Managed }
}

/// A visitor whose page, served to `served`, sent `report` as its first.
fn reported(s: &Sensor, served: &ServerView, report: &Value) -> String {
    let (sid, _) = s.new_visitor();
    let cfg = config_of(&s.script_for(&sid, served));
    let mut report = report.clone();
    report["seq"] = json!(1);
    report["nonce"] = cfg["nonce"].clone();
    s.receive(&seal(cfg["key"].as_str().unwrap(), &sid, 1, &report), served).unwrap();
    sid
}

#[test]
fn a_clean_verdict_stays_with_the_browser_it_was_measured_in() {
    let s = sensor();
    let sid = reported(&s, &view(), &chrome_report());
    let ja4 = view().ja4;
    let own = s.assess(&sid, view().addr, ja4, CHROME_UA).unwrap();
    assert_eq!((own.outcome, own.human_input), (Outcome::Clean, true));
    // the same browser on a resumed connection
    assert!(s.assess(&sid, view().addr, "t13d1517h2_8daaf6152771_b0da82dd1658", CHROME_UA).is_some());
    // the cookie on another client: another TLS stack, or another User-Agent
    assert_eq!(s.assess(&sid, view().addr, "t13d3112h2_e8f1e7e78f70_b26ce05bbdd6", CHROME_UA), None);
    assert_eq!(s.assess(&sid, view().addr, ja4, "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"), None);
    // or the same browser build on another network: a botnet has many of those
    assert_eq!(s.assess(&sid, Some("198.51.100.9".parse().unwrap()), ja4, CHROME_UA), None);

    // the browser updates: its new version is measured on its next page
    let updated_ua = CHROME_UA.replace("151", "152");
    assert_ne!(updated_ua, CHROME_UA);
    assert_eq!(s.assess(&sid, view().addr, ja4, &updated_ua), None);
    let updated = ServerView { user_agent: &updated_ua, ch_ua: r#""Not=A?Brand";v="99", "Google Chrome";v="152", "Chromium";v="152""#, ..view() };
    let cfg = config_of(&s.script_for(&sid, &updated));
    // the fixture as the next version would have reported it
    let mut report: Value = serde_json::from_str(&chrome_report().to_string().replace("151", "152")).unwrap();
    report["seq"] = json!(1);
    report["nonce"] = cfg["nonce"].clone();
    s.receive(&seal(cfg["key"].as_str().unwrap(), &sid, 1, &report), &updated).unwrap();
    let got = s.assess(&sid, view().addr, ja4, &updated_ua).unwrap();
    assert_eq!(got.outcome, Outcome::Clean, "{:?}", got.findings);
    assert!(s.assess(&sid, view().addr, ja4, CHROME_UA).is_some());
}

#[test]
fn what_was_found_wrong_follows_the_cookie() {
    let s = sensor();
    let mut driven = chrome_report();
    driven["signals"]["webdriver"] = json!(true);
    let sid = reported(&s, &view(), &driven);
    // on the client that reported, and on any other the cookie is moved to
    for (ja4, ua) in [(view().ja4, CHROME_UA), ("t13d3112h2_e8f1e7e78f70_b26ce05bbdd6", "Mozilla/5.0 (X11; Linux x86_64) Chrome/151.0.0.0")] {
        let got = s.assess(&sid, view().addr, ja4, ua).unwrap();
        assert_eq!((got.outcome, got.human_input), (Outcome::Automation, ja4 == view().ja4), "{ua}");
    }
}

#[test]
fn old_reports_are_forgotten() {
    let cfg = SensorConfig { grace_secs: 0, session_secs: 0, ..Default::default() };
    let s = Sensor::with(&cfg, &scripts(), [7; 32]).unwrap();
    let sid = reported(&s, &view(), &chrome_report());
    std::thread::sleep(Duration::from_millis(5));
    assert_eq!(s.assess(&sid, view().addr, view().ja4, CHROME_UA), None);
    assert!(!s.vouches_for(&sid, view().addr, view().ja4, CHROME_UA));
    // and the visitor is measured afresh
    let fresh = sensor();
    let sid = reported(&fresh, &view(), &chrome_report());
    assert!(fresh.assess(&sid, view().addr, view().ja4, CHROME_UA).is_some());
}

#[test]
fn a_first_report_must_say_what_the_browser_is() {
    let s = sensor();
    // what a forger with the keys would send: input, and nothing to check
    let forged = json!({ "kind": "init", "behaviour": { "counts": { "mousemove": 40, "click": 1 }, "clicks": [900, 200, 300, 1] } });
    let sid = reported(&s, &view(), &forged);
    let got = s.assess(&sid, view().addr, view().ja4, CHROME_UA).unwrap();
    assert_eq!(got.outcome, Outcome::Automation);
    assert!(got.finding_names().any(|n| n == "signals-missing"));
    // signals that are there but empty, or all failed
    for signals in [json!({}), json!({ "userAgent": "ERROR", "platform": "ERROR", "screen": "ERROR", "navigator": "ERROR", "languages": "ERROR", "etsl": "ERROR" })] {
        let report = json!({ "kind": "init", "signals": signals, "behaviour": {} });
        assert!(analysis::analyze(&report, &view(), false, true).findings.iter().any(|f| f.name == "signals-missing"));
    }
    // the real thing has it, and a page's later reports need not
    assert!(analysis::analyze(&chrome_report(), &view(), false, true).findings.is_empty());
    let beat = json!({ "kind": "beat", "behaviour": {} });
    assert!(analysis::analyze(&beat, &view(), false, false).findings.is_empty());
}

#[test]
fn a_client_that_never_answers_is_noticed_whatever_its_cookies() {
    let s = sensor();
    let ip: IpAddr = "203.0.113.5".parse().unwrap();
    let ja4 = view().ja4;
    assert_eq!(s.silence(ip, ja4), None);
    // a new visitor id with every page, as a client without a cookie jar gets
    let page = |ip: IpAddr, ja4: &str| s.page_tagged(&s.new_visitor().0, Some(ip), ja4, false);
    page(ip, ja4);
    std::thread::sleep(Duration::from_millis(2));
    assert_eq!(s.silence(ip, ja4), Some(Silence::Unproven));
    page(ip, ja4);
    page(ip, ja4);
    assert_eq!(s.silence(ip, ja4), Some(Silence::Missing));
    // the same stack on a resumed connection is the same client; another
    // browser at that address, or the same browser elsewhere, is not
    assert_eq!(s.silence(ip, "t13d1517h2_8daaf6152771_b0da82dd1658"), Some(Silence::Missing));
    assert_eq!(s.silence(ip, "t13d1715h2_5b57614c22b0_7121afd63204"), None);
    assert_eq!(s.silence("203.0.113.6".parse().unwrap(), ja4), None);
    // IPv6: the subscriber's /64 is one client
    let v6 = |host: &str| -> IpAddr { format!("2001:db8:1:2::{host}").parse().unwrap() };
    (1..=3).for_each(|n| page(v6(&n.to_string()), ja4));
    std::thread::sleep(Duration::from_millis(2));
    assert_eq!(s.silence(v6("ffff"), ja4), Some(Silence::Missing));

    // an office: people's browsers answer, so nobody there is silent
    let office: IpAddr = "198.51.100.1".parse().unwrap();
    for _ in 0..40 {
        page(office, ja4);
        s.reported_from(Some(office), ja4);
    }
    assert_eq!(s.silence(office, ja4), None);
    // until a program among them loads far more pages than all of them
    (0..400).for_each(|_| page(office, ja4));
    assert_eq!(s.silence(office, ja4), Some(Silence::Missing));
}

#[test]
fn a_client_gets_time_to_answer() {
    let patient = Sensor::with(&SensorConfig { grace_secs: 60, ..Default::default() }, &scripts(), [7; 32]).unwrap();
    let ip: IpAddr = "203.0.113.5".parse().unwrap();
    let page = || patient.page_tagged(&patient.new_visitor().0, Some(ip), view().ja4, false);
    (0..5).for_each(|_| page());
    assert_eq!(patient.silence(ip, view().ja4), None);
    // but not for as many pages as it can read in that time
    (5..15).for_each(|_| page());
    assert_eq!(patient.silence(ip, view().ja4), None);
    page();
    assert_eq!(patient.silence(ip, view().ja4), Some(Silence::Missing));
    // and one that answered on its first page is never unproven
    let s = sensor();
    s.page_tagged(&s.new_visitor().0, Some(ip), view().ja4, false);
    s.reported_from(Some(ip), view().ja4);
    std::thread::sleep(Duration::from_millis(2));
    assert_eq!(s.silence(ip, view().ja4), None);
}

#[test]
fn a_report_from_another_client_is_flagged() {
    let s = sensor();
    let (sid, _) = s.new_visitor();
    let cfg = config_of(&s.script_for(&sid, &view()));
    let mut report = chrome_report();
    report["seq"] = json!(1);
    report["nonce"] = cfg["nonce"].clone();
    // the page was served to Chrome's TLS stack; the report arrives over Go's
    let elsewhere = ServerView { ja4: "t13d190900_9dc949149365_97f8aa674fd9", ..view() };
    s.receive(&seal(cfg["key"].as_str().unwrap(), &sid, 1, &report), &elsewhere).unwrap();
    let got = s.assess(&sid, view().addr, view().ja4, CHROME_UA).unwrap();
    assert_eq!(got.outcome, Outcome::Inconsistent);
    assert!(got.finding_names().any(|n| n == "session-moved"));

    // a tab left open while the browser updated itself reports under the new
    // User-Agent: the visitor is not written off for good, and the next page,
    // served to and reported from the browser as it now is, puts it right
    let (sid, _) = s.new_visitor();
    let old = config_of(&s.script_for(&sid, &ServerView { user_agent: "Mozilla/5.0 (an older build)", ..view() }));
    report["nonce"] = old["nonce"].clone();
    let reply = s.receive(&seal(old["key"].as_str().unwrap(), &sid, 1, &report), &view()).unwrap();
    let old_next: serde_json::Value = serde_json::from_str(&reply.body).unwrap();
    assert_eq!(s.assess(&sid, view().addr, view().ja4, CHROME_UA).unwrap().outcome, Outcome::Inconsistent);
    let new = config_of(&s.script_for(&sid, &view()));
    report["nonce"] = new["nonce"].clone();
    s.receive(&seal(new["key"].as_str().unwrap(), &sid, 1, &report), &view()).unwrap();
    assert_eq!(s.assess(&sid, view().addr, view().ja4, CHROME_UA).unwrap().outcome, Outcome::Clean);
    // and what the old tab goes on to report does not bring it back
    report["seq"] = json!(2);
    report["nonce"] = old["nonce"].clone();
    s.receive(&seal(old_next["key"].as_str().unwrap(), &sid, 2, &report), &view()).unwrap();
    assert_eq!(s.assess(&sid, view().addr, view().ja4, CHROME_UA).unwrap().outcome, Outcome::Clean);

    // the same browser on a resumed connection: one more extension, same TLS stack
    let (sid, _) = s.new_visitor();
    let cfg = config_of(&s.script_for(&sid, &view()));
    report["seq"] = json!(1);
    report["nonce"] = cfg["nonce"].clone();
    let resumed = ServerView { ja4: "t13d1517h2_8daaf6152771_b0da82dd1658", ..view() };
    s.receive(&seal(cfg["key"].as_str().unwrap(), &sid, 1, &report), &resumed).unwrap();
    assert_eq!(s.assess(&sid, view().addr, view().ja4, CHROME_UA).unwrap().outcome, Outcome::Clean);
}

#[test]
fn silence_is_noticed() {
    let s = sensor();
    let (sid, _) = s.new_visitor();
    assert_eq!(s.assess(&sid, view().addr, view().ja4, CHROME_UA), None);
    assert_eq!(s.assess("never-seen", view().addr, view().ja4, CHROME_UA), None);

    // one unanswered script is a closed tab; two is a pattern
    s.script_for(&sid, &view());
    assert_eq!(s.assess(&sid, view().addr, view().ja4, CHROME_UA), None);
    s.script_for(&sid, &view());
    assert_eq!(s.assess(&sid, view().addr, view().ja4, CHROME_UA).unwrap().outcome, Outcome::Missing);

    // pages loaded, script never even fetched
    let (scraper, _) = s.new_visitor();
    (0..2).for_each(|_| s.page_tagged(&scraper, None, "", false));
    assert_eq!(s.assess(&scraper, view().addr, view().ja4, CHROME_UA), None);
    s.page_tagged(&scraper, None, "", false);
    assert_eq!(s.assess(&scraper, view().addr, view().ja4, CHROME_UA).unwrap().outcome, Outcome::Missing);

    // within the grace period nothing is concluded
    let patient = Sensor::with(&SensorConfig::default(), &scripts(), [7; 32]).unwrap();
    let (sid, _) = patient.new_visitor();
    (0..3).for_each(|_| drop(patient.script_for(&sid, &view())));
    assert_eq!(patient.assess(&sid, view().addr, view().ja4, CHROME_UA), None);
}

#[test]
fn real_chrome_is_clean() {
    assert_eq!(names(&chrome_report(), &view()), Vec::<&str>::new());
}

#[test]
fn server_and_script_must_agree() {
    let base = chrome_report();
    let v = view();
    let windows_ua = CHROME_UA.replace("Macintosh; Intel Mac OS X 10_15_7", "Windows NT 10.0; Win64; x64");

    // header says one browser, script another
    let lied = ServerView { user_agent: &windows_ua, ..v };
    assert!(names(&base, &lied).contains(&"user-agent-mismatch"));

    // User-Agent changed everywhere to Windows; the rest of the machine is still a Mac
    let spoofed: Value = serde_json::from_str(&base.to_string().replace("Macintosh; Intel Mac OS X 10_15_7", "Windows NT 10.0; Win64; x64")).unwrap();
    let found = names(&spoofed, &lied);
    for expected in ["platform-mismatch", "client-hints-mismatch", "gpu-os-mismatch", "fonts-os-mismatch"] {
        assert!(found.contains(&expected), "{expected} not in {found:?}");
    }
    assert!(!found.contains(&"user-agent-mismatch"));

    // version in the User-Agent against the browser's own brand list
    let old_ua = CHROME_UA.replace("Chrome/151", "Chrome/120");
    let old: Value = serde_json::from_str(&base.to_string().replace("Chrome/151", "Chrome/120")).unwrap();
    assert!(names(&old, &ServerView { user_agent: &old_ua, ..v }).contains(&"version-mismatch"));
    let header_only = ServerView { ch_ua: r#""Chromium";v="120""#, ..v };
    assert!(names(&base, &header_only).contains(&"version-mismatch"));

    // claims Firefox; the engine's error messages say V8
    let firefox_ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:133.0) Gecko/20100101 Firefox/133.0";
    let firefox: Value = serde_json::from_str(&base.to_string().replace(CHROME_UA, firefox_ua)).unwrap();
    assert!(names(&firefox, &ServerView { user_agent: firefox_ua, ..v }).contains(&"js-engine-mismatch"));

    assert!(names(&base, &ServerView { accept_language: "ru-RU,ru;q=0.9", ..v }).contains(&"language-mismatch"));
    assert!(!names(&base, &ServerView { accept_language: "en-GB,en;q=0.9", ..v }).contains(&"language-mismatch"));
    assert!(names(&base, &ServerView { ch_platform: r#""Windows""#, ..v }).contains(&"client-hints-mismatch"));
    assert!(names(&base, &ServerView { ch_mobile: "?1", ..v }).contains(&"client-hints-mismatch"));
}

#[test]
fn clock_must_fit_the_address() {
    let base = chrome_report();
    // the captured browser's clock is at UTC+4
    assert_eq!(base["signals"]["navigator"]["timezoneOffset"], -240);
    let at = |offset, dst| IpInfo::default().with_tz(offset, dst);
    let check = |ip: &IpInfo| names(&base, &ServerView { ip: Some(ip), ..view() }).contains(&"timezone-ip-mismatch");
    assert!(!check(&at(240, 0)));
    // an address in a zone that is at +4 only in summer
    assert!(!check(&at(180, 60)));
    assert!(check(&at(-480, 60)));
    // unknown zone: nothing to compare
    assert!(!check(&IpInfo::default()));
}

#[test]
fn script_must_agree_with_itself() {
    let mut r = chrome_report();
    r["signals"]["worker"]["userAgent"] = json!("Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/151.0.0.0");
    assert!(names(&r, &view()).contains(&"context-mismatch"));

    let mut r = chrome_report();
    r["signals"]["iframe"]["cpuCount"] = json!(4);
    assert!(names(&r, &view()).contains(&"context-mismatch"));

    // a context that could not be read is not a contradiction
    let mut r = chrome_report();
    r["signals"]["worker"] = json!({ "userAgent": "ERROR", "platform": "ERROR", "renderer": "ERROR" });
    assert!(!names(&r, &view()).contains(&"context-mismatch"));
}

#[test]
fn automation_is_caught() {
    let cases: [(&[&str], Value, &str); 10] = [
        (&["webdriver"], json!(true), "webdriver"),
        (&["iframe", "webdriver"], json!(true), "webdriver"),
        (&["selenium"], json!(true), "selenium"),
        (&["playwright"], json!(true), "playwright"),
        (&["tamper", "native"], json!("11011111111111111111"), "patched-apis"),
        (&["tamper", "ownToString"], json!("00000000100000000000"), "patched-apis"),
        (&["tamper", "pipeline"], json!("011111"), "report-path-hooked"),
        (&["tamper", "notificationPermission"], json!("denied/prompt"), "headless-permissions"),
        (&["callers"], json!({ "calls": 5, "anonymous": 2, "frameworks": ["puppeteer"] }), "automation-callers"),
        (&["languages", "languages"], json!([]), "no-languages"),
    ];
    for (path, value, expected) in cases {
        let mut r = chrome_report();
        let mut target = &mut r["signals"];
        for key in path {
            target = &mut target[*key];
        }
        *target = value;
        assert!(names(&r, &view()).contains(&expected), "{expected}");
    }

    // an error tracker wrapping fetch and console is not a stealth tool
    let mut r = chrome_report();
    r["signals"]["tamper"]["native"] = json!("11111111111111100111");
    assert!(!names(&r, &view()).contains(&"patched-apis"));

    // the fixture as captured: headless, driven by script
    let headless: Value = serde_json::from_str(include_str!("fixtures/chrome-mac.json")).unwrap();
    let ua = headless["signals"]["userAgent"].as_str().unwrap().to_string();
    let found = names(&headless, &ServerView { user_agent: &ua, ..view() });
    assert!(found.contains(&"headless-browser") && found.contains(&"synthetic-clicks"), "{found:?}");

    // traces reported later, in a heartbeat
    let beat = json!({ "kind": "beat", "callers": { "frameworks": ["playwright"], "anonymous": 0 }, "behaviour": {} });
    assert_eq!(names(&beat, &view()), ["automation-callers"]);
}

#[test]
fn input_must_look_human() {
    let with = |behaviour: Value| {
        let report = json!({ "kind": "beat", "behaviour": behaviour });
        analysis::analyze(&report, &view(), false, false)
    };
    let found = |behaviour: Value| with(behaviour).findings.iter().map(|f| f.name).collect::<Vec<_>>();

    // clicks that land without the pointer ever moving
    let teleport = json!({ "counts": { "click": 3, "mousemove": 0 }, "clicks": [10, 5, 5, 1, 900, 300, 80, 1, 1500, 40, 200, 1] });
    assert_eq!(found(teleport.clone()), ["clicks-without-movement"]);
    // the same on a touch screen is just tapping
    let report = json!({ "kind": "beat", "behaviour": teleport });
    assert!(analysis::analyze(&report, &view(), true, false).findings.is_empty());

    // a ruler-straight path at perfectly even intervals
    let line: Vec<i64> = (0..30).flat_map(|i| [i * 16, i * 10, i * 5]).collect();
    assert_eq!(found(json!({ "counts": { "mousemove": 30 }, "mouse": line })), ["robotic-mouse"]);
    // a wobbly one
    let hand: Vec<i64> = (0..30).flat_map(|i| [i * 16 + (i * i) % 7, i * 10 + (i * 7) % 13, i * 5 + (i * i * 3) % 17]).collect();
    let natural = with(json!({ "counts": { "mousemove": 30 }, "mouse": hand }));
    assert!(natural.findings.is_empty() && natural.human_input);

    // every key held for exactly the same time
    let keys: Vec<i64> = (0..8).flat_map(|i| [i * 100, 50]).collect();
    assert_eq!(found(json!({ "counts": { "keydown": 8 }, "keys": keys })), ["robotic-typing"]);

    let scripted = with(json!({ "counts": { "mousemove": 20, "untrusted": 20 } }));
    assert_eq!(scripted.findings[0].name, "synthetic-events");
    assert!(!scripted.human_input);
}

#[test]
fn findings_decide_the_outcome() {
    let finding = |kind, severity| Finding { name: "x", kind, severity };
    let outcome = |findings: Vec<Finding>| Assessment::from_findings(findings, false).outcome;
    assert_eq!(outcome(vec![]), Outcome::Clean);
    assert_eq!(outcome(vec![finding(Kind::Mismatch, Severity::Weak)]), Outcome::Clean);
    assert_eq!(outcome(vec![finding(Kind::Mismatch, Severity::Medium)]), Outcome::Odd);
    assert_eq!(outcome(vec![finding(Kind::Mismatch, Severity::Medium), finding(Kind::Automation, Severity::Medium)]), Outcome::Suspicious);
    assert_eq!(outcome(vec![finding(Kind::Mismatch, Severity::Strong)]), Outcome::Inconsistent);
    assert_eq!(outcome(vec![finding(Kind::Mismatch, Severity::Strong), finding(Kind::Automation, Severity::Strong)]), Outcome::Automation);
}

/// Plays a challenge page: first report, then honest answers to every round of
/// probes. Returns the last reply, its body, and the sequence number reached.
fn play_challenge(s: &Sensor, sid: &str, view: &ServerView, cfg: &Value, mut report: Value) -> (Reply, Value, u32) {
    use crate::challenge::solve_pow;
    let salt: [u8; 16] = B64.decode(cfg["gate"]["salt"].as_str().unwrap()).unwrap().try_into().unwrap();
    report["kind"] = json!("init");
    report["seq"] = json!(1);
    report["nonce"] = cfg["nonce"].clone();
    report["pow"] = json!(solve_pow(&salt, cfg["gate"]["bits"].as_u64().unwrap() as u8));
    report["challenge"] = json!({ "canvas": "first-picture" });
    let mut seq = 1;
    let mut reply = s.receive(&seal(cfg["key"].as_str().unwrap(), sid, seq, &report), view).unwrap();
    let mut body: Value = serde_json::from_str(&reply.body).unwrap();
    while body["gate"]["s"] == "probe" {
        seq += 1;
        let answers = probes::honest_answers(&body["gate"]["p"], CHROME_UA, "first-picture");
        let probe = json!({ "kind": "probe", "seq": seq, "nonce": cfg["nonce"], "probes": answers });
        reply = s.receive(&seal(body["key"].as_str().unwrap(), sid, seq, &probe), view).unwrap();
        body = serde_json::from_str(&reply.body).unwrap();
    }
    (reply, body, seq)
}

#[test]
fn challenge_page_round_trip() {
    let s = sensor();
    let (sid, _) = s.new_visitor();
    let request = gate_request(&s, &sid);
    let cfg = config_of(&s.challenge_script(&sid, &view(), request));
    assert_eq!((cfg["gate"]["bits"].as_u64(), cfg["gate"]["n"].as_u64()), (Some(10), Some(8)));

    // first report, two rounds of probes, then the pass
    let (reply, body, seq) = play_challenge(&s, &sid, &view(), &cfg, chrome_report());
    assert!(reply.passed, "{:?}", s.assess(&sid, view().addr, view().ja4, CHROME_UA));
    assert_eq!((body["gate"]["s"].as_str(), seq), (Some("pass"), 3));

    // the page is done: a later report earns nothing more
    let late = json!({ "kind": "probe", "seq": 4, "nonce": cfg["nonce"], "probes": {} });
    let reply = s.receive(&seal(body["key"].as_str().unwrap(), &sid, 4, &late), &view()).unwrap();
    assert!(!reply.passed && !reply.body.contains("gate"));

    // an ordinary page never earns a pass
    let cfg = config_of(&s.script_for(&sid, &view()));
    assert!(cfg["gate"].is_null());
    let mut report = chrome_report();
    report["seq"] = json!(1);
    report["nonce"] = cfg["nonce"].clone();
    let reply = s.receive(&seal(cfg["key"].as_str().unwrap(), &sid, 1, &report), &view()).unwrap();
    assert!(!reply.passed);

    // a driven browser is shown the checkbox instead of being let through
    let (sid, _) = s.new_visitor();
    let cfg = config_of(&s.challenge_script(&sid, &view(), request));
    let mut driven = chrome_report();
    driven["signals"]["webdriver"] = json!(true);
    let (reply, body, _) = play_challenge(&s, &sid, &view(), &cfg, driven);
    assert!(!reply.passed);
    assert_eq!(body["gate"]["s"], "verify");
    assert_ne!(body["gate"]["salt"], cfg["gate"]["salt"]);

    // a phone is asked for less work
    let phone = ServerView { user_agent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Version/18.0 Mobile/15E148 Safari/604.1", ..view() };
    assert_eq!(config_of(&s.challenge_script(&sid, &phone, request))["gate"]["bits"], 9);
}

#[test]
fn probes_decide_a_challenge() {
    use crate::challenge::solve_pow;
    let s = sensor();
    let (sid, _) = s.new_visitor();
    let request = gate_request(&s, &sid);
    let cfg = config_of(&s.challenge_script(&sid, &view(), request));
    let salt: [u8; 16] = B64.decode(cfg["gate"]["salt"].as_str().unwrap()).unwrap().try_into().unwrap();
    let mut report = chrome_report();
    report["kind"] = json!("init");
    report["seq"] = json!(1);
    report["nonce"] = cfg["nonce"].clone();
    report["pow"] = json!(solve_pow(&salt, 10));
    let reply = s.receive(&seal(cfg["key"].as_str().unwrap(), &sid, 1, &report), &view()).unwrap();
    let body: Value = serde_json::from_str(&reply.body).unwrap();
    assert_eq!(body["gate"]["s"], "probe");
    let asked = body["gate"]["p"]["f"].as_array().unwrap().len();

    // a clean first report, but the features are those of some other browser
    let answers = json!({ "f": "0".repeat(asked), "d": false, "t": [61.0, 61.0] });
    let probe = json!({ "kind": "probe", "seq": 2, "nonce": cfg["nonce"], "probes": answers });
    s.receive(&seal(body["key"].as_str().unwrap(), &sid, 2, &probe), &view()).unwrap();
    let got = s.assess(&sid, view().addr, view().ja4, CHROME_UA).unwrap();
    let found: Vec<_> = got.finding_names().collect();
    assert_eq!(got.outcome, Outcome::Inconsistent, "{found:?}");
    assert!(found.contains(&"version-features-mismatch"));
}

#[test]
fn open_devtools_cost_a_click_not_the_score() {
    use crate::challenge::solve_pow;
    let s = sensor();
    let (sid, _) = s.new_visitor();
    let request = gate_request(&s, &sid);
    let cfg = config_of(&s.challenge_script(&sid, &view(), request));
    let salt: [u8; 16] = B64.decode(cfg["gate"]["salt"].as_str().unwrap()).unwrap().try_into().unwrap();
    let mut report = chrome_report();
    report["kind"] = json!("init");
    report["seq"] = json!(1);
    report["nonce"] = cfg["nonce"].clone();
    report["pow"] = json!(solve_pow(&salt, 10));
    report["challenge"] = json!({ "canvas": "first-picture" });
    let mut body: Value = serde_json::from_str(&s.receive(&seal(cfg["key"].as_str().unwrap(), &sid, 1, &report), &view()).unwrap().body).unwrap();
    let mut seq = 1;
    while body["gate"]["s"] == "probe" {
        seq += 1;
        let mut answers = probes::honest_answers(&body["gate"]["p"], CHROME_UA, "first-picture");
        answers["d"] = json!(true);
        let probe = json!({ "kind": "probe", "seq": seq, "nonce": cfg["nonce"], "probes": answers });
        body = serde_json::from_str(&s.receive(&seal(body["key"].as_str().unwrap(), &sid, seq, &probe), &view()).unwrap().body).unwrap();
    }
    // not let through by itself
    assert_eq!(body["gate"]["s"], "verify");
    // but nothing is held against the visitor
    let got = s.assess(&sid, view().addr, view().ja4, CHROME_UA).unwrap();
    assert_eq!(got.outcome, Outcome::Clean);
    assert!(got.finding_names().any(|f| f == "devtools-protocol"));
}

#[test]
fn vouches_only_for_a_person_on_the_browser_it_saw() {
    let s = sensor();
    let report_from = |s: &Sensor, report: &Value| {
        let (sid, _) = s.new_visitor();
        let cfg = config_of(&s.script_for(&sid, &view()));
        let mut report = report.clone();
        report["seq"] = json!(1);
        report["nonce"] = cfg["nonce"].clone();
        s.receive(&seal(cfg["key"].as_str().unwrap(), &sid, 1, &report), &view()).unwrap();
        sid
    };
    let ja4 = view().ja4;
    let person = report_from(&s, &chrome_report());
    assert!(s.vouches_for(&person, view().addr, ja4, CHROME_UA));
    // the cookie on another client: another User-Agent, or another TLS stack
    assert!(!s.vouches_for(&person, view().addr, ja4, "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"));
    assert!(!s.vouches_for(&person, view().addr, "t13d1312h2_f57a46bbacb6_f50d94e863eb", CHROME_UA));
    // a clean browser nobody was seen using, and a visitor never seen at all
    let mut idle = chrome_report();
    idle["behaviour"]["counts"] = json!({ "mousemove": 0, "click": 0, "keydown": 0, "wheel": 0, "touchstart": 0, "untrusted": 0 });
    idle["behaviour"]["clicks"] = json!([]);
    let idle = report_from(&s, &idle);
    assert!(!s.vouches_for(&idle, view().addr, ja4, CHROME_UA));
    assert!(!s.vouches_for("nobody", view().addr, ja4, CHROME_UA));
    // the cookie on the same browser build elsewhere: another network, or the
    // other address family; an address that moved within its block is the same
    assert!(!s.vouches_for(&person, "198.51.100.7".parse().ok(), ja4, CHROME_UA));
    assert!(!s.vouches_for(&person, "2001:db8::1".parse().ok(), ja4, CHROME_UA));
    assert!(!s.runs_in(&person, "198.51.100.7".parse().ok(), ja4, CHROME_UA));
    assert!(s.vouches_for(&person, "203.0.113.250".parse().ok(), ja4, CHROME_UA));
    // the script did run in that browser, though: its page's own calls count
    assert!(s.runs_in(&idle, view().addr, ja4, CHROME_UA) && s.runs_in(&person, view().addr, ja4, CHROME_UA));
    assert!(!s.runs_in(&idle, view().addr, "t13d1312h2_f57a46bbacb6_f50d94e863eb", CHROME_UA));
    // a visitor given a script that never reported
    let (silent, _) = s.new_visitor();
    s.script_for(&silent, &view());
    assert!(!s.runs_in(&silent, view().addr, ja4, CHROME_UA) && !s.runs_in("nobody", view().addr, ja4, CHROME_UA));
}

/// A page as a browser loads it: tagged, its script fetched, its first report sent.
fn browse(s: &Sensor, sid: &str) {
    s.page_tagged(sid, view().addr, view().ja4, false);
    let cfg = config_of(&s.script_for(sid, &view()));
    let mut report = chrome_report();
    report["seq"] = json!(1);
    report["nonce"] = cfg["nonce"].clone();
    s.receive(&seal(cfg["key"].as_str().unwrap(), sid, 1, &report), &view()).unwrap();
}

#[test]
fn a_cookie_earned_in_a_browser_stops_counting_for_a_program_that_only_reads_pages() {
    let s = sensor();
    let (sid, _) = s.new_visitor();
    let (addr, ja4) = (view().addr, view().ja4);
    browse(&s, &sid);
    assert_eq!(s.assess(&sid, addr, ja4, CHROME_UA).unwrap().outcome, Outcome::Clean);
    assert!(s.vouches_for(&sid, addr, ja4, CHROME_UA));
    // the same cookie, TLS stack and User-Agent, from a program that reads
    // pages and never fetches their script
    for _ in 0..UNFETCHED - 1 {
        s.page_tagged(&sid, addr, ja4, false);
    }
    s.page_tagged(&sid, addr, ja4, false);
    assert_eq!(s.assess(&sid, addr, ja4, CHROME_UA).unwrap().outcome, Outcome::Missing);
    assert!(!s.vouches_for(&sid, addr, ja4, CHROME_UA));
    assert!(!s.runs_in(&sid, addr, ja4, CHROME_UA));

    // fetching the script without running it does not help for long
    let (sid, _) = s.new_visitor();
    browse(&s, &sid);
    for _ in 0..MAX_SILENT_SCRIPTS {
        s.page_tagged(&sid, addr, ja4, false);
        drop(s.script_for(&sid, &view()));
    }
    assert_eq!(s.assess(&sid, addr, ja4, CHROME_UA).unwrap().outcome, Outcome::Missing);
}

#[test]
fn a_browser_that_runs_every_page_and_fetches_others_ahead_keeps_its_standing() {
    let s = sensor();
    let (sid, _) = s.new_visitor();
    let (addr, ja4) = (view().addr, view().ja4);
    for _ in 0..200 {
        browse(&s, &sid);
        // links the site has the browser fetch ahead, never followed
        for _ in 0..20 {
            s.page_tagged(&sid, addr, ja4, true);
        }
    }
    // and tabs restored at once, more than can report
    for _ in 0..12 {
        s.page_tagged(&sid, addr, ja4, false);
        drop(s.script_for(&sid, &view()));
    }
    assert_eq!(s.assess(&sid, addr, ja4, CHROME_UA).unwrap().outcome, Outcome::Clean);
    assert!(s.vouches_for(&sid, addr, ja4, CHROME_UA));
}
