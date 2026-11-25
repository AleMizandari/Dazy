//! Turns a sensor report into findings by checking it three ways: against what the
//! server saw of the same client (headers, TLS, address), against itself (the same
//! question asked in different places must get the same answer), and against how
//! real people and real browsers behave.

use crate::bot::Engine;
use crate::ipintel::IpInfo;
use crate::ua::{self, Os};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    /// The browser is being driven by a program, or was modified to hide that.
    Automation,
    /// Two sources that must agree do not.
    Mismatch,
    /// Input that does not look like a person's.
    Behaviour,
}

#[derive(Debug, Clone, Copy, PartialEq, PartialOrd)]
pub enum Severity {
    /// Has innocent explanations; counts only alongside others.
    Weak,
    /// Unusual for a real visitor, but it happens.
    Medium,
    /// No ordinary browser does this.
    Strong,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Finding {
    pub name: &'static str,
    pub kind: Kind,
    pub severity: Severity,
}

/// What the server knows about the client first-hand.
#[derive(Debug, Default, Clone, Copy)]
pub struct ServerView<'a> {
    pub user_agent: &'a str,
    pub accept_language: &'a str,
    /// `Sec-CH-UA`, `Sec-CH-UA-Platform`, `Sec-CH-UA-Mobile` request headers.
    pub ch_ua: &'a str,
    pub ch_platform: &'a str,
    pub ch_mobile: &'a str,
    pub ja4: &'a str,
    pub ssl: bool,
    pub ip: Option<&'a IpInfo>,
    /// The address itself.
    pub addr: Option<std::net::IpAddr>,
}

/// Values the sensor writes when it could not collect something.
fn missing(s: &str) -> bool {
    matches!(s, "NA" | "ERROR" | "INIT" | "SKIPPED" | "TIMEOUT")
}

fn at<'a>(v: &'a Value, path: &[&str]) -> &'a Value {
    path.iter().fold(v, |v, key| &v[*key])
}

fn text<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    at(v, path).as_str().filter(|s| !missing(s))
}

fn num(v: &Value, path: &[&str]) -> Option<f64> {
    at(v, path).as_f64()
}

fn flag(v: &Value, path: &[&str]) -> Option<bool> {
    at(v, path).as_bool()
}

struct Findings(Vec<Finding>);

impl Findings {
    fn add(&mut self, hit: bool, name: &'static str, kind: Kind, severity: Severity) {
        if hit && !self.0.iter().any(|f| f.name == name) {
            self.0.push(Finding { name, kind, severity });
        }
    }
}

use Kind::*;
use Severity::*;

/// Which JavaScript engine actually ran the script, from behaviour that cannot be
/// changed by setting a User-Agent: the wording of its error messages.
fn js_engine(signals: &Value) -> Option<Engine> {
    let message = text(signals, &["toSourceError", "toSourceError"])?;
    if message.contains("Cannot read properties of null") {
        Some(Engine::Chromium)
    } else if message.contains("can't access property") || message.contains("null has no properties") {
        Some(Engine::Gecko)
    } else if message.contains("null is not an object") {
        Some(Engine::WebKit)
    } else {
        None
    }
}

fn platform_os(platform: &str) -> Option<&'static [Os]> {
    Some(match platform {
        "Win32" | "Win64" | "Windows" => &[Os::Windows],
        // iPads in desktop mode say MacIntel and send a Mac User-Agent
        "MacIntel" | "MacPPC" => &[Os::Mac],
        "iPhone" | "iPad" | "iPod" => &[Os::Ios],
        p if p.starts_with("Linux") || p.starts_with("Android") => &[Os::Linux, Os::Android, Os::ChromeOs],
        _ => return None,
    })
}

fn client_hint_os(platform: &str) -> Option<Os> {
    Some(match platform.trim_matches('"') {
        "Windows" => Os::Windows,
        "macOS" => Os::Mac,
        "Linux" => Os::Linux,
        "Android" => Os::Android,
        "iOS" => Os::Ios,
        "Chrome OS" | "Chromium OS" => Os::ChromeOs,
        _ => return None,
    })
}

/// Major version of Chrome/Chromium in a brand list such as
/// `"Chromium";v="131", "Not_A Brand";v="24"`.
fn header_brand_major(ch_ua: &str) -> Option<u32> {
    ch_ua.split(',').find_map(|brand| {
        let (name, version) = brand.split_once(";v=")?;
        let name = name.trim().trim_matches('"');
        (name == "Chromium" || name == "Google Chrome").then(|| version.trim().trim_matches('"').parse().ok())?
    })
}

fn identity(f: &mut Findings, s: &Value, view: &ServerView) {
    let Some(js_ua) = text(s, &["userAgent"]) else { return };
    let claimed = ua::parse(js_ua);

    // The server and the script were told the same thing?
    f.add(js_ua != view.user_agent, "user-agent-mismatch", Mismatch, Strong);
    f.add(js_ua.contains("Headless"), "headless-browser", Automation, Strong);

    // The same question in the page, in an iframe and in a worker
    for context in ["iframe", "worker"] {
        let differs = |field: &str, main: &[&str]| match (text(s, &[context, field]), text(s, main)) {
            (Some(a), Some(b)) => a != b,
            _ => false,
        };
        let numbers_differ = |field: &str, main: &str| match (num(s, &[context, field]), num(s, &[main])) {
            (Some(a), Some(b)) => a != b,
            _ => false,
        };
        let hit = differs("userAgent", &["userAgent"])
            || differs("platform", &["platform"])
            || differs("language", &["languages", "language"])
            || numbers_differ("cpuCount", "cpuCount")
            || numbers_differ("memory", "memory");
        f.add(hit, "context-mismatch", Mismatch, Strong);
    }
    let gpu_differs = match (text(s, &["worker", "renderer"]), text(s, &["webgl", "renderer"])) {
        (Some(a), Some(b)) => a != b,
        _ => false,
    };
    f.add(gpu_differs, "context-mismatch", Mismatch, Strong);

    // The engine that ran the code against the browser the User-Agent names
    let engine = js_engine(s);
    if let (Some(actual), Some(said)) = (engine, claimed.engine) {
        f.add(actual != said, "js-engine-mismatch", Mismatch, Strong);
    }
    if let Some(engine) = engine {
        let length = num(s, &["etsl"]);
        let expected = if engine == Engine::Chromium { 33.0 } else { 37.0 };
        f.add(length.is_some_and(|n| n != expected), "js-engine-mismatch", Mismatch, Strong);
        let vendor = text(s, &["navigator", "vendor"]);
        let expected = match engine {
            Engine::Chromium => "Google Inc.",
            Engine::WebKit => "Apple Computer, Inc.",
            Engine::Gecko => "",
        };
        f.add(vendor.is_some_and(|v| v != expected), "vendor-mismatch", Mismatch, Medium);
    }
    if claimed.engine == Some(Engine::Chromium) {
        f.add(flag(s, &["features", "chrome"]) == Some(false), "missing-chrome-object", Mismatch, Strong);
    }

    // Operating system: User-Agent, navigator.platform, client hints, GPU, fonts
    if let Some(platform) = text(s, &["platform"]).and_then(platform_os) {
        f.add(claimed.os != Os::Other && !platform.contains(&claimed.os), "platform-mismatch", Mismatch, Strong);
    }
    if let Some(hint) = text(s, &["clientHints", "platform"]).and_then(client_hint_os) {
        f.add(claimed.os != Os::Other && hint != claimed.os, "client-hints-mismatch", Mismatch, Strong);
        if let Some(header) = client_hint_os(view.ch_platform) {
            f.add(header != hint, "client-hints-mismatch", Mismatch, Strong);
        }
    }
    if let Some(mobile) = flag(s, &["clientHints", "mobile"]) {
        f.add(mobile != claimed.mobile, "client-hints-mismatch", Mismatch, Medium);
        let header = match view.ch_mobile {
            "?1" => Some(true),
            "?0" => Some(false),
            _ => None,
        };
        f.add(header.is_some_and(|h| h != mobile), "client-hints-mismatch", Mismatch, Strong);
    }
    // Chromium always exposes client hints on HTTPS pages
    let no_hints = at(s, &["clientHints", "platform"]).as_str() == Some("NA");
    f.add(view.ssl && no_hints && engine == Some(Engine::Chromium), "missing-client-hints", Mismatch, Medium);

    // Versions: User-Agent, script-side brand list, header brand list
    if let (Some(Engine::Chromium), Some(major)) = (claimed.engine, claimed.major) {
        let script_major = text(s, &["clientHints", "uaFullVersion"])
            .and_then(|v| v.split('.').next()?.parse::<u32>().ok());
        f.add(script_major.is_some_and(|m| m != major), "version-mismatch", Mismatch, Strong);
        f.add(header_brand_major(view.ch_ua).is_some_and(|m| m != major), "version-mismatch", Mismatch, Strong);
    }

    if let Some(renderer) = text(s, &["webgl", "renderer"]) {
        let apple_gpu = renderer.contains("Apple");
        f.add(apple_gpu && !matches!(claimed.os, Os::Mac | Os::Ios | Os::Other), "gpu-os-mismatch", Mismatch, Strong);
        f.add(renderer.contains("Direct3D") && !matches!(claimed.os, Os::Windows | Os::Other), "gpu-os-mismatch", Mismatch, Strong);
        // No graphics card: a server or a container, rarely someone's own machine
        let software = ["SwiftShader", "llvmpipe", "Software Rasterizer"].iter().any(|r| renderer.contains(r));
        f.add(software, "software-renderer", Mismatch, Medium);
    }

    // Fonts follow the operating system. Bits: 0-4 Windows, 5-9 macOS, 10-14 Linux.
    if let Some(fonts) = text(s, &["fonts", "bitmask"]).filter(|m| m.len() >= 15 && m.contains('1')) {
        let has = |i: usize| fonts.as_bytes()[i] == b'1';
        let segoe_ui = has(0);
        let mac_core = has(5) || has(6);
        let hit = match claimed.os {
            Os::Windows => !segoe_ui,
            Os::Mac => segoe_ui || !mac_core,
            Os::Linux => segoe_ui,
            _ => false,
        };
        f.add(hit, "fonts-os-mismatch", Mismatch, Medium);
    }

    // Form factor
    let touch_points = num(s, &["navigator", "maxTouchPoints"]);
    f.add(claimed.mobile && touch_points == Some(0.0), "no-touch-on-mobile", Mismatch, Strong);
    let desktop_chrome = claimed.engine == Some(Engine::Chromium) && !claimed.mobile && claimed.os != Os::Android;
    f.add(desktop_chrome && num(s, &["plugins", "pluginCount"]) == Some(0.0), "no-plugins", Mismatch, Medium);
    let zero_window = num(s, &["navigator", "outerWidth"]) == Some(0.0) && num(s, &["navigator", "outerHeight"]) == Some(0.0);
    f.add(zero_window, "zero-size-window", Automation, Medium);
    // Phones do not come with this many cores
    f.add(claimed.mobile && num(s, &["cpuCount"]).is_some_and(|c| c > 12.0), "desktop-hardware-on-mobile", Mismatch, Medium);
    f.add(num(s, &["cpuCount"]).is_some_and(|c| c > 128.0), "implausible-hardware", Mismatch, Weak);

    // Language and time zone
    let language = text(s, &["languages", "language"]);
    let listed = at(s, &["languages", "languages"]).as_array();
    f.add(listed.is_some_and(|l| l.is_empty()), "no-languages", Automation, Strong);
    if let (Some(language), Some(first)) = (language, view.accept_language.split([',', ';']).next().map(str::trim)) {
        let primary = |tag: &str| tag.split('-').next().unwrap_or("").to_ascii_lowercase();
        f.add(!first.is_empty() && first != "*" && primary(first) != primary(language), "language-mismatch", Mismatch, Medium);
    }
    if let (Some(ip), Some(offset)) = (view.ip, num(s, &["navigator", "timezoneOffset"])) {
        // JavaScript reports minutes *behind* UTC, so the sign is flipped
        if let Some(expected) = ip.tz_offsets() {
            let client = -offset as i32;
            let hit = expected.iter().all(|e| (client - *e as i32).abs() > 60);
            f.add(hit, "timezone-ip-mismatch", Mismatch, Medium);
        }
    }
}

fn automation(f: &mut Findings, s: &Value) {
    let any_webdriver = [&["webdriver"][..], &["iframe", "webdriver"], &["worker", "webdriver"]]
        .iter()
        .any(|path| flag(s, path) == Some(true));
    f.add(any_webdriver, "webdriver", Automation, Strong);
    f.add(flag(s, &["selenium"]) == Some(true), "selenium", Automation, Strong);
    f.add(flag(s, &["playwright"]) == Some(true), "playwright", Automation, Strong);
    f.add(flag(s, &["webdriverWritable"]) == Some(true), "webdriver-writable", Automation, Medium);

    // Browser functions swapped for look-alikes: how stealth tools hide the above.
    // `fetch` and `console` are left out: error trackers and analytics wrap those
    // on perfectly ordinary sites.
    const OFTEN_WRAPPED: [usize; 2] = [15, 16];
    let patched = text(s, &["tamper", "native"])
        .is_some_and(|m| m.bytes().enumerate().any(|(i, b)| b == b'0' && !OFTEN_WRAPPED.contains(&i)));
    f.add(patched, "patched-apis", Automation, Strong);
    // The functions our own report passes through: a hook there reads or rewrites it
    f.add(text(s, &["tamper", "pipeline"]).is_some_and(|m| m.contains('0')), "report-path-hooked", Automation, Medium);
    f.add(text(s, &["tamper", "ownToString"]).is_some_and(|m| m.contains('1')), "patched-apis", Automation, Strong);
    f.add(num(s, &["tamper", "navigatorOwnProps"]).is_some_and(|n| n > 0.0), "patched-navigator", Automation, Medium);
    f.add(text(s, &["tamper", "notificationPermission"]) == Some("denied/prompt"), "headless-permissions", Automation, Medium);

    // A report where much of the collection failed was not made by an ordinary browser
    let failed = s.as_object().map_or(0, |o| {
        o.values().filter(|v| matches!(v.as_str(), Some("ERROR" | "TIMEOUT"))).count()
    });
    f.add(failed >= 8, "collection-failed", Automation, Medium);
}

fn callers(f: &mut Findings, callers: &Value) {
    let frameworks = callers["frameworks"].as_array().map_or(0, Vec::len);
    f.add(frameworks > 0, "automation-callers", Automation, Strong);
    // Also what a developer typing in the console looks like
    f.add(callers["anonymous"].as_u64().unwrap_or(0) > 0, "anonymous-callers", Automation, Weak);
}

fn chunks(v: &Value, width: usize) -> Vec<Vec<f64>> {
    let flat: Vec<f64> = v.as_array().map(|a| a.iter().filter_map(Value::as_f64).collect()).unwrap_or_default();
    flat.chunks_exact(width).map(<[f64]>::to_vec).collect()
}

fn variance(values: &[f64]) -> f64 {
    let mean = values.iter().sum::<f64>() / values.len() as f64;
    values.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / values.len() as f64
}

/// Returns whether real input from a person was seen.
fn behaviour(f: &mut Findings, b: &Value, touch_device: bool) -> bool {
    let count = |name: &str| b["counts"][name].as_u64().unwrap_or(0);
    let untrusted = count("untrusted");
    let inputs = count("mousemove") + count("click") + count("keydown") + count("wheel") + count("touchstart");

    let clicks = chunks(&b["clicks"], 4);
    let fake_click = clicks.iter().any(|c| c[3] == 0.0);
    f.add(fake_click, "synthetic-clicks", Behaviour, Strong);
    f.add(untrusted > 0 && !fake_click, "synthetic-events", Behaviour, Medium);

    // A mouse cannot click somewhere without first travelling there
    let real_clicks = clicks.iter().filter(|c| c[3] == 1.0).count();
    f.add(!touch_device && real_clicks >= 2 && count("mousemove") == 0, "clicks-without-movement", Behaviour, Medium);

    let mouse = chunks(&b["mouse"], 3);
    if mouse.len() >= 20 {
        let gaps: Vec<f64> = mouse.windows(2).map(|w| w[1][0] - w[0][0]).collect();
        // A hand never moves in one perfectly straight line at perfectly even intervals
        let (first, last) = (&mouse[0], &mouse[mouse.len() - 1]);
        let (dx, dy) = (last[1] - first[1], last[2] - first[2]);
        let length = (dx * dx + dy * dy).sqrt();
        let straight = length > 50.0
            && mouse.iter().all(|p| ((p[1] - first[1]) * dy - (p[2] - first[2]) * dx).abs() / length < 1.0);
        let metronome = variance(&gaps) < 0.01;
        f.add(straight || metronome, "robotic-mouse", Behaviour, Medium);
    }

    let keys = chunks(&b["keys"], 2);
    if keys.len() >= 5 {
        let holds: Vec<f64> = keys.iter().map(|k| k[1]).collect();
        let instant = holds.iter().all(|h| *h < 5.0);
        f.add(instant || variance(&holds) < 0.5, "robotic-typing", Behaviour, Medium);
    }

    inputs > untrusted
}

pub struct Analysis {
    pub findings: Vec<Finding>,
    /// Real input from a person was seen in this report.
    pub human_input: bool,
    /// The device has a touch screen. Known from the first report of a page.
    pub touch_device: bool,
}

/// What every browser can say about itself, and the script always sends: a
/// first report without it was not written by the script.
fn has_core_signals(s: &Value) -> bool {
    text(s, &["userAgent"]).is_some_and(|ua| !ua.is_empty() && !missing(ua))
        && text(s, &["platform"]).is_some()
        && num(s, &["etsl"]).is_some()
        && ["screen", "navigator", "languages"].iter().all(|part| s[part].is_object())
}

/// Everything a single report says. Later reports of a page carry no signals, so
/// what the first one established about the device is passed back in. `first`:
/// this is the page's first report, the one that has to carry the signals.
pub fn analyze(report: &Value, view: &ServerView, known_touch_device: bool, first: bool) -> Analysis {
    let mut f = Findings(Vec::new());
    let signals = &report["signals"];
    f.add(first && !has_core_signals(signals), "signals-missing", Automation, Strong);
    if signals.is_object() {
        identity(&mut f, signals, view);
        automation(&mut f, signals);
        callers(&mut f, &signals["callers"]);
    }
    callers(&mut f, &report["callers"]);
    let touch_device = known_touch_device || num(signals, &["navigator", "maxTouchPoints"]).is_some_and(|n| n > 0.0);
    let human_input = behaviour(&mut f, &report["behaviour"], touch_device);
    Analysis {
        findings: f.0,
        human_input,
        touch_device,
    }
}
