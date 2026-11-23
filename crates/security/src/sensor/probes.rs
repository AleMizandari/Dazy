//! Follow-up questions for a challenge page. After the first report the server
//! picks probes for this particular client, the script answers in a further
//! report, and the answers are checked here. Each round asks something different,
//! so there is no fixed set of answers for a bot to learn.

use super::analysis::{Finding, Kind, Severity};
use super::features::FEATURES;
use crate::bot::Engine;
use crate::ua;
use serde_json::{json, Value};

/// Something is listening on the DevTools protocol: an automation tool, or the
/// developer tools.
pub(crate) const PROTOCOL_FINDING: &str = "devtools-protocol";
/// Feature tests asked per round.
const FEATURES_PER_ROUND: usize = 12;
/// Milliseconds the script is asked to wait on a timer, to compare its clocks.
const CLOCK_WAIT_MS: f64 = 60.0;

/// The drawing challenge of a page: inputs the server chose, and what came back.
#[derive(Debug, Clone)]
pub(crate) struct Drawing {
    pub text: String,
    pub seed: u32,
    /// The answer in the first report.
    pub answer: Option<String>,
}

/// What one round asks.
#[derive(Debug, Default)]
pub(crate) struct Spec {
    /// Indexes into the feature table.
    features: Vec<u8>,
    /// Is something listening on the DevTools protocol?
    protocol: bool,
    clock: bool,
    /// Draw the first picture again, and a new one from this seed.
    redraw: Option<(Drawing, u32)>,
}

fn random_u32() -> u32 {
    let mut bytes = [0u8; 4];
    getrandom::getrandom(&mut bytes).expect("operating system randomness");
    u32::from_le_bytes(bytes)
}

/// The rounds of one challenge, in order. Between them every feature is asked
/// about at most once, in an order that differs per page.
pub(crate) fn rounds(drawing: &Drawing) -> Vec<Spec> {
    let mut order: Vec<u8> = (0..FEATURES.len() as u8).collect();
    for i in (1..order.len()).rev() {
        order.swap(i, random_u32() as usize % (i + 1));
    }
    let mut picks = order.chunks(FEATURES_PER_ROUND).map(<[u8]>::to_vec);
    vec![
        Spec { features: picks.next().unwrap_or_default(), protocol: true, clock: true, redraw: None },
        Spec {
            features: picks.next().unwrap_or_default(),
            redraw: Some((drawing.clone(), random_u32())),
            ..Default::default()
        },
    ]
}

impl Spec {
    /// The request as the script reads it.
    pub fn to_json(&self) -> Value {
        let mut spec = json!({ "f": self.features });
        if self.protocol {
            spec["d"] = json!(1);
        }
        if self.clock {
            spec["t"] = json!(CLOCK_WAIT_MS);
        }
        if let Some((drawing, fresh)) = &self.redraw {
            spec["c"] = json!({ "text": drawing.text, "seed": drawing.seed, "fresh": fresh });
        }
        spec
    }

    /// Checks the script's answers to this round.
    pub fn check(&self, answers: &Value, user_agent: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        let mut add = |hit: bool, name, kind, severity| {
            if hit {
                findings.push(Finding { name, kind, severity });
            }
        };
        // Our script answers everything it is asked
        let mut incomplete = false;

        match answers["f"].as_str().filter(|f| f.len() == self.features.len()) {
            Some(found) => {
                let wrong = claimed_version(user_agent).map_or(0, |(engine, version)| {
                    self.features
                        .iter()
                        .zip(found.bytes())
                        .filter(|(index, has)| expected(**index, engine, version).is_some_and(|e| e != (*has == b'1')))
                        .count()
                });
                // One can be a setting or an unusual build; two is another browser
                add(wrong == 1, "version-features-mismatch", Kind::Mismatch, Severity::Medium);
                add(wrong >= 2, "version-features-mismatch", Kind::Mismatch, Severity::Strong);
            }
            None => incomplete = true,
        }

        if self.protocol {
            // Also true for a developer with the tools open, so it does not count
            // against the client. A challenge asks for the click instead.
            add(answers["d"].as_bool() == Some(true), PROTOCOL_FINDING, Kind::Automation, Severity::Weak);
            incomplete |= !answers["d"].is_boolean();
        }

        if self.clock {
            match (answers["t"][0].as_f64(), answers["t"][1].as_f64()) {
                (Some(timer), Some(wall)) => {
                    // A timer cannot fire early, and both clocks measure the same wait
                    let early = timer < CLOCK_WAIT_MS - 5.0;
                    let disagree = (timer - wall).abs() > 100.0;
                    add(early || disagree, "clock-anomaly", Kind::Automation, Severity::Medium);
                }
                _ => incomplete = true,
            }
        }

        if let Some((drawing, _)) = &self.redraw {
            match (answers["c"][0].as_str(), answers["c"][1].as_str()) {
                (Some(again), Some(fresh)) => {
                    let drew = |a: &str| a != "ERROR";
                    // Different inputs giving the same picture: a canned answer
                    add(drew(again) && again == fresh, "render-replayed", Kind::Automation, Severity::Strong);
                    // The same inputs giving a different picture: noise added to hide the device
                    let first = drawing.answer.as_deref().filter(|a| drew(a));
                    add(drew(again) && first.is_some_and(|f| f != again), "render-unstable", Kind::Mismatch, Severity::Weak);
                }
                _ => incomplete = true,
            }
        }

        add(incomplete, "probe-incomplete", Kind::Automation, Severity::Strong);
        findings
    }
}

/// The engine and version a User-Agent claims, where the feature table can be
/// held against it.
fn claimed_version(user_agent: &str) -> Option<(Engine, (u32, u32))> {
    let claimed = ua::parse(user_agent);
    let engine = claimed.engine?;
    let major = claimed.major?;
    // Only Safari's features arrive in point releases
    let minor = match engine {
        Engine::WebKit => user_agent
            .split_once("Version/")
            .and_then(|(_, rest)| rest.split_once('.'))
            .and_then(|(_, rest)| rest.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok())
            .unwrap_or(0),
        _ => 0,
    };
    Some((engine, (major, minor)))
}

/// Whether a browser of that version has the feature. `None` when unknown.
fn expected(index: u8, engine: Engine, version: (u32, u32)) -> Option<bool> {
    let feature = FEATURES.get(index as usize)?;
    let since = match engine {
        Engine::Chromium => feature.chromium,
        Engine::Gecko => feature.gecko,
        Engine::WebKit => feature.webkit,
    }?;
    Some(version >= since)
}

/// What a real browser with that User-Agent answers to a request.
#[cfg(test)]
pub(crate) fn honest_answers(request: &Value, user_agent: &str, first_drawing: &str) -> Value {
    let (engine, version) = claimed_version(user_agent).unwrap();
    let features: String = request["f"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| if expected(i.as_u64().unwrap() as u8, engine, version) == Some(true) { '1' } else { '0' })
        .collect();
    json!({ "f": features, "d": false, "t": [61.2, 61.0], "c": [first_drawing, "another-picture"] })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHROME_151: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36";
    const CHROME_120: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
    const SAFARI_18_2: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.2 Safari/605.1.15";

    fn drawing() -> Drawing {
        Drawing { text: "abc".into(), seed: 7, answer: Some("aaaa".into()) }
    }

    /// What a real browser of that User-Agent answers.
    fn honest(spec: &Spec, user_agent: &str) -> Value {
        let mut answers = honest_answers(&spec.to_json(), user_agent, "aaaa");
        answers["c"][1] = json!("bbbb");
        answers
    }

    fn names(findings: &[Finding]) -> Vec<(&'static str, Severity)> {
        findings.iter().map(|f| (f.name, f.severity)).collect()
    }

    #[test]
    fn rounds_cover_different_ground() {
        let rounds = rounds(&drawing());
        assert_eq!(rounds.len(), 2);
        let (a, b) = (&rounds[0].features, &rounds[1].features);
        assert_eq!((a.len(), b.len()), (FEATURES_PER_ROUND, FEATURES_PER_ROUND));
        assert!(a.iter().all(|i| !b.contains(i)));
        assert!(rounds[0].protocol && rounds[0].clock && rounds[1].redraw.is_some());
        assert_eq!(rounds[1].to_json()["c"]["seed"], 7);
    }

    #[test]
    fn honest_browsers_pass() {
        for user_agent in [CHROME_151, CHROME_120, SAFARI_18_2] {
            for spec in rounds(&drawing()) {
                assert_eq!(names(&spec.check(&honest(&spec, user_agent), user_agent)), [], "{user_agent}");
            }
        }
    }

    #[test]
    fn versions() {
        assert_eq!(claimed_version(SAFARI_18_2), Some((Engine::WebKit, (18, 2))));
        assert_eq!(claimed_version(CHROME_151), Some((Engine::Chromium, (151, 0))));
        assert_eq!(claimed_version("curl/8.7.1"), None);
        // Promise.try: Chrome 128, Safari 18.2
        let promise_try = 15;
        assert_eq!(expected(promise_try, Engine::Chromium, (127, 0)), Some(false));
        assert_eq!(expected(promise_try, Engine::Chromium, (128, 0)), Some(true));
        assert_eq!(expected(promise_try, Engine::WebKit, (18, 1)), Some(false));
        assert_eq!(expected(promise_try, Engine::WebKit, (26, 0)), Some(true));
    }

    #[test]
    fn a_new_browser_claiming_to_be_old_is_caught() {
        let spec = Spec { features: (0..FEATURES.len() as u8).collect(), ..Default::default() };
        // the real thing is Chrome 151; the User-Agent says 120
        let answers = honest(&spec, CHROME_151);
        assert_eq!(names(&spec.check(&answers, CHROME_120)), [("version-features-mismatch", Severity::Strong)]);
        // and the other way round
        let answers = honest(&spec, CHROME_120);
        assert_eq!(names(&spec.check(&answers, CHROME_151)), [("version-features-mismatch", Severity::Strong)]);
        // a client we cannot place is not judged on features
        assert_eq!(names(&spec.check(&answers, "SomeBrowser/1.0")), []);
    }

    #[test]
    fn answers_are_checked() {
        let all = rounds(&drawing());
        let check = |round: usize, change: Value| {
            let mut answers = honest(&all[round], CHROME_151);
            answers.as_object_mut().unwrap().extend(change.as_object().unwrap().clone());
            names(&all[round].check(&answers, CHROME_151))
        };
        assert_eq!(check(0, json!({ "d": true })), [("devtools-protocol", Severity::Weak)]);
        assert_eq!(check(0, json!({ "t": [12.0, 12.0] })), [("clock-anomaly", Severity::Medium)]);
        assert_eq!(check(0, json!({ "t": [61.0, 900.0] })), [("clock-anomaly", Severity::Medium)]);
        // a slow or throttled tab is not an anomaly
        assert_eq!(check(0, json!({ "t": [1004.0, 1003.0] })), []);
        assert_eq!(check(0, json!({ "f": "101" })), [("probe-incomplete", Severity::Strong)]);
        assert_eq!(check(0, json!({ "d": null })), [("probe-incomplete", Severity::Strong)]);

        assert_eq!(check(1, json!({ "c": ["aaaa", "aaaa"] })), [("render-replayed", Severity::Strong)]);
        assert_eq!(check(1, json!({ "c": ["zzzz", "bbbb"] })), [("render-unstable", Severity::Weak)]);
        assert_eq!(check(1, json!({ "c": ["ERROR", "ERROR"] })), []);
        assert_eq!(check(1, json!({ "c": null })), [("probe-incomplete", Severity::Strong)]);
    }
}
