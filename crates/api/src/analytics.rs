//! The analytics: what every server's proxy counted, added up. Each server
//! counts what went through it; the server asked puts its own and the others'
//! together, over the fleet's links, so any server answers for the fleet.

use crate::access::Caller;
use crate::{ok, Answer, Api, Fail};
use axum::extract::{RawQuery, State};
use serde_json::{json, Value};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use waf_control::admin::Scope;
use waf_stats::Report;

/// How long the other servers are waited for.
const WAIT: Duration = Duration::from_secs(15);
/// Values of each breakdown given to the dashboard.
const LARGEST: usize = 50;
/// Values of each breakdown kept while the servers' reports are added up.
const KEEP: usize = 200;

fn params(query: Option<String>) -> Vec<(String, String)> {
    form_urlencoded::parse(query.unwrap_or_default().as_bytes()).into_owned().collect()
}

fn param<'q>(query: &'q [(String, String)], name: &str) -> Option<&'q str> {
    query.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str()).filter(|v| !v.is_empty())
}

fn encode(pairs: &[(&str, String)]) -> String {
    let mut out = form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        out.append_pair(k, v);
    }
    out.finish()
}

/// Each server's answer to `path`, by its name: this one's from its own
/// proxy, the others' over the fleet's links. With `server`, that one's only.
async fn gather(api: &Api, path: String, server: Option<&str>) -> Result<(Vec<(String, Value)>, Vec<Value>), Fail> {
    let me = api.0.host.name();
    let mut answers = Vec::new();
    let mut missing = Vec::new();
    if server.is_none_or(|s| s == me) {
        let local = path.clone();
        match api.blocking(move |host| host.proxy("GET", &local, "")).await? {
            Ok(answer) => answers.push((me.clone(), answer)),
            Err(e) => missing.push(json!({ "server": me, "error": e })),
        }
    }
    if server.is_none_or(|s| s != me) {
        for (id, answer) in api.0.node.ask(&path, WAIT).await {
            match answer {
                Ok(answer) => {
                    let name = answer["server"].as_str().unwrap_or_default().to_string();
                    if server.is_none_or(|s| s == name) {
                        answers.push((name, answer["answer"].clone()));
                    }
                }
                Err(e) if server.is_none() => missing.push(json!({ "server": waf_control::hex(id), "error": e })),
                Err(_) => {}
            }
        }
    }
    if answers.is_empty() {
        let why = missing.first().and_then(|m| m["error"].as_str()).unwrap_or("no server answered").to_string();
        return Err(Fail::unavailable(why));
    }
    Ok((answers, missing))
}

/// GET /analytics?site=&range=live|hour|day|week&server=
pub async fn report(State(api): State<Api>, caller: Caller, RawQuery(query): RawQuery) -> Answer {
    caller.need(Scope::Read)?;
    let query = params(query);
    let range = param(&query, "range").unwrap_or("day");
    if waf_stats::Range::named(range).is_none() {
        return Err(Fail::bad("range: live, hour, day or week"));
    }
    let mut ask = vec![("range", range.to_string())];
    if let Some(site) = param(&query, "site") {
        ask.push(("site", site.to_string()));
    }
    let (answers, missing) = gather(&api, format!("/stats?{}", encode(&ask)), param(&query, "server")).await?;
    let mut sum = Report::default();
    for (server, answer) in answers {
        let mut report: Report = serde_json::from_value(answer).map_err(|e| Fail::unavailable(format!("{server}'s stats: {e}")))?;
        report.servers.insert(server, report.requests);
        sum.merge(report, KEEP);
    }
    let mut view = serde_json::to_value(sum.view(LARGEST)).map_err(|e| Fail::unavailable(e.to_string()))?;
    view["missing"] = missing.into();
    ok(view)
}

/// The stretch a range covers, in milliseconds, and the step events are counted in.
fn stretch(range: &str) -> Option<(u64, u64)> {
    let (span, step) = match range {
        "live" => (120, 5),
        "hour" => (3600, 60),
        "day" => (86_400, 1800),
        "week" => (7 * 86_400, 3 * 3600),
        _ => return None,
    };
    Some((span * 1000, step * 1000))
}

/// GET /analytics/events?site=&range=&server=&f=field:value…&before=&limit=
pub async fn events(State(api): State<Api>, caller: Caller, RawQuery(query): RawQuery) -> Answer {
    caller.need(Scope::Read)?;
    let query = params(query);
    let (span, step) = stretch(param(&query, "range").unwrap_or("hour")).ok_or_else(|| Fail::bad("range: live, hour, day or week"))?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
    // the steps begin on the step, so that every server counts in the same ones
    let to = (now / step + 1) * step;
    let from = to - span;
    let limit: usize = param(&query, "limit").and_then(|l| l.parse().ok()).unwrap_or(50).clamp(1, 200);
    let mut ask = vec![("from", from.to_string()), ("to", to.to_string()), ("step", step.to_string()), ("limit", limit.to_string())];
    for name in ["site", "before"] {
        if let Some(value) = param(&query, name) {
            ask.push((name, value.to_string()));
        }
    }
    for (k, v) in &query {
        if k == "f" {
            // checked here, so that a mistake is the asker's and not a server's
            waf_events::query::Filter::parse(v).map_err(Fail::bad)?;
            ask.push(("f", v.clone()));
        }
    }
    let (answers, missing) = gather(&api, format!("/events?{}", encode(&ask)), param(&query, "server")).await?;
    let mut events: Vec<Value> = Vec::new();
    let (mut total, mut more, mut partial) = (0u64, false, false);
    let mut steps: Vec<u64> = Vec::new();
    for (server, mut page) in answers {
        total += page["total"].as_u64().unwrap_or(0);
        more |= page["more"].as_bool().unwrap_or(false);
        partial |= page["partial"].as_bool().unwrap_or(false);
        for (i, n) in page["steps"].as_array().into_iter().flatten().enumerate() {
            if steps.len() <= i {
                steps.resize(i + 1, 0);
            }
            steps[i] += n.as_u64().unwrap_or(0);
        }
        for mut event in page["events"].as_array_mut().map(std::mem::take).unwrap_or_default() {
            if event["node"].as_str().is_none_or(str::is_empty) {
                event["node"] = server.clone().into();
            }
            events.push(event);
        }
    }
    events.sort_by_key(|e| std::cmp::Reverse(e["time"].as_u64().unwrap_or(0)));
    more |= events.len() > limit;
    events.truncate(limit);
    ok(json!({ "from": from, "to": to, "step": step, "total": total, "steps": steps, "events": events, "more": more, "partial": partial, "missing": missing }))
}
