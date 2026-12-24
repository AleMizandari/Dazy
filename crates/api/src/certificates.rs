//! The fleet's automatic certificates: which the leader could not obtain,
//! and why. Any server may be asked; the leader is the one that knows.

use crate::access::Caller;
use crate::{ok, Answer, Api, Fail};
use axum::extract::State;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;
use waf_control::admin::Scope;

const WAIT: Duration = Duration::from_secs(5);

pub async fn status(State(api): State<Api>, caller: Caller) -> Answer {
    caller.need(Scope::Read)?;
    let mut failures = api.0.host.certificates()["failures"].as_object().cloned().unwrap_or_default();
    for (_, answer) in api.0.node.ask("acme-status", WAIT).await {
        if let Some(theirs) = answer.ok().as_ref().and_then(|a| a["failures"].as_object()) {
            failures.extend(theirs.clone());
        }
    }
    ok(json!({ "failures": Value::Object(failures) }))
}

#[derive(Deserialize)]
pub struct Retry {
    host: String,
}

pub async fn retry(State(api): State<Api>, caller: Caller, Json(body): Json<Retry>) -> Answer {
    caller.need(Scope::Config)?;
    let plain = !body.host.is_empty() && body.host.len() <= 253 && body.host.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.".contains(&b));
    if !plain {
        return Err(Fail::bad("not a host name"));
    }
    api.0.host.retry_certificate(&body.host);
    api.0.node.ask(&format!("acme-retry {}", body.host), WAIT).await;
    ok(json!({ "retrying": body.host }))
}
