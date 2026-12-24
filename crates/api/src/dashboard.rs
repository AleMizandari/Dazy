//! How the dashboard is reached: public, through every server's proxy at its
//! host name, or private, at each server's own address. A change of it holds
//! for two minutes, the old way working too, and is undone unless confirmed
//! through the new one: nobody locks the fleet's owners out by mistake.

use crate::access::Caller;
use crate::{now, ok, save, Answer, Api, Fail};
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::SocketAddr;
use waf_control::admin::Scope;
use waf_control::{Change, Node};

pub const CONFIRM_WITHIN: u64 = 120;
const SECTION: &str = "dashboard";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Public,
    Private,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Tls {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cert: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Way {
    pub mode: Mode,
    pub host: String,
    pub tls: Tls,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<Box<Way>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<u64>,
}

impl Way {
    fn alone(&self) -> Self {
        Self {
            before: None,
            since: None,
            ..self.clone()
        }
    }

    /// This way and, while a change waits, the one before.
    pub fn ways(&self) -> Vec<&Way> {
        std::iter::once(self)
            .chain(self.before.as_deref())
            .collect()
    }
}

/// The `dashboard` section of the shared settings, if there is one.
pub fn read(settings: &str) -> Result<Option<Way>, String> {
    let doc: serde_yaml::Value = serde_yaml::from_str(settings).map_err(|e| e.to_string())?;
    match doc.get(SECTION) {
        None | Some(serde_yaml::Value::Null) => Ok(None),
        Some(section) => serde_yaml::from_value(section.clone())
            .map(Some)
            .map_err(|e| format!("dashboard: {e}")),
    }
}

fn is_top_level(line: &str) -> bool {
    !line.starts_with([' ', '\t', '#', '\n', '\r', '-']) && !line.trim().is_empty()
}

/// The settings without their `dashboard` section, and that section as written.
pub fn split(settings: &str) -> (String, String) {
    let (mut rest, mut section) = (String::new(), String::new());
    let mut inside = false;
    for line in settings.split_inclusive('\n') {
        if is_top_level(line) {
            inside = line.trim_end() == format!("{SECTION}:")
                || line.starts_with(&format!("{SECTION}: "));
        }
        if inside { &mut section } else { &mut rest }.push_str(line);
    }
    (rest, section)
}

/// The settings with the `dashboard` section put in place of the one there.
pub fn write(settings: &str, way: Option<&Way>) -> String {
    let (mut out, _) = split(settings);
    if let Some(way) = way {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        let section = serde_yaml::to_string(&serde_yaml::Mapping::from_iter([(
            SECTION.into(),
            serde_yaml::to_value(way).expect("YAML"),
        )]))
        .expect("YAML");
        out.push_str(&section);
    }
    out
}

/// Whether two versions of the settings reach the dashboard the same way.
pub fn same(a: &str, b: &str) -> bool {
    matches!((read(a), read(b)), (Ok(x), Ok(y)) if x == y)
}

async fn put(
    api: &Api,
    caller: &Caller,
    base: u64,
    settings: String,
    message: String,
) -> Result<u64, Fail> {
    let state = api.0.node.state();
    let mut doc = state
        .current()
        .ok_or_else(|| Fail::missing("no configuration yet"))?
        .doc
        .clone();
    doc.yaml = settings;
    let change = Change {
        base,
        doc,
        author: caller.actor.clone(),
        message,
        time: now(),
        from: caller.from.to_string(),
        via: api.0.host.name(),
        same_files: false,
    };
    save(&api.0.node, api.0.host.clone(), change)
        .await
        .map_err(Fail::conflict)
}

pub async fn get(State(api): State<Api>, caller: Caller) -> Answer {
    caller.need(Scope::Read)?;
    let state = api.0.node.state();
    let way = state
        .current()
        .map(|v| read(&v.doc.yaml))
        .transpose()
        .map_err(Fail::conflict)?
        .flatten();
    let confirm_by = way
        .as_ref()
        .and_then(|w| w.since)
        .map(|since| since + CONFIRM_WITHIN);
    ok(
        json!({ "dashboard": way.as_ref().map(Way::alone), "before": way.as_ref().and_then(|w| w.before.clone()), "confirm_by": confirm_by }),
    )
}

#[derive(Deserialize)]
pub struct NewWay {
    mode: Mode,
    host: String,
    tls: Tls,
    #[serde(default)]
    allow: Vec<String>,
}

pub async fn change(State(api): State<Api>, caller: Caller, Json(body): Json<NewWay>) -> Answer {
    caller.need(Scope::Users)?;
    caller.need_sudo()?;
    let state = api.0.node.state();
    let current = state
        .current()
        .ok_or_else(|| Fail::missing("no configuration yet"))?;
    let old = read(&current.doc.yaml).map_err(Fail::conflict)?;
    if old.as_ref().is_some_and(|w| w.before.is_some()) {
        return Err(Fail::conflict(
            "a change of how the dashboard is reached waits to be confirmed",
        ));
    }
    let new = Way {
        mode: body.mode,
        host: body.host,
        tls: body.tls,
        allow: body.allow,
        before: None,
        since: None,
    };
    if old.as_ref() == Some(&new) {
        return Err(Fail::bad("nothing changed"));
    }
    let pending = old.map(|old| Way {
        before: Some(Box::new(old)),
        since: Some(now()),
        ..new.clone()
    });
    let way = pending.as_ref().unwrap_or(&new);
    let message = format!("the dashboard: {:?} at {}", new.mode, new.host).to_lowercase();
    let version = put(
        &api,
        &caller,
        current.version,
        write(&current.doc.yaml, Some(way)),
        message,
    )
    .await?;
    let confirm_by = pending.is_some().then(|| now() + CONFIRM_WITHIN);
    ok(json!({ "version": version, "confirm_by": confirm_by }))
}

pub async fn confirm(State(api): State<Api>, caller: Caller, headers: HeaderMap, extensions: axum::http::Extensions) -> Answer {
    let peer = extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
    caller.need(Scope::Users)?;
    let state = api.0.node.state();
    let current = state
        .current()
        .ok_or_else(|| Fail::missing("no configuration yet"))?;
    let way = read(&current.doc.yaml)
        .map_err(Fail::conflict)?
        .filter(|w| w.before.is_some())
        .ok_or_else(|| Fail::bad("no change waits to be confirmed"))?;
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let name = host.rsplit_once(':').map_or(host, |(name, _)| name);
    // the proxy on this server says which way in it was reached by
    let way_in = peer.is_none_or(|p| p.is_loopback()).then(|| headers.get("x-dazy-way").and_then(|v| v.to_str().ok())).flatten();
    let came_the_new_way = match way.mode {
        Mode::Public => way_in == Some("public") && name == way.host,
        Mode::Private => way_in == Some("private"),
    };
    if !came_the_new_way {
        return Err(Fail::forbidden(
            "confirm it through the new way in: that is what shows it works",
        ));
    }
    let version = put(
        &api,
        &caller,
        current.version,
        write(&current.doc.yaml, Some(&way.alone())),
        "the dashboard's new way in, confirmed".into(),
    )
    .await?;
    ok(json!({ "version": version }))
}

/// Goes back to the way before a change, without waiting for it to time out.
pub async fn undo(State(api): State<Api>, caller: Caller) -> Answer {
    caller.need(Scope::Users)?;
    let state = api.0.node.state();
    let current = state.current().ok_or_else(|| Fail::missing("no configuration yet"))?;
    let before = read(&current.doc.yaml)
        .map_err(Fail::conflict)?
        .and_then(|w| w.before)
        .ok_or_else(|| Fail::bad("no change waits to be confirmed"))?;
    let version = put(&api, &caller, current.version, write(&current.doc.yaml, Some(&before.alone())), "the dashboard's new way in, undone".into()).await?;
    ok(json!({ "version": version }))
}

/// Undoes a change not confirmed in time. For the leader, every few seconds.
pub async fn undo_unconfirmed(
    node: &Node,
    host: std::sync::Arc<dyn crate::Host>,
) -> Result<Option<u64>, String> {
    let state = node.state();
    let Some(current) = state.current() else {
        return Ok(None);
    };
    let Some(way) = read(&current.doc.yaml)? else {
        return Ok(None);
    };
    let (Some(before), Some(since)) = (&way.before, way.since) else {
        return Ok(None);
    };
    if since + CONFIRM_WITHIN > now() {
        return Ok(None);
    }
    let mut doc = current.doc.clone();
    doc.yaml = write(&doc.yaml, Some(&before.alone()));
    let message =
        "the dashboard's new way in was not confirmed within two minutes: undone".to_string();
    let change = Change {
        base: current.version,
        doc,
        author: "dazy".into(),
        message,
        time: now(),
        from: String::new(),
        via: host.name(),
        same_files: false,
    };
    crate::save(node, host, change).await.map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SETTINGS: &str = "# sites\nsites: []\n\ndashboard:\n  mode: public\n  host: dash.test\n  tls: { cert: \"file:a\", key: \"file:b\" }\nlimits:\n  keepalive_requests: 9\n";

    #[test]
    fn the_section_is_replaced_and_the_rest_kept() {
        let way = read(SETTINGS).unwrap().unwrap();
        assert_eq!((&way.mode, way.host.as_str()), (&Mode::Public, "dash.test"));
        let private = Way {
            mode: Mode::Private,
            before: Some(Box::new(way.clone())),
            since: Some(7),
            ..way.clone()
        };
        let written = write(SETTINGS, Some(&private));
        assert!(written.starts_with("# sites\nsites: []\n\nlimits:\n  keepalive_requests: 9\n"));
        assert_eq!(read(&written).unwrap(), Some(private));
        assert!(!same(SETTINGS, &written));
        assert!(same(SETTINGS, &write(&written, Some(&way))));
        assert_eq!(read(&write(SETTINGS, None)).unwrap(), None);
    }
}
