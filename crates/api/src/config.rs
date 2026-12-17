//! The shared configuration, the fleet, the settings' description and the audit log.

use crate::access::Caller;
use crate::{now, ok, save, Answer, Api, Fail};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use waf_control::admin::Scope;
use waf_control::{hex, Change, Doc, Version};

fn listing(doc: &Doc) -> Value {
    let files: serde_json::Map<String, Value> = doc
        .files
        .iter()
        .map(|(name, body)| (name.clone(), json!({ "size": body.len(), "sha256": crate::crypto::hex(&Sha256::digest(&body[..])), "certificate": certificate(body) })))
        .collect();
    json!({ "settings": doc.yaml, "rules": doc.rules, "files": files })
}

/// What a PEM file's first certificate says of itself: whom it is for, who
/// signed it, the names it covers and until when.
fn certificate(pem: &[u8]) -> Option<Value> {
    use x509_parser::prelude::*;
    let (_, pem) = parse_x509_pem(pem).ok()?;
    if pem.label != "CERTIFICATE" {
        return None;
    }
    let cert = pem.parse_x509().ok()?;
    let first = |name: &X509Name| name.iter_common_name().next().and_then(|cn| cn.as_str().ok()).map(str::to_string);
    let names: Vec<String> = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|san| san.value.general_names.iter().filter_map(|n| if let GeneralName::DNSName(dns) = n { Some(dns.to_string()) } else { None }).collect())
        .unwrap_or_default();
    let issuer = first(cert.issuer()).or_else(|| cert.issuer().iter_organization().next().and_then(|o| o.as_str().ok()).map(str::to_string));
    Some(json!({
        "subject": first(cert.subject()),
        "issuer": issuer,
        "names": names,
        "not_before": cert.validity().not_before.timestamp(),
        "not_after": cert.validity().not_after.timestamp(),
    }))
}

fn shown(version: &Version) -> Value {
    let mut shown = listing(&version.doc);
    shown["version"] = version.version.into();
    shown["author"] = version.author.clone().into();
    shown["time"] = version.time.into();
    shown["message"] = version.message.clone().into();
    shown
}

fn etag(version: u64) -> String {
    format!("\"v{version}\"")
}

/// The version the change was made from, as `If-Match` names it.
fn base(headers: &HeaderMap) -> Result<u64, Fail> {
    let value = headers.get(header::IF_MATCH).and_then(|v| v.to_str().ok()).ok_or_else(|| Fail(StatusCode::PRECONDITION_REQUIRED, "send If-Match with the version the change starts from".into()))?;
    // a proxy that compresses the answer makes its ETag weak (W/"v4"): the version is the same
    let tag = value.trim();
    tag.strip_prefix("W/").unwrap_or(tag).trim_matches('"').trim_start_matches('v').parse().map_err(|_| Fail::bad(format!("If-Match: {value} is not a version")))
}

pub async fn current(State(api): State<Api>, caller: Caller) -> Answer {
    caller.need(Scope::Read)?;
    let state = api.0.node.state();
    let version = state.current().ok_or_else(|| Fail::missing("no configuration yet: `dazy config init` on a server"))?;
    Ok(([(header::ETAG, etag(version.version))], Json(shown(version))).into_response())
}

#[derive(Deserialize)]
pub struct Text {
    text: String,
    #[serde(default)]
    message: String,
}

async fn change(api: &Api, caller: &Caller, headers: &HeaderMap, message: String, edit: impl FnOnce(&mut Doc)) -> Answer {
    let base = base(headers)?;
    let state = api.0.node.state();
    let current = state.current().ok_or_else(|| Fail::missing("no configuration yet"))?;
    if base != current.version {
        return Err(Fail::stale(format!("version {} was saved meanwhile: start again from it", current.version)));
    }
    let mut doc = current.doc.clone();
    edit(&mut doc);
    if doc == current.doc {
        return Err(Fail::bad("nothing changed"));
    }
    if !crate::dashboard::same(&current.doc.yaml, &doc.yaml) {
        return Err(Fail::conflict("how the dashboard is reached is changed with PUT /dashboard, which makes sure the new way works"));
    }
    let change = Change { base, doc, author: caller.actor.clone(), message, time: now(), from: caller.from.to_string(), via: api.0.host.name(), same_files: false };
    match save(&api.0.node, api.0.host.clone(), change).await {
        Ok(version) => Ok(([(header::ETAG, etag(version))], Json(json!({ "version": version })))
            .into_response()),
        Err(e) if e.contains("meanwhile") => Err(Fail::stale(e)),
        Err(e) if e.starts_with("refused") => Err(Fail(StatusCode::UNPROCESSABLE_ENTITY, e)),
        Err(e) => Err(Fail::conflict(e)),
    }
}

pub async fn put_settings(State(api): State<Api>, caller: Caller, headers: HeaderMap, Json(body): Json<Text>) -> Answer {
    caller.need(Scope::Config)?;
    change(&api, &caller, &headers, body.message, |doc| doc.yaml = body.text).await
}

pub async fn put_rules(State(api): State<Api>, caller: Caller, headers: HeaderMap, Json(body): Json<Text>) -> Answer {
    caller.need(Scope::Rules)?;
    change(&api, &caller, &headers, body.message, |doc| doc.rules = body.text).await
}

/// The settings, the rules or both, saved as one version.
#[derive(Deserialize)]
pub struct Both {
    settings: Option<String>,
    rules: Option<String>,
    #[serde(default)]
    message: String,
}

pub async fn put_both(State(api): State<Api>, caller: Caller, headers: HeaderMap, Json(body): Json<Both>) -> Answer {
    if body.settings.is_none() && body.rules.is_none() {
        return Err(Fail::bad("give settings, rules or both"));
    }
    if body.settings.is_some() {
        caller.need(Scope::Config)?;
    }
    if body.rules.is_some() {
        caller.need(Scope::Rules)?;
    }
    change(&api, &caller, &headers, body.message, |doc| {
        doc.yaml = body.settings.unwrap_or(std::mem::take(&mut doc.yaml));
        doc.rules = body.rules.unwrap_or(std::mem::take(&mut doc.rules));
    })
    .await
}

#[derive(Deserialize)]
pub struct File {
    base64: String,
    #[serde(default)]
    message: String,
}

fn valid_file(name: &str) -> Result<(), Fail> {
    match !name.is_empty() && !name.starts_with('.') && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
        true => Ok(()),
        false => Err(Fail::bad("a shared file's name is letters, digits, '.', '_' and '-'")),
    }
}

pub async fn put_file(State(api): State<Api>, caller: Caller, headers: HeaderMap, Path(name): Path<String>, Json(body): Json<File>) -> Answer {
    caller.need(Scope::Config)?;
    caller.need_sudo()?;
    valid_file(&name)?;
    let content = B64.decode(body.base64.trim()).map_err(|e| Fail::bad(format!("base64: {e}")))?;
    change(&api, &caller, &headers, body.message, |doc| {
        doc.files.insert(name, content.into());
    })
    .await
}

/// Several files saved as one version: a certificate and its key change together.
#[derive(Deserialize)]
pub struct Files {
    files: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    message: String,
}

pub async fn put_files(State(api): State<Api>, caller: Caller, headers: HeaderMap, Json(body): Json<Files>) -> Answer {
    caller.need(Scope::Config)?;
    caller.need_sudo()?;
    if body.files.is_empty() {
        return Err(Fail::bad("give at least one file"));
    }
    let mut files = Vec::with_capacity(body.files.len());
    for (name, base64) in body.files {
        valid_file(&name)?;
        let content = B64.decode(base64.trim()).map_err(|e| Fail::bad(format!("{name}: base64: {e}")))?;
        files.push((name, content));
    }
    change(&api, &caller, &headers, body.message, |doc| {
        for (name, content) in files {
            doc.files.insert(name, content.into());
        }
    })
    .await
}

pub async fn delete_file(State(api): State<Api>, caller: Caller, headers: HeaderMap, Path(name): Path<String>) -> Answer {
    caller.need(Scope::Config)?;
    caller.need_sudo()?;
    change(&api, &caller, &headers, format!("removed {name}"), |doc| {
        doc.files.remove(&name);
    })
    .await
}

#[derive(Deserialize)]
pub struct Check {
    settings: Option<String>,
    rules: Option<String>,
}

pub async fn check(State(api): State<Api>, caller: Caller, Json(body): Json<Check>) -> Answer {
    if !caller.scopes.contains(&Scope::Config) {
        caller.need(Scope::Rules)?;
    }
    let mut doc = api.0.node.state().current().map(|v| v.doc.clone()).unwrap_or_default();
    doc.yaml = body.settings.unwrap_or(doc.yaml);
    doc.rules = body.rules.unwrap_or(doc.rules);
    match api.blocking(move |host| host.check(&doc)).await? {
        Ok(()) => ok(json!({ "ok": true })),
        Err(e) => ok(json!({ "ok": false, "error": e })),
    }
}

pub async fn versions(State(api): State<Api>, caller: Caller) -> Answer {
    caller.need(Scope::Read)?;
    let state = api.0.node.state();
    let list: Vec<_> = state.history.iter().rev().map(|v| json!({ "version": v.version, "author": v.author, "time": v.time, "message": v.message, "size": v.doc.size() })).collect();
    ok(json!(list))
}

pub async fn version(State(api): State<Api>, caller: Caller, Path(version): Path<u64>) -> Answer {
    caller.need(Scope::Read)?;
    let state = api.0.node.state();
    ok(shown(state.get(version).ok_or_else(|| Fail::missing(format!("no version {version} in the history")))?))
}

#[derive(Deserialize)]
pub struct Rollback {
    version: u64,
}

pub async fn rollback(State(api): State<Api>, caller: Caller, headers: HeaderMap, Json(body): Json<Rollback>) -> Answer {
    caller.need(Scope::Config)?;
    caller.need(Scope::Rules)?;
    let old = api.0.node.state().get(body.version).map(|v| v.doc.clone()).ok_or_else(|| Fail::missing(format!("no version {} in the history", body.version)))?;
    // how the dashboard is reached stays as it is: that changes only through PUT /dashboard
    change(&api, &caller, &headers, format!("back to version {}", body.version), |doc| {
        let (_, way) = crate::dashboard::split(&doc.yaml);
        let (mut settings, _) = crate::dashboard::split(&old.yaml);
        if !way.is_empty() && !settings.is_empty() && !settings.ends_with('\n') {
            settings.push('\n');
        }
        *doc = Doc { yaml: settings + &way, ..old };
    })
    .await
}

pub async fn schema(State(api): State<Api>, caller: Caller) -> Answer {
    caller.need(Scope::Read)?;
    ok(api.blocking(|host| host.schema()).await?.map_err(Fail::unavailable)?)
}

pub async fn fleet(State(api): State<Api>, caller: Caller) -> Answer {
    caller.need(Scope::Read)?;
    let node = &api.0.node;
    let status = node.status();
    let others: Vec<_> = node
        .peers()
        .await
        .into_iter()
        .map(|(id, answer)| match answer {
            Ok(peer) => json!({ "id": hex(id), "name": peer.name, "reachable": true, "release": peer.release, "applied": peer.applied, "error": peer.error }),
            Err(e) => json!({ "id": hex(id), "reachable": false, "error": e }),
        })
        .collect();
    let members = node.members();
    let address = |id: u64| members.get(&id).map(|a| a.rsplit_once(':').map_or(a.as_str(), |(ip, _)| ip).to_string());
    let others: Vec<Value> = others
        .into_iter()
        .map(|mut other| {
            let id = other["id"].as_str().and_then(|id| u64::from_str_radix(id, 16).ok()).unwrap_or_default();
            other["address"] = address(id).into();
            other
        })
        .collect();
    let mine = node.advertise().rsplit_once(':').map_or(node.advertise(), |(ip, _)| ip).to_string();
    ok(json!({
        "server": { "id": hex(status.id), "name": api.0.host.name(), "release": api.0.host.release(), "address": mine, "applied": node.reported().applied, "error": node.reported().error },
        "leader": status.leader.map(hex),
        "voters": status.voters.into_iter().map(hex).collect::<Vec<_>>(),
        "learners": status.learners.into_iter().map(hex).collect::<Vec<_>>(),
        "version": status.version,
        "others": others,
    }))
}

#[derive(Deserialize)]
pub struct Page {
    limit: Option<usize>,
    /// Entries older than this time, for the next page.
    before: Option<u64>,
    actor: Option<String>,
    action: Option<String>,
}

pub async fn audit(State(api): State<Api>, caller: Caller, Query(page): Query<Page>) -> Answer {
    caller.need(Scope::Read)?;
    let admin = api.admin();
    let limit = page.limit.unwrap_or(100).min(1000);
    let mut entries: Vec<_> = admin
        .audit
        .iter()
        .rev()
        .chain(admin.refused.iter().rev())
        .filter(|e| page.before.is_none_or(|b| e.time < b))
        .filter(|e| page.actor.as_ref().is_none_or(|a| &e.actor == a))
        .filter(|e| page.action.as_ref().is_none_or(|a| e.action.starts_with(a.as_str())))
        .collect();
    entries.sort_by_key(|e| std::cmp::Reverse(e.time));
    entries.truncate(limit);
    ok(json!(entries))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_certificate_says_whom_it_is_for_and_until_when() {
        let mut params = rcgen::CertificateParams::new(vec!["example.com".into(), "*.example.com".into()]).unwrap();
        params.distinguished_name.push(rcgen::DnType::CommonName, "example.com");
        params.not_after = rcgen::date_time_ymd(2030, 1, 2);
        let cert = params.self_signed(&rcgen::KeyPair::generate().unwrap()).unwrap();
        let shown = certificate(cert.pem().as_bytes()).unwrap();
        assert_eq!(shown["subject"], "example.com");
        assert_eq!(shown["names"], json!(["example.com", "*.example.com"]));
        assert_eq!(shown["not_after"], 1_893_542_400);
        assert!(certificate(b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n").is_none());
        assert!(certificate(b"not a pem").is_none());
    }
}
