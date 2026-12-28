//! Running the sites: bans in force, the cache, origins' health. Bans and
//! origins are as this server's proxy sees them; a purge, a lifted ban or
//! development mode reaches every server, through the fleet's shared state.

use crate::access::Caller;
use crate::{now, ok, Answer, Api, Fail};
use axum::extract::{Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use waf_control::admin::{Op, Scope, Work};
use waf_control::hex;

/// Development mode's length.
const DEVELOPMENT: u64 = 3 * 3600;
/// Addresses one purge may name.
const MAX_URLS: usize = 30;

/// A site of the shared settings: its name and hosts.
fn site_hosts(api: &Api, site: &str) -> Result<Vec<String>, Fail> {
    let state = api.0.node.state();
    let yaml = state.current().map(|v| v.doc.yaml.clone()).unwrap_or_default();
    let settings: serde_yaml::Value = serde_yaml::from_str(&yaml).map_err(|e| Fail::conflict(format!("the settings: {e}")))?;
    let hosts = |s: &serde_yaml::Value| s["hosts"].as_sequence().into_iter().flatten().filter_map(|h| h.as_str().map(str::to_string)).collect::<Vec<_>>();
    settings["sites"]
        .as_sequence()
        .into_iter()
        .flatten()
        .find(|s| s["name"].as_str().map_or_else(|| hosts(s).first().is_some_and(|h| h == site), |name| name == site))
        .map(hosts)
        .ok_or_else(|| Fail::missing(format!("no site {site}")))
}

/// The servers' names, by id, as they last said them.
async fn names(api: &Api) -> HashMap<String, String> {
    let mut names = HashMap::from([(hex(api.0.node.id), api.0.host.name())]);
    for (id, answer) in api.0.node.peers().await {
        if let Some(peer) = answer.ok().filter(|p| !p.name.is_empty()) {
            names.insert(hex(id), peer.name);
        }
    }
    names
}

async fn proxy(api: &Api, method: &'static str, path: impl Into<String>) -> Result<Value, Fail> {
    let path = path.into();
    api.blocking(move |host| host.proxy(method, &path, "")).await?.map_err(Fail::unavailable)
}

/// Which of the bans, longest left first.
#[derive(Deserialize)]
pub struct Page {
    #[serde(default)]
    offset: usize,
    #[serde(default = "page_size")]
    limit: usize,
}

fn page_size() -> usize {
    100
}

pub async fn bans(State(api): State<Api>, caller: Caller, Query(page): Query<Page>) -> Answer {
    caller.need(Scope::Read)?;
    let mut answer = proxy(&api, "GET", format!("/bans?offset={}&limit={}", page.offset, page.limit)).await?;
    if answer["bans"].as_array().is_none_or(Vec::is_empty) {
        return ok(answer);
    }
    let names = names(&api).await;
    for ban in answer["bans"].as_array_mut().into_iter().flatten() {
        let by = match ban["from"].as_str() {
            Some(id) => names.get(id).cloned().unwrap_or_else(|| id.chars().take(8).collect()),
            None => api.0.host.name(),
        };
        ban["by"] = by.into();
    }
    ok(answer)
}

#[derive(Deserialize)]
pub struct Lift {
    ip: std::net::IpAddr,
    #[serde(default)]
    network: bool,
}

pub async fn lift(State(api): State<Api>, caller: Caller, Json(body): Json<Lift>) -> Answer {
    caller.need(Scope::Bans)?;
    let ip = body.ip.to_string();
    let target = if body.network { format!("{ip}'s network") } else { ip.clone() };
    api.submit(Op::AddTask { work: Work::Lift { ip, network: body.network } }, caller.audit(&api, "ban.lift", &target, "")).await?;
    ok(json!({ "lifted": target }))
}

pub async fn origins(State(api): State<Api>, caller: Caller) -> Answer {
    caller.need(Scope::Read)?;
    let mut answer = proxy(&api, "GET", "/origins").await?;
    answer["server"] = api.0.host.name().into();
    ok(answer)
}

/// What to empty of a site's cache: everything, some addresses, everything
/// under a prefix, or what the origin tagged.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Purge {
    site: String,
    #[serde(default)]
    everything: bool,
    #[serde(default)]
    urls: Vec<String>,
    prefix: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
}

fn of_site(url: &str, hosts: &[String]) -> bool {
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")).unwrap_or(url);
    let host = rest.split(['/', '?']).next().unwrap_or_default().to_ascii_lowercase();
    hosts.iter().any(|h| match h.strip_prefix("*.") {
        Some(parent) => host.split_once('.').is_some_and(|(_, rest)| rest == parent),
        None => *h == host,
    })
}

pub async fn purge(State(api): State<Api>, caller: Caller, Json(body): Json<Purge>) -> Answer {
    caller.need(Scope::Config)?;
    let hosts = site_hosts(&api, &body.site)?;
    let kinds = usize::from(body.everything) + usize::from(!body.urls.is_empty()) + usize::from(body.prefix.is_some()) + usize::from(!body.tags.is_empty());
    if kinds != 1 {
        return Err(Fail::bad("give one of: everything, urls, prefix, tags"));
    }
    if body.urls.len() > MAX_URLS {
        return Err(Fail::bad(format!("at most {MAX_URLS} addresses at once")));
    }
    if let Some(url) = body.urls.iter().chain(&body.prefix).find(|u| !of_site(u, &hosts)) {
        return Err(Fail::bad(format!("{url} is not an address of {}", body.site)));
    }
    let exact: Vec<String> = hosts.iter().filter(|h| !h.starts_with("*.")).cloned().collect();
    let purges: Vec<Value> = if body.everything {
        vec![json!({ "hosts": exact })]
    } else if !body.tags.is_empty() {
        vec![json!({ "tags": body.tags, "hosts": exact })]
    } else if let Some(prefix) = &body.prefix {
        vec![json!({ "prefix": prefix })]
    } else {
        body.urls.iter().map(|url| json!({ "url": url })).collect()
    };
    let detail = if body.everything { "everything".to_string() } else { format!("{} item(s)", purges.len()) };
    for purge in purges {
        api.submit(Op::AddTask { work: Work::Purge { purge } }, caller.audit(&api, "cache.purge", &body.site, &detail)).await?;
    }
    ok(json!({ "purged": body.site }))
}

pub async fn development(State(api): State<Api>, caller: Caller) -> Answer {
    caller.need(Scope::Read)?;
    let sites: serde_json::Map<String, Value> = api.admin().development.iter().filter(|(_, d)| d.until > now()).map(|(site, d)| (site.clone(), json!({ "until": d.until }))).collect();
    ok(json!({ "sites": sites }))
}

#[derive(Deserialize)]
pub struct Development {
    site: String,
    on: bool,
}

pub async fn set_development(State(api): State<Api>, caller: Caller, Json(body): Json<Development>) -> Answer {
    caller.need(Scope::Config)?;
    site_hosts(&api, &body.site)?;
    let until = if body.on { now() + DEVELOPMENT } else { 0 };
    let detail = if body.on { "on for 3 hours" } else { "off" };
    api.submit(Op::Development { site: body.site.clone(), until }, caller.audit(&api, "cache.development", &body.site, detail)).await?;
    ok(json!({ "site": body.site, "until": (until > 0).then_some(until) }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_purge_names_only_its_own_site() {
        let hosts = ["example.com".to_string(), "*.example.com".to_string()];
        assert!(of_site("https://example.com/a.css", &hosts));
        assert!(of_site("shop.example.com/x?y", &hosts));
        assert!(!of_site("https://other.org/example.com", &hosts));
        assert!(!of_site("https://a.b.example.com/", &hosts));
        assert!(!of_site("https://example.com.evil.org/", &hosts));
    }
}
