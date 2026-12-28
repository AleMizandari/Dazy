//! The admin listener: operating the proxy from outside it.
//!
//!     GET  /health                         alive, version, uptime; no token
//!     GET  /fleet                          this server and the others, and which are connected
//!     POST /fleet/leave                    tells the others this server is leaving
//!     POST /fleet/remove {"id": "…"}       takes another server out of the fleet
//!     GET  /cache                          what each tier holds
//!     POST /cache/purge {"url": "https://shop.example/a.css"}
//!     POST /cache/purge {"url": "shop.example/a.css"}      http and https
//!     POST /cache/purge {"prefix": "https://shop.example/assets/"}
//!     POST /cache/purge {"hosts": ["shop.example"]}        http and https
//!     POST /cache/purge {"tags": ["product-42"]}
//!     POST /cache/purge {"tags": ["product-42"], "hosts": ["shop.example"]}
//!     POST /cache/purge {"everything": true}
//!     GET  /bans                           bans in force, why, and for how long
//!     POST /bans/lift {"ip": "192.0.2.7", "network": false}
//!     GET  /origins                        each site's origins and their health
//!     GET  /cache/development              sites in development mode
//!     POST /cache/development {"host": "shop.example"}                 3 hours
//!     POST /cache/development {"site": "shop", "minutes": 60}          by the site's name
//!     POST /cache/development {"host": "shop.example", "minutes": 30}
//!     POST /cache/development {"host": "shop.example", "minutes": 0}   off
//!
//! A URL is matched the way the cache keys it: with the query as the site's
//! `cache.query` setting keeps it (none for `ignore`). Tags are the ones the
//! origin sent in `Cache-Tag`, matched without regard to case. Development
//! mode is for the whole site any of whose hosts is named. Every request but
//! `/health` carries `Authorization: Bearer <token>`.

use async_trait::async_trait;
use http::{Response, StatusCode};
use pingora::apps::http_app::ServeHttp;
use pingora::protocols::http::ServerSession;
use serde::Deserialize;
use serde_json::json;
use std::time::{Duration, Instant};
use waf_cache::{DevelopmentMode, Store};


/// Bodies are small JSON; more than this is refused.
const MAX_BODY: usize = 64 * 1024;
/// Most hosts or tags one purge names.
const MAX_NAMES: usize = 100;

pub struct Admin {
    pub token: String,
    pub started: Instant,
    pub fleet: Option<waf_fleet::Fleet>,
    pub cache: Option<CacheAdmin>,
    pub shield: Option<std::sync::Arc<waf_shield::Shield>>,
    /// The sites as they are now.
    pub routes: crate::routes::Live,
    pub stats: Option<std::sync::Arc<waf_stats::Stats>>,
    /// Where the event log is.
    pub events: Option<std::path::PathBuf>,
}

/// What the admin listener operates the cache with.
pub struct CacheAdmin {
    pub store: &'static Store,
    pub development: &'static DevelopmentMode,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Purge {
    url: Option<String>,
    prefix: Option<String>,
    #[serde(default)]
    hosts: Vec<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    everything: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Development {
    /// A host of the site, or `site`, its name.
    #[serde(default)]
    host: String,
    #[serde(default)]
    site: String,
    /// Left out: three hours. Zero: off.
    minutes: Option<u64>,
}

/// Bans in one answer, unless it asks for fewer or more.
const BANS_LISTED: usize = 100;
const MAX_BANS_LISTED: usize = 1000;

fn query(session: &ServerSession) -> Vec<(String, String)> {
    form_urlencoded::parse(session.req_header().uri.query().unwrap_or("").as_bytes()).into_owned().collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lift {
    ip: std::net::IpAddr,
    #[serde(default)]
    network: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Remove {
    id: String,
}

fn reply(status: StatusCode, body: serde_json::Value) -> Response<Vec<u8>> {
    let body = format!("{body}\n").into_bytes();
    Response::builder()
        .status(status)
        .header("Content-Type", "application/json")
        .header("Content-Length", body.len())
        .body(body)
        .expect("a valid response")
}

/// Hosts or tags as a purge names them: trimmed, lowercase, none empty, and
/// not too many.
fn names(list: Vec<String>, what: &str) -> Result<Vec<String>, String> {
    if list.len() > MAX_NAMES {
        return Err(format!("at most {MAX_NAMES} {what}"));
    }
    let list: Vec<String> = list.iter().map(|n| n.trim().to_ascii_lowercase()).collect();
    if list.iter().any(String::is_empty) {
        return Err(format!("an empty name in {what}"));
    }
    Ok(list)
}

/// Compares in time that does not depend on where the first difference is.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |diff, (x, y)| diff | (x ^ y)) == 0
}

impl Admin {
    fn authorized(&self, session: &ServerSession) -> bool {
        let given = session.req_header().headers.get(http::header::AUTHORIZATION).map(|v| v.as_bytes()).unwrap_or_default();
        let given = given.strip_prefix(b"Bearer ").unwrap_or_default();
        !self.token.is_empty() && same(given, self.token.as_bytes())
    }

    async fn body(session: &mut ServerSession) -> Option<Vec<u8>> {
        let mut body = Vec::new();
        while let Ok(Some(piece)) = session.read_request_body().await {
            body.extend_from_slice(&piece);
            if body.len() > MAX_BODY {
                return None;
            }
        }
        Some(body)
    }

    async fn purge(store: &'static Store, request: Purge) -> Response<Vec<u8>> {
        use waf_cache::Purge as P;
        let (hosts, tags) = match (names(request.hosts, "hosts"), names(request.tags, "tags")) {
            (Ok(hosts), Ok(tags)) => (hosts, tags),
            (Err(e), _) | (_, Err(e)) => return reply(StatusCode::BAD_REQUEST, json!({"error": e})),
        };
        let purged = match (request.url, request.prefix, hosts.is_empty(), tags.is_empty(), request.everything) {
            (Some(url), None, true, true, false) => {
                if url.starts_with("http://") || url.starts_with("https://") {
                    store.purge_by(&P::Url(&url)).await
                } else {
                    store.purge_by(&P::Url(&format!("http://{url}"))).await + store.purge_by(&P::Url(&format!("https://{url}"))).await
                }
            }
            (None, Some(prefix), true, true, false) if !prefix.is_empty() => store.purge_by(&P::Prefix(&prefix)).await,
            (None, None, false, true, false) => store.purge_by(&P::Hosts(&hosts)).await,
            (None, None, _, false, false) => store.purge_by(&P::Tags { tags: &tags, hosts: &hosts }).await,
            (None, None, true, true, true) => store.purge_by(&P::Everything).await,
            _ => return reply(StatusCode::BAD_REQUEST, json!({"error": "give one of: url, prefix, hosts, tags (with or without hosts), everything: true"})),
        };
        log::info!("cache purge: {purged} objects");
        reply(StatusCode::OK, json!({"purged": purged}))
    }

    async fn fleet(&self, method: &str, path: &str, session: &mut ServerSession) -> Response<Vec<u8>> {
        let Some(fleet) = &self.fleet else {
            return reply(StatusCode::NOT_FOUND, json!({"error": "this server is in no fleet"}));
        };
        match (method, path) {
            ("GET", "/fleet") => {
                let status = fleet.status();
                let members: Vec<_> = status
                    .members
                    .iter()
                    .map(|(m, connected)| json!({"id": m.id, "address": format!("{}:{}", m.addr, m.port), "left": m.left, "connected": connected}))
                    .collect();
                let c = status.counts;
                let counts = json!({
                    "bans_sent": c.bans_sent, "bans_received": c.bans_received, "bans_over_limit": c.bans_over_limit,
                    "lookups_asked": c.lookups_asked, "lookups_answered": c.lookups_answered, "messages_dropped": c.messages_dropped,
                });
                reply(StatusCode::OK, json!({"id": status.id, "members": members, "counts": counts}))
            }
            ("POST", "/fleet/leave") => match fleet.leave() {
                Ok(()) => reply(StatusCode::OK, json!({"left": true})),
                Err(e) => reply(StatusCode::INTERNAL_SERVER_ERROR, json!({"error": e})),
            },
            ("POST", "/fleet/remove") => match json_body::<Remove>(session).await {
                Ok(request) => match fleet.remove(&request.id) {
                    Ok(()) => reply(StatusCode::OK, json!({"removed": request.id})),
                    Err(e) => reply(StatusCode::NOT_FOUND, json!({"error": e})),
                },
                Err(refused) => *refused,
            },
            _ => reply(StatusCode::NOT_FOUND, json!({"error": "no such endpoint"})),
        }
    }

    async fn bans(&self, method: &str, path: &str, session: &mut ServerSession) -> Response<Vec<u8>> {
        use waf_shield::Why;
        let Some(shield) = &self.shield else {
            return reply(StatusCode::NOT_FOUND, json!({"error": "the shield is off"}));
        };
        match (method, path) {
            ("GET", "/bans") => {
                let query = query(session);
                let number = |name, default| param(&query, name).map_or(Ok(default), str::parse::<usize>);
                let (Ok(offset), Ok(limit)) = (number("offset", 0), number("limit", BANS_LISTED)) else {
                    return reply(StatusCode::BAD_REQUEST, json!({"error": "offset, limit: whole numbers"}));
                };
                let (total, bans) = shield.bans(offset, limit.min(MAX_BANS_LISTED), Instant::now());
                let bans: Vec<_> = bans
                    .into_iter()
                    .map(|b| {
                        let (why, reason, from) = match b.why {
                            Why::Strikes(reason) => ("strikes", Some(reason.as_str()), None),
                            Why::Unproven => ("unproven", None, None),
                            Why::Fleet(id) => ("fleet", None, Some(format!("{id:016x}"))),
                            Why::Manual => ("manual", None, None),
                        };
                        json!({"ip": b.addr.to_string(), "prefix": b.prefix, "network": b.network, "why": why, "reason": reason, "from": from, "left_secs": b.left.as_secs(), "level": b.level})
                    })
                    .collect();
                reply(StatusCode::OK, json!({"total": total, "bans": bans}))
            }
            ("POST", "/bans/lift") => match json_body::<Lift>(session).await {
                Ok(lift) => {
                    shield.unban(lift.ip, lift.network);
                    log::info!("ban on {}{} lifted", lift.ip, if lift.network { "'s network" } else { "" });
                    reply(StatusCode::OK, json!({"lifted": lift.ip.to_string()}))
                }
                Err(refused) => *refused,
            },
            _ => reply(StatusCode::NOT_FOUND, json!({"error": "no such endpoint"})),
        }
    }

    fn origins(&self) -> Response<Vec<u8>> {
        let sites: serde_json::Map<String, serde_json::Value> = self
            .routes
            .load()
            .named
            .iter()
            .filter(|site| site.dashboard.is_none())
            .map(|site| {
                let origins: Vec<_> = site.lb.health().into_iter().map(|(address, weight, healthy)| json!({"address": address, "weight": weight, "healthy": healthy})).collect();
                (site.name.clone(), json!(origins))
            })
            .collect();
        reply(StatusCode::OK, json!({"sites": sites}))
    }

    fn development(cache: &CacheAdmin, routes: &crate::routes::Routes, request: Development) -> Response<Vec<u8>> {
        let by_name = (!request.site.is_empty()).then(|| routes.named.iter().map(|s| &s.name).find(|n| **n == request.site)).flatten();
        let Some(site) = by_name.or_else(|| routes.hosts.get(request.host.trim())) else {
            return reply(StatusCode::NOT_FOUND, json!({"error": "no such site"}));
        };
        let length = match request.minutes {
            None => waf_cache::development::DEFAULT_LENGTH,
            Some(minutes) if minutes <= waf_cache::development::MAX_LENGTH.as_secs() / 60 => Duration::from_secs(minutes * 60),
            Some(_) => return reply(StatusCode::BAD_REQUEST, json!({"error": "minutes: at most 1440 (a day)"})),
        };
        let now = Instant::now();
        let until = cache.development.set(site, length, now);
        let seconds = until.map_or(0, |until| (until - now).as_secs());
        log::info!("cache: development mode for {site} {}", if until.is_some() { format!("on for {seconds} s") } else { "off".into() });
        reply(StatusCode::OK, json!({"site": site, "on": until.is_some(), "remaining_secs": seconds}))
    }
}

fn param<'q>(query: &'q [(String, String)], name: &str) -> Option<&'q str> {
    query.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

fn number(query: &[(String, String)], name: &str) -> Result<Option<u64>, Box<Response<Vec<u8>>>> {
    param(query, name).map(|v| v.parse().map_err(|_| Box::new(reply(StatusCode::BAD_REQUEST, json!({"error": format!("{name}: not a number")}))))).transpose()
}

impl Admin {
    /// GET /stats?site=&range=live|hour|day|week: a site's traffic, or every site's.
    fn report(&self, query: &[(String, String)]) -> Response<Vec<u8>> {
        let Some(stats) = &self.stats else {
            return reply(StatusCode::NOT_FOUND, json!({"error": "stats are off: add the stats section to the configuration"}));
        };
        let Some(range) = waf_stats::Range::named(param(query, "range").unwrap_or("hour")) else {
            return reply(StatusCode::BAD_REQUEST, json!({"error": "range: live, hour, day or week"}));
        };
        reply(StatusCode::OK, serde_json::to_value(stats.report(param(query, "site"), range)).unwrap_or_default())
    }

    /// GET /events?site=&from=&to=&before=&limit=&step=&f=field:value…: the
    /// events of a stretch that match, newest first.
    async fn search(&self, query: &[(String, String)]) -> Response<Vec<u8>> {
        let Some(dir) = self.events.clone() else {
            return reply(StatusCode::NOT_FOUND, json!({"error": "the event log is off: add the events section to the configuration"}));
        };
        let q = (|| {
            let filters = query.iter().filter(|(k, _)| k == "f").map(|(_, v)| waf_events::query::Filter::parse(v)).collect::<Result<Vec<_>, _>>();
            let filters = filters.map_err(|e| Box::new(reply(StatusCode::BAD_REQUEST, json!({"error": e}))))?;
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
            let from = number(query, "from")?.unwrap_or(now.saturating_sub(3_600_000));
            Ok::<_, Box<Response<Vec<u8>>>>(waf_events::query::Query {
                site: param(query, "site").map(str::to_string),
                from,
                to: number(query, "to")?.unwrap_or(now + 1),
                before: number(query, "before")?,
                filters,
                limit: number(query, "limit")?.unwrap_or(50).min(500) as usize,
                step: number(query, "step")?.unwrap_or(60_000),
            })
        })();
        let q = match q {
            Ok(q) => q,
            Err(refused) => return *refused,
        };
        // the files are read on a thread of their own: a search may take a while
        match tokio::task::spawn_blocking(move || waf_events::query::search(&dir, &q)).await {
            Ok(Ok(page)) => reply(StatusCode::OK, serde_json::to_value(page).unwrap_or_default()),
            Ok(Err(e)) => reply(StatusCode::INTERNAL_SERVER_ERROR, json!({"error": format!("the event log: {e}")})),
            Err(e) => reply(StatusCode::INTERNAL_SERVER_ERROR, json!({"error": e.to_string()})),
        }
    }
}

/// A JSON body, or the reply that refuses it.
async fn json_body<T: serde::de::DeserializeOwned>(session: &mut ServerSession) -> Result<T, Box<Response<Vec<u8>>>> {
    let Some(body) = Admin::body(session).await else {
        return Err(Box::new(reply(StatusCode::PAYLOAD_TOO_LARGE, json!({"error": "body too large"}))));
    };
    serde_json::from_slice(&body).map_err(|e| Box::new(reply(StatusCode::BAD_REQUEST, json!({"error": e.to_string()}))))
}

#[async_trait]
impl ServeHttp for Admin {
    async fn response(&self, session: &mut ServerSession) -> Response<Vec<u8>> {
        if session.req_header().uri.path() == "/health" {
            return reply(StatusCode::OK, json!({"status": "ok", "version": env!("CARGO_PKG_VERSION"), "uptime_secs": self.started.elapsed().as_secs()}));
        }
        if !self.authorized(session) {
            return reply(StatusCode::UNAUTHORIZED, json!({"error": "missing or wrong token"}));
        }
        let method = session.req_header().method.clone();
        let path = session.req_header().uri.path().to_string();
        if path.starts_with("/fleet") {
            return self.fleet(method.as_str(), &path, session).await;
        }
        if path.starts_with("/bans") {
            return self.bans(method.as_str(), &path, session).await;
        }
        if (method.as_str(), path.as_str()) == ("GET", "/origins") {
            return self.origins();
        }
        if method == http::Method::GET && (path == "/stats" || path == "/events") {
            let query = query(session);
            return if path == "/stats" { self.report(&query) } else { self.search(&query).await };
        }
        let Some(cache) = &self.cache else {
            return reply(StatusCode::NOT_FOUND, json!({"error": "the cache is off"}));
        };
        match (method.as_str(), path.as_str()) {
            ("GET", "/cache") => {
                let ((objects, bytes), (disk_objects, disk_bytes)) = cache.store.usage();
                reply(StatusCode::OK, json!({"memory": {"objects": objects, "bytes": bytes}, "disk": {"objects": disk_objects, "bytes": disk_bytes}}))
            }
            ("POST", "/cache/purge") => match json_body(session).await {
                Ok(request) => Self::purge(cache.store, request).await,
                Err(refused) => *refused,
            },
            ("GET", "/cache/development") => {
                let sites: Vec<_> = cache.development.list(Instant::now()).into_iter().map(|(site, left)| json!({"site": site, "remaining_secs": left.as_secs()})).collect();
                reply(StatusCode::OK, json!({"sites": sites}))
            }
            ("POST", "/cache/development") => match json_body(session).await {
                Ok(request) => Self::development(cache, &self.routes.load(), request),
                Err(refused) => *refused,
            },
            _ => reply(StatusCode::NOT_FOUND, json!({"error": "no such endpoint"})),
        }
    }
}
