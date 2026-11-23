//! The admin listener: operating the proxy from outside it. For now, the cache:
//!
//!     GET  /cache                          what each tier holds
//!     POST /cache/purge {"url": "https://shop.example/a.css"}
//!     POST /cache/purge {"url": "shop.example/a.css"}      http and https
//!     POST /cache/purge {"prefix": "https://shop.example/assets/"}
//!     POST /cache/purge {"everything": true}
//!
//! A URL is matched the way the cache keys it: with the query as the site's
//! `cache.query` setting keeps it (none for `ignore`). Every request carries
//! `Authorization: Bearer <token>`.

use async_trait::async_trait;
use http::{Response, StatusCode};
use pingora::apps::http_app::ServeHttp;
use pingora::protocols::http::ServerSession;
use serde::Deserialize;
use serde_json::json;
use waf_cache::Store;

/// Bodies are small JSON; more than this is refused.
const MAX_BODY: usize = 64 * 1024;

pub struct Admin {
    pub token: String,
    pub cache: Option<&'static Store>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Purge {
    url: Option<String>,
    prefix: Option<String>,
    #[serde(default)]
    everything: bool,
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

    async fn purge(&self, store: &'static Store, request: Purge) -> Response<Vec<u8>> {
        let purged = match request {
            Purge { url: Some(url), prefix: None, everything: false } => {
                if url.starts_with("http://") || url.starts_with("https://") {
                    store.purge_url(&url, "").await
                } else {
                    store.purge_url(&format!("http://{url}"), "").await + store.purge_url(&format!("https://{url}"), "").await
                }
            }
            Purge { url: None, prefix: Some(prefix), everything: false } if !prefix.is_empty() => store.purge_prefix(&prefix).await,
            Purge { url: None, prefix: None, everything: true } => store.purge_all().await,
            _ => return reply(StatusCode::BAD_REQUEST, json!({"error": "give one of: url, prefix, everything: true"})),
        };
        log::info!("cache purge: {purged} objects");
        reply(StatusCode::OK, json!({"purged": purged}))
    }
}

#[async_trait]
impl ServeHttp for Admin {
    async fn response(&self, session: &mut ServerSession) -> Response<Vec<u8>> {
        if !self.authorized(session) {
            return reply(StatusCode::UNAUTHORIZED, json!({"error": "missing or wrong token"}));
        }
        let method = session.req_header().method.clone();
        let path = session.req_header().uri.path().to_string();
        let Some(store) = self.cache else {
            return reply(StatusCode::NOT_FOUND, json!({"error": "the cache is off"}));
        };
        match (method.as_str(), path.as_str()) {
            ("GET", "/cache") => {
                let ((objects, bytes), (disk_objects, disk_bytes)) = store.usage();
                reply(StatusCode::OK, json!({"memory": {"objects": objects, "bytes": bytes}, "disk": {"objects": disk_objects, "bytes": disk_bytes}}))
            }
            ("POST", "/cache/purge") => {
                let Some(body) = Self::body(session).await else {
                    return reply(StatusCode::PAYLOAD_TOO_LARGE, json!({"error": "body too large"}));
                };
                match serde_json::from_slice::<Purge>(&body) {
                    Ok(request) => self.purge(store, request).await,
                    Err(e) => reply(StatusCode::BAD_REQUEST, json!({"error": e.to_string()})),
                }
            }
            _ => reply(StatusCode::NOT_FOUND, json!({"error": "no such endpoint"})),
        }
    }
}
