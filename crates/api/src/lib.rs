//! The API the dashboard and scripts use: `/api/v1`, JSON. It runs in each
//! server's agent and reads and writes the fleet's shared state, so every
//! server answers the same.

mod access;
mod analytics;
mod auth;
mod certificates;
mod config;
pub mod crypto;
mod files;
pub mod dashboard;
mod keys;
mod limit;
mod ops;
mod passkey;
mod users;

pub use access::Caller;

use axum::extract::DefaultBodyLimit;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use waf_control::admin::{Admin, Audit, Op};
use waf_control::{hex, Change, Command, Doc, Node, Outcome};

const MAX_BODY: usize = 6 << 20;
/// Password hashes worked out at once: each takes a core for a moment.
const HASHING: usize = 4;

/// What the API needs of the server it runs on.
pub trait Host: Send + Sync + 'static {
    /// Has this server's proxy read `doc` (blocking).
    fn check(&self, doc: &Doc) -> Result<(), String>;
    /// What `waf-proxy --schema` prints (blocking).
    fn schema(&self) -> Result<Value, String>;
    fn release(&self) -> String;
    /// This server's name, for the audit log.
    fn name(&self) -> String;
    /// Asks this server's proxy, at its admin listener (blocking).
    fn proxy(&self, method: &str, path: &str, body: &str) -> Result<Value, String>;
    /// The folder of the dashboard's built pages, if this server has them.
    fn files(&self) -> Option<std::path::PathBuf> {
        None
    }
    /// The automatic certificates this server, leading, could not obtain.
    fn certificates(&self) -> Value {
        Value::Null
    }
    /// Asks for an automatic certificate again now, if this server leads.
    fn retry_certificate(&self, _first: &str) {}
}

#[derive(Clone)]
pub struct Api(Arc<Inner>);

struct Inner {
    node: Arc<Node>,
    host: Arc<dyn Host>,
    limits: limit::Limits,
    hashing: Semaphore,
}

impl Api {
    pub fn new(node: Arc<Node>, host: Arc<dyn Host>) -> Self {
        Self(Arc::new(Inner { node, host, limits: limit::Limits::default(), hashing: Semaphore::new(HASHING) }))
    }

    fn admin(&self) -> std::sync::Arc<Admin> {
        self.0.node.state().admin
    }

    fn key(&self) -> Vec<u8> {
        crypto::from_hex(&self.admin().secret)
    }

    async fn submit(&self, op: Op, audit: Audit) -> Result<(), Fail> {
        let command = Command::Admin { op, at: now(), audit: Some(audit) };
        match self.0.node.submit(command).await.map_err(Fail::unavailable)? {
            Outcome::Done => Ok(()),
            Outcome::Refused(reason) => Err(Fail::conflict(reason)),
            other => Err(Fail::unavailable(format!("{other:?}"))),
        }
    }

    /// Hashing and checking passwords, a few at a time.
    async fn hashing<T: Send + 'static>(&self, work: impl FnOnce() -> T + Send + 'static) -> Result<T, Fail> {
        let _turn = self.0.hashing.acquire().await.map_err(|_| Fail::unavailable("shutting down"))?;
        tokio::task::spawn_blocking(work).await.map_err(|e| Fail::unavailable(e.to_string()))
    }

    async fn blocking<T: Send + 'static>(&self, work: impl FnOnce(&dyn Host) -> T + Send + 'static) -> Result<T, Fail> {
        let host = self.0.host.clone();
        tokio::task::spawn_blocking(move || work(host.as_ref())).await.map_err(|e| Fail::unavailable(e.to_string()))
    }
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// A refusal, as `{ "error": "..." }`.
#[derive(Debug)]
pub struct Fail(pub StatusCode, pub String);

impl Fail {
    pub fn bad(why: impl Into<String>) -> Self {
        Self(StatusCode::BAD_REQUEST, why.into())
    }
    pub fn unauthorized(why: impl Into<String>) -> Self {
        Self(StatusCode::UNAUTHORIZED, why.into())
    }
    pub fn forbidden(why: impl Into<String>) -> Self {
        Self(StatusCode::FORBIDDEN, why.into())
    }
    pub fn missing(why: impl Into<String>) -> Self {
        Self(StatusCode::NOT_FOUND, why.into())
    }
    pub fn conflict(why: impl Into<String>) -> Self {
        Self(StatusCode::CONFLICT, why.into())
    }
    pub fn stale(why: impl Into<String>) -> Self {
        Self(StatusCode::PRECONDITION_FAILED, why.into())
    }
    pub fn slow_down() -> Self {
        Self(StatusCode::TOO_MANY_REQUESTS, "too many requests: try again in a minute".into())
    }
    pub fn unavailable(why: impl Into<String>) -> Self {
        Self(StatusCode::SERVICE_UNAVAILABLE, why.into())
    }
}

impl IntoResponse for Fail {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

pub type Answer = Result<Response, Fail>;

pub fn ok(value: Value) -> Answer {
    Ok(Json(value).into_response())
}

async fn headers(response: Response) -> Response {
    let mut response = response;
    let headers = response.headers_mut();
    for (name, value) in [
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::CONTENT_SECURITY_POLICY, "default-src 'none'; frame-ancestors 'none'"),
        (header::STRICT_TRANSPORT_SECURITY, "max-age=31536000"),
    ] {
        // the pages set their own caching and policy
        if !headers.contains_key(&name) {
            headers.insert(name, HeaderValue::from_static(value));
        }
    }
    response
}

async fn unknown() -> Fail {
    Fail::missing("no such endpoint")
}

pub fn router(api: Api) -> Router {
    let v1 = Router::new()
        .route("/invite/start", post(auth::invite_start))
        .route("/invite/passkey", post(passkey::invite_start))
        .route("/invite/finish", post(auth::invite_finish))
        .route("/login", post(auth::login))
        .route("/login/totp", post(auth::login_totp))
        .route("/login/recovery", post(auth::login_recovery))
        .route("/login/passkey/start", post(passkey::login_start))
        .route("/login/passkey", post(passkey::login))
        .route("/logout", post(auth::logout))
        .route("/me", get(auth::me))
        .route("/me/sudo", post(auth::sudo))
        .route("/me/sudo/passkey", post(passkey::sudo_start))
        .route("/me/passkeys/start", post(passkey::add_start))
        .route("/me/passkeys/finish", post(passkey::add_finish))
        .route("/me/passkeys/{id}", axum::routing::delete(passkey::remove))
        .route("/me/password", put(auth::password))
        .route("/me/totp/start", post(auth::totp_start))
        .route("/me/totp/finish", post(auth::totp_finish))
        .route("/me/recovery", post(auth::recovery_codes))
        .route("/me/sessions", get(auth::sessions))
        .route("/me/sessions/{id}", axum::routing::delete(auth::end_session))
        .route("/config", get(config::current).put(config::put_both))
        .route("/config/settings", put(config::put_settings))
        .route("/config/rules", put(config::put_rules))
        .route("/config/files", put(config::put_files))
        .route("/config/files/{name}", put(config::put_file).delete(config::delete_file))
        .route("/config/check", post(config::check))
        .route("/config/versions", get(config::versions))
        .route("/config/versions/{version}", get(config::version))
        .route("/config/rollback", post(config::rollback))
        .route("/schema", get(config::schema))
        .route("/fleet", get(config::fleet))
        .route("/certificates", get(certificates::status))
        .route("/certificates/retry", post(certificates::retry))
        .route("/dashboard", get(dashboard::get).put(dashboard::change))
        .route("/dashboard/confirm", post(dashboard::confirm))
        .route("/dashboard/undo", post(dashboard::undo))
        .route("/bans", get(ops::bans))
        .route("/bans/lift", post(ops::lift))
        .route("/origins", get(ops::origins))
        .route("/analytics", get(analytics::report))
        .route("/analytics/events", get(analytics::events))
        .route("/cache/purge", post(ops::purge))
        .route("/cache/development", get(ops::development).put(ops::set_development))
        .route("/audit", get(config::audit))
        .route("/users", get(users::list).post(users::invite))
        .route("/users/{name}", axum::routing::delete(users::remove))
        .route("/users/{name}/role", put(users::role))
        .route("/users/{name}/reset", post(users::reset))
        .route("/users/{name}/unlock", post(users::unlock))
        .route("/keys", get(keys::list).post(keys::create))
        .route("/keys/{id}", axum::routing::delete(keys::revoke))
        .fallback(unknown);
    Router::new()
        .nest("/api/v1", v1)
        .route("/api/{*rest}", axum::routing::any(unknown))
        .fallback(axum::routing::get(files::serve))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(axum::middleware::map_response(headers))
        .with_state(api)
}

pub async fn serve(api: Api, listener: TcpListener) -> std::io::Result<()> {
    axum::serve(listener, router(api).into_make_service_with_connect_info::<SocketAddr>()).await
}

pub fn in_network(ip: std::net::IpAddr, net: std::net::IpAddr, len: u8) -> bool {
    let bits = |ip: std::net::IpAddr| match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => (u128::from(u32::from(v4)), 32u32),
        std::net::IpAddr::V6(v6) => (u128::from(v6), 128u32),
    };
    let ((a, width), (b, other)) = (bits(ip), bits(net));
    let len = u32::from(len).min(width);
    width == other && (len == 0 || (a >> (width - len)) == (b >> (width - len)))
}

/// `allow` entries, as addresses or networks.
pub fn networks(allow: &[String]) -> Result<Vec<(std::net::IpAddr, u8)>, String> {
    allow
        .iter()
        .map(|entry| {
            let (ip, len) = entry.split_once('/').unwrap_or((entry, ""));
            let ip: std::net::IpAddr = ip.trim().parse().map_err(|_| format!("{entry}: not an address or network"))?;
            let width = if ip.to_canonical().is_ipv4() { 32 } else { 128 };
            let len = if len.is_empty() { width } else { len.parse().ok().filter(|l| *l <= width).ok_or(format!("{entry}: not a network"))? };
            Ok((ip.to_canonical(), len))
        })
        .collect()
}

/// Saves a change to the shared configuration: checked by this server's proxy
/// first, and refused while the servers run different releases.
pub async fn save(node: &Node, host: Arc<dyn Host>, change: Change) -> Result<u64, String> {
    let doc = change.doc.clone();
    let checker = host.clone();
    tokio::task::spawn_blocking(move || checker.check(&doc)).await.map_err(|e| e.to_string())?.map_err(|e| format!("refused: {e}"))?;
    let release = host.release();
    let others: Vec<String> = node
        .peers()
        .await
        .into_iter()
        .filter_map(|(id, answer)| answer.ok().filter(|peer| peer.release != release).map(|peer| format!("{} runs {}", hex(id), peer.release)))
        .collect();
    if !others.is_empty() {
        return Err(format!("this server runs {release}, but {}: upgrade them all first", others.join(", ")));
    }
    match node.propose(change).await? {
        Outcome::Saved(version) => Ok(version),
        Outcome::Conflict { current } => Err(format!("version {current} was saved meanwhile: start again from it")),
        Outcome::TooLarge => Err(format!("the configuration is larger than {} MB", waf_control::MAX_DOC >> 20)),
        Outcome::Refused(reason) => Err(reason),
        Outcome::Done | Outcome::None => Err("nothing was saved".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks_hold_their_addresses() {
        let nets = networks(&["10.0.0.0/8".into(), "2001:db8::/32".into(), "192.0.2.7".into()]).unwrap();
        let has = |ip: &str| nets.iter().any(|(n, l)| in_network(ip.parse().unwrap(), *n, *l));
        assert!(has("10.200.1.1") && has("2001:db8:1::1") && has("192.0.2.7") && has("::ffff:10.0.0.1"));
        assert!(!has("11.0.0.1") && !has("192.0.2.8") && !has("2001:db9::1"));
        assert!(networks(&["10.0.0.0/33".into()]).is_err() && networks(&["nope".into()]).is_err());
    }
}
