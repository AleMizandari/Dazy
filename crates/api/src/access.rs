//! Who is asking: a session's cookie, or an API key, checked on every request.

use crate::crypto::{same, sha256};
use crate::{now, Api, Fail};
use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{header, Method};
use std::net::{IpAddr, SocketAddr};
use waf_control::admin::{scopes_of, Audit, Op, Role, Scope};
use waf_control::Command;

pub const COOKIE: &str = "__Host-dazy_session";
pub const IDLE: u64 = 30 * 60;
pub const LIFETIME: u64 = 12 * 3600;
pub const SUDO: u64 = 10 * 60;
const TOUCH_SESSION: u64 = 5 * 60;
const TOUCH_KEY: u64 = 10 * 60;

/// The client's address: the proxy's word for it when it comes through the
/// proxy on this server, which overwrites whatever the client said.
pub struct Client {
    pub ip: IpAddr,
}

impl Client {
    fn of(parts: &Parts) -> Self {
        let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip().to_canonical());
        let forwarded = || parts.headers.get("x-real-ip")?.to_str().ok()?.parse::<IpAddr>().ok();
        let ip = match peer {
            Some(peer) if !peer.is_loopback() => peer,
            _ => forwarded().unwrap_or(IpAddr::from([127, 0, 0, 1])),
        };
        Self { ip }
    }
}

impl FromRequestParts<Api> for Client {
    type Rejection = Fail;

    async fn from_request_parts(parts: &mut Parts, api: &Api) -> Result<Self, Fail> {
        let client = Self::of(parts);
        if !api.0.limits.requests.allow(client.ip) {
            return Err(Fail::slow_down());
        }
        Ok(client)
    }
}

pub struct Caller {
    /// The user, or `key:<id>`.
    pub actor: String,
    pub user: String,
    pub role: Role,
    pub scopes: Vec<Scope>,
    /// The session's hash, if it is one.
    pub session: Option<String>,
    pub sudo: bool,
    pub from: IpAddr,
}

impl Caller {
    pub fn need(&self, scope: Scope) -> Result<(), Fail> {
        match self.scopes.contains(&scope) {
            true => Ok(()),
            false => Err(Fail::forbidden(format!("this needs the {scope:?} permission").to_lowercase())),
        }
    }

    /// For what needs the password and second factor again, a few minutes before.
    pub fn need_sudo(&self) -> Result<(), Fail> {
        match (&self.session, self.sudo) {
            (Some(_), true) => Ok(()),
            (Some(_), false) => Err(Fail::forbidden("confirm with your password and second factor first (POST /me/sudo)")),
            (None, _) => Err(Fail::forbidden("an API key cannot do this")),
        }
    }

    pub fn audit(&self, api: &Api, action: &str, target: &str, detail: &str) -> Audit {
        Audit {
            time: now(),
            actor: self.actor.clone(),
            from: self.from.to_string(),
            via: api.0.host.name(),
            action: action.into(),
            target: target.into(),
            ok: true,
            detail: detail.into(),
        }
    }
}

pub fn cookie(parts: &Parts, name: &str) -> Option<String> {
    let cookies = parts.headers.get_all(header::COOKIE);
    cookies.iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).find_map(|pair| {
        let (key, value) = pair.trim().split_once('=')?;
        (key == name).then(|| value.to_string())
    })
}

fn touch(api: &Api, op: Op) {
    let node = api.0.node.clone();
    tokio::spawn(async move {
        let _ = node.submit(Command::Admin { op, at: now(), audit: None }).await;
    });
}

impl FromRequestParts<Api> for Caller {
    type Rejection = Fail;

    async fn from_request_parts(parts: &mut Parts, api: &Api) -> Result<Self, Fail> {
        let client = Client::from_request_parts(parts, api).await?;
        let admin = api.admin();
        let now = now();
        let bearer = parts.headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
        if let Some(token) = bearer {
            let (id, secret) = token.strip_prefix("dzk_").and_then(|t| t.split_once('_')).ok_or_else(|| Fail::unauthorized("not an API key"))?;
            let key = admin.keys.get(id).filter(|k| same(&k.hash, &sha256(secret))).ok_or_else(|| Fail::unauthorized("unknown or revoked API key"))?;
            if key.expires.is_some_and(|e| e <= now) {
                return Err(Fail::unauthorized("the API key has expired"));
            }
            let user = admin.users.get(&key.user).filter(|u| u.is_active() && u.locked_until <= now).ok_or_else(|| Fail::unauthorized("the key's user cannot sign in"))?;
            if key.last_used + TOUCH_KEY < now {
                touch(api, Op::TouchKey { id: id.into(), at: now });
            }
            return Ok(Self { actor: format!("key:{id}"), user: user.name.clone(), role: user.role, scopes: key.scopes.clone(), session: None, sudo: false, from: client.ip });
        }
        let token = cookie(parts, COOKIE).ok_or_else(|| Fail::unauthorized("sign in first"))?;
        let hash = sha256(&token);
        let session = admin.sessions.get(&hash).filter(|s| s.expires > now && s.seen + IDLE > now).ok_or_else(|| Fail::unauthorized("the session has ended: sign in again"))?;
        let user = admin.users.get(&session.user).filter(|u| u.locked_until <= now).ok_or_else(|| Fail::unauthorized("sign in again"))?;
        if !matches!(parts.method, Method::GET | Method::HEAD) {
            let csrf = parts.headers.get("x-dazy-csrf").and_then(|v| v.to_str().ok()).unwrap_or_default();
            if !same(csrf, &session.csrf) {
                return Err(Fail::forbidden("missing or wrong X-Dazy-CSRF header"));
            }
            let host = parts.headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or_default();
            let origin = parts.headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()).unwrap_or_default();
            if origin != format!("https://{host}") {
                return Err(Fail::forbidden("the request does not come from the dashboard"));
            }
        }
        if session.seen + TOUCH_SESSION < now || session.via != api.0.host.name() {
            touch(api, Op::TouchSession { hash: hash.clone(), seen: now, via: api.0.host.name() });
        }
        Ok(Self {
            actor: user.name.clone(),
            user: user.name.clone(),
            role: user.role,
            scopes: scopes_of(user.role).to_vec(),
            sudo: session.sudo_until > now,
            session: Some(hash),
            from: client.ip,
        })
    }
}
