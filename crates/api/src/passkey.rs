//! Passkeys (WebAuthn): the browser signs a challenge with a key that never
//! leaves the user's device; servers keep only its public half.

use crate::access::{Caller, Client};
use crate::crypto::{self, sha256};
use crate::{now, ok, Answer, Api, Fail};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use waf_control::admin::{Audit, Op, Passkey as Stored, User};
use webauthn_rs::prelude::{Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential, Url, Uuid};
use webauthn_rs::{Webauthn, WebauthnBuilder};

const CHALLENGE: u64 = 5 * 60;

/// For the host the dashboard is reached at: passkeys belong to that name.
fn webauthn(headers: &HeaderMap) -> Result<Webauthn, Fail> {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).ok_or_else(|| Fail::bad("no Host header"))?;
    let name = host.rsplit_once(':').filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit())).map_or(host, |(name, _)| name);
    if name.trim_matches(['[', ']']).parse::<std::net::IpAddr>().is_ok() {
        return Err(Fail::bad(format!("passkeys belong to a host name, and this page was reached at the address {name}: open the dashboard by its name")));
    }
    let origin = Url::parse(&format!("https://{host}")).map_err(|e| Fail::bad(e.to_string()))?;
    WebauthnBuilder::new(name, &origin).and_then(|b| b.rp_name("Dazy").build()).map_err(|e| Fail::bad(format!("passkeys: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passkeys_need_a_host_name() {
        let at = |host: &str| webauthn(&HeaderMap::from_iter([(header::HOST, host.parse().unwrap())]));
        assert!(at("dash.example.com").is_ok() && at("localhost:5173").is_ok());
        for address in ["10.0.0.5:8443", "127.0.0.1", "[::1]:443"] {
            assert!(at(address).err().unwrap().1.contains("host name"), "{address}");
        }
    }
}

fn user_id(name: &str) -> Uuid {
    let digest = crypto::from_hex(&sha256(name));
    Uuid::from_bytes(digest[..16].try_into().expect("32 bytes"))
}

fn passkeys(user: &User) -> Vec<Passkey> {
    user.passkeys.iter().filter_map(|p| serde_json::from_value(p.credential.clone()).ok()).collect()
}

#[derive(Serialize, Deserialize)]
struct Challenge<T> {
    name: String,
    nonce: String,
    state: T,
}

fn bad(e: impl std::fmt::Display) -> Fail {
    Fail::unauthorized(format!("the passkey was not accepted: {e}"))
}

/// A challenge for one of `user`'s passkeys to sign, and what comes back with the answer.
fn challenge(api: &Api, headers: &HeaderMap, user: &User, purpose: &str) -> Answer {
    let keys = passkeys(user);
    if keys.is_empty() {
        return Err(Fail::bad("this user has no passkey"));
    }
    let (options, state) = webauthn(headers)?.start_passkey_authentication(&keys).map_err(bad)?;
    let sealed = crypto::seal(&api.key(), purpose, now() + CHALLENGE, Challenge { name: user.name.clone(), nonce: crypto::token(), state });
    ok(json!({ "options": options, "state": sealed }))
}

#[derive(Deserialize)]
pub struct Answered {
    state: String,
    credential: PublicKeyCredential,
}

/// Checks a signed challenge; gives its one-time number, and the passkey if its counter moved.
fn verify(api: &Api, headers: &HeaderMap, user: &User, purpose: &str, answer: &Answered) -> Result<((String, u64), Option<Stored>), Fail> {
    let challenge: Challenge<PasskeyAuthentication> = crypto::open(&api.key(), purpose, now(), &answer.state).ok_or_else(|| Fail::unauthorized("the challenge has expired: start again"))?;
    if challenge.name != user.name {
        return Err(Fail::unauthorized("this challenge is someone else's"));
    }
    let result = webauthn(headers)?.finish_passkey_authentication(&answer.credential, &challenge.state).map_err(bad)?;
    let mut moved = None;
    for stored in &user.passkeys {
        let Ok(mut key) = serde_json::from_value::<Passkey>(stored.credential.clone()) else { continue };
        if key.update_credential(&result) == Some(true) {
            moved = Some(Stored { credential: serde_json::to_value(&key).expect("JSON"), ..stored.clone() });
        }
    }
    Ok(((sha256(&challenge.nonce), now() + CHALLENGE), moved))
}

#[derive(Deserialize)]
pub struct Ticket {
    ticket: String,
}

pub async fn login_start(State(api): State<Api>, client: Client, headers: HeaderMap, Json(body): Json<Ticket>) -> Answer {
    crate::auth::guess(&api, &client)?;
    let user = crate::auth::ticket(&api, &client, &body.ticket)?;
    challenge(&api, &headers, &user, "passkey-login")
}

#[derive(Deserialize)]
pub struct Login {
    ticket: String,
    #[serde(flatten)]
    answer: Answered,
}

pub async fn login(State(api): State<Api>, client: Client, headers: HeaderMap, Json(body): Json<Login>) -> Answer {
    crate::auth::guess(&api, &client)?;
    let user = crate::auth::ticket(&api, &client, &body.ticket)?;
    let (nonce, moved) = match verify(&api, &headers, &user, "passkey-login", &body.answer) {
        Ok(checked) => checked,
        Err(e) => return Err(crate::auth::failed(&api, &client, &user.name, &e.1).await),
    };
    if let Some(passkey) = moved {
        api.submit(Op::AddPasskey { name: user.name.clone(), passkey }, audit(&api, &client, &user.name, "user.passkey.counter")).await?;
    }
    crate::auth::open_session(&api, &client, &user, None, None, Some(nonce), "password and passkey").await
}

fn audit(api: &Api, client: &Client, name: &str, action: &str) -> Audit {
    Audit { time: now(), actor: name.into(), from: client.ip.to_string(), via: api.0.host.name(), action: action.into(), target: name.into(), ok: true, detail: String::new() }
}

/// For confirming a sensitive action with a passkey rather than a code.
pub async fn sudo_start(State(api): State<Api>, caller: Caller, headers: HeaderMap) -> Answer {
    let user = api.admin().user(&caller.user).map_err(Fail::unauthorized)?.clone();
    challenge(&api, &headers, &user, "passkey-sudo")
}

pub fn sudo_verify(api: &Api, headers: &HeaderMap, user: &User, answer: &Value) -> Result<(String, u64), Fail> {
    let answer: Answered = serde_json::from_value(answer.clone()).map_err(|e| Fail::bad(format!("passkey: {e}")))?;
    verify(api, headers, user, "passkey-sudo", &answer).map(|(nonce, _)| nonce)
}

fn registration(api: &Api, headers: &HeaderMap, name: &str, existing: &User, purpose: &str) -> Answer {
    let exclude = passkeys(existing).iter().map(|p| p.cred_id().clone()).collect();
    let (options, state) = webauthn(headers)?.start_passkey_registration(user_id(name), name, name, Some(exclude)).map_err(bad)?;
    let sealed = crypto::seal(&api.key(), purpose, now() + CHALLENGE, Challenge { name: name.into(), nonce: crypto::token(), state });
    ok(json!({ "options": options, "state": sealed }))
}

#[derive(Deserialize)]
pub struct Registered {
    state: String,
    credential: RegisterPublicKeyCredential,
    #[serde(default)]
    name: String,
}

/// The passkey a registration made, ready to keep.
pub fn registered(api: &Api, headers: &HeaderMap, purpose: &str, name: &str, body: &Registered) -> Result<Stored, Fail> {
    let challenge: Challenge<PasskeyRegistration> = crypto::open(&api.key(), purpose, now(), &body.state).ok_or_else(|| Fail::unauthorized("the registration has expired: start again"))?;
    if challenge.name != name {
        return Err(Fail::unauthorized("this registration is someone else's"));
    }
    let key = webauthn(headers)?.finish_passkey_registration(&body.credential, &challenge.state).map_err(bad)?;
    let label = if body.name.trim().is_empty() { "passkey".to_string() } else { body.name.trim().chars().take(64).collect() };
    let id = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, AsRef::<[u8]>::as_ref(key.cred_id()));
    Ok(Stored { id, name: label, credential: serde_json::to_value(&key).expect("JSON"), created: now() })
}

pub async fn add_start(State(api): State<Api>, caller: Caller, headers: HeaderMap) -> Answer {
    caller.need_sudo()?;
    let user = api.admin().user(&caller.user).map_err(Fail::unauthorized)?.clone();
    registration(&api, &headers, &caller.user, &user, "passkey-add")
}

pub async fn add_finish(State(api): State<Api>, caller: Caller, headers: HeaderMap, Json(body): Json<Registered>) -> Answer {
    caller.need_sudo()?;
    let passkey = registered(&api, &headers, "passkey-add", &caller.user, &body)?;
    let (id, label) = (passkey.id.clone(), passkey.name.clone());
    api.submit(Op::AddPasskey { name: caller.user.clone(), passkey }, caller.audit(&api, "user.passkey.add", &caller.user, &label)).await?;
    ok(json!({ "id": id, "name": label }))
}

pub async fn remove(State(api): State<Api>, caller: Caller, Path(id): Path<String>) -> Answer {
    caller.need_sudo()?;
    api.submit(Op::RemovePasskey { name: caller.user.clone(), id: id.clone() }, caller.audit(&api, "user.passkey.remove", &caller.user, &id)).await?;
    ok(json!({ "removed": id }))
}

#[derive(Deserialize)]
pub struct InviteToken {
    token: String,
}

/// For taking an invitation with a passkey rather than an authenticator app.
pub async fn invite_start(State(api): State<Api>, client: Client, headers: HeaderMap, Json(body): Json<InviteToken>) -> Answer {
    crate::auth::guess(&api, &client)?;
    let user = crate::auth::invited(&api, &body.token)?;
    registration(&api, &headers, &user.name, &user, "passkey-invite")
}

pub fn invite_passkey(api: &Api, headers: &HeaderMap, name: &str, body: &Value) -> Result<Stored, Fail> {
    let body: Registered = serde_json::from_value(body.clone()).map_err(|e| Fail::bad(format!("passkey: {e}")))?;
    registered(api, headers, "passkey-invite", name, &body)
}
