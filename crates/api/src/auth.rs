//! Signing in: taking an invitation, the password and the second factor, and
//! what a signed-in user changes of their own.

use crate::access::{Caller, Client, COOKIE, LIFETIME, SUDO};
use crate::crypto::{self, sha256};
use crate::{now, ok, Answer, Api, Fail};
use axum::extract::State;
use axum::http::{header, HeaderMap};
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::json;
use waf_control::admin::{network, scopes_of, Audit, Op, Session, User};

const TICKET: u64 = 5 * 60;
const ENROL: u64 = 15 * 60;
const RECOVERY_CODES: usize = 10;

pub fn valid_name(name: &str) -> bool {
    (1..=32).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

fn valid_password(password: &str) -> Result<(), Fail> {
    match password.chars().count() {
        12..=256 => Ok(()),
        _ => Err(Fail::bad("a password is 12 to 256 characters")),
    }
}

fn audit(api: &Api, client: &Client, actor: &str, action: &str, detail: &str) -> Audit {
    Audit { time: now(), actor: actor.into(), from: client.ip.to_string(), via: api.0.host.name(), action: action.into(), target: actor.into(), ok: true, detail: detail.into() }
}

pub(crate) fn guess(api: &Api, client: &Client) -> Result<(), Fail> {
    match api.0.limits.guesses.allow(client.ip) {
        true => Ok(()),
        false => Err(Fail::slow_down()),
    }
}

fn new_totp() -> String {
    crypto::base32(&crypto::random::<20>())
}

fn otpauth(name: &str, secret: &str) -> String {
    format!("otpauth://totp/Dazy:{name}?secret={secret}&issuer=Dazy&algorithm=SHA1&digits=6&period=30")
}

fn normal_code(code: &str) -> String {
    code.chars().filter(char::is_ascii_alphanumeric).collect::<String>().to_ascii_uppercase()
}

/// Ten codes, each good once, and what is kept of them.
fn new_recovery_codes() -> (Vec<String>, Vec<String>) {
    let codes: Vec<String> = (0..RECOVERY_CODES).map(|_| crypto::base32(&crypto::random::<10>())).map(|c| format!("{}-{}-{}-{}", &c[..4], &c[4..8], &c[8..12], &c[12..16])).collect();
    let hashes = codes.iter().map(|c| sha256(&normal_code(c))).collect();
    (codes, hashes)
}

#[derive(Serialize, Deserialize)]
struct Enrol {
    name: String,
    totp: String,
    invite: String,
}

#[derive(Deserialize)]
pub struct InviteStart {
    token: String,
}

/// The user an invitation's token is for, while it is good.
pub(crate) fn invited(api: &Api, token: &str) -> Result<User, Fail> {
    let (admin, now, hash) = (api.admin(), now(), sha256(token));
    let user = admin.users.values().find(|u| u.invite.as_ref().is_some_and(|i| crypto::same(&i.hash, &hash) && i.expires > now));
    user.cloned().ok_or_else(|| Fail::unauthorized("the invitation is used, expired or wrong"))
}

pub async fn invite_start(State(api): State<Api>, client: Client, Json(body): Json<InviteStart>) -> Answer {
    guess(&api, &client)?;
    let user = invited(&api, &body.token)?;
    let totp = new_totp();
    let enrol = crypto::seal(&api.key(), "enrol", now() + ENROL, Enrol { name: user.name.clone(), totp: totp.clone(), invite: sha256(&body.token) });
    ok(json!({ "name": user.name, "role": user.role, "totp_secret": totp, "otpauth": otpauth(&user.name, &totp), "enrol": enrol }))
}

/// The invitation taken with a password and either an authenticator app's
/// code (`enrol` and `code`) or a passkey (`passkey`).
#[derive(Deserialize)]
pub struct InviteFinish {
    token: String,
    password: String,
    enrol: Option<String>,
    code: Option<String>,
    passkey: Option<serde_json::Value>,
}

pub async fn invite_finish(State(api): State<Api>, client: Client, headers: HeaderMap, Json(body): Json<InviteFinish>) -> Answer {
    guess(&api, &client)?;
    let user = invited(&api, &body.token)?;
    valid_password(&body.password)?;
    let (totp, passkey) = match (&body.passkey, &body.enrol, &body.code) {
        (Some(passkey), _, _) => (None, Some(crate::passkey::invite_passkey(&api, &headers, &user.name, passkey)?)),
        (None, Some(enrol), Some(code)) => {
            let enrol: Enrol = crypto::open(&api.key(), "enrol", now(), enrol).ok_or_else(|| Fail::unauthorized("the enrolment has expired: start again"))?;
            if enrol.name != user.name {
                return Err(Fail::unauthorized("this enrolment is someone else's"));
            }
            crypto::totp_step(&enrol.totp, code, now()).ok_or_else(|| Fail::unauthorized("the code is wrong: check the authenticator's clock"))?;
            (Some(enrol.totp), None)
        }
        _ => return Err(Fail::bad("a second factor is needed: an authenticator app's code, or a passkey")),
    };
    let password = body.password.clone();
    let hashed = api.hashing(move || crypto::hash_password(&password)).await?;
    let (codes, hashes) = new_recovery_codes();
    let op = Op::Activate { name: user.name.clone(), invite_hash: sha256(&body.token), password: hashed, totp, passkey, recovery: hashes };
    api.submit(op, audit(&api, &client, &user.name, "user.activate", "")).await?;
    ok(json!({ "name": user.name, "recovery_codes": codes }))
}

#[derive(Deserialize)]
pub struct Login {
    name: String,
    password: String,
}

fn factors(user: &User) -> Vec<&'static str> {
    let mut factors = Vec::new();
    if !user.passkeys.is_empty() {
        factors.push("passkey");
    }
    if user.totp.is_some() {
        factors.push("totp");
    }
    if !user.recovery.is_empty() {
        factors.push("recovery");
    }
    factors
}

pub(crate) async fn failed(api: &Api, client: &Client, name: &str, why: &str) -> Fail {
    let op = Op::LoginFailed { name: name.into(), network: network(client.ip) };
    let _ = api.submit(op, Audit { ok: false, ..audit(api, client, name, "login", why) }).await;
    Fail::unauthorized(why)
}

/// Refuses a locked out client before anything it sent is checked, so that
/// the answer says nothing of whether it was right.
pub(crate) fn unlocked(client: &Client, user: &User) -> Result<(), Fail> {
    match user.locked(&network(client.ip), now()) {
        Some(until) => Err(Fail::forbidden(format!("the account is locked for {} more minutes after failed sign-ins", (until - now()).div_ceil(60)))),
        None => Ok(()),
    }
}

pub async fn login(State(api): State<Api>, client: Client, Json(body): Json<Login>) -> Answer {
    guess(&api, &client)?;
    let admin = api.admin();
    let user = admin.users.get(&body.name).filter(|u| u.is_active()).cloned();
    if let Some(user) = &user {
        unlocked(&client, user)?;
    }
    let hash = user.as_ref().map(|u| u.password.clone()).unwrap_or_default();
    let password = body.password.clone();
    let right = api.hashing(move || crypto::verify_password(&password, &hash)).await?;
    let Some(user) = user.filter(|_| right) else {
        if admin.users.contains_key(&body.name) {
            failed(&api, &client, &body.name, "wrong name or password").await;
        }
        return Err(Fail::unauthorized("wrong name or password"));
    };
    let ticket = crypto::seal(&api.key(), "login", now() + TICKET, &user.name);
    ok(json!({ "ticket": ticket, "factors": factors(&user) }))
}

#[derive(Deserialize)]
pub struct Second {
    ticket: String,
    code: String,
}

/// The user a login ticket is for, unless the client is locked out of it.
pub(crate) fn ticket(api: &Api, client: &Client, ticket: &str) -> Result<User, Fail> {
    let name: String = crypto::open(&api.key(), "login", now(), ticket).ok_or_else(|| Fail::unauthorized("the sign-in has expired: start again"))?;
    let user = api.admin().users.get(&name).cloned().ok_or_else(|| Fail::unauthorized("sign in again"))?;
    unlocked(client, &user)?;
    Ok(user)
}

pub async fn open_session(api: &Api, client: &Client, user: &User, totp_step: Option<u64>, recovery: Option<String>, nonce: Option<(String, u64)>, how: &str) -> Answer {
    let (token, csrf, now) = (crypto::token(), crypto::token(), now());
    let hash = sha256(&token);
    let session = Session { user: user.name.clone(), csrf: csrf.clone(), created: now, seen: now, expires: now + LIFETIME, from: client.ip.to_string(), sudo_until: 0, via: api.0.host.name() };
    let op = Op::OpenSession { hash, session, totp_step, recovery, nonce };
    if let Err(e) = api.submit(op, audit(api, client, &user.name, "login", how)).await {
        return Err(failed(api, client, &user.name, &e.1).await);
    }
    let cookie = format!("{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={LIFETIME}");
    let body = json!({ "name": user.name, "role": user.role, "csrf": csrf });
    Ok(([(header::SET_COOKIE, cookie)], Json(body)).into_response())
}

pub async fn login_totp(State(api): State<Api>, client: Client, Json(body): Json<Second>) -> Answer {
    guess(&api, &client)?;
    let user = ticket(&api, &client, &body.ticket)?;
    let secret = user.totp.clone().ok_or_else(|| Fail::bad("this user has no authenticator app"))?;
    let Some(step) = crypto::totp_step(&secret, &body.code, now()) else {
        return Err(failed(&api, &client, &user.name, "wrong code").await);
    };
    open_session(&api, &client, &user, Some(step), None, None, "password and code").await
}

pub async fn login_recovery(State(api): State<Api>, client: Client, Json(body): Json<Second>) -> Answer {
    guess(&api, &client)?;
    let user = ticket(&api, &client, &body.ticket)?;
    let hash = sha256(&normal_code(&body.code));
    if !user.recovery.iter().any(|c| crypto::same(c, &hash)) {
        return Err(failed(&api, &client, &user.name, "wrong recovery code").await);
    }
    open_session(&api, &client, &user, None, Some(hash), None, "password and recovery code").await
}

pub async fn logout(State(api): State<Api>, caller: Caller) -> Answer {
    let hash = caller.session.clone().ok_or_else(|| Fail::bad("an API key has no session"))?;
    api.submit(Op::CloseSession { hash }, caller.audit(&api, "logout", &caller.user, "")).await?;
    let cookie = format!("{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0");
    Ok(([(header::SET_COOKIE, cookie)], Json(json!({ "signed_out": true }))).into_response())
}

/// A session as its user is shown it: by the start of its hash, which is no
/// way into it.
fn session_id(hash: &str) -> &str {
    &hash[..hash.len().min(16)]
}

pub async fn sessions(State(api): State<Api>, caller: Caller) -> Answer {
    let admin = api.admin();
    let mut list: Vec<_> = admin
        .sessions
        .iter()
        .filter(|(_, s)| s.user == caller.user)
        .map(|(hash, s)| json!({ "id": session_id(hash), "from": s.from, "via": s.via, "created": s.created, "seen": s.seen, "this": caller.session.as_deref() == Some(hash.as_str()) }))
        .collect();
    list.sort_by_key(|s| std::cmp::Reverse(s["seen"].as_u64()));
    ok(json!(list))
}

pub async fn end_session(State(api): State<Api>, caller: Caller, axum::extract::Path(id): axum::extract::Path<String>) -> Answer {
    let hash = api
        .admin()
        .sessions
        .iter()
        .find(|(hash, s)| s.user == caller.user && session_id(hash) == id && id.len() == 16)
        .map(|(hash, _)| hash.clone())
        .ok_or_else(|| Fail::missing("no such session of yours"))?;
    api.submit(Op::CloseSession { hash }, caller.audit(&api, "session.end", &caller.user, &id)).await?;
    ok(json!({ "ended": id }))
}

pub async fn me(State(api): State<Api>, caller: Caller) -> Answer {
    let admin = api.admin();
    let user = admin.user(&caller.user).map_err(Fail::unauthorized)?;
    let session = caller.session.as_ref().and_then(|h| admin.sessions.get(h));
    let passkeys: Vec<_> = user.passkeys.iter().map(|p| json!({ "id": p.id, "name": p.name, "created": p.created })).collect();
    ok(json!({
        "name": user.name,
        "role": user.role,
        "permissions": caller.scopes,
        "key": caller.session.is_none().then_some(&caller.actor),
        "csrf": session.map(|s| &s.csrf),
        "sudo_until": session.map(|s| s.sudo_until),
        "expires": session.map(|s| s.expires),
        "totp": user.totp.is_some(),
        "passkeys": passkeys,
        "recovery_codes_left": user.recovery.len(),
        "may_give_keys": scopes_of(user.role),
    }))
}

/// The password again, and a code or a passkey's answer (from `POST /me/sudo/passkey`).
#[derive(Deserialize)]
pub struct Sudo {
    password: String,
    code: Option<String>,
    passkey: Option<serde_json::Value>,
}

pub async fn sudo(State(api): State<Api>, client: Client, caller: Caller, headers: HeaderMap, Json(body): Json<Sudo>) -> Answer {
    guess(&api, &client)?;
    let hash = caller.session.clone().ok_or_else(|| Fail::bad("an API key has no session"))?;
    let user = api.admin().user(&caller.user).map_err(Fail::unauthorized)?.clone();
    unlocked(&client, &user)?;
    let (password, stored) = (body.password.clone(), user.password.clone());
    if !api.hashing(move || crypto::verify_password(&password, &stored)).await? {
        return Err(failed(&api, &client, &user.name, "wrong password").await);
    }
    let (totp_step, nonce) = match (&body.passkey, &body.code, &user.totp) {
        (Some(answer), _, _) => (None, Some(crate::passkey::sudo_verify(&api, &headers, &user, answer)?)),
        (None, Some(code), Some(secret)) => match crypto::totp_step(secret, code, now()) {
            Some(step) => (Some(step), None),
            None => return Err(failed(&api, &client, &user.name, "wrong code").await),
        },
        _ => return Err(Fail::bad("a code or a passkey is needed")),
    };
    let until = now() + SUDO;
    api.submit(Op::Sudo { hash, until, totp_step, nonce }, caller.audit(&api, "sudo", &caller.user, "")).await?;
    ok(json!({ "sudo_until": until }))
}

#[derive(Deserialize)]
pub struct Password {
    password: String,
}

pub async fn password(State(api): State<Api>, caller: Caller, Json(body): Json<Password>) -> Answer {
    caller.need_sudo()?;
    valid_password(&body.password)?;
    let password = body.password.clone();
    let hashed = api.hashing(move || crypto::hash_password(&password)).await?;
    api.submit(Op::SetPassword { name: caller.user.clone(), password: hashed, keep: caller.session.clone() }, caller.audit(&api, "user.password", &caller.user, "")).await?;
    ok(json!({ "changed": true }))
}

pub async fn totp_start(State(api): State<Api>, caller: Caller) -> Answer {
    caller.need_sudo()?;
    let totp = new_totp();
    let enrol = crypto::seal(&api.key(), "totp", now() + ENROL, Enrol { name: caller.user.clone(), totp: totp.clone(), invite: String::new() });
    ok(json!({ "totp_secret": totp, "otpauth": otpauth(&caller.user, &totp), "enrol": enrol }))
}

#[derive(Deserialize)]
pub struct TotpFinish {
    enrol: String,
    code: String,
}

pub async fn totp_finish(State(api): State<Api>, caller: Caller, Json(body): Json<TotpFinish>) -> Answer {
    caller.need_sudo()?;
    let enrol: Enrol = crypto::open(&api.key(), "totp", now(), &body.enrol).ok_or_else(|| Fail::unauthorized("the enrolment has expired: start again"))?;
    if enrol.name != caller.user {
        return Err(Fail::forbidden("this enrolment is someone else's"));
    }
    crypto::totp_step(&enrol.totp, &body.code, now()).ok_or_else(|| Fail::unauthorized("the code is wrong: check the authenticator's clock"))?;
    api.submit(Op::SetTotp { name: caller.user.clone(), totp: Some(enrol.totp) }, caller.audit(&api, "user.totp", &caller.user, "")).await?;
    ok(json!({ "totp": true }))
}

pub async fn recovery_codes(State(api): State<Api>, caller: Caller) -> Answer {
    caller.need_sudo()?;
    let (codes, hashes) = new_recovery_codes();
    api.submit(Op::SetRecovery { name: caller.user.clone(), recovery: hashes }, caller.audit(&api, "user.recovery_codes", &caller.user, "")).await?;
    ok(json!({ "recovery_codes": codes }))
}
