//! Users: invited by an owner, who sets their role; each sets their own
//! password and second factor through the invitation.

use crate::access::Caller;
use crate::auth::valid_name;
use crate::crypto::{self, sha256};
use crate::{now, ok, Answer, Api, Fail};
use axum::extract::{Path, State};
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use waf_control::admin::{Invite, Op, Role, Scope};

const INVITE: u64 = 24 * 3600;

pub async fn list(State(api): State<Api>, caller: Caller) -> Answer {
    caller.need(Scope::Read)?;
    let admin = api.admin();
    let seen = |name: &str| admin.sessions.values().filter(|s| s.user == name).map(|s| s.seen).max();
    let users: Vec<_> = admin
        .users
        .values()
        .map(|u| {
            json!({
                "name": u.name,
                "role": u.role,
                "active": u.is_active(),
                "totp": u.totp.is_some(),
                "passkeys": u.passkeys.len(),
                "invited_until": u.invite.as_ref().map(|i| i.expires),
                "locked_until": (u.locked_until > now()).then_some(u.locked_until),
                "created": u.created,
                "last_seen": seen(&u.name),
            })
        })
        .collect();
    ok(json!(users))
}

/// A new invitation for `name`: its link's token is shown once.
pub async fn send_invite(api: &Api, caller: &Caller, name: &str, role: Role, reset: bool) -> Answer {
    let token = crypto::token();
    let expires = now() + INVITE;
    let op = Op::Invite { name: name.into(), role, invite: Invite { hash: sha256(&token), expires }, secret: crypto::hex(&crypto::random::<32>()), reset };
    let action = if reset { "user.reset" } else { "user.invite" };
    api.submit(op, caller.audit(api, action, name, &format!("{role:?}").to_lowercase())).await?;
    ok(json!({ "name": name, "token": token, "expires": expires }))
}

#[derive(Deserialize)]
pub struct NewUser {
    name: String,
    role: Role,
}

pub async fn invite(State(api): State<Api>, caller: Caller, Json(body): Json<NewUser>) -> Answer {
    caller.need(Scope::Users)?;
    caller.need_sudo()?;
    if !valid_name(&body.name) {
        return Err(Fail::bad("a name is 1 to 32 of a-z, 0-9, '.', '_' and '-'"));
    }
    send_invite(&api, &caller, &body.name, body.role, false).await
}

pub async fn reset(State(api): State<Api>, caller: Caller, Path(name): Path<String>) -> Answer {
    caller.need(Scope::Users)?;
    caller.need_sudo()?;
    let role = api.admin().user(&name).map_err(Fail::missing)?.role;
    send_invite(&api, &caller, &name, role, true).await
}

#[derive(Deserialize)]
pub struct NewRole {
    role: Role,
}

pub async fn role(State(api): State<Api>, caller: Caller, Path(name): Path<String>, Json(body): Json<NewRole>) -> Answer {
    caller.need(Scope::Users)?;
    caller.need_sudo()?;
    let detail = format!("{:?}", body.role).to_lowercase();
    api.submit(Op::SetRole { name: name.clone(), role: body.role }, caller.audit(&api, "user.role", &name, &detail)).await?;
    ok(json!({ "name": name, "role": body.role }))
}

pub async fn remove(State(api): State<Api>, caller: Caller, Path(name): Path<String>) -> Answer {
    caller.need(Scope::Users)?;
    caller.need_sudo()?;
    api.submit(Op::RemoveUser { name: name.clone() }, caller.audit(&api, "user.remove", &name, "")).await?;
    ok(json!({ "removed": name }))
}

pub async fn unlock(State(api): State<Api>, caller: Caller, Path(name): Path<String>) -> Answer {
    caller.need(Scope::Users)?;
    api.submit(Op::Unlock { name: name.clone() }, caller.audit(&api, "user.unlock", &name, "")).await?;
    ok(json!({ "unlocked": name }))
}
