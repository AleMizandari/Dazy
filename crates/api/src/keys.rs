//! API keys: for scripts. Each belongs to a user and can do at most what they can.

use crate::access::Caller;
use crate::crypto::{self, sha256};
use crate::{now, ok, Answer, Api, Fail};
use axum::extract::{Path, State};
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use waf_control::admin::{ApiKey, Op, Scope};

pub async fn list(State(api): State<Api>, caller: Caller) -> Answer {
    let everyone = caller.scopes.contains(&Scope::Users);
    let keys: Vec<_> = api
        .admin()
        .keys
        .values()
        .filter(|k| everyone || k.user == caller.user)
        .map(|k| json!({ "id": k.id, "name": k.name, "user": k.user, "scopes": k.scopes, "created": k.created, "expires": k.expires, "last_used": k.last_used }))
        .collect();
    ok(json!(keys))
}

#[derive(Deserialize)]
pub struct NewKey {
    name: String,
    scopes: Vec<Scope>,
    expires_days: Option<u64>,
}

pub async fn create(State(api): State<Api>, caller: Caller, Json(body): Json<NewKey>) -> Answer {
    caller.need_sudo()?;
    if !(1..=64).contains(&body.name.chars().count()) || body.scopes.is_empty() {
        return Err(Fail::bad("a key needs a name of 1 to 64 characters and at least one permission"));
    }
    let (id, secret) = (crypto::hex(&crypto::random::<6>()), crypto::token());
    let expires = body.expires_days.map(|days| now() + days * 86400);
    let key = ApiKey { id: id.clone(), name: body.name.clone(), user: caller.user.clone(), hash: sha256(&secret), scopes: body.scopes.clone(), created: now(), expires, last_used: 0 };
    let detail = format!("{:?}", body.scopes).to_lowercase();
    api.submit(Op::AddKey { key }, caller.audit(&api, "key.create", &id, &detail)).await?;
    ok(json!({ "id": id, "token": format!("dzk_{id}_{secret}"), "expires": expires }))
}

pub async fn revoke(State(api): State<Api>, caller: Caller, Path(id): Path<String>) -> Answer {
    let owner = api.admin().keys.get(&id).map(|k| k.user.clone()).ok_or_else(|| Fail::missing(format!("no key {id}")))?;
    if owner != caller.user {
        caller.need(Scope::Users)?;
    }
    api.submit(Op::RevokeKey { id: id.clone() }, caller.audit(&api, "key.revoke", &id, "")).await?;
    ok(json!({ "revoked": id }))
}
