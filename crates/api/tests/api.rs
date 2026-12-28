use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;
use waf_api::crypto::{self, sha256};
use waf_api::{now, router, Api, Host};
use waf_control::admin::{Invite, Op, Role};
use waf_control::{Change, Command, Doc, Node};

struct Fake;

impl Host for Fake {
    fn check(&self, doc: &Doc) -> Result<(), String> {
        match doc.rules.contains("broken") {
            true => Err("rule 'x': unknown identifier".into()),
            false => Ok(()),
        }
    }
    fn schema(&self) -> Result<Value, String> {
        Ok(json!({ "settings": {} }))
    }
    fn release(&self) -> String {
        "test".into()
    }
    fn name(&self) -> String {
        "dazy-test".into()
    }
    fn proxy(&self, method: &str, path: &str, _body: &str) -> Result<Value, String> {
        match (method, path) {
            ("GET", "/bans?offset=0&limit=0") => Ok(json!({ "total": 2, "bans": [] })),
            ("GET", "/bans?offset=0&limit=100") => Ok(json!({ "total": 2, "bans": [
                { "ip": "192.0.2.7", "prefix": 32, "network": false, "why": "strikes", "reason": "rate", "from": null, "left_secs": 60, "level": 0 },
                { "ip": "198.51.100.0", "prefix": 24, "network": true, "why": "fleet", "reason": null, "from": "00000000000000ab", "left_secs": 30, "level": 1 },
            ] })),
            ("GET", "/origins") => Ok(json!({ "sites": { "a.test": [{ "address": "127.0.0.1:1", "weight": 1, "healthy": true }] } })),
            ("GET", p) if p.starts_with("/stats?") => {
                let stats = waf_stats::Stats::new(waf_stats::StatsConfig::default());
                for path in ["/a", "/a", "/b"] {
                    stats.record(&waf_stats::Request { site: "shop", path, method: "GET", status: 200, ip: Some("192.0.2.1".parse().unwrap()), ..Default::default() });
                }
                stats.tick(600);
                Ok(serde_json::to_value(stats.report(Some("shop"), waf_stats::Range::Hour)).unwrap())
            }
            ("GET", p) if p.starts_with("/events?") => {
                assert!(p.contains("f=action%3A%21passed"), "the filters reach the proxy: {p}");
                Ok(json!({ "total": 2, "steps": [1, 1], "more": false, "partial": false, "events": [{ "time": 2, "path": "/a" }, { "time": 5, "path": "/b" }] }))
            }
            _ => Err(format!("no {method} {path}")),
        }
    }
}

struct Fleet {
    node: Arc<Node>,
    api: axum::Router,
    _dirs: (tempfile::TempDir, tempfile::TempDir),
}

async fn fleet() -> Fleet {
    let (fleet_dir, control_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let store = waf_fleet::Store::new(fleet_dir.path());
    waf_fleet::found(&store).unwrap();
    let node = Node::start(&control_dir.path().join("control"), &store, "127.0.0.1:1".into()).await.unwrap();
    let first = Change { base: 0, doc: Doc { yaml: "sites: []\n".into(), rules: "rules: []\n".into(), ..Doc::default() }, author: "root@test".into(), message: String::new(), time: 0, from: String::new(), via: String::new(), same_files: false };
    node.init(Command::Change(first)).await.unwrap();
    let api = router(Api::new(node.clone(), Arc::new(Fake)));
    Fleet { node, api, _dirs: (fleet_dir, control_dir) }
}

struct Reply {
    status: StatusCode,
    body: Value,
    cookie: Option<String>,
    etag: Option<String>,
}

#[derive(Default, Clone)]
struct Who {
    cookie: Option<String>,
    csrf: Option<String>,
    key: Option<String>,
    ip: &'static str,
}

impl Fleet {
    async fn call(&self, who: &Who, method: &str, path: &str, body: Option<Value>, if_match: Option<&str>) -> Reply {
        let mut request = Request::builder().method(method).uri(format!("/api/v1{path}")).header(header::HOST, "dash.test").header("x-real-ip", if who.ip.is_empty() { "192.0.2.10" } else { who.ip });
        if let Some(cookie) = &who.cookie {
            request = request.header(header::COOKIE, cookie).header(header::ORIGIN, "https://dash.test");
        }
        if let Some(csrf) = &who.csrf {
            request = request.header("x-dazy-csrf", csrf);
        }
        if let Some(key) = &who.key {
            request = request.header(header::AUTHORIZATION, format!("Bearer {key}"));
        }
        if let Some(version) = if_match {
            request = request.header(header::IF_MATCH, version);
        }
        let request = match body {
            Some(body) => request.header(header::CONTENT_TYPE, "application/json").body(Body::from(body.to_string())).unwrap(),
            None => request.body(Body::empty()).unwrap(),
        };
        let response = self.api.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let cookie = response.headers().get(header::SET_COOKIE).map(|v| v.to_str().unwrap().split(';').next().unwrap().to_string());
        let etag = response.headers().get(header::ETAG).map(|v| v.to_str().unwrap().to_string());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        Reply { status, body: serde_json::from_slice(&bytes).unwrap_or(Value::Null), cookie, etag }
    }

    async fn invite(&self, name: &str, role: Role) -> String {
        let token = crypto::token();
        let op = Op::Invite { name: name.into(), role, invite: Invite { hash: sha256(&token), expires: now() + 3600 }, secret: crypto::hex(&crypto::random::<32>()), reset: false };
        self.node.submit(Command::Admin { op, at: now(), audit: None }).await.unwrap();
        token
    }

    /// Takes the invitation; gives the authenticator's secret.
    async fn activate(&self, token: &str) -> String {
        let started = self.call(&Who::default(), "POST", "/invite/start", Some(json!({ "token": token })), None).await;
        assert_eq!(started.status, StatusCode::OK, "{}", started.body);
        let secret = started.body["totp_secret"].as_str().unwrap().to_string();
        let finish = json!({ "token": token, "enrol": started.body["enrol"], "password": "a long passphrase", "code": code(&secret, 0) });
        let finished = self.call(&Who::default(), "POST", "/invite/finish", Some(finish), None).await;
        assert_eq!(finished.status, StatusCode::OK, "{}", finished.body);
        assert_eq!(finished.body["recovery_codes"].as_array().unwrap().len(), 10);
        secret
    }

    async fn login(&self, name: &str, secret: &str, step: i64, ip: &'static str) -> Who {
        let anyone = Who { ip, ..Who::default() };
        let first = self.call(&anyone, "POST", "/login", Some(json!({ "name": name, "password": "a long passphrase" })), None).await;
        assert_eq!(first.status, StatusCode::OK, "{}", first.body);
        let second = self.call(&anyone, "POST", "/login/totp", Some(json!({ "ticket": first.body["ticket"], "code": code(secret, step) })), None).await;
        assert_eq!(second.status, StatusCode::OK, "{}", second.body);
        Who { cookie: second.cookie, csrf: second.body["csrf"].as_str().map(Into::into), key: None, ip }
    }

    async fn sudo(&self, who: &Who, secret: &str, step: i64) {
        let done = self.call(who, "POST", "/me/sudo", Some(json!({ "password": "a long passphrase", "code": code(secret, step) })), None).await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    }
}

fn code(secret: &str, step: i64) -> String {
    crypto::totp(&crypto::unbase32(secret).unwrap(), (now() / crypto::TOTP_STEP).saturating_add_signed(step))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_invited_owner_signs_in_and_changes_the_rules() {
    let fleet = fleet().await;
    let token = fleet.invite("ann", Role::Owner).await;
    let secret = fleet.activate(&token).await;
    let again = fleet.call(&Who::default(), "POST", "/invite/start", Some(json!({ "token": token })), None).await;
    assert_eq!(again.status, StatusCode::UNAUTHORIZED, "an invitation works once");

    let ann = fleet.login("ann", &secret, -1, "192.0.2.11").await;
    let me = fleet.call(&ann, "GET", "/me", None, None).await;
    assert_eq!((me.body["name"].as_str(), me.body["role"].as_str()), (Some("ann"), Some("owner")));

    let config = fleet.call(&ann, "GET", "/config", None, None).await;
    assert_eq!(config.etag.as_deref(), Some("\"v1\""));
    let rules = json!({ "text": "rules:\n  - id: a\n    expression: ssl\n    action: log\n", "message": "first rule" });
    assert_eq!(fleet.call(&ann, "PUT", "/config/rules", Some(rules.clone()), None).await.status, StatusCode::PRECONDITION_REQUIRED);
    let saved = fleet.call(&ann, "PUT", "/config/rules", Some(rules.clone()), Some("\"v1\"")).await;
    assert_eq!((saved.status, saved.body["version"].as_u64()), (StatusCode::OK, Some(2)), "{}", saved.body);
    let stale = fleet.call(&ann, "PUT", "/config/rules", Some(json!({ "text": "rules: []\n" })), Some("\"v1\"")).await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);
    let broken = fleet.call(&ann, "PUT", "/config/rules", Some(json!({ "text": "broken" })), Some("\"v2\"")).await;
    assert_eq!(broken.status, StatusCode::UNPROCESSABLE_ENTITY);

    let audit = fleet.call(&ann, "GET", "/audit", None, None).await;
    let actions: Vec<&str> = audit.body.as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
    assert_eq!(actions, ["config.change", "login", "user.activate", "config.change"]);
    assert_eq!(audit.body[0]["actor"], "ann");
    assert_eq!(audit.body[0]["from"], "192.0.2.11");

    let out = fleet.call(&ann, "POST", "/logout", None, None).await;
    assert_eq!(out.status, StatusCode::OK);
    assert_eq!(fleet.call(&ann, "GET", "/me", None, None).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_from_elsewhere_and_used_codes_are_refused() {
    let fleet = fleet().await;
    let token = fleet.invite("ann", Role::Owner).await;
    let secret = fleet.activate(&token).await;
    let ann = fleet.login("ann", &secret, 0, "192.0.2.12").await;
    let rules = Some(json!({ "text": "rules: []\n# x\n" }));
    let no_csrf = Who { csrf: None, ..ann.clone() };
    assert_eq!(fleet.call(&no_csrf, "PUT", "/config/rules", rules.clone(), Some("1")).await.status, StatusCode::FORBIDDEN);
    let wrong_csrf = Who { csrf: Some("x".into()), ..ann.clone() };
    assert_eq!(fleet.call(&wrong_csrf, "PUT", "/config/rules", rules.clone(), Some("1")).await.status, StatusCode::FORBIDDEN);

    let anyone = Who { ip: "192.0.2.13", ..Who::default() };
    let ticket = fleet.call(&anyone, "POST", "/login", Some(json!({ "name": "ann", "password": "a long passphrase" })), None).await.body["ticket"].clone();
    let reused = fleet.call(&anyone, "POST", "/login/totp", Some(json!({ "ticket": ticket, "code": code(&secret, 0) })), None).await;
    assert_eq!(reused.status, StatusCode::UNAUTHORIZED, "the code that opened ann's session must not open another");
    let forged = fleet.call(&anyone, "POST", "/login/totp", Some(json!({ "ticket": "e30.AAAA", "code": code(&secret, 1) })), None).await;
    assert_eq!(forged.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_passwords_lock_out_their_network_and_unknown_names_say_the_same() {
    let fleet = fleet().await;
    let token = fleet.invite("ann", Role::Owner).await;
    let secret = fleet.activate(&token).await;
    let ann = fleet.login("ann", &secret, -1, "192.0.2.20").await;
    const IPS: [&str; 10] = ["198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4", "198.51.100.5", "198.51.100.6", "198.51.100.7", "198.51.100.8", "198.51.100.9", "198.51.100.10"];
    let unknown = fleet.call(&Who { ip: IPS[0], ..Who::default() }, "POST", "/login", Some(json!({ "name": "nobody", "password": "x" })), None).await;
    let wrong = fleet.call(&Who { ip: IPS[0], ..Who::default() }, "POST", "/login", Some(json!({ "name": "ann", "password": "x" })), None).await;
    assert_eq!((unknown.status, &unknown.body), (wrong.status, &wrong.body));
    for ip in &IPS[1..] {
        fleet.call(&Who { ip, ..Who::default() }, "POST", "/login", Some(json!({ "name": "ann", "password": "x" })), None).await;
    }
    let guesser = Who { ip: "198.51.100.99", ..Who::default() };
    let locked = fleet.call(&guesser, "POST", "/login", Some(json!({ "name": "ann", "password": "a long passphrase" })), None).await;
    assert_eq!(locked.status, StatusCode::FORBIDDEN, "{}", locked.body);
    assert!(locked.body["error"].as_str().unwrap().contains("locked"));
    let wrong_while_locked = fleet.call(&guesser, "POST", "/login", Some(json!({ "name": "ann", "password": "another guess" })), None).await;
    assert_eq!((wrong_while_locked.status, &wrong_while_locked.body), (locked.status, &locked.body), "a locked out guesser learns nothing of the password");
    assert_eq!(fleet.call(&ann, "GET", "/me", None, None).await.status, StatusCode::OK, "the owner's session lives on");
    fleet.login("ann", &secret, 0, "192.0.2.21").await;

    let audit = fleet.call(&ann, "GET", "/audit?action=login", None, None).await;
    let refused = audit.body.as_array().unwrap().iter().filter(|e| e["ok"] == false).count();
    assert_eq!(refused, IPS.len(), "failed logins are still in the audit log");

    let one_address = Who { ip: "203.0.113.1", ..Who::default() };
    let mut statuses = Vec::new();
    for _ in 0..12 {
        statuses.push(fleet.call(&one_address, "POST", "/login", Some(json!({ "name": "nobody", "password": "x" })), None).await.status);
    }
    assert_eq!(statuses.last(), Some(&StatusCode::TOO_MANY_REQUESTS), "one address may not keep guessing");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn roles_keys_and_confirmation() {
    let fleet = fleet().await;
    let secret = fleet.activate(&fleet.invite("ann", Role::Owner).await).await;
    let ann = fleet.login("ann", &secret, -1, "192.0.2.20").await;

    let invite = json!({ "name": "vic", "role": "viewer" });
    let unconfirmed = fleet.call(&ann, "POST", "/users", Some(invite.clone()), None).await;
    assert_eq!(unconfirmed.status, StatusCode::FORBIDDEN, "inviting needs the password and code again");
    fleet.sudo(&ann, &secret, 0).await;
    let invited = fleet.call(&ann, "POST", "/users", Some(invite), None).await;
    assert_eq!(invited.status, StatusCode::OK, "{}", invited.body);
    let vic_secret = fleet.activate(invited.body["token"].as_str().unwrap()).await;
    let vic = fleet.login("vic", &vic_secret, -1, "192.0.2.21").await;
    assert_eq!(fleet.call(&vic, "GET", "/config", None, None).await.status, StatusCode::OK);
    let write = fleet.call(&vic, "PUT", "/config/rules", Some(json!({ "text": "rules: []\n# v\n" })), Some("1")).await;
    assert_eq!(write.status, StatusCode::FORBIDDEN, "a viewer only reads");

    let key = fleet.call(&ann, "POST", "/keys", Some(json!({ "name": "ci", "scopes": ["read", "rules"] })), None).await;
    assert_eq!(key.status, StatusCode::OK, "{}", key.body);
    let ci = Who { key: key.body["token"].as_str().map(Into::into), ip: "192.0.2.22", ..Who::default() };
    let by_key = fleet.call(&ci, "PUT", "/config/rules", Some(json!({ "text": "rules: []\n# ci\n" })), Some("1")).await;
    assert_eq!(by_key.status, StatusCode::OK, "{}", by_key.body);
    assert_eq!(fleet.call(&ci, "PUT", "/config/settings", Some(json!({ "text": "sites: []\n# ci\n" })), Some("2")).await.status, StatusCode::FORBIDDEN);
    assert_eq!(fleet.call(&ci, "POST", "/keys", Some(json!({ "name": "more", "scopes": ["read"] })), None).await.status, StatusCode::FORBIDDEN, "a key cannot make keys");
    let too_much = fleet.call(&vic, "POST", "/keys", Some(json!({ "name": "x", "scopes": ["config"] })), None).await;
    assert_eq!(too_much.status, StatusCode::FORBIDDEN);

    let id = key.body["id"].as_str().unwrap();
    assert_eq!(fleet.call(&ann, "DELETE", &format!("/keys/{id}"), None, None).await.status, StatusCode::OK);
    assert_eq!(fleet.call(&ci, "GET", "/config", None, None).await.status, StatusCode::UNAUTHORIZED, "a revoked key stops at once");
    let bogus = Who { key: Some(format!("dzk_{id}_wrong")), ..Who::default() };
    assert_eq!(fleet.call(&bogus, "GET", "/config", None, None).await.status, StatusCode::UNAUTHORIZED);

    let removed = fleet.call(&ann, "DELETE", "/users/ann", None, None).await;
    assert_eq!(removed.status, StatusCode::CONFLICT, "the last owner stays");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn running_the_sites_and_deploying_settings_and_rules_together() {
    let fleet = fleet().await;
    let secret = fleet.activate(&fleet.invite("ann", Role::Owner).await).await;
    let ann = fleet.login("ann", &secret, -1, "192.0.2.30").await;

    let settings = "sites:\n  - name: shop\n    hosts: [shop.test, \"*.shop.test\"]\n    upstreams: [\"127.0.0.1:1\"]\n";
    let rules = "rules: []\nsites:\n  shop: {}\n";
    let both = fleet.call(&ann, "PUT", "/config", Some(json!({ "settings": settings, "rules": rules, "message": "a shop" })), Some("\"v1\"")).await;
    assert_eq!((both.status, both.body["version"].as_u64()), (StatusCode::OK, Some(2)), "{}", both.body);
    let config = fleet.call(&ann, "GET", "/config", None, None).await;
    assert_eq!((config.body["settings"].as_str(), config.body["rules"].as_str()), (Some(settings), Some(rules)), "one version holds both");
    assert_eq!(fleet.call(&ann, "PUT", "/config", Some(json!({ "message": "nothing" })), Some("\"v2\"")).await.status, StatusCode::BAD_REQUEST);
    let weak = fleet.call(&ann, "PUT", "/config", Some(json!({ "rules": "rules: []\nsites:\n  shop: {}\n# again\n", "message": "through a compressing proxy" })), Some("W/\"v2\"")).await;
    assert_eq!((weak.status, weak.body["version"].as_u64()), (StatusCode::OK, Some(3)), "a weak ETag names the same version: {}", weak.body);

    let bans = fleet.call(&ann, "GET", "/bans", None, None).await;
    assert_eq!(bans.body["bans"][0]["by"], "dazy-test", "a ban of this server's");
    assert_eq!(bans.body["bans"][1]["by"], "00000000", "a server's that has not said its name, by the start of its id");
    let counted = fleet.call(&ann, "GET", "/bans?limit=0", None, None).await;
    assert_eq!(counted.body, json!({ "total": 2, "bans": [] }));
    let lifted = fleet.call(&ann, "POST", "/bans/lift", Some(json!({ "ip": "192.0.2.7" })), None).await;
    assert_eq!(lifted.status, StatusCode::OK, "{}", lifted.body);
    assert_eq!(fleet.call(&ann, "GET", "/origins", None, None).await.body["sites"]["a.test"][0]["healthy"], true);

    let purge = |body: Value| fleet.call(&ann, "POST", "/cache/purge", Some(body), None);
    assert_eq!(purge(json!({ "site": "shop", "everything": true })).await.status, StatusCode::OK);
    assert_eq!(purge(json!({ "site": "shop", "urls": ["https://a.shop.test/x.css", "shop.test/y.js"] })).await.status, StatusCode::OK);
    assert_eq!(purge(json!({ "site": "shop", "urls": ["https://other.test/x.css"] })).await.status, StatusCode::BAD_REQUEST, "only the site's own");
    assert_eq!(purge(json!({ "site": "shop" })).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(purge(json!({ "site": "nope", "everything": true })).await.status, StatusCode::NOT_FOUND);
    let tasks = fleet.node.state().admin.tasks.clone();
    assert_eq!(tasks.len(), 4, "a lift, a purge of everything and one per address");
    assert!(matches!(&tasks[1].work, waf_control::admin::Work::Purge { purge } if purge["hosts"] == json!(["shop.test"])));

    let on = fleet.call(&ann, "PUT", "/cache/development", Some(json!({ "site": "shop", "on": true })), None).await;
    assert_eq!(on.status, StatusCode::OK, "{}", on.body);
    assert!(fleet.call(&ann, "GET", "/cache/development", None, None).await.body["sites"]["shop"]["until"].as_u64().unwrap() > now() + 10_000);
    fleet.call(&ann, "PUT", "/cache/development", Some(json!({ "site": "shop", "on": false })), None).await;
    assert_eq!(fleet.call(&ann, "GET", "/cache/development", None, None).await.body["sites"], json!({}));

    let token = fleet.invite("vic", Role::Viewer).await;
    let vic_secret = fleet.activate(&token).await;
    let vic = fleet.login("vic", &vic_secret, -1, "192.0.2.31").await;
    assert_eq!(fleet.call(&vic, "GET", "/bans", None, None).await.status, StatusCode::OK);
    assert_eq!(fleet.call(&vic, "POST", "/bans/lift", Some(json!({ "ip": "192.0.2.7" })), None).await.status, StatusCode::FORBIDDEN);
    assert_eq!(fleet.call(&vic, "POST", "/cache/purge", Some(json!({ "site": "shop", "everything": true })), None).await.status, StatusCode::FORBIDDEN);

    let audit = fleet.call(&ann, "GET", "/audit?action=cache", None, None).await;
    assert_eq!(audit.body.as_array().unwrap().len(), 5);
    let users = fleet.call(&ann, "GET", "/users", None, None).await;
    assert!(users.body.as_array().unwrap().iter().all(|u| u["last_seen"].as_u64().is_some()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn analytics_add_up_the_servers() {
    let fleet = fleet().await;
    let secret = fleet.activate(&fleet.invite("vic", Role::Viewer).await).await;
    let vic = fleet.login("vic", &secret, -1, "192.0.2.31").await;
    let report = fleet.call(&vic, "GET", "/analytics?site=shop&range=hour", None, None).await;
    assert_eq!(report.status, StatusCode::OK, "{}", report.body);
    assert_eq!((report.body["requests"].as_u64(), report.body["unique_ips"].as_u64()), (Some(3), Some(1)));
    assert_eq!(report.body["servers"]["dazy-test"], 3, "each server's requests, by its name");
    assert_eq!(report.body["top"]["path"][0]["value"], "/a");
    assert_eq!(fleet.call(&vic, "GET", "/analytics?range=year", None, None).await.status, StatusCode::BAD_REQUEST);

    let events = fleet.call(&vic, "GET", "/analytics/events?site=shop&range=hour&f=action:!passed", None, None).await;
    assert_eq!(events.status, StatusCode::OK, "{}", events.body);
    assert_eq!(events.body["events"][0]["path"], "/b", "newest first");
    assert_eq!(events.body["events"][0]["node"], "dazy-test", "named by the server that has them");
    let wrong = fleet.call(&vic, "GET", "/analytics/events?f=password:x", None, None).await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST, "{}", wrong.body);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_sees_and_ends_their_own_sessions() {
    let fleet = fleet().await;
    let secret = fleet.activate(&fleet.invite("ann", Role::Owner).await).await;
    let laptop = fleet.login("ann", &secret, -1, "192.0.2.40").await;
    let phone = fleet.login("ann", &secret, 0, "192.0.2.41").await;
    let listed = fleet.call(&laptop, "GET", "/me/sessions", None, None).await.body;
    assert_eq!(listed.as_array().unwrap().len(), 2);
    let other = listed.as_array().unwrap().iter().find(|s| s["this"] == false).unwrap();
    assert_eq!((other["from"].as_str(), other["via"].as_str()), (Some("192.0.2.41"), Some("dazy-test")));
    let id = other["id"].as_str().unwrap();
    assert_eq!(id.len(), 16);
    assert_eq!(fleet.call(&laptop, "DELETE", "/me/sessions/abc", None, None).await.status, StatusCode::NOT_FOUND);
    assert_eq!(fleet.call(&laptop, "DELETE", &format!("/me/sessions/{id}"), None, None).await.status, StatusCode::OK);
    assert_eq!(fleet.call(&phone, "GET", "/me", None, None).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(fleet.call(&laptop, "GET", "/me", None, None).await.status, StatusCode::OK);
}

mod passkeys {
    use super::*;
    use webauthn_authenticator_rs::softpasskey::SoftPasskey;
    use webauthn_authenticator_rs::AuthenticatorBackend;
    use webauthn_rs::prelude::{CreationChallengeResponse, RequestChallengeResponse, Url};

    fn origin() -> Url {
        Url::parse("https://dash.test").unwrap()
    }

    fn register(device: &mut SoftPasskey, started: &Value) -> Value {
        let options: CreationChallengeResponse = serde_json::from_value(started["options"].clone()).unwrap();
        let credential = device.perform_register(origin(), options.public_key, 60_000).unwrap();
        json!({ "state": started["state"], "credential": credential, "name": "laptop" })
    }

    fn sign(device: &mut SoftPasskey, started: &Value) -> Value {
        let options: RequestChallengeResponse = serde_json::from_value(started["options"].clone()).unwrap();
        let credential = device.perform_auth(origin(), options.public_key, 60_000).unwrap();
        json!({ "state": started["state"], "credential": credential })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_passkey_signs_in_once_per_challenge() {
        let fleet = fleet().await;
        let secret = fleet.activate(&fleet.invite("ann", Role::Owner).await).await;
        let ann = fleet.login("ann", &secret, -1, "192.0.2.30").await;
        fleet.sudo(&ann, &secret, 0).await;
        let mut device = SoftPasskey::new(true);
        let started = fleet.call(&ann, "POST", "/me/passkeys/start", None, None).await;
        assert_eq!(started.status, StatusCode::OK, "{}", started.body);
        let added = fleet.call(&ann, "POST", "/me/passkeys/finish", Some(register(&mut device, &started.body)), None).await;
        assert_eq!(added.status, StatusCode::OK, "{}", added.body);

        let anyone = Who { ip: "192.0.2.31", ..Who::default() };
        let first = fleet.call(&anyone, "POST", "/login", Some(json!({ "name": "ann", "password": "a long passphrase" })), None).await;
        assert_eq!(first.body["factors"][0], "passkey");
        let ticket = first.body["ticket"].clone();
        let challenge = fleet.call(&anyone, "POST", "/login/passkey/start", Some(json!({ "ticket": ticket })), None).await;
        let mut answer = sign(&mut device, &challenge.body);
        answer["ticket"] = ticket.clone();
        let signed_in = fleet.call(&anyone, "POST", "/login/passkey", Some(answer.clone()), None).await;
        assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.body);
        assert!(signed_in.cookie.is_some());
        let replayed = fleet.call(&anyone, "POST", "/login/passkey", Some(answer), None).await;
        assert_eq!(replayed.status, StatusCode::UNAUTHORIZED, "an answer is good once: {}", replayed.body);

        let other_device = SoftPasskey::new(true);
        let mut stranger = other_device;
        let challenge = fleet.call(&anyone, "POST", "/login/passkey/start", Some(json!({ "ticket": ticket })), None).await;
        let options: RequestChallengeResponse = serde_json::from_value(challenge.body["options"].clone()).unwrap();
        assert!(stranger.perform_auth(origin(), options.public_key, 60_000).is_err(), "a device without ann's passkey has nothing to sign with");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_invitation_taken_with_a_passkey_alone() {
        let fleet = fleet().await;
        let token = fleet.invite("bob", Role::Admin).await;
        let mut device = SoftPasskey::new(true);
        let anyone = Who { ip: "192.0.2.40", ..Who::default() };
        let started = fleet.call(&anyone, "POST", "/invite/passkey", Some(json!({ "token": token })), None).await;
        assert_eq!(started.status, StatusCode::OK, "{}", started.body);
        let finish = json!({ "token": token, "password": "another long phrase", "passkey": register(&mut device, &started.body) });
        let finished = fleet.call(&anyone, "POST", "/invite/finish", Some(finish), None).await;
        assert_eq!(finished.status, StatusCode::OK, "{}", finished.body);

        let first = fleet.call(&anyone, "POST", "/login", Some(json!({ "name": "bob", "password": "another long phrase" })), None).await;
        assert_eq!(first.body["factors"], json!(["passkey", "recovery"]));
        let ticket = first.body["ticket"].clone();
        let challenge = fleet.call(&anyone, "POST", "/login/passkey/start", Some(json!({ "ticket": ticket })), None).await;
        let mut answer = sign(&mut device, &challenge.body);
        answer["ticket"] = ticket;
        assert_eq!(fleet.call(&anyone, "POST", "/login/passkey", Some(answer), None).await.status, StatusCode::OK);
    }
}

mod dashboard {
    use super::*;
    use waf_api::dashboard::{read, Mode};

    const PUBLIC: &str = "sites: []\ndashboard:\n  mode: public\n  host: dash.test\n  tls: { cert: \"file:d.pem\", key: \"file:d.key\" }\n";

    async fn set(fleet: &Fleet, yaml: &str) {
        let state = fleet.node.state();
        let current = state.current().unwrap();
        let doc = Doc { yaml: yaml.into(), ..current.doc.clone() };
        let change = Change { base: current.version, doc, author: "root@test".into(), message: String::new(), time: now(), from: String::new(), via: String::new(), same_files: false };
        fleet.node.propose(change).await.unwrap();
        // the state is read through a watch, which may lag the commit for a moment
        for _ in 0..100 {
            if fleet.node.state().current().is_some_and(|v| v.doc.yaml == yaml) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("the change never showed");
    }

    fn private() -> Value {
        json!({ "mode": "private", "host": "dash.test", "tls": { "cert": "file:d.pem", "key": "file:d.key" }, "allow": ["10.0.0.0/8"] })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_new_way_in_can_be_undone_at_once() {
        let fleet = fleet().await;
        set(&fleet, PUBLIC).await;
        let secret = fleet.activate(&fleet.invite("ann", Role::Owner).await).await;
        let ann = fleet.login("ann", &secret, -1, "192.0.2.51").await;
        assert_eq!(fleet.call(&ann, "POST", "/dashboard/undo", None, None).await.status, StatusCode::BAD_REQUEST, "nothing to undo");
        fleet.sudo(&ann, &secret, 0).await;
        assert_eq!(fleet.call(&ann, "PUT", "/dashboard", Some(private()), None).await.status, StatusCode::OK);
        let public_way = Who { ..ann.clone() };
        let wrong_way = fleet.call(&public_way, "POST", "/dashboard/confirm", None, None).await;
        assert_eq!(wrong_way.status, StatusCode::FORBIDDEN);
        assert_eq!(fleet.call(&ann, "POST", "/dashboard/undo", None, None).await.status, StatusCode::OK);
        let way = read(&fleet.node.state().current().unwrap().doc.yaml).unwrap().unwrap();
        assert_eq!((way.mode, way.before), (Mode::Public, None));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_new_way_in_is_confirmed_through_itself() {
        let fleet = fleet().await;
        set(&fleet, PUBLIC).await;
        let secret = fleet.activate(&fleet.invite("ann", Role::Owner).await).await;
        let ann = fleet.login("ann", &secret, -1, "192.0.2.50").await;
        assert_eq!(fleet.call(&ann, "PUT", "/dashboard", Some(private()), None).await.status, StatusCode::FORBIDDEN, "it needs confirming with the password and code");
        fleet.sudo(&ann, &secret, 0).await;
        let switched = fleet.call(&ann, "PUT", "/dashboard", Some(private()), None).await;
        assert_eq!(switched.status, StatusCode::OK, "{}", switched.body);
        assert!(switched.body["confirm_by"].as_u64().unwrap() > now());
        let way = read(&fleet.node.state().current().unwrap().doc.yaml).unwrap().unwrap();
        assert_eq!((way.mode, way.before.as_ref().map(|b| b.mode.clone())), (Mode::Private, Some(Mode::Public)), "the old way works until the new one is confirmed");

        let config = fleet.call(&ann, "GET", "/config", None, None).await;
        let edited = config.body["settings"].as_str().unwrap().replace("mode: private", "mode: public");
        let sneaky = fleet.call(&ann, "PUT", "/config/settings", Some(json!({ "text": edited })), config.etag.as_deref()).await;
        assert_eq!(sneaky.status, StatusCode::CONFLICT, "the settings editor cannot change the way in: {}", sneaky.body);
        assert_eq!(fleet.call(&ann, "PUT", "/dashboard", Some(private()), None).await.status, StatusCode::CONFLICT, "one change at a time");

        let the_old_way = fleet.call(&ann, "POST", "/dashboard/confirm", None, None).await;
        assert_eq!(the_old_way.status, StatusCode::FORBIDDEN, "confirming through the old way proves nothing");
        let request = Request::builder()
            .method("POST")
            .uri("/api/v1/dashboard/confirm")
            .header(header::HOST, "dash.test")
            .header(header::ORIGIN, "https://dash.test")
            .header(header::COOKIE, ann.cookie.clone().unwrap())
            .header("x-dazy-csrf", ann.csrf.clone().unwrap())
            .header("x-dazy-way", "private")
            .body(Body::empty())
            .unwrap();
        let confirmed = fleet.api.clone().oneshot(request).await.unwrap();
        assert_eq!(confirmed.status(), StatusCode::OK);
        let way = read(&fleet.node.state().current().unwrap().doc.yaml).unwrap().unwrap();
        assert_eq!((way.mode, way.before, way.since), (Mode::Private, None, None));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_rollback_keeps_the_way_in_and_files_go_together() {
        let fleet = fleet().await;
        let secret = fleet.activate(&fleet.invite("ann", Role::Owner).await).await;
        let ann = fleet.login("ann", &secret, -1, "192.0.2.52").await;
        fleet.sudo(&ann, &secret, 0).await;
        let before = fleet.node.state().current().unwrap().version;
        set(&fleet, PUBLIC).await;
        let etag = format!("\"v{}\"", fleet.node.state().current().unwrap().version);
        let back = fleet.call(&ann, "POST", "/config/rollback", Some(json!({ "version": before })), Some(&etag)).await;
        assert_eq!(back.status, StatusCode::BAD_REQUEST, "only the way in differs, so nothing changes: {}", back.body);

        let etag = format!("\"v{}\"", fleet.node.state().current().unwrap().version);
        let files = json!({ "files": { "d.pem": "Y2VydA==", "d.key": "a2V5" } });
        let saved = fleet.call(&ann, "PUT", "/config/files", Some(files), Some(&etag)).await;
        assert_eq!(saved.status, StatusCode::OK, "{}", saved.body);
        let state = fleet.node.state();
        let current = state.current().unwrap();
        assert_eq!((&current.doc.files["d.pem"][..], &current.doc.files["d.key"][..]), (&b"cert"[..], &b"key"[..]), "both in one version");
        let etag = format!("\"v{}\"", current.version);
        let back = fleet.call(&ann, "POST", "/config/rollback", Some(json!({ "version": before })), Some(&etag)).await;
        assert_eq!(back.status, StatusCode::OK, "{}", back.body);
        let state = fleet.node.state();
        let current = state.current().unwrap();
        assert!(current.doc.files.is_empty(), "the files are as they were");
        assert_eq!(read(&current.doc.yaml).unwrap().unwrap().host, "dash.test", "the way in stays");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unconfirmed_way_in_is_undone() {
        let fleet = fleet().await;
        let since = now() - 60;
        let waiting = format!("sites: []\ndashboard:\n  mode: private\n  host: dash.test\n  tls: {{ cert: \"file:d.pem\", key: \"file:d.key\" }}\n  since: {since}\n  before:\n    mode: public\n    host: dash.test\n    tls: {{ cert: \"file:d.pem\", key: \"file:d.key\" }}\n");
        set(&fleet, &waiting).await;
        let host: Arc<dyn Host> = Arc::new(Fake);
        assert_eq!(waf_api::dashboard::undo_unconfirmed(&fleet.node, host.clone()).await.unwrap(), None, "two minutes are not up");
        set(&fleet, &waiting.replace(&format!("since: {since}"), &format!("since: {}", since - 61))).await;
        let undone = waf_api::dashboard::undo_unconfirmed(&fleet.node, host).await.unwrap();
        assert!(undone.is_some());
        let state = fleet.node.state();
        let way = read(&state.current().unwrap().doc.yaml).unwrap().unwrap();
        assert_eq!((way.mode, way.before), (Mode::Public, None));
        assert!(state.admin.audit.back().unwrap().detail.contains("not confirmed"));
    }
}
