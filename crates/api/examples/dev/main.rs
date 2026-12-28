//! The API on 127.0.0.1:7702, for working on the dashboard: a fleet of one
//! server in a temporary folder, with a few sites, rules and a certificate,
//! an owner to invite, and a week of made-up traffic for the analytics.
//! Nothing is kept when it stops.
//!
//!     cargo run -p waf-api --example dev
//!     cd dashboard && npm run dev

mod traffic;

use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;
use waf_api::{now, Api, Host};
use waf_control::admin::{Invite, Op, Role};
use waf_control::{Change, Command, Doc, Node};

const SETTINGS: &str = r#"# The fleet's shared settings
waap:
  model: model/waap.data
  mode: prevent
  sensitivity: medium
shield:
  allow: ["10.0.0.0/8"]
sensor:
  bundle: sensor/dist
ip_intel:
  max_lookups_per_minute: 600
sites:
  - hosts: ["example.com", "*.example.com"]
    upstreams:
      - { addr: "127.0.0.1:8080", weight: 3 }
      - "127.0.0.1:8081"
    force_https: true
    api: ["/api/", "/graphql"]
    default: true
    tls: { cert: "file:example-fullchain.pem", key: "file:example-privkey.pem" }
    access:
      allow: [{ ip: 10.0.0.0/8, note: Own services }, { ip: 192.0.2.10, note: Uptime monitor }]
      block: [{ ip: 198.51.100.0/24, note: Scraper }, "203.0.113.77"]
    bots:
      spoofed: block
      categories: { ai-crawler: block, seo: challenge, archiver: log }
      behaviour: { scanning: challenge, machine-timing: challenge, two-or-more: challenge }
      reputation: { attacker: block, threat_score: { above: 70, action: challenge }, tor: challenge, proxy: challenge }
      countries: { block: [KP], challenge: [RU, CN] }
      likely_automated: challenge
      automation: block
  - hosts: ["shop.example.com"]
    upstreams: ["10.0.0.12:443"]
    upstream_tls: true
    tls: { auto: true }
  - name: api-other
    hosts: ["api.other.org"]
    upstreams: ["10.0.0.5:443"]
    waap: detect
  - hosts: ["blog.example.net", "www.blog.example.net"]
    upstreams: ["10.0.0.30:80"]
    waap: "off"
    tls: { auto: true }
acme:
  email: ops@example.com
"#;

const RULES: &str = r#"rules: []
sites:
  example.com:
    custom:
      - { id: admin-from-abroad, description: Admin from abroad, expression: 'http.request.uri.path wildcard "/admin*" and ip.src.country ne "DE"', action: block }
      - { id: monitoring, description: Monitoring, expression: 'ip.src in {10.0.0.0/8}', action: allow }
      - { id: high-threat, description: High threat, expression: 'waf.threat eq "high"', action: block }
      - { id: old-api-clients, description: Old API clients, expression: 'starts_with(http.request.uri.path, "/v1/") and tls.client.kind eq "tool"', action: log, enabled: false }
    rate_limits:
      - { id: login-attempts, description: Login attempts, expression: 'http.request.uri.path eq "/login" and http.request.method eq "POST"', action: rate_limit, params: { requests: 5, period: 60, timeout: 600 } }
      - { id: api-keys, description: API keys, expression: 'starts_with(http.request.uri.path, "/api/")', action: rate_limit, params: { requests: 600, period: 60, by: ["header:authorization"] } }
    bots:
      - { id: login-pages, description: Login pages, expression: 'http.request.uri.path eq "/login" and bot.score lt 50', action: challenge }
    cache:
      - { id: product-pages, description: Product pages, expression: 'starts_with(http.request.uri.path, "/product/")', action: cache, params: { ttl: 600, key: { device: true } } }
      - { id: account, description: Account, expression: 'starts_with(http.request.uri.path, "/account")', action: cache, params: { bypass: true } }
"#;

/// A server's own settings, for checking a version.
const LOCAL: &str = "listeners:\n  http: [\"127.0.0.1:18080\"]\n  https: [\"127.0.0.1:18443\"]\n";

/// Bans and origins as a proxy would answer, and what it was told to do.
struct Dev {
    done: Mutex<Vec<String>>,
    stats: Arc<waf_stats::Stats>,
    events: std::path::PathBuf,
}

/// What the dev server's proxy would answer at /stats and /events.
fn analytics(dev: &Dev, path: &str) -> Option<Result<Value, String>> {
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let query: Vec<(String, String)> = form_urlencoded::parse(query.as_bytes()).into_owned().collect();
    let param = |name: &str| query.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone());
    let number = |name: &str| param(name).and_then(|v| v.parse::<u64>().ok());
    match path {
        "/stats" => {
            let range = waf_stats::Range::named(&param("range").unwrap_or_default()).unwrap_or(waf_stats::Range::Hour);
            Some(Ok(serde_json::to_value(dev.stats.report(param("site").as_deref(), range)).unwrap()))
        }
        "/events" => {
            let filters = query.iter().filter(|(k, _)| k == "f").map(|(_, v)| waf_events::query::Filter::parse(v)).collect::<Result<Vec<_>, _>>();
            let q = waf_events::query::Query {
                site: param("site"),
                from: number("from").unwrap_or(0),
                to: number("to").unwrap_or(u64::MAX),
                before: number("before"),
                filters: match filters {
                    Ok(f) => f,
                    Err(e) => return Some(Err(e)),
                },
                limit: number("limit").unwrap_or(50) as usize,
                step: number("step").unwrap_or(60_000),
            };
            Some(waf_events::query::search(&dev.events, &q).map(|page| serde_json::to_value(page).unwrap()).map_err(|e| e.to_string()))
        }
        _ => None,
    }
}

impl Host for Dev {
    /// What a server would do: the proxy reads the version with its own settings.
    fn check(&self, doc: &Doc) -> Result<(), String> {
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        let at = |name: &str| dir.path().join(name).to_string_lossy().into_owned();
        let write = |name: &str, body: &[u8]| std::fs::write(at(name), body).map_err(|e| e.to_string());
        std::fs::create_dir(at("files")).map_err(|e| e.to_string())?;
        write("local.yaml", LOCAL.as_bytes())?;
        write("settings.yaml", doc.yaml.as_bytes())?;
        write("rules.yaml", doc.rules.as_bytes())?;
        for (name, body) in &doc.files {
            write(&format!("files/{name}"), body)?;
        }
        let out = std::process::Command::new(env!("CARGO"))
            .args(["run", "-q", "-p", "waf-proxy", "--", "-c", &at("local.yaml"), "--check", "--shared-config", &at("settings.yaml"), "--shared-files", &at("files"), "--rules", &at("rules.yaml")])
            .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            return Ok(());
        }
        let error = String::from_utf8_lossy(&out.stderr);
        Err(error.lines().filter(|line| !line.contains(" INFO ")).collect::<Vec<_>>().join("\n").replace(&at(""), "shared/"))
    }
    fn schema(&self) -> Result<Value, String> {
        let out = std::process::Command::new(env!("CARGO")).args(["run", "-q", "-p", "waf-proxy", "--", "--schema"]).output().map_err(|e| e.to_string())?;
        serde_json::from_slice(&out.stdout).map_err(|e| format!("the proxy's schema: {e}"))
    }
    fn release(&self) -> String {
        "dev".into()
    }
    fn name(&self) -> String {
        "fra-1".into()
    }
    fn files(&self) -> Option<std::path::PathBuf> {
        Some(concat!(env!("CARGO_MANIFEST_DIR"), "/../../dashboard/dist").into())
    }
    fn certificates(&self) -> Value {
        json!({ "failures": { "shop.example.com": { "error": "The authority could not reach shop.example.com on port 80 (connection refused)", "retry_at": now() + 7200, "failures": 2 } } })
    }
    fn retry_certificate(&self, first: &str) {
        self.done.lock().unwrap().push(format!("retry certificate {first}"));
    }
    fn proxy(&self, method: &str, path: &str, body: &str) -> Result<Value, String> {
        if let Some(answer) = analytics(self, path) {
            return answer;
        }
        self.done.lock().unwrap().push(format!("{method} {path} {body}"));
        match (method, path.split('?').next().unwrap_or_default()) {
            ("GET", "/bans") => Ok(json!({ "total": 3, "bans": [
                { "ip": "45.155.205.0", "prefix": 24, "network": true, "why": "strikes", "reason": "net-rate", "from": null, "left_secs": 15120, "level": 2 },
                { "ip": "185.220.101.34", "prefix": 32, "network": false, "why": "strikes", "reason": "rate", "from": "7be20d44aa000001", "left_secs": 2880, "level": 0 },
                { "ip": "2a03:2880:f00::", "prefix": 64, "network": false, "why": "strikes", "reason": "slow-body", "from": null, "left_secs": 120, "level": 0 },
            ] })),
            ("GET", "/origins") => Ok(json!({ "sites": {
                "example.com": [{ "address": "127.0.0.1:8080", "weight": 3, "healthy": true }, { "address": "127.0.0.1:8081", "weight": 1, "healthy": true }],
                "shop.example.com": [{ "address": "10.0.0.12:443", "weight": 1, "healthy": true }],
                "api-other": [{ "address": "10.0.0.5:443", "weight": 1, "healthy": false }],
                "blog.example.net": [{ "address": "10.0.0.30:80", "weight": 1, "healthy": true }],
            } })),
            _ => Ok(json!({})),
        }
    }
}

fn certificate(names: &[&str], from: (i32, u8, u8), until: (i32, u8, u8)) -> (Vec<u8>, Vec<u8>) {
    let mut params = rcgen::CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>()).unwrap();
    params.distinguished_name.push(rcgen::DnType::CommonName, names[0]);
    params.not_before = rcgen::date_time_ymd(from.0, from.1, from.2);
    params.not_after = rcgen::date_time_ymd(until.0, until.1, until.2);
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
}

#[tokio::main]
async fn main() {
    let (fleet_dir, control_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let store = waf_fleet::Store::new(fleet_dir.path());
    waf_fleet::found(&store).unwrap();
    let node = Node::start(&control_dir.path().join("control"), &store, "79.137.197.11:7701".into()).await.unwrap();
    let (cert, key) = certificate(&["example.com", "*.example.com"], (2026, 11, 1), (2027, 3, 8));
    let (blog_cert, blog_key) = certificate(&["blog.example.net", "www.blog.example.net"], (2026, 12, 1), (2027, 3, 1));
    let files = [
        ("example-fullchain.pem".to_string(), cert.into()),
        ("example-privkey.pem".to_string(), key.into()),
        ("auto-blog.example.net.crt".to_string(), blog_cert.into()),
        ("auto-blog.example.net.key".to_string(), blog_key.into()),
    ]
    .into_iter()
    .collect();
    let first = Change { base: 0, doc: Doc { yaml: SETTINGS.into(), rules: RULES.into(), files }, author: "root@fra-1".into(), message: "Add the sites".into(), time: now() - 86400, from: "local".into(), via: "fra-1".into(), same_files: false };
    node.init(Command::Change(first)).await.unwrap();

    let token = waf_api::crypto::token();
    let op = Op::Invite { name: "ann".into(), role: Role::Owner, invite: Invite { hash: waf_api::crypto::sha256(&token), expires: now() + 86400 }, secret: waf_api::crypto::hex(&waf_api::crypto::random::<32>()), reset: false };
    node.submit(Command::Admin { op, at: now(), audit: None }).await.unwrap();

    let analytics_dir = tempfile::tempdir().unwrap();
    println!("Counting a week of made-up traffic…");
    let (stats, events) = traffic::start(analytics_dir.path());
    let api = Api::new(node, Arc::new(Dev { done: Mutex::default(), stats, events }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:7702").await.unwrap();
    println!("The API is at http://127.0.0.1:7702. Invitation for ann (owner):\n\n  {token}\n");
    axum::serve(listener, waf_api::router(api).into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
}
