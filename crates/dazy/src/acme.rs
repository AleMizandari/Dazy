//! Certificates the fleet obtains and renews itself. The leader's agent asks
//! an ACME authority for every site with `tls: { auto: true }`, puts the
//! answers to its challenges on every server, since the authority may ask
//! any of them, and saves the certificate in the shared files, which every
//! proxy takes while it runs. Another server takes over with the lead.

use crate::agent::{self, Answer};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use instant_acme::{Account, AccountCredentials, AuthorizationStatus, ChallengeType, ExternalAccountKey, Identifier, LetsEncrypt, NewAccount, NewOrder, OrderStatus, RetryPolicy, ZeroSsl};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::Notify;
use tokio::time::{interval, sleep};
use waf_control::{Change, Doc, Node};

const EVERY: Duration = Duration::from_secs(600);
const FIRST_AFTER: Duration = Duration::from_secs(30);
/// After a failure, the wait doubles from the first to the last.
const WAIT_FIRST: Duration = Duration::from_secs(3600);
const WAIT_LAST: Duration = Duration::from_secs(86_400);
const ASK_WAIT: Duration = Duration::from_secs(10);
/// Where challenge answers go; the proxy reads them (`AGENT_ACME` there).
const ANSWERS: &str = "/var/lib/dazy/acme";
/// Answers older than this were left behind by a leader that went away.
const ANSWER_LIFE: Duration = Duration::from_secs(3600);
const MAX_ANSWERS: usize = 256;

/// Why a certificate was not obtained, and when it is asked for again.
struct Failure {
    count: u32,
    until: Instant,
    error: String,
    retry_at: u64,
}

/// What failed, by first name: kept while this server leads, for the dashboard.
static FAILED: Mutex<BTreeMap<String, Failure>> = Mutex::new(BTreeMap::new());
/// Asks for a round at once, rather than at the next ten minutes.
static WAKE: LazyLock<Notify> = LazyLock::new(Notify::new);

fn failed() -> MutexGuard<'static, BTreeMap<String, Failure>> {
    FAILED.lock().unwrap_or_else(|e| e.into_inner())
}

/// The certificates not obtained, as this server knows them.
pub fn status() -> serde_json::Value {
    let failures: serde_json::Map<String, serde_json::Value> =
        failed().iter().map(|(first, f)| (first.clone(), serde_json::json!({ "error": f.error, "retry_at": f.retry_at, "failures": f.count }))).collect();
    serde_json::json!({ "failures": failures })
}

/// Asks for `first`'s certificate now, whatever failed before.
pub fn retry(first: &str) {
    failed().remove(first);
    WAKE.notify_one();
}

#[derive(Deserialize, Default)]
struct Settings {
    #[serde(default)]
    acme: Option<Acme>,
    #[serde(default)]
    sites: Vec<Site>,
    #[serde(default)]
    dashboard: Option<Dashboard>,
}

#[derive(Deserialize, Default, Clone)]
struct Acme {
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    authorities: Vec<Authority>,
}

#[derive(Deserialize, Clone)]
struct Authority {
    directory: String,
    #[serde(default)]
    eab: Option<Eab>,
}

#[derive(Deserialize, Clone)]
struct Eab {
    kid: String,
    hmac: String,
}

#[derive(Deserialize)]
struct Site {
    #[serde(default)]
    hosts: Vec<String>,
    #[serde(default)]
    tls: Option<Tls>,
}

#[derive(Deserialize)]
struct Tls {
    #[serde(default)]
    auto: bool,
}

#[derive(Deserialize)]
struct Dashboard {
    host: String,
    tls: Tls,
    #[serde(default)]
    before: Option<Box<Dashboard>>,
}

/// A certificate the settings ask for: named after its first name, as the proxy has it.
#[derive(Debug, PartialEq, Eq)]
struct Wanted {
    first: String,
    names: BTreeSet<String>,
}

impl Wanted {
    fn files(&self) -> [String; 2] {
        [format!("auto-{}.crt", self.first), format!("auto-{}.key", self.first)]
    }
}

fn wanted(settings: &Settings) -> Vec<Wanted> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for site in settings.sites.iter().filter(|s| s.tls.as_ref().is_some_and(|t| t.auto)) {
        if let Some(first) = site.hosts.first() {
            out.entry(first.clone()).or_default().extend(site.hosts.iter().cloned());
        }
    }
    let mut way = settings.dashboard.as_ref();
    while let Some(w) = way {
        if w.tls.auto {
            out.entry(w.host.clone()).or_default().insert(w.host.clone());
        }
        way = w.before.as_deref();
    }
    out.into_iter().map(|(first, names)| Wanted { first, names }).collect()
}

/// Why `want` needs a certificate now, if it does: it has none, its names
/// changed, or two thirds of its life are over.
fn due(doc: &Doc, want: &Wanted, now: SystemTime) -> Option<&'static str> {
    let [cert, key] = want.files();
    let (Some(pem), true) = (doc.files.get(&cert), doc.files.contains_key(&key)) else { return Some("there is none yet") };
    let Some((names, from, until)) = read_certificate(pem) else { return Some("the one there cannot be read") };
    if names != want.names {
        return Some("its names changed");
    }
    let now = now.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    (now >= from + (until - from) * 2 / 3).then_some("it is due for renewal")
}

/// A certificate's names, and the seconds it is valid from and until.
fn read_certificate(pem: &[u8]) -> Option<(BTreeSet<String>, i64, i64)> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(pem).ok()?;
    let cert = pem.parse_x509().ok()?;
    let names = cert.subject_alternative_name().ok()??.value.general_names.iter().filter_map(|n| match n {
        x509_parser::extensions::GeneralName::DNSName(name) => Some(name.to_ascii_lowercase()),
        _ => None,
    });
    let validity = cert.validity();
    Some((names.collect(), validity.not_before.timestamp(), validity.not_after.timestamp()))
}

fn directory(name: &str) -> &str {
    match name {
        "letsencrypt" => LetsEncrypt::Production.url(),
        "letsencrypt-staging" => LetsEncrypt::Staging.url(),
        "zerossl" => ZeroSsl::Production.url(),
        "google" => "https://dv.acme-v02.api.pki.goog/directory",
        url => url,
    }
}

/// The shared file an authority's account is kept in.
fn account_file(directory: &str) -> String {
    let hash = Sha256::digest(directory.as_bytes());
    format!("acme-account-{}.json", hash[..6].iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// Keeps the fleet's automatic certificates while this server leads it.
pub async fn keep(node: Arc<Node>, host: Arc<dyn waf_api::Host>) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    sleep(FIRST_AFTER).await;
    let mut every = interval(EVERY);
    loop {
        tokio::select! {
            _ = every.tick() => {}
            () = WAKE.notified() => {}
        }
        if node.status().leader != Some(node.id) {
            failed().clear();
        } else if let Err(e) = round(&node, &host).await {
            log::warn!("certificates: {e}");
        }
    }
}

async fn round(node: &Node, host: &Arc<dyn waf_api::Host>) -> Result<(), String> {
    let Some(current) = node.state().current().cloned() else { return Ok(()) };
    let settings: Settings = serde_yaml::from_str::<Option<Settings>>(&current.doc.yaml).map_err(|e| e.to_string())?.unwrap_or_default();
    let wanted = wanted(&settings);
    let unused: Vec<String> = current
        .doc
        .files
        .keys()
        .filter(|name| name.starts_with("auto-") && (name.ends_with(".crt") || name.ends_with(".key")))
        .filter(|name| !wanted.iter().any(|w| w.files().contains(name)) && !current.doc.yaml.contains(&format!("file:{name}")))
        .cloned()
        .collect();
    if !unused.is_empty() {
        save(node, host, unused.iter().map(|name| (name.clone(), None)).collect(), "automatic certificates no site uses".into()).await?;
    }
    failed().retain(|first, _| wanted.iter().any(|w| &w.first == first));
    let acme = settings.acme.unwrap_or_default();
    for want in wanted {
        let Some(current) = node.state().current().cloned() else { return Ok(()) };
        let Some(reason) = due(&current.doc, &want, SystemTime::now()) else { continue };
        if failed().get(&want.first).is_some_and(|f| Instant::now() < f.until) {
            continue;
        }
        let names = want.names.iter().cloned().collect::<Vec<_>>().join(", ");
        match obtain(node, host, &acme, &want).await {
            Ok(authority) => {
                failed().remove(&want.first);
                log::info!("a certificate for {names}, as {reason}, from {authority}");
            }
            Err(error) => {
                let mut failed = failed();
                let count = failed.get(&want.first).map_or(1, |f| f.count + 1);
                let wait = WAIT_FIRST.saturating_mul(1 << (count - 1).min(5)).min(WAIT_LAST);
                log::warn!("no certificate for {names} ({reason}): {error}; again in {} minutes", wait.as_secs() / 60);
                failed.insert(want.first.clone(), Failure { count, until: Instant::now() + wait, error, retry_at: agent::now() + wait.as_secs() });
            }
        }
    }
    Ok(())
}

/// Asks each authority in turn; saves what the first that issues gives.
async fn obtain(node: &Node, host: &Arc<dyn waf_api::Host>, acme: &Acme, want: &Wanted) -> Result<String, String> {
    let lets_encrypt = [Authority { directory: "letsencrypt".into(), eab: None }];
    let authorities = if acme.authorities.is_empty() { &lets_encrypt[..] } else { &acme.authorities[..] };
    let mut errors = Vec::new();
    for authority in authorities {
        let issued = async {
            let account = account(node, host, authority, acme.email.as_deref()).await?;
            issue(node, &account, want).await
        };
        match issued.await {
            Ok((chain, key)) => {
                let [cert_file, key_file] = want.files();
                let message = format!("certificate for {} from {}", want.first, authority.directory);
                save(node, host, vec![(cert_file, Some(chain.into_bytes())), (key_file, Some(key.into_bytes()))], message).await?;
                return Ok(authority.directory.clone());
            }
            Err(e) => errors.push(format!("{}: {e}", authority.directory)),
        }
    }
    Err(errors.join("; "))
}

/// The EAB key from the shared file `hmac` names.
fn eab_key(node: &Node, hmac: &str) -> Result<Vec<u8>, String> {
    let name = hmac.strip_prefix("file:").ok_or("eab hmac: not a file:NAME")?;
    let body = node.state().current().and_then(|c| c.doc.files.get(name).cloned()).ok_or_else(|| format!("eab hmac: there is no shared file {name}"))?;
    let text = std::str::from_utf8(&body).map_err(|_| format!("eab hmac: {name} is not text"))?;
    B64URL.decode(text.trim().trim_end_matches('=')).map_err(|e| format!("eab hmac: {name}: {e}"))
}

/// The fleet's account with an authority, made the first time.
async fn account(node: &Node, host: &Arc<dyn waf_api::Host>, authority: &Authority, email: Option<&str>) -> Result<Account, String> {
    let url = directory(&authority.directory).to_string();
    let file = account_file(&url);
    let builder = Account::builder().map_err(|e| e.to_string())?;
    if let Some(saved) = node.state().current().and_then(|c| c.doc.files.get(&file).cloned()) {
        let credentials: AccountCredentials = serde_json::from_slice(&saved).map_err(|e| format!("{file}: {e}"))?;
        return builder.from_credentials(credentials).await.map_err(|e| e.to_string());
    }
    let contact = email.map(|e| format!("mailto:{e}"));
    let contacts: Vec<&str> = contact.iter().map(String::as_str).collect();
    let eab = match &authority.eab {
        Some(eab) => Some(ExternalAccountKey::new(eab.kid.clone(), &eab_key(node, &eab.hmac)?)),
        None => None,
    };
    let new = NewAccount { contact: &contacts, terms_of_service_agreed: true, only_return_existing: false };
    let (account, credentials) = builder.create(&new, url, eab.as_ref()).await.map_err(|e| e.to_string())?;
    let saved = serde_json::to_vec(&credentials).map_err(|e| e.to_string())?;
    save(node, host, vec![(file, Some(saved))], format!("an account with {}", authority.directory)).await?;
    Ok(account)
}

/// One order: the answers go up on every server, then come down again.
async fn issue(node: &Node, account: &Account, want: &Wanted) -> Result<(String, String), String> {
    let identifiers: Vec<Identifier> = want.names.iter().map(|n| Identifier::Dns(n.clone())).collect();
    let mut order = account.new_order(&NewOrder::new(&identifiers)).await.map_err(|e| e.to_string())?;
    let mut tokens = Vec::new();
    let answered = async {
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization.map_err(|e| e.to_string())?;
            match authorization.status {
                AuthorizationStatus::Valid => continue,
                AuthorizationStatus::Pending => {}
                status => return Err(format!("{}: {status:?}", authorization.identifier())),
            }
            let mut challenge = authorization.challenge(ChallengeType::Http01).ok_or("the authority offers no http-01 challenge")?;
            let (token, answer) = (challenge.token.clone(), challenge.key_authorization().as_str().to_string());
            publish(node, &token, &answer).await?;
            tokens.push(token);
            challenge.set_ready().await.map_err(|e| e.to_string())?;
        }
        Ok(())
    };
    let answered = answered.await;
    let ready = match answered {
        Ok(()) => order.poll_ready(&RetryPolicy::new().timeout(Duration::from_secs(120))).await.map_err(|e| e.to_string()),
        Err(e) => Err(e),
    };
    for token in &tokens {
        withdraw(node, token).await;
    }
    if ready? != OrderStatus::Ready {
        let problem = order.state().error.as_ref().map_or_else(|| "the authority did not say why".to_string(), |p| p.to_string());
        return Err(format!("the challenges failed: {problem}"));
    }
    let key = order.finalize().await.map_err(|e| e.to_string())?;
    let chain = order.poll_certificate(&RetryPolicy::new().timeout(Duration::from_secs(120))).await.map_err(|e| e.to_string())?;
    let issued = read_certificate(chain.as_bytes()).ok_or("the authority's certificate cannot be read")?;
    if issued.0 != want.names {
        return Err("the authority's certificate is for other names".into());
    }
    Ok((chain, key))
}

/// Saves a change of shared files, made on the current version.
async fn save(node: &Node, host: &Arc<dyn waf_api::Host>, files: Vec<(String, Option<Vec<u8>>)>, message: String) -> Result<u64, String> {
    let current = node.state().current().cloned().ok_or("no configuration yet")?;
    let mut doc = current.doc.clone();
    for (name, body) in files {
        match body {
            Some(body) => doc.files.insert(name, body.into()),
            None => doc.files.remove(&name),
        };
    }
    let change = Change { base: current.version, doc, author: "acme".into(), message, time: agent::now(), from: "automatic certificates".into(), via: agent::host(), same_files: false };
    waf_api::save(node, host.clone(), change).await
}

fn plain(text: &str, also: &[u8], max: usize) -> bool {
    !text.is_empty() && text.len() <= max && text.bytes().all(|b| b.is_ascii_alphanumeric() || also.contains(&b))
}

fn valid_token(token: &str) -> bool {
    plain(token, b"-_", 128)
}

/// Puts an answer here and on every other server.
async fn publish(node: &Node, token: &str, answer: &str) -> Result<(), String> {
    if !valid_token(token) || !plain(answer, b"-_.", 256) {
        return Err("the authority's challenge is not a plain token".into());
    }
    put(token, answer)?;
    for (id, asked) in node.ask(&format!("acme-answer {token} {answer}"), ASK_WAIT).await {
        if let Err(e) = asked {
            log::warn!("server {id:016x} did not take a challenge answer: {e}");
        }
    }
    Ok(())
}

async fn withdraw(node: &Node, token: &str) {
    let _ = std::fs::remove_file(Path::new(ANSWERS).join(token));
    node.ask(&format!("acme-forget {token}"), ASK_WAIT).await;
}

fn put(token: &str, answer: &str) -> Result<(), String> {
    let dir = Path::new(ANSWERS);
    std::fs::create_dir_all(dir).map_err(|e| format!("{ANSWERS}: {e}"))?;
    let mut kept = 0;
    for entry in std::fs::read_dir(dir).map_err(|e| format!("{ANSWERS}: {e}"))?.flatten() {
        let old = entry.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_none_or(|age| age > ANSWER_LIFE);
        if old {
            let _ = std::fs::remove_file(entry.path());
        } else {
            kept += 1;
        }
    }
    if kept >= MAX_ANSWERS {
        return Err(format!("{ANSWERS} has {kept} answers already"));
    }
    waf_control::write_file(&dir.join(token), answer.as_bytes()).map_err(|e| format!("{ANSWERS}: {e}"))
}

/// What the leader asks of this server about challenges, if the question is one.
pub fn answer_peer(question: &str) -> Option<Answer> {
    let mut words = question.split(' ');
    let done = || Ok(serde_json::json!({ "server": agent::host() }));
    match (words.next()?, words.next(), words.next(), words.next()) {
        ("acme-answer", Some(token), Some(answer), None) if valid_token(token) && plain(answer, b"-_.", 256) => Some(put(token, answer).and_then(|()| done())),
        ("acme-forget", Some(token), None, None) if valid_token(token) => {
            let _ = std::fs::remove_file(Path::new(ANSWERS).join(token));
            Some(done())
        }
        ("acme-status", None, None, None) => Some(Ok(status())),
        ("acme-retry", Some(first), None, None) if plain(first, b"-.", 253) => {
            retry(first);
            Some(done())
        }
        ("acme-answer" | "acme-forget" | "acme-status" | "acme-retry", ..) => Some(Err("not a question about certificates".into())),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(yaml: &str) -> Settings {
        serde_yaml::from_str(yaml).unwrap()
    }

    #[test]
    fn each_automatic_site_wants_one_certificate_for_all_its_names() {
        let s = settings(
            "sites:\n  - { hosts: [a.test, www.a.test], tls: { auto: true } }\n  - { hosts: [b.test], tls: { cert: x, key: y } }\n  - { hosts: [c.test] }\ndashboard: { host: dash.test, tls: { auto: true }, before: { host: old.test, tls: { cert: x, key: y } } }\n",
        );
        let names = |n: &[&str]| n.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        assert_eq!(wanted(&s), [Wanted { first: "a.test".into(), names: names(&["a.test", "www.a.test"]) }, Wanted { first: "dash.test".into(), names: names(&["dash.test"]) }]);
        assert_eq!(wanted(&s)[0].files(), ["auto-a.test.crt", "auto-a.test.key"]);
    }

    #[test]
    fn a_certificate_is_due_without_one_on_other_names_and_late_in_its_life() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["a.test".to_string()]).unwrap();
        let start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        params.not_before = start.into();
        params.not_after = (start + Duration::from_secs(90 * 86_400)).into();
        let pem = params.self_signed(&key).unwrap().pem();
        let want = Wanted { first: "a.test".into(), names: ["a.test".to_string()].into() };
        let mut doc = Doc::default();
        assert_eq!(due(&doc, &want, start), Some("there is none yet"));
        doc.files.insert("auto-a.test.crt".into(), pem.as_bytes().into());
        doc.files.insert("auto-a.test.key".into(), key.serialize_pem().as_bytes().into());
        assert_eq!(due(&doc, &want, start + Duration::from_secs(59 * 86_400)), None);
        assert_eq!(due(&doc, &want, start + Duration::from_secs(61 * 86_400)), Some("it is due for renewal"));
        let more = Wanted { first: "a.test".into(), names: ["a.test".to_string(), "www.a.test".to_string()].into() };
        assert_eq!(due(&doc, &more, start), Some("its names changed"));
    }

    #[test]
    fn only_plain_challenge_questions_are_answered() {
        assert!(answer_peer("/stats?range=1h").is_none());
        assert!(answer_peer("acme-answer ../../etc/x y").unwrap().is_err());
        assert!(answer_peer("acme-answer tok en extra").unwrap().is_err());
        assert!(answer_peer("acme-forget a/b").unwrap().is_err());
        assert!(answer_peer("acme-retry a.test extra").unwrap().is_err());
        assert!(answer_peer("acme-status").unwrap().unwrap()["failures"].is_object());
        assert_eq!(directory("zerossl"), "https://acme.zerossl.com/v2/DV90");
        assert_eq!(account_file(directory("letsencrypt")), account_file("https://acme-v02.api.letsencrypt.org/directory"));
    }

    struct Lab;

    impl waf_api::Host for Lab {
        fn check(&self, _doc: &Doc) -> Result<(), String> {
            Ok(())
        }
        fn schema(&self) -> Result<serde_json::Value, String> {
            Ok(serde_json::Value::Null)
        }
        fn release(&self) -> String {
            "lab".into()
        }
        fn name(&self) -> String {
            "lab".into()
        }
        fn proxy(&self, _method: &str, _path: &str, _body: &str) -> Result<serde_json::Value, String> {
            Ok(serde_json::Value::Null)
        }
    }

    /// Tells pebble-challtestsrv's DNS: `add-a` points a host elsewhere, `clear-a` back at the lab.
    fn point(dns: &str, what: &str, body: &str) {
        use std::io::{Read, Write};
        let mut stream = std::net::TcpStream::connect(dns).unwrap();
        write!(stream, "POST /{what} HTTP/1.0\r\nHost: {dns}\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.0 200") || answer.starts_with("HTTP/1.1 200"), "{answer}");
    }

    fn file(node: &Node, name: &str) -> Option<Vec<u8>> {
        node.state().current().and_then(|c| c.doc.files.get(name).map(|f| f.to_vec()))
    }

    /// The whole round against Pebble, Let's Encrypt's test authority, which
    /// asks for HTTP-01 answers from a proxy on port 5002 and issues
    /// certificates that live 45 seconds, with pebble-challtestsrv for DNS.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs Pebble: PEBBLE and PEBBLE_DNS"]
    async fn pebble_issues_renews_and_tries_again() {
        let env = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
        let (directory, dns) = (env("PEBBLE"), env("PEBBLE_DNS"));
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (fleet_dir, control_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let store = waf_fleet::Store::new(fleet_dir.path());
        waf_fleet::found(&store).unwrap();
        let node = Node::start(&control_dir.path().join("control"), &store, "127.0.0.1:7701".into()).await.unwrap();
        let yaml = format!(
            "acme:\n  authorities:\n    - directory: \"{directory}\"\n      eab: {{ kid: kid-1, hmac: file:acme-eab-pebble.key }}\nsites:\n  - hosts: [a.test, www.a.test]\n    upstreams: [\"127.0.0.1:1\"]\n    tls: {{ auto: true }}\n  - hosts: [down.test]\n    upstreams: [\"127.0.0.1:1\"]\n    tls: {{ auto: true }}\n"
        );
        let files = [("acme-eab-pebble.key".to_string(), b"zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W\n".to_vec().into())].into_iter().collect();
        let first = Change { base: 0, doc: Doc { yaml, rules: String::new(), files }, author: "lab".into(), message: "sites".into(), time: agent::now(), from: "lab".into(), via: "lab".into(), same_files: false };
        node.init(waf_control::Command::Change(first)).await.unwrap();
        let host: Arc<dyn waf_api::Host> = Arc::new(Lab);
        point(&dns, "add-a", r#"{"host":"down.test.","addresses":["127.0.0.1"]}"#);

        // first round: a.test is issued through the proxy's answers; down.test fails
        round(&node, &host).await.unwrap();
        let first = file(&node, "auto-a.test.crt").expect("no certificate for a.test");
        let (names, _, _) = read_certificate(&first).unwrap();
        assert_eq!(names, BTreeSet::from(["a.test".to_string(), "www.a.test".to_string()]));
        assert!(file(&node, "auto-a.test.key").is_some_and(|k| k.starts_with(b"-----BEGIN PRIVATE KEY-----")));
        assert!(file(&node, &account_file(&directory)).is_some(), "the account is kept");
        assert!(file(&node, "auto-down.test.crt").is_none());
        let failure = status()["failures"]["down.test"].clone();
        assert!(failure["error"].as_str().is_some_and(|e| !e.is_empty()), "{failure}");
        assert_eq!(failure["failures"], 1);
        assert!(std::fs::read_dir(ANSWERS).unwrap().next().is_none(), "the answers are withdrawn");
        eprintln!("down.test failed as it should: {}", failure["error"]);

        // a round within the backoff leaves down.test alone, and a.test is not due yet
        round(&node, &host).await.unwrap();
        assert_eq!(status()["failures"]["down.test"]["failures"], 1);
        assert_eq!(file(&node, "auto-a.test.crt").unwrap(), first);

        // two thirds into its 45 seconds a.test is renewed
        sleep(Duration::from_secs(31)).await;
        let doc = node.state().current().unwrap().doc.clone();
        let want = wanted(&serde_yaml::from_str(&doc.yaml).unwrap()).into_iter().find(|w| w.first == "a.test").unwrap();
        assert_eq!(due(&doc, &want, SystemTime::now()), Some("it is due for renewal"));
        round(&node, &host).await.unwrap();
        assert_ne!(file(&node, "auto-a.test.crt").unwrap(), first, "renewed");

        // Try now, once down.test points at the servers
        point(&dns, "clear-a", r#"{"host":"down.test."}"#);
        retry("down.test");
        round(&node, &host).await.unwrap();
        assert!(file(&node, "auto-down.test.crt").is_some(), "down.test after Try now: {}", status());
        assert!(status()["failures"].as_object().is_none_or(|f| f.is_empty()));
    }
}
