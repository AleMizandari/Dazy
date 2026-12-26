//! `dazy agent`: this server's node of the fleet's shared configuration. It
//! follows the fleet's members, puts each new version in place, and answers
//! `dazy config` on a socket only root can use.

use crate::host::Host;
use crate::{fleet, paths, settings, shared};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::{interval, sleep};
use waf_control::admin::{Audit, Invite, Op, Role, Work};
use waf_control::{hex, Change, Command, Doc, Node, Outcome, State};

const FOLLOW_EVERY: Duration = Duration::from_secs(5);
const RETRY_EVERY: Duration = Duration::from_secs(60);
const MAX_REQUEST: usize = 16 << 20;

#[derive(Serialize, Deserialize)]
pub enum Ask {
    Status,
    Show { version: Option<u64> },
    History,
    Propose { base: u64, settings: Option<String>, rules: Option<String>, files: BTreeMap<String, Option<Vec<u8>>>, message: String },
    Rollback { version: u64 },
    Init { doc: Doc },
    Force,
    Reset,
    Invite { name: String, role: Option<Role>, reset: bool },
    Unlock { name: String },
    Users,
    /// Takes a server out of the fleet, on every server.
    RemoveServer { id: String },
}

/// What the API asks of this server.
struct ApiHost;

impl waf_api::Host for ApiHost {
    fn check(&self, doc: &Doc) -> Result<(), String> {
        shared::check(doc)
    }

    fn schema(&self) -> Result<serde_json::Value, String> {
        let release = shared::serving().ok_or("Dazy is not running")?;
        let out = std::process::Command::new(release.proxy()).arg("--schema").current_dir(release.dir()).output().map_err(|e| e.to_string())?;
        serde_json::from_slice(&out.stdout).map_err(|e| format!("the proxy's schema: {e}"))
    }

    fn release(&self) -> String {
        shared::serving().map(|r| r.id).unwrap_or_default()
    }

    fn name(&self) -> String {
        host()
    }

    fn files(&self) -> Option<std::path::PathBuf> {
        Some(shared::serving()?.dir().join("dashboard"))
    }

    fn proxy(&self, method: &str, path: &str, body: &str) -> Result<serde_json::Value, String> {
        let answer = crate::admin::send(method, path, body)?;
        serde_json::from_str(&answer).map_err(|e| format!("the proxy's answer: {e}"))
    }

    fn certificates(&self) -> serde_json::Value {
        crate::acme::status()
    }

    fn retry_certificate(&self, first: &str) {
        crate::acme::retry(first)
    }
}

pub type Answer = Result<serde_json::Value, String>;

/// What another server asks of this one: what its proxy counted, read only.
async fn answer_peer(question: String) -> Answer {
    if let Some(answer) = crate::acme::answer_peer(&question) {
        return answer;
    }
    let path = question.split('?').next().unwrap_or_default();
    if path != "/stats" && path != "/events" {
        return Err(format!("{path}: not a question this server answers"));
    }
    let answer = tokio::task::spawn_blocking(move || waf_api::Host::proxy(&ApiHost, "GET", &question, "")).await.map_err(|e| e.to_string())??;
    Ok(serde_json::json!({ "server": waf_api::Host::name(&ApiHost), "answer": answer }))
}

pub fn run() -> Result<(), String> {
    // SAFETY: before any thread; undoes `main`'s choice for commands, as a
    // client that hangs up must not end the agent
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
    env_logger::Builder::new().filter_level(log::LevelFilter::Info).format_timestamp(None).init();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().map_err(|e| e.to_string())?;
    runtime.block_on(serve())
}

fn fleet_port() -> Result<u16, String> {
    let listen = settings::listen_of(&settings::config()?, "fleet").ok_or("no fleet section in the configuration")?;
    listen.parse::<SocketAddr>().map(|a| a.port()).map_err(|e| format!("fleet listen {listen}: {e}"))
}

async fn serve() -> Result<(), String> {
    let store = waf_fleet::Store::new(fleet::DIR);
    if !store.is_set_up() {
        log::info!("waiting for this server to be in a fleet");
        while !store.is_set_up() {
            sleep(FOLLOW_EVERY).await;
        }
    }
    let port = fleet_port()?.checked_add(1).ok_or("the fleet port is the last one")?;
    let address = Host::read().public_address.ok_or("this server has no IPv4 address to be reached at")?;
    let node = Node::start(Path::new(paths::CONTROL), &store, format!("{address}:{port}")).await?;
    node.serve(SocketAddr::from(([0, 0, 0, 0], port))).await?;
    node.answer_with(Arc::new(|question: String| Box::pin(answer_peer(question))));
    log::info!("server {} on port {port}", hex(node.id));
    if let Ok(seed) = std::fs::read(paths::SEED) {
        let state: State = serde_json::from_slice(&seed).map_err(|e| format!("{}: {e}", paths::SEED))?;
        node.init(Command::Seed(state)).await?;
        let _ = std::fs::remove_file(paths::SEED);
        log::info!("started again alone, at version {}", node.state().version());
    }
    tokio::spawn(follow(node.clone(), store));
    tokio::spawn(apply(node.clone()));
    tokio::spawn(operate(node.clone()));
    tokio::spawn(crate::acme::keep(node.clone(), Arc::new(ApiHost)));
    let api = waf_api::Api::new(node.clone(), Arc::new(ApiHost));
    let local = tokio::net::TcpListener::bind(paths::API).await.map_err(|e| format!("{}: {e}", paths::API))?;
    tokio::spawn(waf_api::serve(api, local));
    answer(node).await
}

async fn follow(node: Arc<Node>, store: waf_fleet::Store) {
    let mut every = interval(FOLLOW_EVERY);
    loop {
        every.tick().await;
        let Ok(members) = store.members() else { continue };
        let others = members
            .into_iter()
            .filter(|m| !m.left)
            .filter_map(|m| Some((u64::from_str_radix(&m.id, 16).ok()?, SocketAddr::new(m.addr, m.port.checked_add(1)?).to_string())))
            .filter(|(id, _)| *id != node.id)
            .collect();
        node.follow(others).await;
        if node.status().leader == Some(node.id) {
            match waf_api::dashboard::undo_unconfirmed(&node, Arc::new(ApiHost)).await {
                Ok(Some(version)) => log::warn!("the dashboard's new way in was not confirmed: version {version} undoes it"),
                Ok(None) => {}
                Err(e) => log::warn!("the dashboard's unconfirmed way in: {e}"),
            }
        }
    }
}

async fn apply(node: Arc<Node>) {
    let mut versions = node.watch();
    let mut retry = interval(RETRY_EVERY);
    loop {
        let state = versions.borrow_and_update().clone();
        if let Ok(status) = tokio::task::spawn_blocking(move || shared::apply(&state)).await {
            node.report(status);
        }
        tokio::select! {
            changed = versions.changed() => if changed.is_err() { return },
            _ = retry.tick() => {}
        }
    }
}

/// Does what the fleet asked of every server's proxy: each task once, here
/// too if this server was away when it was asked, and development mode as
/// the fleet has it.
async fn operate(node: Arc<Node>) {
    let mut states = node.watch();
    let mut every = interval(RETRY_EVERY);
    let done_file = Path::new(paths::CONTROL).join("tasks-done");
    let mut done: u64 = std::fs::read_to_string(&done_file).ok().and_then(|t| t.trim().parse().ok()).unwrap_or(0);
    loop {
        let admin = states.borrow_and_update().admin.clone();
        let due: Vec<_> = admin.tasks.iter().filter(|t| t.id > done).cloned().collect();
        let development = admin.development.clone();
        let outcome = tokio::task::spawn_blocking(move || {
            let mut last = None;
            for task in due {
                let (path, body) = match &task.work {
                    Work::Purge { purge } => ("/cache/purge", purge.to_string()),
                    Work::Lift { ip, network } => ("/bans/lift", serde_json::json!({ "ip": ip, "network": network }).to_string()),
                    Work::Remove { id } if fleet::has_member(id) => ("/fleet/remove", serde_json::json!({ "id": id }).to_string()),
                    Work::Remove { .. } => {
                        last = Some(task.id);
                        continue;
                    }
                };
                match crate::admin::send("POST", path, &body) {
                    Ok(_) => last = Some(task.id),
                    Err(e) => {
                        log::warn!("task {}: {e}", task.id);
                        break;
                    }
                }
            }
            if let Err(e) = keep_development(&development) {
                log::warn!("development mode: {e}");
            }
            last
        })
        .await;
        if let Ok(Some(last)) = outcome {
            done = last;
            if let Err(e) = waf_control::write_file(&done_file, done.to_string().as_bytes()) {
                log::warn!("{}: {e}", done_file.display());
            }
        }
        tokio::select! {
            changed = states.changed() => if changed.is_err() { return },
            _ = every.tick() => {}
        }
    }
}

/// Puts this server's proxy in development mode for the sites the fleet
/// has in it, and out of it for the rest.
fn keep_development(wanted: &BTreeMap<String, waf_control::admin::Development>) -> Result<(), String> {
    let now = now();
    let on: serde_json::Value = serde_json::from_str(&crate::admin::request("GET", "/cache/development")?).map_err(|e| e.to_string())?;
    let on: Vec<&str> = on["sites"].as_array().into_iter().flatten().filter_map(|s| s["site"].as_str()).collect();
    let set = |site: &str, minutes: u64| crate::admin::send("POST", "/cache/development", &serde_json::json!({ "site": site, "minutes": minutes }).to_string()).map(drop);
    for (site, dev) in wanted.iter().filter(|(_, d)| d.until > now) {
        set(site, (dev.until - now).div_ceil(60).min(1440))?;
    }
    for site in on.iter().filter(|s| !wanted.get(**s).is_some_and(|d| d.until > now)) {
        set(site, 0)?;
    }
    Ok(())
}

async fn answer(node: Arc<Node>) -> Result<(), String> {
    let _ = std::fs::remove_file(paths::AGENT_SOCK);
    let listener = UnixListener::bind(paths::AGENT_SOCK).map_err(|e| format!("{}: {e}", paths::AGENT_SOCK))?;
    loop {
        let Ok((stream, _)) = listener.accept().await else { continue };
        let node = node.clone();
        tokio::spawn(async move {
            if let Err(e) = session(node, stream).await {
                log::warn!("dazy config: {e}");
            }
        });
    }
}

/// Who is asking: root only, named for the history.
fn author(stream: &UnixStream) -> Result<String, String> {
    let uid = stream.peer_cred().map_err(|e| e.to_string())?.uid();
    if uid != 0 {
        return Err(format!("user {uid} may not change the configuration"));
    }
    Ok(format!("root@{}", host()))
}

pub fn host() -> String {
    std::fs::read_to_string("/etc/hostname").unwrap_or_default().trim().to_string()
}

async fn session(node: Arc<Node>, stream: UnixStream) -> Result<(), String> {
    let author = author(&stream);
    let (read, mut write) = stream.into_split();
    let mut line = String::new();
    let mut reader = BufReader::new(read).take(MAX_REQUEST as u64);
    reader.read_line(&mut line).await.map_err(|e| e.to_string())?;
    let answer: Answer = match (author, serde_json::from_str::<Ask>(&line)) {
        (Err(e), _) => Err(e),
        (_, Err(e)) => Err(format!("a request: {e}")),
        (Ok(author), Ok(ask)) => handle(&node, ask, author).await,
    };
    let mut reply = serde_json::to_vec(&answer).map_err(|e| e.to_string())?;
    reply.push(b'\n');
    write.write_all(&reply).await.map_err(|e| e.to_string())?;
    if matches!(answer, Ok(ref v) if v.get("restart").is_some()) {
        write.shutdown().await.ok();
        sleep(Duration::from_millis(200)).await;
        std::process::exit(0);
    }
    Ok(())
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn listing(doc: &Doc) -> serde_json::Value {
    use sha2::{Digest, Sha256};
    let files: BTreeMap<&String, serde_json::Value> = doc
        .files
        .iter()
        .map(|(name, body)| (name, serde_json::json!({ "size": body.len(), "sha256": format!("{:x}", Sha256::digest(body)) })))
        .collect();
    serde_json::json!({ "settings": doc.yaml, "rules": doc.rules, "files": files })
}

async fn handle(node: &Node, ask: Ask, author: String) -> Answer {
    let state = node.state();
    match ask {
        Ask::Status => status(node).await,
        Ask::Show { version } => {
            let version = version.unwrap_or(state.version());
            let found = state.get(version).ok_or(format!("no version {version} in the history"))?;
            let mut shown = listing(&found.doc);
            shown["version"] = version.into();
            shown["author"] = found.author.clone().into();
            shown["time"] = found.time.into();
            Ok(shown)
        }
        Ask::History => Ok(state
            .history
            .iter()
            .rev()
            .map(|v| serde_json::json!({ "version": v.version, "author": v.author, "time": v.time, "message": v.message, "size": v.doc.size() }))
            .collect()),
        Ask::Propose { base, settings, rules, files, message } => {
            let current = state.current().ok_or("no configuration yet: `dazy config init` first")?;
            let mut doc = current.doc.clone();
            doc.yaml = settings.unwrap_or(doc.yaml);
            doc.rules = rules.unwrap_or(doc.rules);
            for (name, body) in files {
                if !shared::valid_name(&name) {
                    return Err(format!("a shared file's name is letters, digits, '.', '_' and '-': {name}"));
                }
                match body {
                    Some(body) => doc.files.insert(name, body.into()),
                    None => doc.files.remove(&name),
                };
            }
            if doc == current.doc {
                return Err("nothing changed".into());
            }
            propose(node, Change { base, doc, author, message, time: now(), from: "the command line".into(), via: host(), same_files: false }).await
        }
        Ask::Rollback { version } => {
            let old = state.get(version).ok_or(format!("no version {version} in the history"))?;
            let message = format!("back to version {version}");
            propose(node, Change { base: state.version(), doc: old.doc.clone(), author, message, time: now(), from: "the command line".into(), via: host(), same_files: false }).await
        }
        Ask::Init { doc } => {
            check(doc.clone()).await?;
            let first = Change { base: 0, doc, author, message: "the configuration this server had".into(), time: now(), from: "the command line".into(), via: host(), same_files: false };
            outcome(node.init(Command::Change(first)).await?)
        }
        Ask::Force => {
            if node.status().cluster == 0 {
                return Err("there is no configuration to go on with".into());
            }
            if node.status().leader.is_some() {
                return Err("the fleet has a leader: `force` is for when more than half of the servers are lost".into());
            }
            let seed = serde_json::to_vec(&state).map_err(|e| e.to_string())?;
            waf_control::write_file(Path::new(paths::SEED), &seed).map_err(|e| format!("{}: {e}", paths::SEED))?;
            set_aside(node).await?;
            Ok(serde_json::json!({ "restart": true, "version": state.version() }))
        }
        Ask::Invite { name, role, reset } => {
            if !valid_user(&name) {
                return Err("a name is 1 to 32 of a-z, 0-9, '.', '_' and '-'".into());
            }
            let role = match (role, state.admin.users.get(&name)) {
                (Some(role), _) => role,
                (None, Some(user)) => user.role,
                (None, None) => Role::Owner,
            };
            let token = waf_api::crypto::token();
            let expires = now() + 24 * 3600;
            let invite = Invite { hash: waf_api::crypto::sha256(&token), expires };
            let op = Op::Invite { name: name.clone(), role, invite, secret: waf_api::crypto::hex(&waf_api::crypto::random::<32>()), reset };
            admin(node, op, &author, if reset { "user.reset" } else { "user.invite" }, &name).await?;
            Ok(serde_json::json!({ "name": name, "role": role, "token": token, "expires": expires }))
        }
        Ask::Unlock { name } => {
            admin(node, Op::Unlock { name: name.clone() }, &author, "user.unlock", &name).await?;
            Ok(serde_json::json!({ "unlocked": name }))
        }
        Ask::RemoveServer { id } => {
            admin(node, Op::AddTask { work: Work::Remove { id: id.clone() } }, &author, "fleet.remove", &id).await?;
            Ok(serde_json::json!({ "removed": id }))
        }
        Ask::Users => Ok(state
            .admin
            .users
            .values()
            .map(|u| serde_json::json!({ "name": u.name, "role": u.role, "active": u.is_active(), "locked_until": u.locked_until, "invited_until": u.invite.as_ref().map(|i| i.expires) }))
            .collect()),
        Ask::Reset => {
            if node.status().leader.is_some() {
                return Err("this server is in a working fleet: `reset` is for one left out by `dazy config force`".into());
            }
            set_aside(node).await?;
            Ok(serde_json::json!({ "restart": true }))
        }
    }
}

fn valid_user(name: &str) -> bool {
    (1..=32).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

async fn admin(node: &Node, op: Op, author: &str, action: &str, target: &str) -> Result<(), String> {
    let audit = Audit { time: now(), actor: author.into(), from: "the command line".into(), via: host(), action: action.into(), target: target.into(), ok: true, detail: String::new() };
    match node.submit(Command::Admin { op, at: now(), audit: Some(audit) }).await? {
        Outcome::Done => Ok(()),
        Outcome::Refused(reason) => Err(reason),
        other => Err(format!("{other:?}")),
    }
}

/// Keeps this server's Raft files under another name, so it starts afresh.
async fn set_aside(node: &Node) -> Result<(), String> {
    node.shutdown().await;
    let kept = format!("{}.old-{}", paths::CONTROL, now());
    std::fs::rename(paths::CONTROL, &kept).map_err(|e| format!("{}: {e}", paths::CONTROL))?;
    log::warn!("configuration files set aside in {kept}");
    Ok(())
}

async fn check(doc: Doc) -> Result<(), String> {
    tokio::task::spawn_blocking(move || shared::check(&doc)).await.map_err(|e| e.to_string())?.map_err(|e| format!("refused: {e}"))
}

async fn propose(node: &Node, change: Change) -> Answer {
    let version = waf_api::save(node, Arc::new(ApiHost), change).await?;
    Ok(serde_json::json!({ "version": version }))
}

fn outcome(outcome: Outcome) -> Answer {
    match outcome {
        Outcome::Saved(version) => Ok(serde_json::json!({ "version": version })),
        Outcome::Conflict { current } => Err(format!("version {current} was saved meanwhile: start again from it")),
        Outcome::TooLarge => Err(format!("the configuration is larger than {} MB", waf_control::MAX_DOC >> 20)),
        Outcome::Refused(reason) => Err(reason),
        Outcome::Done | Outcome::None => Err("nothing was saved".into()),
    }
}

async fn status(node: &Node) -> Answer {
    let status = node.status();
    let peers: Vec<serde_json::Value> = node
        .peers()
        .await
        .into_iter()
        .map(|(id, answer)| match answer {
            Ok(peer) => serde_json::json!({ "id": hex(id), "release": peer.release, "applied": peer.applied, "error": peer.error }),
            Err(e) => serde_json::json!({ "id": hex(id), "unreachable": e }),
        })
        .collect();
    Ok(serde_json::json!({
        "id": hex(status.id),
        "cluster": hex(status.cluster),
        "leader": status.leader.map(hex),
        "voters": status.voters.into_iter().map(hex).collect::<Vec<_>>(),
        "learners": status.learners.into_iter().map(hex).collect::<Vec<_>>(),
        "version": status.version,
        "release": shared::serving().map(|r| r.id),
        "applied": shared::applied(),
        "others": peers,
    }))
}

/// For `dazy config`: one question, one answer.
pub fn ask(ask: &Ask) -> Answer {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    runtime.block_on(async {
        let stream = UnixStream::connect(paths::AGENT_SOCK)
            .await
            .map_err(|e| format!("the agent at {}: {e} (is `systemctl status dazy-agent` running?)", paths::AGENT_SOCK))?;
        let (read, mut write) = stream.into_split();
        let mut request = serde_json::to_vec(ask).map_err(|e| e.to_string())?;
        request.push(b'\n');
        write.write_all(&request).await.map_err(|e| e.to_string())?;
        let mut line = String::new();
        BufReader::new(read).take(MAX_REQUEST as u64).read_line(&mut line).await.map_err(|e| e.to_string())?;
        serde_json::from_str::<Answer>(&line).map_err(|e| format!("the agent's answer: {e}"))?
    })
}
