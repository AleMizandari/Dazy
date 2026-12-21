use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use waf_control::{hex, Change, Command, Doc, Node, Outcome};
use waf_fleet::{Store, Welcome};

struct Server {
    node: Arc<Node>,
    addr: String,
    _dir: TempDir,
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// A fleet of `n` servers sharing one authority, as joining would leave them.
fn fleet(n: usize) -> Vec<(TempDir, Store, String)> {
    let first = TempDir::new().unwrap();
    let founder = Store::new(first.path());
    let node = waf_fleet::found(&founder).unwrap();
    let authority = |name: &str| std::fs::read_to_string(first.path().join(name)).unwrap();
    let welcome = Welcome {
        inviter: node.id.clone(),
        authority_cert: authority("authority.pem"),
        authority_key: authority("authority.key"),
        members: vec![],
        env: vec![],
    };
    let mut servers = vec![(first, founder, node.id)];
    for _ in 1..n {
        let dir = TempDir::new().unwrap();
        let store = Store::new(dir.path());
        let invite = waf_fleet::invite(&servers[0].1).unwrap();
        let id = waf_fleet::new_id().unwrap();
        waf_fleet::settle(&store, &id, &invite, "127.0.0.1:7700".parse().unwrap(), &welcome).unwrap();
        servers.push((dir, store, id));
    }
    servers
}

async fn start(n: usize) -> Vec<Server> {
    let mut servers = Vec::new();
    for (fleet_dir, store, _) in fleet(n) {
        let dir = TempDir::new().unwrap();
        let addr = format!("127.0.0.1:{}", free_port());
        let node = Node::start(&dir.path().join("control"), &store, addr.clone()).await.unwrap();
        node.serve(addr.parse::<SocketAddr>().unwrap()).await.unwrap();
        std::mem::forget(fleet_dir);
        servers.push(Server { node, addr, _dir: dir });
    }
    servers
}

async fn follow(servers: &[Server]) {
    for server in servers {
        let others: BTreeMap<u64, String> = servers.iter().filter(|s| s.node.id != server.node.id).map(|s| (s.node.id, s.addr.clone())).collect();
        server.node.follow(others).await;
    }
}

fn change(base: u64, yaml: &str) -> Change {
    Change { base, doc: Doc { yaml: yaml.into(), ..Doc::default() }, author: "test".into(), message: String::new(), time: 0, from: String::new(), via: String::new(), same_files: false }
}

async fn until(what: &str, done: impl Fn() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(30), "gave up waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_servers_agree_and_survive_losing_one() {
    let servers = start(3).await;
    let first = &servers[0].node;
    assert_eq!(first.init(Command::Change(change(0, "a: 1"))).await.unwrap(), Outcome::Saved(1));
    follow(&servers).await;
    until("every server to hold version 1", || servers.iter().all(|s| s.node.state().version() == 1)).await;
    follow(&servers).await;
    until("three voters", || first.status().voters.len() == 3).await;

    // a follower passes a change on to the leader
    let follower = &servers[1].node;
    assert_eq!(follower.propose(change(1, "a: 2")).await.unwrap(), Outcome::Saved(2));
    assert_eq!(follower.propose(change(1, "a: 3")).await.unwrap(), Outcome::Conflict { current: 2 });
    until("every server to hold version 2", || servers.iter().all(|s| s.node.state().version() == 2)).await;
    assert!(servers.iter().all(|s| s.node.state().current().unwrap().doc.yaml == "a: 2"));

    // the leader goes; the other two elect one and go on
    first.shutdown().await;
    let rest = &servers[1..];
    until("a new leader", || rest.iter().any(|s| s.node.status().leader.is_some_and(|l| l != first.id))).await;
    let mut saved = None;
    for _ in 0..50 {
        if let Ok(outcome) = rest[1].node.propose(change(2, "a: 4")).await {
            saved = Some(outcome);
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(saved, Some(Outcome::Saved(3)));
    until("both to hold version 3", || rest.iter().all(|s| s.node.state().version() == 3)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_of_another_fleet_is_not_heard() {
    let ours = start(1).await;
    ours[0].node.init(Command::Change(change(0, "a: 1"))).await.unwrap();
    let theirs = start(1).await;
    let stranger = &theirs[0].node;
    let mut members = BTreeMap::new();
    members.insert(ours[0].node.id, ours[0].addr.clone());
    stranger.follow(members).await;
    let answers = stranger.peers().await;
    assert_eq!(answers.len(), 1);
    assert!(answers[0].1.is_err(), "a stranger was answered: {:?} by {}", answers[0].1, hex(ours[0].node.id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_answers_what_the_others_ask_and_a_stranger_is_not_answered() {
    let servers = start(2).await;
    servers[0].node.init(Command::Change(change(0, "a: 1"))).await.unwrap();
    follow(&servers).await;
    // a server answers within its fleet once it has the fleet's state
    until("the second to hold version 1", || servers[1].node.state().version() == 1).await;
    let asked = servers[1].node.id;
    let wait = Duration::from_secs(5);
    let before = servers[0].node.ask("/stats?range=hour", wait).await;
    assert!(before[0].1.as_ref().is_err_and(|e| e.contains("answers no questions")), "{before:?}");
    servers[1].node.answer_with(Arc::new(|question: String| Box::pin(async move { Ok(serde_json::json!({ "server": "b", "answer": question })) })));
    let answers = servers[0].node.ask("/stats?range=hour", wait).await;
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].0, asked);
    assert_eq!(answers[0].1.as_ref().unwrap()["answer"], "/stats?range=hour");

    let theirs = start(1).await;
    let stranger = &theirs[0].node;
    stranger.follow(BTreeMap::from([(asked, servers[1].addr.clone())])).await;
    assert!(stranger.ask("/stats", wait).await[0].1.is_err(), "only members are answered");
}
