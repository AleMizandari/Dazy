//! The fleet's shared settings, kept the same on every server with Raft. Each
//! server's agent runs a node; the fleet's members are its voters.

pub mod admin;
mod net;
mod state;
mod store;

pub use net::hex;
pub use state::{Change, Command, Doc, Outcome, State, Version, HISTORY, MAX_DOC};
pub use store::write_file;

use net::{Client, Network, Reply, Request, Server};
use openraft::impls::ChangeMembers;
use openraft::async_runtime::WatchReceiver;
use openraft::{BasicNode, ServerState};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use store::{LogStore, StateMachine};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

openraft::declare_raft_types!(
    pub TypeConfig:
        D = Command,
        R = Outcome,
        Node = BasicNode,
);

pub type Raft = openraft::Raft<TypeConfig, StateMachine>;

const PROPOSE: Duration = Duration::from_secs(30);
const ADD: Duration = Duration::from_secs(10);

/// What an agent reports of itself to the others.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerStatus {
    /// The server's host name.
    #[serde(default)]
    pub name: String,
    pub release: String,
    /// The version this server runs.
    pub applied: u64,
    /// Why the current version is not running here, if it is not.
    pub error: Option<String>,
}

/// The id of a Raft cluster. Every message carries it, so a fleet started
/// again with `force` and the servers still on the old one never mix.
#[derive(Clone)]
pub struct Cluster {
    id: Arc<AtomicU64>,
    path: Arc<PathBuf>,
}

impl Cluster {
    fn load(dir: &Path) -> io::Result<Self> {
        let path = dir.join("cluster");
        let id = match std::fs::read_to_string(&path) {
            Ok(text) => u64::from_str_radix(text.trim(), 16).map_err(io::Error::other)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e),
        };
        Ok(Self { id: Arc::new(AtomicU64::new(id)), path: Arc::new(path) })
    }

    pub fn get(&self) -> u64 {
        self.id.load(Ordering::SeqCst)
    }

    fn set(&self, id: u64) -> io::Result<()> {
        write_file(&self.path, hex(id).as_bytes())?;
        self.id.store(id, Ordering::SeqCst);
        Ok(())
    }

    /// Whether a message from cluster `theirs` is taken. A server in none yet
    /// joins the one whose leader first sends it the log.
    fn accept(&self, theirs: u64, adopting: bool) -> Result<(), String> {
        let ours = self.get();
        if ours != 0 && ours == theirs {
            return Ok(());
        }
        if ours == 0 && theirs != 0 && adopting {
            return self.set(theirs).map_err(|e| e.to_string());
        }
        Err(format!("this server is in configuration cluster {}, not {}", hex(ours), hex(theirs)))
    }
}

/// The other servers of the fleet, and where their agents listen.
#[derive(Clone, Default)]
pub struct Members(Arc<Mutex<BTreeMap<u64, String>>>);

impl Members {
    pub fn ids(&self) -> Vec<u64> {
        self.0.lock().expect("members").keys().copied().collect()
    }

    pub fn all(&self) -> BTreeMap<u64, String> {
        self.0.lock().expect("members").clone()
    }

    fn set(&self, members: BTreeMap<u64, String>) {
        *self.0.lock().expect("members") = members;
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Status {
    pub id: u64,
    pub cluster: u64,
    pub leader: Option<u64>,
    pub voters: Vec<u64>,
    pub learners: Vec<u64>,
    pub version: u64,
}

/// How a server answers what the others ask it.
pub type Answer = Arc<dyn Fn(String) -> futures_util::future::BoxFuture<'static, Result<serde_json::Value, String>> + Send + Sync>;
pub type Answerer = Arc<std::sync::RwLock<Option<Answer>>>;

pub struct Node {
    pub id: u64,
    raft: Raft,
    machine: StateMachine,
    cluster: Cluster,
    members: Members,
    connector: TlsConnector,
    acceptor: TlsAcceptor,
    advertise: String,
    status: watch::Sender<PeerStatus>,
    answer: Answerer,
}

fn raft_config() -> Result<Arc<openraft::Config>, String> {
    let config = openraft::Config {
        cluster_name: "dazy".into(),
        heartbeat_interval: 500,
        election_timeout_min: 2000,
        election_timeout_max: 4000,
        enable_pre_vote: Some(true),
        snapshot_policy: openraft::SnapshotPolicy::LogsSinceLast(32),
        max_in_snapshot_log_to_keep: 8,
        ..Default::default()
    };
    config.validate().map(Arc::new).map_err(|e| e.to_string())
}

impl Node {
    /// `advertise` is where the others reach this server's agent.
    pub async fn start(dir: &Path, fleet: &waf_fleet::Store, advertise: String) -> Result<Arc<Self>, String> {
        let id = u64::from_str_radix(&fleet.node()?.id, 16).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| format!("{}: {e}", dir.display()))?;
        let at = |e: io::Error| format!("{}: {e}", dir.display());
        let (log, machine, cluster) = (LogStore::open(dir).map_err(at)?, StateMachine::open(dir).map_err(at)?, Cluster::load(dir).map_err(at)?);
        let (server, client) = waf_fleet::members_tls(fleet)?;
        let connector = TlsConnector::from(Arc::new(client));
        let network = Network { connector: connector.clone(), cluster: cluster.clone() };
        let raft = Raft::new(id, raft_config()?, network, log, machine.clone()).await.map_err(|e| e.to_string())?;
        Ok(Arc::new(Self {
            id,
            raft,
            machine,
            cluster,
            members: Members::default(),
            connector,
            acceptor: TlsAcceptor::from(Arc::new(server)),
            advertise,
            status: watch::Sender::new(PeerStatus::default()),
            answer: Answerer::default(),
        }))
    }

    pub async fn serve(self: &Arc<Self>, listen: SocketAddr) -> Result<(), String> {
        let listener = TcpListener::bind(listen).await.map_err(|e| format!("{listen}: {e}"))?;
        let node = self.clone();
        let server = Arc::new(Server {
            raft: self.raft.clone(),
            acceptor: self.acceptor.clone(),
            cluster: self.cluster.clone(),
            members: self.members.clone(),
            status: self.status.subscribe(),
            propose: Arc::new(move |command| {
                let node = node.clone();
                Box::pin(async move { node.write(command).await })
            }),
            answer: self.answer.clone(),
        });
        tokio::spawn(server.run(listener));
        Ok(())
    }

    pub fn state(&self) -> State {
        self.machine.state()
    }

    pub fn watch(&self) -> watch::Receiver<State> {
        self.machine.watch()
    }

    /// The other servers, and where their agents listen.
    pub fn members(&self) -> BTreeMap<u64, String> {
        self.members.all()
    }

    /// Where the others reach this server's agent.
    pub fn advertise(&self) -> &str {
        &self.advertise
    }

    /// What this server last reported of itself.
    pub fn reported(&self) -> PeerStatus {
        self.status.borrow().clone()
    }

    pub fn report(&self, status: PeerStatus) {
        self.status.send_replace(status);
    }

    pub fn status(&self) -> Status {
        let metrics = self.raft.metrics().borrow_watched().clone();
        let membership = metrics.membership_config.membership();
        Status {
            id: self.id,
            cluster: self.cluster.get(),
            leader: metrics.current_leader,
            voters: membership.voter_ids().collect(),
            learners: membership.non_write_voter_ids().collect(),
            version: self.state().version(),
        }
    }

    fn is_leader(&self) -> bool {
        self.raft.metrics().borrow_watched().state == ServerState::Leader
    }

    /// Starts a new cluster of this server alone, with `first` as what it holds.
    pub async fn init(&self, first: Command) -> Result<Outcome, String> {
        if self.cluster.get() != 0 || self.raft.is_initialized().await.map_err(|e| e.to_string())? {
            return Err("this server's configuration is set up already".into());
        }
        self.cluster.set(random_id()?).map_err(|e| e.to_string())?;
        let me = BTreeMap::from([(self.id, BasicNode::new(&self.advertise))]);
        self.raft.initialize(me).await.map_err(|e| e.to_string())?;
        self.raft.wait(Some(Duration::from_secs(10))).state(ServerState::Leader, "leader").await.map_err(|e| e.to_string())?;
        self.write(first).await
    }

    /// Proposes a change here, or to the leader if this server is not it.
    /// Proposes `change`; its files go only if they differ from the base version's.
    pub async fn propose(&self, mut change: Change) -> Result<Outcome, String> {
        if self.state().current().is_some_and(|v| v.version == change.base && v.doc.files == change.doc.files) {
            change.doc.files.clear();
            change.same_files = true;
        }
        self.submit(Command::Change(change)).await
    }

    /// Proposes any command, as `propose` does.
    pub async fn submit(&self, command: Command) -> Result<Outcome, String> {
        let leader = self.raft.metrics().borrow_watched().current_leader;
        match leader {
            Some(leader) if leader != self.id => {
                let addr = self.members.all().get(&leader).cloned().ok_or("the leader is not a known member")?;
                let mut client = Client::new(leader, addr, self.connector.clone(), self.cluster.clone());
                match client.call(Request::Propose(Box::new(command)), PROPOSE).await.map_err(|e| format!("the leader, {}: {e}", hex(leader)))? {
                    Reply::Proposed(outcome) => outcome,
                    Reply::Refused(reason) => Err(reason),
                    _ => Err("an unexpected reply from the leader".into()),
                }
            }
            Some(_) => self.write(command).await,
            None => Err("no leader: fewer than half of the servers can be reached".into()),
        }
    }

    async fn write(&self, command: Command) -> Result<Outcome, String> {
        match timeout(PROPOSE, self.raft.client_write(command)).await {
            Ok(Ok(written)) => Ok(written.data),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("not saved in time: fewer than half of the servers answer".into()),
        }
    }

    /// Follows the fleet: `members` are the other servers and their agents'
    /// addresses. On the leader, a new one is added to copy the log, and made
    /// a voter once it has; one gone from the fleet is removed.
    pub async fn follow(&self, members: BTreeMap<u64, String>) {
        self.members.set(members.clone());
        if !self.is_leader() {
            return;
        }
        let metrics = self.raft.metrics().borrow_watched().clone();
        let current = metrics.membership_config.membership();
        let known: BTreeSet<u64> = current.nodes().map(|(id, _)| *id).collect();
        let voters: BTreeSet<u64> = current.voter_ids().collect();
        for (id, addr) in members.iter().filter(|(id, _)| !known.contains(id)) {
            match timeout(ADD, self.raft.add_learner(*id, BasicNode::new(addr), false)).await {
                Ok(Ok(_)) => log::info!("control: server {} is copying the configuration", hex(*id)),
                Ok(Err(e)) => log::warn!("control: server {}: {e}", hex(*id)),
                Err(_) => log::warn!("control: server {} could not be added in time", hex(*id)),
            }
        }
        let progress = metrics.replication.unwrap_or_default();
        let caught_up = |id: &u64| progress.get(id).copied().flatten().map(|l| l.index()) >= metrics.last_applied.map(|l| l.index());
        let wanted: BTreeSet<u64> = members.keys().copied().chain([self.id]).collect();
        let add: BTreeSet<u64> = wanted.iter().filter(|id| known.contains(id) && !voters.contains(id) && caught_up(id)).copied().collect();
        if !add.is_empty() {
            self.change(ChangeMembers::AddVoterIds(add)).await;
        }
        let gone: BTreeSet<u64> = voters.difference(&wanted).copied().collect();
        if !gone.is_empty() {
            self.change(ChangeMembers::RemoveVoters(gone)).await;
        }
        let stray: BTreeSet<u64> = known.difference(&wanted).filter(|id| !voters.contains(id)).copied().collect();
        if !stray.is_empty() {
            self.change(ChangeMembers::RemoveNodes(stray)).await;
        }
    }

    async fn change(&self, edit: ChangeMembers<u64, BasicNode>) {
        let what = format!("{edit:?}");
        match self.raft.change_membership(edit, false).await {
            Ok(_) => log::info!("control: voters changed: {what}"),
            Err(e) => log::warn!("control: {what}: {e}"),
        }
    }

    /// What each other server reports of itself.
    pub async fn peers(&self) -> Vec<(u64, Result<PeerStatus, String>)> {
        let asks = self.members.all().into_iter().map(|(id, addr)| {
            let mut client = Client::new(id, addr, self.connector.clone(), self.cluster.clone());
            async move {
                let answer = match client.call(Request::Hello, Duration::from_secs(3)).await {
                    Ok(Reply::Hello(status)) => Ok(status),
                    Ok(_) => Err("an unexpected reply".to_string()),
                    Err(e) => Err(e.to_string()),
                };
                (id, answer)
            }
        });
        futures_util::future::join_all(asks).await
    }

    /// How this server answers what the others ask it.
    pub fn answer_with(&self, answer: Answer) {
        *self.answer.write().unwrap_or_else(|e| e.into_inner()) = Some(answer);
    }

    /// Asks each other server `question`, all at once, waiting `wait` at most.
    pub async fn ask(&self, question: &str, wait: Duration) -> Vec<(u64, Result<serde_json::Value, String>)> {
        let asks = self.members.all().into_iter().map(|(id, addr)| {
            let mut client = Client::new(id, addr, self.connector.clone(), self.cluster.clone());
            let question = question.to_string();
            async move {
                let answer = match client.call(Request::Ask(question), wait).await {
                    Ok(Reply::Answered(answer)) => answer,
                    Ok(Reply::Refused(e)) => Err(e),
                    Ok(_) => Err("an unexpected reply".to_string()),
                    Err(e) => Err(e.to_string()),
                };
                (id, answer)
            }
        });
        futures_util::future::join_all(asks).await
    }

    pub async fn shutdown(&self) {
        let _ = self.raft.shutdown().await;
    }
}

fn random_id() -> Result<u64, String> {
    let mut bytes = [0u8; 8];
    std::fs::File::open("/dev/urandom").and_then(|mut f| io::Read::read_exact(&mut f, &mut bytes)).map_err(|e| e.to_string())?;
    Ok(u64::from_le_bytes(bytes).max(1))
}
