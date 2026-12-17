//! A running server's side of the fleet: it keeps a connection to every other
//! server, passes on the bans its shield makes, takes theirs, and answers and
//! asks for IP lookups. The server with the lower id dials; the other accepts.

use crate::identity::{self, Authority};
use crate::members;
use crate::store::Store;
use crate::wire::{self, Ban, Member, Message, Welcome};
use log::{info, warn};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{split, AsyncRead, AsyncWrite, ReadHalf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{mpsc, watch, Notify, Semaphore};
use tokio::time::{interval, timeout};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

/// Secrets every server of a fleet must hold the same.
pub const SHARED_ENV: [&str; 2] = ["WAF_SENSOR_SECRET", "IPGEO_API_KEY"];

const DIAL_EVERY: Duration = Duration::from_secs(3);
const MAX_RETRY: Duration = Duration::from_secs(30);
const SHARE_EVERY: Duration = Duration::from_millis(250);
const HANDSHAKE: Duration = Duration::from_secs(10);
const ASK_FOR: Duration = Duration::from_millis(300);
const PING_EVERY: Duration = Duration::from_secs(10);
const REPORT_EVERY: Duration = Duration::from_secs(60);
/// Silence after which a connection is taken for dead.
const SILENCE: Duration = Duration::from_secs(35);
/// Connections not yet known to be from a member, at once.
const STRANGERS: usize = 8;
const QUEUE: usize = 1024;
const CHUNK: usize = 4096;
/// Most addresses one question or answer may carry.
const MAX_IPS: usize = 1000;
/// Bans taken from one server: a burst as large as a whole ban table, then a steady rate.
const BAN_BURST: f64 = 200_000.0;
const BANS_PER_SEC: f64 = 5_000.0;

/// Addresses and what is known of them, as `IpInfo::encode` writes it.
type Lookups = Vec<(IpAddr, String)>;

/// Shared with the instance this one takes over from, until it exits.
fn listener(address: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = if address.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    socket.set_reuseaddr(true)?;
    socket.set_reuseport(true)?;
    socket.bind(address)?;
    socket.listen(1024)
}

/// What the fleet needs of the server it runs in.
pub trait Host: Send + Sync + 'static {
    /// Bans made here since the last call.
    fn take_bans(&self) -> Vec<Ban>;
    fn active_bans(&self) -> Vec<Ban>;
    fn covers(&self, ban: Ban, addr: IpAddr) -> bool;
    /// A ban `from` the server of that id imposed.
    fn impose(&self, ban: Ban, from: &str);
    fn known(&self, ip: IpAddr) -> Option<String>;
    fn learn(&self, ip: IpAddr, info: &str);
}

#[derive(Debug, Clone)]
pub struct Status {
    pub id: String,
    pub members: Vec<(Member, bool)>,
    pub counts: Counts,
}

/// What the fleet has done since this server started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub bans_sent: u64,
    pub bans_received: u64,
    pub bans_over_limit: u64,
    pub lookups_asked: u64,
    pub lookups_answered: u64,
    pub messages_dropped: u64,
}

#[derive(Default)]
struct Counters {
    bans_sent: AtomicU64,
    bans_received: AtomicU64,
    bans_over_limit: AtomicU64,
    lookups_asked: AtomicU64,
    lookups_answered: AtomicU64,
    messages_dropped: AtomicU64,
}

impl Counters {
    fn add(counter: &AtomicU64, n: usize) {
        counter.fetch_add(n as u64, Ordering::Relaxed);
    }

    fn read(&self) -> Counts {
        let read = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        Counts {
            bans_sent: read(&self.bans_sent),
            bans_received: read(&self.bans_received),
            bans_over_limit: read(&self.bans_over_limit),
            lookups_asked: read(&self.lookups_asked),
            lookups_answered: read(&self.lookups_answered),
            messages_dropped: read(&self.messages_dropped),
        }
    }
}

#[derive(Clone)]
pub struct Fleet {
    inner: Arc<Inner>,
}

struct Inner {
    store: Store,
    id: String,
    port: u16,
    authority: Authority,
    acceptor: TlsAcceptor,
    connector: TlsConnector,
    host: Arc<dyn Host>,
    members: Mutex<Vec<Member>>,
    links: Mutex<HashMap<String, Link>>,
    retries: Mutex<HashMap<String, Retry>>,
    queries: Mutex<HashMap<u64, mpsc::UnboundedSender<Lookups>>>,
    serial: AtomicU64,
    strangers: Semaphore,
    stopping: watch::Sender<bool>,
    /// The member list to be written to disk, off the connections' threads.
    unsaved: watch::Sender<Vec<Member>>,
    counters: Counters,
}

#[derive(Clone)]
struct Link {
    serial: u64,
    queue: mpsc::Sender<Message>,
    /// Ends the connection.
    close: Arc<Notify>,
}

#[derive(Clone, Copy)]
struct Retry {
    failures: u32,
    next: Instant,
    dialing: bool,
}

struct Budget {
    tokens: f64,
    at: Instant,
}

impl Budget {
    fn new() -> Self {
        Self { tokens: BAN_BURST, at: Instant::now() }
    }

    fn take(&mut self) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.at).as_secs_f64() * BANS_PER_SEC).min(BAN_BURST);
        self.at = now;
        let granted = self.tokens >= 1.0;
        if granted {
            self.tokens -= 1.0;
        }
        granted
    }
}

impl Fleet {
    pub fn load(store: Store, port: u16, host: Arc<dyn Host>) -> Result<Self, String> {
        let authority = store.authority()?;
        let identity = store.identity()?;
        let acceptor = TlsAcceptor::from(Arc::new(identity::server_config(&identity, &authority)?));
        let connector = TlsConnector::from(Arc::new(identity::client_config(&identity, &authority)?));
        let members = store.members()?;
        Ok(Self {
            inner: Arc::new(Inner {
                id: store.node()?.id,
                unsaved: watch::Sender::new(members.clone()),
                members: Mutex::new(members),
                store,
                port,
                authority,
                acceptor,
                connector,
                host,
                links: Mutex::default(),
                retries: Mutex::default(),
                queries: Mutex::default(),
                serial: AtomicU64::new(1),
                strangers: Semaphore::new(STRANGERS),
                stopping: watch::Sender::new(false),
                counters: Counters::default(),
            }),
        })
    }

    pub fn id(&self) -> &str {
        &self.inner.id
    }

    pub fn status(&self) -> Status {
        let links = self.inner.links.lock().expect("links");
        let members = self.inner.members.lock().expect("members");
        let members = members.iter().filter(|m| m.id != self.inner.id).map(|m| (m.clone(), links.contains_key(&m.id))).collect();
        Status { id: self.inner.id.clone(), members, counts: self.inner.counters.read() }
    }

    pub async fn run(&self, listen: SocketAddr, mut shutdown: watch::Receiver<bool>) {
        let listener = match listener(listen) {
            Ok(listener) => listener,
            Err(e) => return warn!("fleet: off, cannot listen on {listen}: {e}"),
        };
        info!("fleet: server {} on {listen}, {} other server(s) known", self.inner.id, self.others().len());
        tokio::spawn(save_members(self.inner.store.clone(), self.inner.unsaved.subscribe()));
        let (mut dial, mut share, mut report) = (interval(DIAL_EVERY), interval(SHARE_EVERY), interval(REPORT_EVERY));
        let mut reported = self.inner.counters.read();
        loop {
            tokio::select! {
                accepted = listener.accept() => if let Ok((stream, peer)) = accepted {
                    let fleet = self.clone();
                    tokio::spawn(async move { fleet.accept(stream, peer).await });
                },
                _ = dial.tick() => self.dial_missing(),
                _ = share.tick() => self.share_bans(),
                _ = report.tick() => reported = self.report(reported),
                _ = shutdown.changed() => break,
            }
        }
        self.inner.stopping.send_replace(true);
        self.inner.links.lock().expect("links").clear();
    }

    /// Lookups the other servers hold, whatever comes back in time.
    pub async fn ask(&self, ips: Vec<IpAddr>) -> Lookups {
        let links = self.links();
        if links.is_empty() || ips.is_empty() {
            return Vec::new();
        }
        let query = self.inner.serial.fetch_add(1, Ordering::Relaxed);
        let (answers, mut received) = mpsc::unbounded_channel();
        self.inner.queries.lock().expect("queries").insert(query, answers);
        Counters::add(&self.inner.counters.lookups_asked, ips.len());
        for link in &links {
            self.send(link, Message::Ask { query, ips: ips.clone() });
        }
        let mut found: HashMap<IpAddr, String> = HashMap::new();
        let collect = async {
            for _ in 0..links.len() {
                let Some(answer) = received.recv().await else { break };
                found.extend(answer);
                if found.len() == ips.len() {
                    break;
                }
            }
        };
        let _ = timeout(ASK_FOR, collect).await;
        self.inner.queries.lock().expect("queries").remove(&query);
        Counters::add(&self.inner.counters.lookups_answered, found.len());
        found.into_iter().collect()
    }

    /// Lookups this server paid for.
    pub fn tell(&self, found: Lookups) {
        if !found.is_empty() {
            self.broadcast(&Message::Found(found));
        }
    }

    /// Takes a server out of the fleet, this one or another, and tells the
    /// others. Its certificate is refused from then on. The others take a
    /// server's word only for itself: another's removal reaches each of them
    /// through the control plane.
    pub fn remove(&self, id: &str) -> Result<(), String> {
        let members = {
            let mut members = self.inner.members.lock().expect("members");
            match members.iter_mut().find(|m| m.id == id) {
                Some(member) => member.left = true,
                None if id == self.inner.id => members.push(Member { id: id.to_string(), addr: IpAddr::from([0, 0, 0, 0]), port: self.inner.port, left: true }),
                None => return Err(format!("no server {id} in this fleet")),
            }
            members.clone()
        };
        self.drop_links(|link| link == id);
        self.inner.unsaved.send_replace(members.clone());
        self.broadcast(&Message::Members(members));
        Ok(())
    }

    pub fn leave(&self) -> Result<(), String> {
        self.remove(&self.inner.id.clone())
    }

    /// Says once a minute what went wrong in it, rather than every time.
    fn report(&self, before: Counts) -> Counts {
        let now = self.inner.counters.read();
        if now.messages_dropped > before.messages_dropped {
            warn!("fleet: {} messages to slow servers dropped in the last minute", now.messages_dropped - before.messages_dropped);
        }
        if now.bans_over_limit > before.bans_over_limit {
            warn!("fleet: {} bans from other servers over their limit and not applied in the last minute", now.bans_over_limit - before.bans_over_limit);
        }
        now
    }

    fn others(&self) -> Vec<Member> {
        let members = self.inner.members.lock().expect("members");
        members.iter().filter(|m| m.id != self.inner.id && !m.left).cloned().collect()
    }

    fn drop_links(&self, which: impl Fn(&str) -> bool) {
        self.inner.links.lock().expect("links").retain(|id, link| {
            let dropped = which(id);
            if dropped {
                link.close.notify_one();
            }
            !dropped
        });
    }

    fn links(&self) -> Vec<Link> {
        self.inner.links.lock().expect("links").values().cloned().collect()
    }

    fn send(&self, link: &Link, message: Message) {
        if link.queue.try_send(message).is_err() {
            Counters::add(&self.inner.counters.messages_dropped, 1);
        }
    }

    fn broadcast(&self, message: &Message) {
        for link in self.links() {
            self.send(&link, message.clone());
        }
    }

    fn share_bans(&self) {
        let bans = self.inner.host.take_bans();
        Counters::add(&self.inner.counters.bans_sent, bans.len());
        for chunk in bans.chunks(CHUNK) {
            self.broadcast(&Message::Bans(chunk.to_vec()));
        }
    }

    fn dial_missing(&self) {
        let now = Instant::now();
        let connected: Vec<String> = self.inner.links.lock().expect("links").keys().cloned().collect();
        let mut retries = self.inner.retries.lock().expect("retries");
        for member in self.others() {
            if member.id <= self.inner.id || connected.contains(&member.id) {
                continue;
            }
            let retry = retries.entry(member.id.clone()).or_insert(Retry { failures: 0, next: now, dialing: false });
            if retry.dialing || retry.next > now {
                continue;
            }
            retry.dialing = true;
            let fleet = self.clone();
            tokio::spawn(async move { fleet.dial(member).await });
        }
    }

    async fn dial(&self, member: Member) {
        let dialed = self.connect(&member).await;
        let failed = dialed.is_err();
        if let Err(e) = dialed {
            let mut retries = self.inner.retries.lock().expect("retries");
            if let Some(retry) = retries.get_mut(&member.id) {
                if retry.failures == 0 {
                    warn!("fleet: cannot reach server {} at {}:{}: {e}", member.id, member.addr, member.port);
                }
                retry.next = Instant::now() + (DIAL_EVERY * 2u32.saturating_pow(retry.failures)).min(MAX_RETRY);
                retry.failures += 1;
            }
        }
        if let Some(retry) = self.inner.retries.lock().expect("retries").get_mut(&member.id) {
            retry.dialing = false;
            if !failed {
                retry.failures = 0;
            }
        }
    }

    async fn connect(&self, member: &Member) -> Result<(), String> {
        let address = SocketAddr::new(member.addr, member.port);
        let name = rustls::pki_types::ServerName::try_from(identity::server_name(&member.id)).map_err(|e| e.to_string())?;
        let handshake = async {
            let stream = TcpStream::connect(address).await?;
            stream.set_nodelay(true)?;
            self.inner.connector.connect(name, stream).await
        };
        let mut stream = TlsStream::Client(timeout(HANDSHAKE, handshake).await.map_err(|_| "timed out".to_string())?.map_err(|e| e.to_string())?);
        wire::write(&mut stream, &self.hello()).await.map_err(|e| e.to_string())?;
        let reply = timeout(HANDSHAKE, wire::read(&mut stream)).await.map_err(|_| "no answer".to_string())?.map_err(|e| e.to_string())?;
        match reply {
            Message::Hello { id, .. } if id == member.id => {
                self.session(stream, member.clone()).await;
                Ok(())
            }
            other => Err(format!("unexpected answer: {other:?}")),
        }
    }

    fn hello(&self) -> Message {
        Message::Hello { id: self.inner.id.clone(), port: self.inner.port }
    }

    async fn accept(&self, stream: TcpStream, peer: SocketAddr) {
        let Ok(stranger) = self.inner.strangers.try_acquire() else { return };
        let _ = stream.set_nodelay(true);
        let opening = async {
            let tls = self.inner.acceptor.accept(stream).await.ok()?;
            let cert = tls.get_ref().1.peer_certificates().and_then(|chain| chain.first()).map(|cert| cert.clone().into_owned());
            let mut tls = TlsStream::Server(tls);
            let first = wire::read(&mut tls).await.ok()?;
            Some((tls, cert, first))
        };
        let Ok(Some((mut stream, cert, first))) = timeout(HANDSHAKE, opening).await else { return };
        let ip = peer.ip().to_canonical();
        match (first, cert) {
            (Message::Join { secret, id, port }, None) => {
                let _ = timeout(HANDSHAKE, self.welcome(&mut stream, ip, secret, id, port)).await;
            }
            (Message::Hello { id, port }, Some(cert)) => {
                drop(stranger);
                if !identity::certifies(&cert, &id) {
                    return warn!("fleet: refused {ip}: its certificate is not for server {id}");
                }
                if !self.admits(&id) || wire::write(&mut stream, &self.hello()).await.is_err() {
                    return;
                }
                self.session(stream, Member { id, addr: ip, port, left: false }).await;
            }
            _ => {}
        }
    }

    /// Only a server on the member list: one that joined with an invitation
    /// and was not removed, not just any certificate the authority signed.
    fn admits(&self, id: &str) -> bool {
        let members = self.inner.members.lock().expect("members");
        id != self.inner.id && members.iter().any(|m| m.id == id && !m.left)
    }

    async fn welcome<S: AsyncRead + AsyncWrite + Unpin>(&self, stream: &mut S, ip: IpAddr, secret: [u8; 32], id: String, port: u16) {
        let fresh = crate::is_id(&id) && !self.inner.members.lock().expect("members").iter().any(|m| m.id == id) && id != self.inner.id;
        let store = self.inner.store.clone();
        let redeem = tokio::task::spawn_blocking(move || store.invitations(|outstanding| outstanding.redeem(&secret)));
        let invited = fresh && matches!(redeem.await, Ok(Ok(true)));
        if !invited {
            warn!("fleet: refused a server joining from {ip}: no valid invitation");
            let _ = wire::write(stream, &Message::Refused("the invitation is not valid: used, expired, or for another fleet".into())).await;
            return;
        }
        let welcome = Welcome {
            inviter: self.inner.id.clone(),
            authority_cert: self.inner.authority.cert.clone(),
            authority_key: self.inner.authority.key.clone(),
            members: self.others(),
            env: SHARED_ENV.iter().filter_map(|name| Some((name.to_string(), std::env::var(name).ok()?))).collect(),
        };
        if wire::write(stream, &Message::Welcome(Box::new(welcome))).await.is_ok() {
            info!("fleet: server {id} joined from {ip}");
            self.merge(&[Member { id, addr: ip, port, left: false }]);
        }
    }

    fn merge(&self, incoming: &[Member]) {
        let incoming: Vec<Member> = incoming.iter().filter(|m| m.id != self.inner.id).cloned().collect();
        let (members, left) = {
            let mut members = self.inner.members.lock().expect("members");
            if !members::merge(&mut members, &incoming) {
                return;
            }
            let left: Vec<String> = members.iter().filter(|m| m.left).map(|m| m.id.clone()).collect();
            (members.clone(), left)
        };
        self.drop_links(|id| left.iter().any(|gone| gone == id));
        self.inner.unsaved.send_replace(members.clone());
        self.broadcast(&Message::Members(members));
    }

    async fn session(&self, stream: TlsStream<TcpStream>, peer: Member) {
        let serial = self.inner.serial.fetch_add(1, Ordering::Relaxed);
        let (queue, outgoing) = mpsc::channel(QUEUE);
        let (reader, mut writer) = split(stream);
        let writing = tokio::spawn(async move {
            let mut outgoing = outgoing;
            let mut ping = interval(PING_EVERY);
            loop {
                let message = tokio::select! {
                    next = outgoing.recv() => match next {
                        Some(message) => message,
                        None => break,
                    },
                    _ = ping.tick() => Message::Ping,
                };
                if wire::write(&mut writer, &message).await.is_err() {
                    break;
                }
            }
        });
        let link = Link { serial, queue, close: Arc::default() };
        let members = self.inner.members.lock().expect("members").clone();
        self.send(&link, Message::Members(members));
        for chunk in self.inner.host.active_bans().chunks(CHUNK) {
            self.send(&link, Message::Bans(chunk.to_vec()));
        }
        self.merge(std::slice::from_ref(&peer));
        if let Some(replaced) = self.inner.links.lock().expect("links").insert(peer.id.clone(), link.clone()) {
            replaced.close.notify_one();
        }
        info!("fleet: connected to server {} at {}", peer.id, peer.addr);
        self.listen(reader, &link, &peer.id).await;
        let mut links = self.inner.links.lock().expect("links");
        if links.get(&peer.id).is_some_and(|link| link.serial == serial) {
            links.remove(&peer.id);
            info!("fleet: lost server {}", peer.id);
        }
        drop(links);
        writing.abort();
    }

    async fn listen(&self, mut reader: ReadHalf<TlsStream<TcpStream>>, reply: &Link, peer: &str) {
        let mut budget = Budget::new();
        let mut stopping = self.inner.stopping.subscribe();
        loop {
            let message = tokio::select! {
                read = timeout(SILENCE, wire::read(&mut reader)) => match read {
                    Ok(Ok(message)) => message,
                    _ => break,
                },
                _ = stopping.wait_for(|stop| *stop) => break,
                _ = reply.close.notified() => break,
            };
            match message {
                Message::Ping => {}
                Message::Members(list) => self.merge(&members::told_by(peer, list)),
                Message::Bans(bans) => self.take_bans(bans, &mut budget, peer),
                Message::Ask { query, mut ips } => {
                    ips.truncate(MAX_IPS);
                    let found = ips.into_iter().filter_map(|ip| Some((ip, self.inner.host.known(ip)?))).collect();
                    self.send(reply, Message::Answer { query, found });
                }
                Message::Answer { query, found } => {
                    if let Some(asker) = self.inner.queries.lock().expect("queries").get(&query) {
                        let _ = asker.send(found.into_iter().take(MAX_IPS).collect());
                    }
                }
                Message::Found(found) => {
                    for (ip, info) in found.iter().take(MAX_IPS) {
                        self.inner.host.learn(*ip, info);
                    }
                }
                _ => break,
            }
        }
    }

    /// Imposes a peer's bans, but none of a fleet server and none past the budget.
    fn take_bans(&self, bans: Vec<Ban>, budget: &mut Budget, from: &str) {
        let servers: Vec<IpAddr> = self.inner.members.lock().expect("members").iter().map(|m| m.addr).collect();
        let counters = &self.inner.counters;
        Counters::add(&counters.bans_received, bans.len());
        for ban in bans {
            if servers.iter().any(|server| self.inner.host.covers(ban, *server)) {
                continue;
            }
            if budget.take() {
                self.inner.host.impose(ban, from);
            } else {
                Counters::add(&counters.bans_over_limit, 1);
            }
        }
    }
}

/// Writes the member list whenever it changes, the latest only.
async fn save_members(store: Store, mut unsaved: watch::Receiver<Vec<Member>>) {
    while unsaved.changed().await.is_ok() {
        let members = unsaved.borrow_and_update().clone();
        let store = store.clone();
        if let Ok(Err(e)) = tokio::task::spawn_blocking(move || store.save_members(&members)).await {
            warn!("fleet: {e}");
        }
    }
}
