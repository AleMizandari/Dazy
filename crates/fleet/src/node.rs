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
use tokio::sync::{mpsc, watch, Semaphore};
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
    fn impose(&self, ban: Ban);
    fn known(&self, ip: IpAddr) -> Option<String>;
    fn learn(&self, ip: IpAddr, info: &str);
}

#[derive(Debug, Clone)]
pub struct Status {
    pub id: String,
    pub members: Vec<(Member, bool)>,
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
}

#[derive(Clone)]
struct Link {
    serial: u64,
    queue: mpsc::Sender<Message>,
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
        Ok(Self {
            inner: Arc::new(Inner {
                id: store.node()?.id,
                members: Mutex::new(store.members()?),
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
        Status { id: self.inner.id.clone(), members }
    }

    pub async fn run(&self, listen: SocketAddr, mut shutdown: watch::Receiver<bool>) {
        let listener = match listener(listen) {
            Ok(listener) => listener,
            Err(e) => return warn!("fleet: off, cannot listen on {listen}: {e}"),
        };
        info!("fleet: server {} on {listen}, {} other server(s) known", self.inner.id, self.others().len());
        let (mut dial, mut share) = (interval(DIAL_EVERY), interval(SHARE_EVERY));
        loop {
            tokio::select! {
                accepted = listener.accept() => if let Ok((stream, peer)) = accepted {
                    let fleet = self.clone();
                    tokio::spawn(async move { fleet.accept(stream, peer).await });
                },
                _ = dial.tick() => self.dial_missing(),
                _ = share.tick() => self.share_bans(),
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
        for link in &links {
            let _ = link.queue.try_send(Message::Ask { query, ips: ips.clone() });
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
        found.into_iter().collect()
    }

    /// Lookups this server paid for.
    pub fn tell(&self, found: Lookups) {
        if !found.is_empty() {
            self.broadcast(&Message::Found(found));
        }
    }

    /// Marks this server as gone, and tells the others.
    pub fn leave(&self) -> Result<(), String> {
        let members = {
            let mut members = self.inner.members.lock().expect("members");
            match members.iter_mut().find(|m| m.id == self.inner.id) {
                Some(me) => me.left = true,
                None => members.push(Member { id: self.inner.id.clone(), addr: IpAddr::from([0, 0, 0, 0]), port: self.inner.port, left: true }),
            }
            members.clone()
        };
        self.inner.store.save_members(&members)?;
        self.broadcast(&Message::Members(members));
        Ok(())
    }

    fn others(&self) -> Vec<Member> {
        let members = self.inner.members.lock().expect("members");
        members.iter().filter(|m| m.id != self.inner.id && !m.left).cloned().collect()
    }

    fn links(&self) -> Vec<Link> {
        self.inner.links.lock().expect("links").values().cloned().collect()
    }

    fn broadcast(&self, message: &Message) {
        for link in self.links() {
            if link.queue.try_send(message.clone()).is_err() {
                warn!("fleet: a server is not keeping up; a message to it was dropped");
            }
        }
    }

    fn share_bans(&self) {
        let bans = self.inner.host.take_bans();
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
            let member = tls.get_ref().1.peer_certificates().is_some();
            let mut tls = TlsStream::Server(tls);
            let first = wire::read(&mut tls).await.ok()?;
            Some((tls, member, first))
        };
        let Ok(Some((mut stream, member, first))) = timeout(HANDSHAKE, opening).await else { return };
        let ip = peer.ip().to_canonical();
        match first {
            Message::Join { secret, id, port } if !member => {
                let _ = timeout(HANDSHAKE, self.welcome(&mut stream, ip, secret, id, port)).await;
            }
            Message::Hello { id, port } if member => {
                drop(stranger);
                if !self.admits(&id) || wire::write(&mut stream, &self.hello()).await.is_err() {
                    return;
                }
                self.session(stream, Member { id, addr: ip, port, left: false }).await;
            }
            _ => {}
        }
    }

    fn admits(&self, id: &str) -> bool {
        let members = self.inner.members.lock().expect("members");
        id != self.inner.id && !members.iter().any(|m| m.id == id && m.left)
    }

    async fn welcome<S: AsyncRead + AsyncWrite + Unpin>(&self, stream: &mut S, ip: IpAddr, secret: [u8; 32], id: String, port: u16) {
        let fresh = crate::is_id(&id) && !self.inner.members.lock().expect("members").iter().any(|m| m.id == id) && id != self.inner.id;
        let invited = fresh && self.inner.store.invitations(|outstanding| outstanding.redeem(&secret)).unwrap_or(false);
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
        self.inner.links.lock().expect("links").retain(|id, _| !left.contains(id));
        if let Err(e) = self.inner.store.save_members(&members) {
            warn!("fleet: {e}");
        }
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
        let members = self.inner.members.lock().expect("members").clone();
        let _ = queue.try_send(Message::Members(members));
        for chunk in self.inner.host.active_bans().chunks(CHUNK) {
            let _ = queue.try_send(Message::Bans(chunk.to_vec()));
        }
        self.merge(std::slice::from_ref(&peer));
        self.inner.links.lock().expect("links").insert(peer.id.clone(), Link { serial, queue: queue.clone() });
        info!("fleet: connected to server {} at {}", peer.id, peer.addr);
        self.listen(reader, &queue).await;
        let mut links = self.inner.links.lock().expect("links");
        if links.get(&peer.id).is_some_and(|link| link.serial == serial) {
            links.remove(&peer.id);
            info!("fleet: lost server {}", peer.id);
        }
        drop(links);
        writing.abort();
    }

    async fn listen(&self, mut reader: ReadHalf<TlsStream<TcpStream>>, reply: &mpsc::Sender<Message>) {
        let mut budget = Budget::new();
        let mut dropped = 0usize;
        let mut stopping = self.inner.stopping.subscribe();
        loop {
            let message = tokio::select! {
                read = timeout(SILENCE, wire::read(&mut reader)) => match read {
                    Ok(Ok(message)) => message,
                    _ => break,
                },
                _ = stopping.wait_for(|stop| *stop) => break,
            };
            match message {
                Message::Ping => {}
                Message::Members(list) => self.merge(&list),
                Message::Bans(bans) => dropped += self.take_bans(bans, &mut budget),
                Message::Ask { query, mut ips } => {
                    ips.truncate(MAX_IPS);
                    let found = ips.into_iter().filter_map(|ip| Some((ip, self.inner.host.known(ip)?))).collect();
                    let _ = reply.try_send(Message::Answer { query, found });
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
        if dropped > 0 {
            warn!("fleet: {dropped} bans from one server were over its limit and not applied");
        }
    }

    /// Imposes a peer's bans, but none of a fleet server and none past the budget; returns how many were dropped.
    fn take_bans(&self, bans: Vec<Ban>, budget: &mut Budget) -> usize {
        let servers: Vec<IpAddr> = self.inner.members.lock().expect("members").iter().map(|m| m.addr).collect();
        let mut dropped = 0;
        for ban in bans {
            if servers.iter().any(|server| self.inner.host.covers(ban, *server)) {
                continue;
            }
            if budget.take() {
                self.inner.host.impose(ban);
            } else {
                dropped += 1;
            }
        }
        dropped
    }
}
