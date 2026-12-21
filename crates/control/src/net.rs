//! How agents talk: one TLS connection per pair, where both show their fleet
//! certificate, carrying requests and their replies in turn, each in a frame
//! of four bytes of length and then JSON.

use crate::state::{Command, Outcome};
use crate::{Cluster, Members, PeerStatus, Raft, TypeConfig};
use openraft::error::{NetworkError, RPCError, ReplicationClosed, StreamingError, Unreachable};
use openraft::network::v2::RaftNetworkV2;
use openraft::network::{RPCOption, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendError, AppendResult, ConflictHint, SnapshotResponse, VoteRequest, VoteResponse,
};
use openraft::type_config::alias::{LogIdOf, SnapshotMetaOf, SnapshotOf, VoteOf};
use openraft::{BasicNode, OptionalSend, Snapshot};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::io::{self, Cursor};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

const MAX_FRAME: usize = 16 << 20;
const CONNECT: Duration = Duration::from_secs(5);
/// A connection that says nothing for this long is closed.
const IDLE: Duration = Duration::from_secs(120);

#[derive(Serialize, Deserialize)]
pub enum Request {
    Hello,
    Append(AppendEntriesRequest<TypeConfig>),
    Vote(VoteRequest<TypeConfig>),
    PreVote(VoteRequest<TypeConfig>),
    Snapshot(VoteOf<TypeConfig>, SnapshotMetaOf<TypeConfig>, Vec<u8>),
    Propose(Box<Command>),
    /// A question for the server itself, not for the fleet's state: what its
    /// proxy counted, say. Answered by what the agent set with `Node::answer_with`.
    Ask(String),
}

#[derive(Serialize, Deserialize)]
pub enum Reply {
    Hello(PeerStatus),
    Append(AppendReply),
    Vote(VoteResponse<TypeConfig>),
    Snapshot(SnapshotResponse<TypeConfig>),
    Proposed(Result<Outcome, String>),
    Answered(Result<serde_json::Value, String>),
    Refused(String),
}

#[derive(Serialize, Deserialize)]
pub enum AppendReply {
    Accepted(Option<LogIdOf<TypeConfig>>),
    Conflict { log_id: LogIdOf<TypeConfig>, hint: Option<Vec<LogIdOf<TypeConfig>>> },
    HigherVote(VoteOf<TypeConfig>),
}

impl From<AppendResult<TypeConfig>> for AppendReply {
    fn from(result: AppendResult<TypeConfig>) -> Self {
        match result {
            Ok(log_id) => Self::Accepted(log_id),
            Err(AppendError::Conflict { log_id, hint }) => Self::Conflict { log_id, hint: hint.map(|h| h.log_ids) },
            Err(AppendError::HigherVote(vote)) => Self::HigherVote(vote),
        }
    }
}

impl From<AppendReply> for AppendResult<TypeConfig> {
    fn from(reply: AppendReply) -> Self {
        match reply {
            AppendReply::Accepted(log_id) => Ok(log_id),
            AppendReply::Conflict { log_id, hint } => Err(AppendError::Conflict { log_id, hint: hint.map(ConflictHint::new) }),
            AppendReply::HigherVote(vote) => Err(AppendError::HigherVote(vote)),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Frame<T> {
    cluster: u64,
    body: T,
}

async fn write<T: Serialize>(stream: &mut (impl AsyncWrite + Unpin), value: &T) -> io::Result<()> {
    let body = serde_json::to_vec(value).map_err(io::Error::other)?;
    if body.len() > MAX_FRAME {
        return Err(io::Error::other(format!("a message of {} bytes", body.len())));
    }
    stream.write_u32(body.len() as u32).await?;
    stream.write_all(&body).await?;
    stream.flush().await
}

async fn read<T: DeserializeOwned>(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<T> {
    let len = stream.read_u32().await? as usize;
    if len > MAX_FRAME {
        return Err(io::Error::other(format!("a message of {len} bytes")));
    }
    let mut body = vec![0; len];
    stream.read_exact(&mut body).await?;
    serde_json::from_slice(&body).map_err(io::Error::other)
}

pub fn hex(id: u64) -> String {
    format!("{id:016x}")
}

/// One server's end of the conversation with another.
pub struct Client {
    target: u64,
    addr: String,
    connector: TlsConnector,
    cluster: Cluster,
    stream: Option<TlsStream<TcpStream>>,
}

impl Client {
    pub fn new(target: u64, addr: String, connector: TlsConnector, cluster: Cluster) -> Self {
        Self { target, addr, connector, cluster, stream: None }
    }

    async fn connect(&self) -> io::Result<TlsStream<TcpStream>> {
        let name = rustls::pki_types::ServerName::try_from(waf_fleet::server_name(&hex(self.target))).map_err(io::Error::other)?;
        let stream = TcpStream::connect(&self.addr).await?;
        stream.set_nodelay(true)?;
        Ok(TlsStream::Client(self.connector.connect(name, stream).await?))
    }

    pub async fn call(&mut self, request: Request, limit: Duration) -> io::Result<Reply> {
        let exchange = async {
            if self.stream.is_none() {
                self.stream = Some(timeout(CONNECT, self.connect()).await.map_err(|_| io::Error::other("timed out"))??);
            }
            let stream = self.stream.as_mut().expect("connected");
            write(stream, &Frame { cluster: self.cluster.get(), body: request }).await?;
            read::<Reply>(stream).await
        };
        let reply = timeout(limit, exchange).await.unwrap_or_else(|_| Err(io::Error::other("no answer in time")));
        if reply.is_err() {
            self.stream = None;
        }
        reply
    }

    async fn rpc(&mut self, request: Request, option: &RPCOption) -> Result<Reply, RPCError<TypeConfig>> {
        match self.call(request, option.soft_ttl()).await {
            Ok(Reply::Refused(reason)) => Err(RPCError::Network(NetworkError::from_string(reason))),
            Ok(reply) => Ok(reply),
            Err(e) => Err(RPCError::Unreachable(Unreachable::new(&e))),
        }
    }
}

fn unexpected() -> RPCError<TypeConfig> {
    RPCError::Network(NetworkError::from_string("an unexpected reply".to_string()))
}

impl RaftNetworkV2<TypeConfig> for Client {
    type SnapshotData = Cursor<Vec<u8>>;

    async fn append_entries(&mut self, rpc: AppendEntriesRequest<TypeConfig>, option: RPCOption) -> Result<AppendResult<TypeConfig>, RPCError<TypeConfig>> {
        match self.rpc(Request::Append(rpc), &option).await? {
            Reply::Append(reply) => Ok(reply.into()),
            _ => Err(unexpected()),
        }
    }

    async fn vote(&mut self, rpc: VoteRequest<TypeConfig>, option: RPCOption) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        match self.rpc(Request::Vote(rpc), &option).await? {
            Reply::Vote(reply) => Ok(reply),
            _ => Err(unexpected()),
        }
    }

    async fn pre_vote(&mut self, rpc: VoteRequest<TypeConfig>, option: RPCOption) -> Result<VoteResponse<TypeConfig>, RPCError<TypeConfig>> {
        match self.rpc(Request::PreVote(rpc), &option).await? {
            Reply::Vote(reply) => Ok(reply),
            _ => Err(unexpected()),
        }
    }

    async fn full_snapshot(
        &mut self,
        vote: VoteOf<TypeConfig>,
        snapshot: SnapshotOf<TypeConfig, Cursor<Vec<u8>>>,
        cancel: impl Future<Output = ReplicationClosed> + OptionalSend + 'static,
        option: RPCOption,
    ) -> Result<SnapshotResponse<TypeConfig>, StreamingError<TypeConfig>> {
        let request = Request::Snapshot(vote, snapshot.meta, snapshot.snapshot.into_inner());
        tokio::select! {
            closed = cancel => Err(StreamingError::Closed(closed)),
            reply = self.rpc(request, &option) => match reply? {
                Reply::Snapshot(reply) => Ok(reply),
                _ => Err(unexpected().into()),
            },
        }
    }
}

#[derive(Clone)]
pub struct Network {
    pub connector: TlsConnector,
    pub cluster: Cluster,
}

impl RaftNetworkFactory<TypeConfig> for Network {
    type Network = Client;

    async fn new_client(&mut self, target: u64, node: &BasicNode) -> Client {
        Client::new(target, node.addr.clone(), self.connector.clone(), self.cluster.clone())
    }
}

/// What the server side needs, besides Raft.
pub struct Server {
    pub raft: Raft,
    pub acceptor: TlsAcceptor,
    pub cluster: Cluster,
    pub members: Members,
    pub status: watch::Receiver<PeerStatus>,
    pub propose: Arc<dyn Fn(Command) -> futures_util::future::BoxFuture<'static, Result<Outcome, String>> + Send + Sync>,
    pub answer: crate::Answerer,
}

impl Server {
    pub async fn run(self: Arc<Self>, listener: TcpListener) {
        loop {
            let Ok((stream, peer)) = listener.accept().await else { continue };
            let server = self.clone();
            tokio::spawn(async move {
                if let Err(e) = server.session(stream).await {
                    log::debug!("control: {peer}: {e}");
                }
            });
        }
    }

    /// The member whose certificate the other side showed.
    fn member(&self, stream: &TlsStream<TcpStream>) -> Option<u64> {
        let (_, tls) = stream.get_ref();
        let cert = tls.peer_certificates()?.first()?;
        self.members.ids().into_iter().find(|id| waf_fleet::certifies(cert, &hex(*id)))
    }

    async fn session(&self, stream: TcpStream) -> io::Result<()> {
        stream.set_nodelay(true)?;
        let mut stream = TlsStream::Server(timeout(CONNECT, self.acceptor.accept(stream)).await.map_err(|_| io::Error::other("handshake timed out"))??);
        let peer = self.member(&stream).ok_or_else(|| io::Error::other("not a member of this fleet"))?;
        loop {
            let frame: Frame<Request> = timeout(IDLE, read(&mut stream)).await.map_err(|_| io::Error::other("idle"))??;
            if !self.members.ids().contains(&peer) {
                return Err(io::Error::other(format!("server {} is no longer a member", hex(peer))));
            }
            let reply = self.handle(frame).await;
            write(&mut stream, &reply).await?;
        }
    }

    async fn handle(&self, frame: Frame<Request>) -> Reply {
        if let Request::Hello = frame.body {
            return Reply::Hello(self.status.borrow().clone());
        }
        let adopting = matches!(frame.body, Request::Append(_) | Request::Snapshot(..));
        if let Err(e) = self.cluster.accept(frame.cluster, adopting) {
            return Reply::Refused(e);
        }
        let refused = |e: &dyn std::fmt::Display| Reply::Refused(e.to_string());
        match frame.body {
            Request::Hello => unreachable!(),
            Request::Append(rpc) => self.raft.append_entries(rpc).await.map_or_else(|e| refused(&e), |r| Reply::Append(r.into())),
            Request::Vote(rpc) => self.raft.vote(rpc).await.map_or_else(|e| refused(&e), Reply::Vote),
            Request::PreVote(rpc) => self.raft.pre_vote(rpc).await.map_or_else(|e| refused(&e), Reply::Vote),
            Request::Snapshot(vote, meta, data) => {
                let snapshot = Snapshot { meta, snapshot: Cursor::new(data) };
                self.raft.install_full_snapshot(vote, snapshot).await.map_or_else(|e| refused(&e), Reply::Snapshot)
            }
            Request::Propose(command) => Reply::Proposed((self.propose)(*command).await),
            Request::Ask(question) => {
                let answer = self.answer.read().unwrap_or_else(|e| e.into_inner()).clone();
                Reply::Answered(match answer {
                    Some(answer) => answer(question).await,
                    None => Err("this server answers no questions yet".into()),
                })
            }
        }
    }
}
