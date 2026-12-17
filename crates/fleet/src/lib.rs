//! Dazy servers working as one fleet: they share bans and IP lookups over
//! TLS connections between their public addresses, with every server's
//! certificate signed by the fleet's own authority. A new server joins with a
//! one-time invitation from any server already in the fleet.

mod identity;
mod invite;
mod members;
mod node;
mod store;
mod wire;

pub use invite::Invite;
pub use node::{Counts, Fleet, Host, Status, SHARED_ENV};
pub use store::{Node, Store};
pub use wire::{Ban, Member, Welcome};

use identity::Authority;
use std::net::SocketAddr;
use tokio::net::TcpStream;
use tokio::time::timeout;
use wire::Message;

pub use identity::{certifies, server_name};

pub const DEFAULT_PORT: u16 = 7700;

/// TLS for another service between the fleet's servers, on which both sides
/// show their fleet certificate.
pub fn members_tls(store: &Store) -> Result<(rustls::ServerConfig, rustls::ClientConfig), String> {
    let (authority, identity) = (store.authority()?, store.identity()?);
    Ok((identity::members_only_config(&identity, &authority)?, identity::client_config(&identity, &authority)?))
}
const JOIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

pub fn new_id() -> Result<String, String> {
    let mut bytes = [0u8; 8];
    getrandom::getrandom(&mut bytes).map_err(|e| e.to_string())?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn is_id(id: &str) -> bool {
    id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Starts a fleet of one: this server, and a new authority.
pub fn found(store: &Store) -> Result<Node, String> {
    let node = Node { id: new_id()? };
    let authority = Authority::create()?;
    store.save_authority(&authority)?;
    store.save_identity(&authority.issue(&node.id)?)?;
    store.save_node(&node)?;
    store.save_members(&[])?;
    Ok(node)
}

/// A new invitation, good once, for an hour.
pub fn invite(store: &Store) -> Result<Invite, String> {
    let invite = Invite::new(store.authority()?.fingerprint()?)?;
    store.invitations(|outstanding| outstanding.add(&invite))?;
    Ok(invite)
}

/// Asks the server at `inviter` to let this one in.
pub async fn join(inviter: SocketAddr, invite: &Invite, id: &str, port: u16) -> Result<Welcome, String> {
    let config = identity::join_config(invite.authority)?;
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
    let name = rustls::pki_types::ServerName::try_from(identity::ANY_MEMBER).expect("a valid name");
    let exchange = async {
        let stream = TcpStream::connect(inviter).await.map_err(|e| format!("cannot reach {inviter}: {e}"))?;
        let mut stream = connector.connect(name, stream).await.map_err(|e| format!("{inviter}: {e}"))?;
        let request = Message::Join { secret: invite.secret, id: id.to_string(), port };
        wire::write(&mut stream, &request).await.map_err(|e| e.to_string())?;
        wire::read(&mut stream).await.map_err(|e| format!("{inviter} closed the connection: {e}"))
    };
    match timeout(JOIN_TIMEOUT, exchange).await.map_err(|_| format!("{inviter} did not answer"))?? {
        Message::Welcome(welcome) => Ok(*welcome),
        Message::Refused(reason) => Err(reason),
        other => Err(format!("unexpected answer: {other:?}")),
    }
}

/// Keeps what joining gave this server: the authority, its own certificate,
/// and the members, the inviter first.
pub fn settle(store: &Store, id: &str, invite: &Invite, inviter: SocketAddr, welcome: &Welcome) -> Result<(), String> {
    let authority = Authority { cert: welcome.authority_cert.clone(), key: welcome.authority_key.clone() };
    if authority.fingerprint()? != invite.authority {
        return Err("the inviting server sent another fleet's authority".into());
    }
    let inviting = Member { id: welcome.inviter.clone(), addr: inviter.ip().to_canonical(), port: inviter.port(), left: false };
    let others = welcome.members.iter().filter(|m| m.id != id && m.id != welcome.inviter).cloned();
    let members: Vec<Member> = std::iter::once(inviting).chain(others).collect();
    store.save_authority(&authority)?;
    store.save_identity(&authority.issue(id)?)?;
    store.save_node(&Node { id: id.to_string() })?;
    store.save_members(&members)
}
