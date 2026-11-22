//! L4 admission control: runs right after accept(), before any TLS or HTTP work is spent.

use async_trait::async_trait;
use pingora::listeners::ConnectionFilter;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

#[derive(Debug)]
pub struct IpBlocklist(pub HashSet<IpAddr>);

#[async_trait]
impl ConnectionFilter for IpBlocklist {
    async fn should_accept(&self, addr: Option<&SocketAddr>) -> bool {
        addr.map_or(true, |a| !self.0.contains(&a.ip().to_canonical()))
    }
}
