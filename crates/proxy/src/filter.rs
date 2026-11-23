//! L4 admission control: runs right after accept(), before any TLS or HTTP work is spent.

use async_trait::async_trait;
use pingora::listeners::ConnectionFilter;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use waf_shield::Shield;

/// Refuses blocked addresses, and whatever the shield refuses: banned clients,
/// and connections opened faster than an address or its network may.
#[derive(Debug)]
pub struct Admission {
    pub blocked: HashSet<IpAddr>,
    pub shield: Option<Arc<Shield>>,
}

#[async_trait]
impl ConnectionFilter for Admission {
    async fn should_accept(&self, addr: Option<&SocketAddr>) -> bool {
        let Some(ip) = addr.map(|a| a.ip().to_canonical()) else {
            return true;
        };
        !self.blocked.contains(&ip) && self.shield.as_ref().is_none_or(|shield| shield.should_accept(ip, std::time::Instant::now()))
    }
}
