//! L4 admission control: runs right after accept(), before any TLS or HTTP work is spent.

use async_trait::async_trait;
use pingora::listeners::ConnectionFilter;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use waf_shield::Shield;
use waf_stats::Stats;

/// Refuses blocked addresses, and whatever the shield refuses: banned clients,
/// and connections opened faster than an address or its network may.
#[derive(Debug)]
pub struct Admission {
    pub blocked: HashSet<IpAddr>,
    pub shield: Option<Arc<Shield>>,
    pub stats: Option<Arc<Stats>>,
}

#[async_trait]
impl ConnectionFilter for Admission {
    async fn should_accept(&self, addr: Option<&SocketAddr>) -> bool {
        let Some(ip) = addr.map(|a| a.ip().to_canonical()) else {
            return true;
        };
        let refused = if self.blocked.contains(&ip) {
            "blocked-ip"
        } else if self.shield.as_ref().is_some_and(|shield| !shield.should_accept(ip, std::time::Instant::now())) {
            "shield"
        } else {
            return true;
        };
        if let Some(stats) = &self.stats {
            stats.connection_refused(refused);
        }
        false
    }
}
