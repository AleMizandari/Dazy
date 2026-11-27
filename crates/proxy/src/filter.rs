//! L4 admission control: what is asked of a connection right after it is
//! accepted, before any TLS or HTTP work is spent on it.

use std::collections::HashSet;
use std::net::IpAddr;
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

impl Admission {
    /// Why the connection is not taken, if it is not. Whoever asks resets it:
    /// Pingora's own filter can only close, and a closed connection waits in
    /// the kernel for an answer that a flood's clients never send.
    pub fn refuses(&self, ip: IpAddr) -> Option<&'static str> {
        let ip = ip.to_canonical();
        let refused = if self.blocked.contains(&ip) {
            "blocked-ip"
        } else if self.shield.as_ref().is_some_and(|shield| !shield.should_accept(ip, std::time::Instant::now())) {
            "shield"
        } else {
            return None;
        };
        if let Some(stats) = &self.stats {
            stats.connection_refused(refused);
        }
        Some(refused)
    }
}
