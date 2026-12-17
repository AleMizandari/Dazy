//! The fleet in the proxy: what the shield bans goes to the other servers,
//! what they ban comes to the shield, and IP lookups are asked of them before
//! the provider.

use async_trait::async_trait;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use serde::Deserialize;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;
use waf_fleet::{Ban, Fleet, Store};
use waf_security::ipintel::{self, IpInfo, IpIntel};
use waf_shield::{SharedBan, Shield};

#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FleetConfig {
    /// The fleet's identity, authority and members.
    pub dir: String,
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], waf_fleet::DEFAULT_PORT))
}

struct Local {
    shield: Option<Arc<Shield>>,
    intel: Option<Arc<IpIntel>>,
}

fn shared(ban: Ban) -> SharedBan {
    SharedBan { addr: ban.addr, network: ban.network, secs: ban.secs }
}

fn ban(shared: SharedBan) -> Ban {
    Ban { addr: shared.addr, network: shared.network, secs: shared.secs }
}

impl waf_fleet::Host for Local {
    fn take_bans(&self) -> Vec<Ban> {
        self.shield.as_ref().map_or_else(Vec::new, |s| s.take_shared_bans().into_iter().map(ban).collect())
    }

    fn active_bans(&self) -> Vec<Ban> {
        self.shield.as_ref().map_or_else(Vec::new, |s| s.active_bans(Instant::now()).into_iter().map(ban).collect())
    }

    fn covers(&self, ban: Ban, addr: IpAddr) -> bool {
        self.shield.as_ref().is_some_and(|s| s.covers(shared(ban), addr))
    }

    fn impose(&self, ban: Ban, from: &str) {
        if let Some(shield) = &self.shield {
            shield.impose_shared(shared(ban), Instant::now(), u64::from_str_radix(from, 16).unwrap_or_default());
        }
    }

    fn known(&self, ip: IpAddr) -> Option<String> {
        Some(self.intel.as_ref()?.known(ip)?.encode())
    }

    fn learn(&self, ip: IpAddr, info: &str) {
        if let (Some(intel), Some(info)) = (&self.intel, IpInfo::decode(info)) {
            intel.learn(ip, info);
        }
    }
}

struct Peers(Fleet);

impl ipintel::Peers for Peers {
    fn ask(&self, ips: Vec<IpAddr>) -> ipintel::Answers<'_> {
        Box::pin(async move { self.0.ask(ips).await.into_iter().filter_map(|(ip, info)| Some((ip, IpInfo::decode(&info)?))).collect() })
    }

    fn tell(&self, found: &[(IpAddr, IpInfo)]) {
        self.0.tell(found.iter().map(|(ip, info)| (*ip, info.encode())).collect());
    }
}

pub fn load(cfg: &FleetConfig, shield: Option<Arc<Shield>>, intel: Option<Arc<IpIntel>>) -> Result<Fleet, String> {
    let host = Arc::new(Local { shield, intel: intel.clone() });
    let fleet = Fleet::load(Store::new(&cfg.dir), cfg.listen.port(), host).map_err(|e| format!("fleet: {e}"))?;
    if let Some(intel) = intel {
        intel.share_with(Arc::new(Peers(fleet.clone())));
    }
    Ok(fleet)
}

pub struct FleetService {
    pub fleet: Fleet,
    pub listen: SocketAddr,
}

#[async_trait]
impl BackgroundService for FleetService {
    async fn start(&self, shutdown: ShutdownWatch) {
        self.fleet.run(self.listen, shutdown).await
    }
}
