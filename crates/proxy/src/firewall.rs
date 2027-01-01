//! The shield's bans of clients (an IPv4 address, an IPv6 /64) in the kernel's
//! firewall (nftables): a banned client's
//! packets to the proxy's ports are dropped as they arrive, before connection
//! tracking and the TCP handshake, instead of the shield refusing each
//! connection after the kernel has set it up. The shield stays the authority:
//! whatever the firewall has not caught up with, it still refuses.
//!
//! The proxy keeps a table of its own, made afresh at start and removed at
//! shutdown, unless a newer instance has made it again by then; only its listening ports are filtered, so a ban never reaches
//! anything else on the machine (SSH included). Needs the `nft` command and
//! CAP_NET_ADMIN.
//!
//! With `xdp`, bans are dropped earlier still, at the network card (see
//! `waf_xdp`), and the table is not made. Until the program can be attached
//! (an instance being upgraded still holds the card) bans go to the table,
//! and the program is tried again.

use async_trait::async_trait;
use log::{info, warn};
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use serde::Deserialize;
use std::fmt::Write as _;
use std::io::Write as _;
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use waf_shield::{BanChange, Shield};
use waf_xdp::Dropper;

/// How often attaching the XDP program is tried again after it failed.
const XDP_RETRY: Duration = Duration::from_secs(10);

#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct FirewallConfig {
    /// The nft command.
    pub nft: String,
    /// The proxy's table, in the inet family. Replaced at start.
    pub table: String,
    /// Network interfaces to drop banned clients at with XDP, before the
    /// kernel spends anything on their packets, instead of in the table.
    /// Empty: the table only.
    pub xdp: Vec<String>,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self { nft: "nft".into(), table: "waf".into(), xdp: Vec::new() }
    }
}

impl FirewallConfig {
    pub fn validate(&self) -> Result<(), String> {
        let name_ok = !self.table.is_empty() && self.table.len() <= 32 && self.table.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !name_ok {
            return Err("firewall: `table` must be 1 to 32 letters, digits or _".into());
        }
        if let Some(bad) = self.xdp.iter().find(|name| name.is_empty() || name.len() > 15 || name.contains(['/', '\0']) || name.chars().any(char::is_whitespace)) {
            return Err(format!("firewall: `xdp` names a network interface, not {bad:?}"));
        }
        Ok(())
    }
}

/// The set a banned client goes in, and the element that stands for it. The
/// shield bans IPv4 addresses and IPv6 /64s: a /64 is kept as its first
/// address and matched under a mask, which needs no interval set (those refuse
/// an element that overlaps one already there). Anything else is not a client's
/// ban and is left to the shield.
fn set_of(addr: IpAddr, prefix: u8) -> Option<(&'static str, String)> {
    match (addr, prefix) {
        (IpAddr::V4(a), 32) => Some(("a4", a.to_string())),
        (IpAddr::V6(a), 64) => Some(("c6", a.to_string())),
        _ => None,
    }
}

/// Makes the table afresh: its sets of banned addresses and networks, and the
/// chain that drops what comes from them to `ports`.
fn setup_script(table: &str, chain: &str, ports: &[u16]) -> String {
    let ports = ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
    format!(
        "add table inet {table}\n\
         delete table inet {table}\n\
         table inet {table} {{\n\
         \tset a4 {{ type ipv4_addr; flags timeout; }}\n\
         \tset c6 {{ type ipv6_addr; flags timeout; }}\n\
         \tchain {chain} {{\n\
         \t\ttype filter hook prerouting priority raw; policy accept;\n\
         \t\tmeta l4proto != tcp accept\n\
         \t\ttcp dport != {{ {ports} }} accept\n\
         \t\tip saddr @a4 counter drop\n\
         \t\tip6 saddr & ffff:ffff:ffff:ffff:: @c6 counter drop\n\
         \t}}\n\
         }}\n"
    )
}

/// What the changes do to the table. A ban already there keeps its first
/// timeout. A ban to lift may have run out already, and deleting what is not
/// there would fail the whole script, new bans included: it is added first.
/// (`destroy` says the same in one line, but only since nftables 1.0.7.)
fn changes_script(table: &str, changes: &[BanChange]) -> String {
    let mut out = String::new();
    for change in changes {
        let (BanChange::Imposed { addr, prefix, .. } | BanChange::Lifted { addr, prefix }) = *change;
        let Some((set, elem)) = set_of(addr, prefix) else { continue };
        let _ = match *change {
            BanChange::Imposed { secs, .. } => writeln!(out, "add element inet {table} {set} {{ {elem} timeout {}s }}", secs.max(1)),
            BanChange::Lifted { .. } => writeln!(out, "add element inet {table} {set} {{ {elem} timeout 1s }}\ndelete element inet {table} {set} {{ {elem} }}"),
        };
    }
    out
}

fn run(nft: &str, script: &str) -> Result<(), String> {
    let mut child = Command::new(nft)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("run {nft}: {e}"))?;
    child.stdin.take().expect("piped").write_all(script.as_bytes()).map_err(|e| format!("{nft}: {e}"))?;
    let out = child.wait_with_output().map_err(|e| format!("{nft}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("{nft}: {}", String::from_utf8_lossy(&out.stderr).trim()))
    }
}

/// Keeps the kernel's drop list in step with the shield's bans, once a second.
pub struct Firewall {
    pub cfg: FirewallConfig,
    pub shield: Arc<Shield>,
    /// The proxy's listening ports.
    pub ports: Vec<u16>,
}

/// Where banned clients' packets are dropped.
enum Kernel {
    Xdp(Box<Dropper>),
    Table,
    /// Neither: the shield refuses banned clients itself.
    Off,
}

impl Firewall {
    async fn apply(&self, script: String) -> Result<(), String> {
        let nft = self.cfg.nft.clone();
        tokio::task::spawn_blocking(move || run(&nft, &script)).await.map_err(|e| e.to_string())?
    }

    /// The XDP program on the configured interfaces, with every ban in force.
    fn attach_xdp(&self) -> Result<Dropper, String> {
        let mut dropper = Dropper::attach(&self.cfg.xdp, &self.ports, self.shield.config().capacity.bans)?;
        for ban in self.shield.active_bans(Instant::now()).into_iter().filter(|ban| !ban.network) {
            dropper.ban(ban.addr, if ban.addr.is_ipv4() { 32 } else { 64 }, u64::from(ban.secs))?;
        }
        if !dropper.generic.is_empty() {
            warn!("firewall: the drivers of {:?} cannot run XDP; the kernel runs it, at a higher cost per packet", dropper.generic);
        }
        info!("firewall: banned clients are dropped by XDP on {:?}, ports {:?}", self.cfg.xdp, self.ports);
        Ok(dropper)
    }

    async fn make_table(&self, chain: &str) -> Kernel {
        let table = &self.cfg.table;
        match self.apply(setup_script(table, chain, &self.ports)).await {
            Ok(()) => {
                info!("firewall: banned clients are dropped in table inet {table}, ports {:?}", self.ports);
                Kernel::Table
            }
            Err(e) => {
                warn!("firewall: the table could not be made ({e}); the shield refuses banned clients itself");
                Kernel::Off
            }
        }
    }

    async fn remove_table(&self, chain: &str) {
        let table = &self.cfg.table;
        // one transaction: it fails, and removes nothing, when the chain is another instance's
        if let Err(e) = self.apply(format!("flush chain inet {table} {chain}\ndelete table inet {table}\n")).await {
            info!("firewall: table inet {table} left in place: {e}");
        }
    }

    async fn apply_changes(&self, kernel: &mut Kernel, changes: &[BanChange]) -> Result<(), String> {
        match kernel {
            Kernel::Xdp(dropper) => changes.iter().try_for_each(|change| match *change {
                BanChange::Imposed { addr, prefix, secs } => dropper.ban(addr, prefix, secs),
                BanChange::Lifted { addr, prefix } => {
                    dropper.lift(addr, prefix);
                    Ok(())
                }
            }),
            Kernel::Table => self.apply(changes_script(&self.cfg.table, changes)).await,
            Kernel::Off => Ok(()),
        }
    }
}

#[async_trait]
impl BackgroundService for Firewall {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let chain = format!("banned_{}", std::process::id());
        // starts the shield's record of its bans
        self.shield.take_ban_changes();
        let wants_xdp = !self.cfg.xdp.is_empty();
        let mut kernel = match wants_xdp.then(|| self.attach_xdp()) {
            Some(Ok(dropper)) => Kernel::Xdp(Box::new(dropper)),
            Some(Err(e)) => {
                warn!("firewall: XDP could not be attached ({e}); tried again every {}s, the table meanwhile", XDP_RETRY.as_secs());
                self.make_table(&chain).await
            }
            None => match self.make_table(&chain).await {
                Kernel::Off => return,
                made => made,
            },
        };
        let (mut added, mut lifted, mut failed) = (0usize, 0usize, 0usize);
        let (mut summed, mut tried, mut dropped) = (Instant::now(), Instant::now(), 0u64);
        loop {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                _ = shutdown.changed() => break,
            }
            let changes = self.shield.take_ban_changes();
            if !changes.is_empty() {
                let imposed = changes.iter().filter(|c| matches!(c, BanChange::Imposed { .. })).count();
                match self.apply_changes(&mut kernel, &changes).await {
                    Ok(()) => {
                        added += imposed;
                        lifted += changes.len() - imposed;
                    }
                    Err(e) => {
                        // said once a minute at most, below
                        if failed == 0 {
                            warn!("firewall: bans not applied: {e}");
                        }
                        failed += changes.len();
                    }
                }
            }
            if wants_xdp && !matches!(kernel, Kernel::Xdp(_)) && tried.elapsed() >= XDP_RETRY {
                tried = Instant::now();
                if let Ok(dropper) = self.attach_xdp() {
                    if matches!(kernel, Kernel::Table) {
                        self.remove_table(&chain).await;
                    }
                    kernel = Kernel::Xdp(Box::new(dropper));
                }
            }
            if summed.elapsed() >= Duration::from_secs(60) {
                let now_dropped = match &kernel {
                    Kernel::Xdp(dropper) => dropper.dropped(),
                    _ => dropped,
                };
                if added + lifted + failed > 0 || now_dropped > dropped {
                    info!(
                        "firewall: {added} bans added, {lifted} lifted, {failed} not applied, {} packets dropped by XDP in the last {}s",
                        now_dropped - dropped,
                        summed.elapsed().as_secs()
                    );
                }
                (added, lifted, failed, dropped) = (0, 0, 0, now_dropped);
                summed = Instant::now();
            }
        }
        if matches!(kernel, Kernel::Table) {
            self.remove_table(&chain).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn the_table_filters_only_the_proxy_s_ports() {
        let script = setup_script("waf", "banned_7", &[80, 443]);
        assert!(script.contains("chain banned_7 {"));
        assert!(script.starts_with("add table inet waf\ndelete table inet waf\ntable inet waf {"));
        // without the first, UDP and ping, which have no TCP port, would reach the drops
        assert!(script.contains("meta l4proto != tcp accept\n\t\ttcp dport != { 80, 443 } accept\n\t\tip saddr"));
        assert!(script.contains("type filter hook prerouting priority raw; policy accept;"));
        assert!(script.contains("set a4 {") && script.contains("ip saddr @a4 counter drop"));
        assert!(script.contains("set c6 {") && script.contains("ip6 saddr & ffff:ffff:ffff:ffff:: @c6 counter drop"));
        assert!(!script.contains("interval"));
    }

    #[test]
    fn bans_go_to_their_set() {
        let script = changes_script(
            "waf",
            &[
                BanChange::Imposed { addr: ip("192.0.2.1"), prefix: 32, secs: 60 },
                BanChange::Imposed { addr: ip("2001:db8:1:2::"), prefix: 64, secs: 0 },
                // not a client's ban: left to the shield
                BanChange::Imposed { addr: ip("198.51.100.0"), prefix: 24, secs: 120 },
                BanChange::Imposed { addr: ip("2001:db8:1::"), prefix: 48, secs: 21600 },
                BanChange::Lifted { addr: ip("192.0.2.1"), prefix: 32 },
                BanChange::Lifted { addr: ip("2001:db8:1:2::"), prefix: 64 },
            ],
        );
        assert_eq!(
            script,
            "add element inet waf a4 { 192.0.2.1 timeout 60s }\n\
             add element inet waf c6 { 2001:db8:1:2:: timeout 1s }\n\
             add element inet waf a4 { 192.0.2.1 timeout 1s }\n\
             delete element inet waf a4 { 192.0.2.1 }\n\
             add element inet waf c6 { 2001:db8:1:2:: timeout 1s }\n\
             delete element inet waf c6 { 2001:db8:1:2:: }\n"
        );
    }

    #[test]
    fn table_names_are_checked() {
        assert!(FirewallConfig::default().validate().is_ok());
        for bad in ["", "waf; flush ruleset", "a b", &"x".repeat(33)] {
            assert!(FirewallConfig { table: bad.to_string(), ..Default::default() }.validate().is_err(), "{bad}");
        }
    }
}
