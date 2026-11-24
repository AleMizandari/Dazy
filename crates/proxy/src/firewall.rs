//! The shield's bans in the kernel's firewall (nftables): a banned client's
//! packets to the proxy's ports are dropped as they arrive, before connection
//! tracking and the TCP handshake, instead of the shield refusing each
//! connection after the kernel has set it up. The shield stays the authority:
//! whatever the firewall has not caught up with, it still refuses.
//!
//! The proxy keeps a table of its own, made afresh at start and removed at
//! shutdown; only its listening ports are filtered, so a ban never reaches
//! anything else on the machine (SSH included). Needs the `nft` command and
//! CAP_NET_ADMIN.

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

#[derive(Debug, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct FirewallConfig {
    /// The nft command.
    pub nft: String,
    /// The proxy's table, in the inet family. Replaced at start.
    pub table: String,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self { nft: "nft".into(), table: "waf".into() }
    }
}

impl FirewallConfig {
    pub fn validate(&self) -> Result<(), String> {
        let name_ok = !self.table.is_empty() && self.table.len() <= 32 && self.table.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !name_ok {
            return Err("firewall: `table` must be 1 to 32 letters, digits or _".into());
        }
        Ok(())
    }
}

/// The set an address or network goes in: addresses and networks apart, so
/// that a network never overlaps an address in a set that holds intervals.
fn set_of(addr: IpAddr, prefix: u8) -> (&'static str, String) {
    match (addr, prefix) {
        (IpAddr::V4(a), 32) => ("a4", a.to_string()),
        (IpAddr::V4(a), p) => ("n4", format!("{a}/{p}")),
        (IpAddr::V6(a), 128) => ("a6", a.to_string()),
        (IpAddr::V6(a), p) => ("n6", format!("{a}/{p}")),
    }
}

/// Makes the table afresh: its sets of banned addresses and networks, and the
/// chain that drops what comes from them to `ports`.
fn setup_script(table: &str, ports: &[u16]) -> String {
    let ports = ports.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
    format!(
        "add table inet {table}\n\
         delete table inet {table}\n\
         table inet {table} {{\n\
         \tset a4 {{ type ipv4_addr; flags timeout; }}\n\
         \tset n4 {{ type ipv4_addr; flags interval, timeout; }}\n\
         \tset a6 {{ type ipv6_addr; flags timeout; }}\n\
         \tset n6 {{ type ipv6_addr; flags interval, timeout; }}\n\
         \tchain banned {{\n\
         \t\ttype filter hook prerouting priority raw; policy accept;\n\
         \t\ttcp dport != {{ {ports} }} accept\n\
         \t\tip saddr @a4 counter drop\n\
         \t\tip saddr @n4 counter drop\n\
         \t\tip6 saddr @a6 counter drop\n\
         \t\tip6 saddr @n6 counter drop\n\
         \t}}\n\
         }}\n"
    )
}

/// What the changes do to the table. A ban already there keeps its first
/// timeout; a ban lifted that already ran out is no error (`destroy`).
fn changes_script(table: &str, changes: &[BanChange]) -> String {
    let mut out = String::new();
    for change in changes {
        let _ = match *change {
            BanChange::Imposed { addr, prefix, secs } => {
                let (set, elem) = set_of(addr, prefix);
                writeln!(out, "add element inet {table} {set} {{ {elem} timeout {}s }}", secs.max(1))
            }
            BanChange::Lifted { addr, prefix } => {
                let (set, elem) = set_of(addr, prefix);
                writeln!(out, "destroy element inet {table} {set} {{ {elem} }}")
            }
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

/// Keeps the firewall's table in step with the shield's bans, once a second.
pub struct Firewall {
    pub cfg: FirewallConfig,
    pub shield: Arc<Shield>,
    /// The proxy's listening ports.
    pub ports: Vec<u16>,
}

impl Firewall {
    async fn apply(&self, script: String) -> Result<(), String> {
        let nft = self.cfg.nft.clone();
        tokio::task::spawn_blocking(move || run(&nft, &script)).await.map_err(|e| e.to_string())?
    }
}

#[async_trait]
impl BackgroundService for Firewall {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let table = &self.cfg.table;
        if let Err(e) = self.apply(setup_script(table, &self.ports)).await {
            warn!("firewall: off, the table could not be made ({e}); the shield refuses banned clients itself");
            return;
        }
        info!("firewall: banned clients are dropped in table inet {table}, ports {:?}", self.ports);
        // starts the shield's record of its bans
        self.shield.take_ban_changes();
        let (mut added, mut lifted, mut failed) = (0usize, 0usize, 0usize);
        let mut summed = Instant::now();
        loop {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                _ = shutdown.changed() => break,
            }
            let changes = self.shield.take_ban_changes();
            if !changes.is_empty() {
                let imposed = changes.iter().filter(|c| matches!(c, BanChange::Imposed { .. })).count();
                match self.apply(changes_script(table, &changes)).await {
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
            if summed.elapsed() >= Duration::from_secs(60) {
                if added + lifted + failed > 0 {
                    info!("firewall: {added} bans added, {lifted} lifted, {failed} not applied in the last {}s", summed.elapsed().as_secs());
                }
                (added, lifted, failed) = (0, 0, 0);
                summed = Instant::now();
            }
        }
        if let Err(e) = self.apply(format!("delete table inet {table}\n")).await {
            warn!("firewall: table inet {table} not removed: {e}");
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
        let script = setup_script("waf", &[80, 443]);
        assert!(script.starts_with("add table inet waf\ndelete table inet waf\ntable inet waf {"));
        assert!(script.contains("tcp dport != { 80, 443 } accept"));
        assert!(script.contains("type filter hook prerouting priority raw; policy accept;"));
        for set in ["a4", "n4", "a6", "n6"] {
            assert!(script.contains(&format!("set {set} {{")) && script.contains(&format!("saddr @{set} counter drop")), "{set}");
        }
    }

    #[test]
    fn bans_go_to_their_set() {
        let script = changes_script(
            "waf",
            &[
                BanChange::Imposed { addr: ip("192.0.2.1"), prefix: 32, secs: 60 },
                BanChange::Imposed { addr: ip("198.51.100.0"), prefix: 24, secs: 120 },
                BanChange::Imposed { addr: ip("2001:db8::9"), prefix: 128, secs: 0 },
                BanChange::Imposed { addr: ip("2001:db8:1::"), prefix: 48, secs: 21600 },
                BanChange::Lifted { addr: ip("192.0.2.1"), prefix: 32 },
                BanChange::Lifted { addr: ip("2001:db8:1::"), prefix: 48 },
            ],
        );
        assert_eq!(
            script,
            "add element inet waf a4 { 192.0.2.1 timeout 60s }\n\
             add element inet waf n4 { 198.51.100.0/24 timeout 120s }\n\
             add element inet waf a6 { 2001:db8::9 timeout 1s }\n\
             add element inet waf n6 { 2001:db8:1::/48 timeout 21600s }\n\
             destroy element inet waf a4 { 192.0.2.1 }\n\
             destroy element inet waf n6 { 2001:db8:1::/48 }\n"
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
