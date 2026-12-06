//! Looks the machine over before anything is changed on it.

use crate::host::{self, Host};
use crate::{cmd, service};
use std::net::TcpListener;

enum Verdict {
    Ok,
    Warning,
    Failure,
}

struct Check {
    name: String,
    verdict: Verdict,
    detail: String,
}

fn check(name: &str, passed: bool, otherwise: Verdict, detail: impl Into<String>) -> Check {
    Check { name: name.to_string(), verdict: if passed { Verdict::Ok } else { otherwise }, detail: detail.into() }
}

fn free_gb(path: &str) -> Option<u64> {
    let table = cmd::output("df", &["--output=avail", "--block-size=1G", path]).ok()?;
    table.lines().nth(1)?.trim().trim_end_matches('G').parse().ok()
}

fn port_is_free(port: u16) -> bool {
    TcpListener::bind(("0.0.0.0", port)).is_ok()
}

fn checks() -> Vec<Check> {
    let host = Host::read();
    let (major, minor) = host::kernel();
    let free = free_gb("/opt").unwrap_or(0);
    let mut checks = vec![
        check("root", host::is_root(), Verdict::Failure, "run as root"),
        check("systemd", std::path::Path::new("/run/systemd/system").exists(), Verdict::Failure, "the machine is not run by systemd"),
        check("kernel", (major, minor) >= (5, 4), Verdict::Failure, format!("Linux {major}.{minor}; 5.4 or later is needed")),
        check("memory", host.memory_gb >= 1, Verdict::Warning, "less than 1 GB"),
        check("disk", free >= 2, Verdict::Failure, format!("{free} GB free under /opt; 2 GB are needed")),
        check("nftables", cmd::installed("nft"), Verdict::Warning, "no nft command: bans stay in the proxy instead of the kernel's firewall"),
        check("ethtool", cmd::installed("ethtool"), Verdict::Warning, "no ethtool command: the network card's queues are left as they are"),
        check("clock", cmd::output("timedatectl", &["show", "--property", "NTPSynchronized", "--value"]).is_ok_and(|v| v == "yes"), Verdict::Warning, "not synchronized: challenge passes and certificates depend on the time"),
    ];
    if service::serving().is_none() {
        for port in [80, 443] {
            checks.push(check(&format!("port {port}"), port_is_free(port), Verdict::Failure, "taken by another program"));
        }
    }
    checks
}

/// Prints every check; fails when one would stop Dazy from running.
pub fn run() -> Result<(), String> {
    let mut failures = 0;
    for Check { name, verdict, detail } in checks() {
        match verdict {
            Verdict::Ok => println!("  ok    {name}"),
            Verdict::Warning => println!("  warn  {name}: {detail}"),
            Verdict::Failure => {
                failures += 1;
                println!("  FAIL  {name}: {detail}");
            }
        }
    }
    match failures {
        0 => Ok(()),
        n => Err(format!("{n} check(s) failed")),
    }
}
