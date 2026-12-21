//! Kernel and network card settings for a machine that takes floods: sized
//! from its memory and processors, and put back by `undo`. What the kernel
//! accepts is written to one sysctl file; a container or an old kernel
//! refuses some, and those are left as they were.

use crate::host::Host;
use crate::{cmd, paths};
use std::fs;
use std::path::Path;

const BBR_MODULE: &str = "tcp_bbr";

struct Setting {
    key: &'static str,
    value: String,
    /// A limit: left alone where the machine allows more.
    limit: bool,
}

fn set(key: &'static str, value: impl ToString) -> Setting {
    Setting { key, value: value.to_string(), limit: false }
}

fn raise(key: &'static str, value: u64) -> Setting {
    Setting { limit: true, ..set(key, value) }
}

impl Setting {
    fn is_needed(&self, current: Option<&str>) -> bool {
        let allows = |text: &str| text.parse::<u64>().ok();
        match (self.limit, current.and_then(allows), allows(&self.value)) {
            (true, Some(now), Some(wanted)) => now <= wanted,
            _ => true,
        }
    }
}

fn settings(host: &Host) -> Vec<Setting> {
    let memory_gb = host.memory_gb.max(1);
    // TCP's memory in 4 KB pages: from an eighth of the machine it is pressed,
    // past a quarter refused. Below its limit the kernel resets connections,
    // anyone's, to make room.
    let pages = memory_gb * 262_144;
    vec![
        raise("fs.file-max", 4_194_304),
        raise("fs.nr_open", 2_097_152),
        raise("net.core.somaxconn", 65_535),
        raise("net.core.netdev_max_backlog", (host.cores as u64 * 16_384).clamp(65_536, 1_048_576)),
        raise("net.core.rmem_max", 16_777_216),
        raise("net.core.wmem_max", 16_777_216),
        set("net.ipv4.ip_local_port_range", "1024 65535"),
        set("net.ipv4.tcp_syncookies", 1),
        raise("net.ipv4.tcp_max_syn_backlog", 262_144),
        set("net.ipv4.tcp_synack_retries", 2),
        set("net.ipv4.tcp_fin_timeout", 15),
        set("net.ipv4.tcp_tw_reuse", 1),
        set("net.ipv4.tcp_rfc1337", 1),
        raise("net.ipv4.tcp_max_orphans", (memory_gb * 16_384).clamp(65_536, 1_048_576)),
        set("net.ipv4.tcp_slow_start_after_idle", 0),
        set("net.ipv4.tcp_mem", format!("{} {} {}", pages / 8, pages / 6, pages / 4)),
        // what waits unsent in a socket: a client that does not read holds this
        // much of the kernel's memory, not megabytes, until its write times out
        set("net.ipv4.tcp_notsent_lowat", 131_072),
        set("net.ipv4.tcp_keepalive_time", 300),
        set("net.ipv4.tcp_keepalive_intvl", 30),
        set("net.ipv4.tcp_keepalive_probes", 3),
        set("net.ipv4.tcp_congestion_control", "bbr"),
        raise("net.netfilter.nf_conntrack_max", (memory_gb * 65_536).clamp(262_144, 4_194_304)),
    ]
}

fn sysctl_file(settings: &[Setting]) -> String {
    settings.iter().map(|s| format!("{} = {}\n", s.key, s.value)).collect()
}

fn current(key: &str) -> Option<String> {
    let path = format!("/proc/sys/{}", key.replace('.', "/"));
    Some(fs::read_to_string(path).ok()?.split_whitespace().collect::<Vec<_>>().join(" "))
}

fn accept(setting: &Setting) -> bool {
    cmd::succeeds("sysctl", &["--quiet", "--write", &format!("{}={}", setting.key, setting.value)])
}

/// Keeps the values from before the first tuning, for `undo`.
fn remember(settings: &[Setting]) -> Result<(), String> {
    if Path::new(paths::SYSCTL_BEFORE).exists() {
        return Ok(());
    }
    let before: String = settings.iter().filter_map(|s| Some(format!("{} = {}\n", s.key, current(s.key)?))).collect();
    write(paths::SYSCTL_BEFORE, &before)
}

fn write(path: &str, content: &str) -> Result<(), String> {
    if let Some(dir) = Path::new(path).parent() {
        fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    fs::write(path, content).map_err(|e| format!("{path}: {e}"))
}

/// One receive queue per processor where the card has them; otherwise the
/// kernel spreads the one queue's packets over the processors.
fn spread_network_load(host: &Host) {
    let Some(interface) = &host.interface else { return };
    if let Some(queues) = hardware_queues(interface).map(|max| max.min(host.cores)).filter(|n| *n > 1) {
        if cmd::succeeds("ethtool", &["-L", interface, "combined", &queues.to_string()]) {
            println!("  {interface}: {queues} queues");
            return;
        }
    }
    if host.cores > 1 && steer_packets(interface, host.cores) {
        println!("  {interface}: packets steered to {} processors", host.cores);
    }
}

fn hardware_queues(interface: &str) -> Option<usize> {
    let channels = cmd::output("ethtool", &["-l", interface]).ok()?;
    channels.lines().find_map(|line| line.strip_prefix("Combined:")?.trim().parse().ok())
}

fn steer_packets(interface: &str, cores: usize) -> bool {
    let Ok(queues) = fs::read_dir(format!("/sys/class/net/{interface}/queues")) else { return false };
    let mask = cpu_mask(cores);
    let mut steered = false;
    for queue in queues.flatten() {
        let file = match queue.file_name().to_string_lossy().split_once('-') {
            Some(("rx", _)) => "rps_cpus",
            Some(("tx", _)) => "xps_cpus",
            _ => continue,
        };
        steered |= fs::write(queue.path().join(file), &mask).is_ok();
    }
    steered
}

/// Every processor, as the kernel reads it: 32 bits to a group, highest first.
fn cpu_mask(cores: usize) -> String {
    let mut groups = Vec::new();
    let mut left = cores;
    while left > 0 {
        let bits = left.min(32);
        groups.push(format!("{:x}", u64::MAX >> (64 - bits) & 0xffff_ffff));
        left -= bits;
    }
    groups.reverse();
    groups.join(",")
}

pub fn apply() -> Result<(), String> {
    let host = Host::read();
    if cmd::succeeds("modprobe", &[BBR_MODULE]) {
        write(paths::MODULES, &format!("{BBR_MODULE}\n"))?;
    }
    let mut settings = settings(&host);
    settings.retain(|s| s.is_needed(current(s.key).as_deref()));
    remember(&settings)?;
    let (accepted, refused): (Vec<_>, Vec<_>) = settings.into_iter().partition(accept);
    write(paths::SYSCTL, &sysctl_file(&accepted))?;
    println!("  kernel: {} settings for {} processors, {} GB ({})", accepted.len(), host.cores, host.memory_gb, paths::SYSCTL);
    if !refused.is_empty() {
        println!("  kernel: not accepted here: {}", refused.iter().map(|s| s.key).collect::<Vec<_>>().join(", "));
    }
    spread_network_load(&host);
    Ok(())
}

pub fn undo() -> Result<(), String> {
    for path in [paths::SYSCTL, paths::MODULES] {
        let _ = fs::remove_file(path);
    }
    if Path::new(paths::SYSCTL_BEFORE).exists() {
        let _ = cmd::run("sysctl", &["--quiet", "--load", paths::SYSCTL_BEFORE]);
        let _ = fs::remove_file(paths::SYSCTL_BEFORE);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(cores: usize, memory_gb: u64) -> Host {
        Host { cores, memory_gb, interface: None, public_address: None }
    }

    fn value(settings: &[Setting], key: &str) -> String {
        settings.iter().find(|s| s.key == key).unwrap().value.clone()
    }

    #[test]
    fn limits_grow_with_the_machine_between_bounds() {
        let (small, large, huge) = (settings(&host(1, 1)), settings(&host(12, 24)), settings(&host(256, 1024)));
        assert_eq!(value(&small, "net.netfilter.nf_conntrack_max"), "262144");
        assert_eq!(value(&large, "net.netfilter.nf_conntrack_max"), "1572864");
        assert_eq!(value(&huge, "net.netfilter.nf_conntrack_max"), "4194304");
        assert_eq!(value(&small, "net.core.netdev_max_backlog"), "65536");
        assert_eq!(value(&large, "net.core.netdev_max_backlog"), "196608");
        assert_eq!(value(&large, "net.ipv4.tcp_max_orphans"), "393216");
        assert_eq!(value(&large, "net.ipv4.tcp_mem"), "786432 1048576 1572864");
    }

    #[test]
    fn a_limit_is_never_lowered() {
        let limit = raise("fs.file-max", 4_194_304);
        assert!(limit.is_needed(Some("1048576")));
        assert!(limit.is_needed(None));
        assert!(limit.is_needed(Some("4194304")), "its own value is kept at the next run");
        assert!(!limit.is_needed(Some("9223372036854775807")));
        assert!(set("net.ipv4.tcp_fin_timeout", 15).is_needed(Some("60")));
    }

    #[test]
    fn the_file_holds_one_setting_a_line() {
        let file = sysctl_file(&settings(&host(4, 8)));
        assert!(file.starts_with("fs.file-max = 4194304\n"));
        assert!(file.contains("\nnet.ipv4.ip_local_port_range = 1024 65535\n"));
    }

    #[test]
    fn the_mask_names_every_processor() {
        assert_eq!(cpu_mask(1), "1");
        assert_eq!(cpu_mask(12), "fff");
        assert_eq!(cpu_mask(32), "ffffffff");
        assert_eq!(cpu_mask(40), "ff,ffffffff");
    }
}
