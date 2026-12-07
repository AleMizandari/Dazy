//! What the machine is: its processors, memory and network card.

use std::fs;

pub struct Host {
    pub cores: usize,
    pub memory_gb: u64,
    /// The card the default route leaves by.
    pub interface: Option<String>,
    /// This card's first IPv4 address: the one other servers likely reach.
    pub public_address: Option<std::net::Ipv4Addr>,
}

impl Host {
    pub fn read() -> Self {
        let interface = default_interface();
        Self {
            cores: std::thread::available_parallelism().map_or(1, |n| n.get()),
            memory_gb: memory_kb().unwrap_or(0) >> 20,
            public_address: interface.as_deref().and_then(address_of),
            interface,
        }
    }
}

fn memory_kb() -> Option<u64> {
    let meminfo = fs::read_to_string("/proc/meminfo").ok()?;
    meminfo.lines().find_map(|line| line.strip_prefix("MemTotal:")?.split_whitespace().next()?.parse().ok())
}

fn default_interface() -> Option<String> {
    let routes = fs::read_to_string("/proc/net/route").ok()?;
    routes.lines().skip(1).find_map(|line| {
        let mut fields = line.split_whitespace();
        let (interface, destination) = (fields.next()?, fields.next()?);
        (destination == "00000000").then(|| interface.to_string())
    })
}

fn address_of(interface: &str) -> Option<std::net::Ipv4Addr> {
    let listing = crate::cmd::output("ip", &["-4", "-o", "address", "show", "dev", interface]).ok()?;
    let address = listing.split_whitespace().skip_while(|word| *word != "inet").nth(1)?;
    address.split('/').next()?.parse().ok()
}

pub fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail
    unsafe { libc::geteuid() == 0 }
}

pub fn require_root() -> Result<(), String> {
    if is_root() {
        Ok(())
    } else {
        Err("run as root".into())
    }
}

pub fn kernel() -> (u32, u32) {
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let mut numbers = release.split(|c: char| !c.is_ascii_digit()).map(|n| n.parse().unwrap_or(0));
    (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0))
}
