//! The shield's bans at the network card: an XDP program drops what banned
//! clients send to the proxy's ports before the kernel allocates anything for
//! it, and long before nftables sees it. A ban carries its own end, checked in
//! the kernel, so one the proxy fails to lift still runs out.
//!
//! Linux 5.18 or later, and only when clang was there at build time (see
//! `build.rs`). Loading it takes CAP_BPF and CAP_NET_ADMIN.

use std::net::IpAddr;

/// A client as the program looks it up: an IPv4 address, or the first half of
/// an IPv6 address, in the byte order of the packet. Other prefixes are not
/// clients' bans and are left to the shield.
#[cfg(any(xdp, test))]
#[derive(Debug, PartialEq)]
enum Key {
    V4(u32),
    V6(u64),
}

#[cfg(any(xdp, test))]
fn key(addr: IpAddr, prefix: u8) -> Option<Key> {
    match (addr, prefix) {
        (IpAddr::V4(a), 32) => Some(Key::V4(u32::from_ne_bytes(a.octets()))),
        (IpAddr::V6(a), 64) => Some(Key::V6(u64::from_ne_bytes(a.octets()[..8].try_into().expect("eight bytes")))),
        _ => None,
    }
}

#[cfg(xdp)]
mod attached {
    use super::{key, IpAddr, Key};
    use aya::maps::{HashMap, MapData, PerCpuArray};
    use aya::programs::{Xdp, XdpMode};
    use std::ffi::CString;
    use aya::{Ebpf, EbpfLoader};

    static OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/drop.o"));

    /// The program, attached to its interfaces for as long as this lives.
    pub struct Dropper {
        v4: HashMap<MapData, u32, u64>,
        v6: HashMap<MapData, u64, u64>,
        dropped: PerCpuArray<MapData, u64>,
        /// Interfaces where the driver could not run it, and the kernel does instead.
        pub generic: Vec<String>,
        _ebpf: Ebpf,
    }

    impl Dropper {
        /// `capacity`: bans held of each address family, like the shield's own.
        pub fn attach(interfaces: &[String], ports: &[u16], capacity: usize) -> Result<Self, String> {
            let entries = u32::try_from(capacity.max(1024)).unwrap_or(u32::MAX);
            let mut ebpf = EbpfLoader::new()
                .map_max_entries("banned_v4", entries)
                .map_max_entries("banned_v6", entries)
                .load(OBJECT)
                .map_err(|e| format!("load: {e}"))?;
            let program: &mut Xdp = ebpf.program_mut("drop_banned").ok_or("no program in the object")?.try_into().map_err(|e| format!("{e}"))?;
            program.load().map_err(|e| format!("verifier: {e}"))?;
            let mut generic = Vec::new();
            for interface in interfaces {
                let name = CString::new(interface.as_str()).map_err(|_| format!("interface {interface:?}"))?;
                if program.attach(&name, XdpMode::Driver).is_err() {
                    program.attach(&name, XdpMode::Skb).map_err(|e| format!("attach to {interface}: {e}"))?;
                    generic.push(interface.clone());
                }
            }
            let mut wanted: HashMap<_, u16, u8> = HashMap::try_from(ebpf.map_mut("ports").ok_or("no port map")?).map_err(|e| e.to_string())?;
            for port in ports {
                wanted.insert(&u16::from_ne_bytes(port.to_be_bytes()), &1, 0).map_err(|e| e.to_string())?;
            }
            let map = |ebpf: &mut Ebpf, name: &str| ebpf.take_map(name).ok_or(format!("no map {name}"));
            Ok(Self {
                v4: HashMap::try_from(map(&mut ebpf, "banned_v4")?).map_err(|e| e.to_string())?,
                v6: HashMap::try_from(map(&mut ebpf, "banned_v6")?).map_err(|e| e.to_string())?,
                dropped: PerCpuArray::try_from(map(&mut ebpf, "dropped")?).map_err(|e| e.to_string())?,
                generic,
                _ebpf: ebpf,
            })
        }

        /// Bans a client for `secs`: an IPv4 address, or an IPv6 /64.
        pub fn ban(&mut self, addr: IpAddr, prefix: u8, secs: u64) -> Result<(), String> {
            let until = monotonic_ns().saturating_add(secs.max(1).saturating_mul(1_000_000_000));
            match key(addr, prefix) {
                Some(Key::V4(k)) => self.v4.insert(&k, &until, 0),
                Some(Key::V6(k)) => self.v6.insert(&k, &until, 0),
                None => return Ok(()),
            }
            .map_err(|e| e.to_string())
        }

        pub fn lift(&mut self, addr: IpAddr, prefix: u8) {
            // one that ran out and was pushed out is gone already
            let _ = match key(addr, prefix) {
                Some(Key::V4(k)) => self.v4.remove(&k),
                Some(Key::V6(k)) => self.v6.remove(&k),
                None => return,
            };
        }

        /// Packets dropped since the program was loaded.
        pub fn dropped(&self) -> u64 {
            self.dropped.get(&0, 0).map_or(0, |per_cpu| per_cpu.iter().sum())
        }
    }

    /// The clock the program reads (`bpf_ktime_get_ns`).
    fn monotonic_ns() -> u64 {
        let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: `now` is a valid timespec for the call to fill
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
        now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64
    }
}

#[cfg(xdp)]
pub use attached::Dropper;

/// Without the program: attaching always fails, saying why.
#[cfg(not(xdp))]
pub struct Dropper {
    pub generic: Vec<String>,
}

#[cfg(not(xdp))]
impl Dropper {
    pub fn attach(_interfaces: &[String], _ports: &[u16], _capacity: usize) -> Result<Self, String> {
        Err(if cfg!(target_os = "linux") { "this build has no XDP program: clang was not found when it was built".into() } else { "XDP needs Linux".into() })
    }

    pub fn ban(&mut self, _addr: IpAddr, _prefix: u8, _secs: u64) -> Result<(), String> {
        Ok(())
    }

    pub fn lift(&mut self, _addr: IpAddr, _prefix: u8) {}

    pub fn dropped(&self) -> u64 {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_the_bytes_of_the_packet() {
        let packet_order = |bytes: [u8; 4]| u32::from_ne_bytes(bytes);
        assert_eq!(key("192.0.2.7".parse().unwrap(), 32), Some(Key::V4(packet_order([192, 0, 2, 7]))));
        let v6 = key("2001:db8:1:2:aaaa::1".parse().unwrap(), 64);
        assert_eq!(v6, Some(Key::V6(u64::from_ne_bytes([0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2]))));
        // networks are the shield's to refuse
        assert_eq!(key("192.0.2.0".parse().unwrap(), 24), None);
        assert_eq!(key("2001:db8::".parse().unwrap(), 48), None);
    }
}
