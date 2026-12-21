//! Addresses as plain integers: IPv4 is kept in its IPv4-mapped IPv6 form, so one
//! `u128` holds either family and a network is that integer with the host bits cleared.

use std::net::{IpAddr, Ipv6Addr};

const V4_MAPPED: u128 = 0xffff << 32;

/// One integer per address; a v4-mapped v6 address is the same as the v4 one.
pub(crate) fn canonical(ip: IpAddr) -> u128 {
    match ip.to_canonical() {
        IpAddr::V4(v4) => V4_MAPPED | u32::from(v4) as u128,
        IpAddr::V6(v6) => u128::from(v6),
    }
}

/// The address a client is counted by: an IPv4 address, or the /64 of an IPv6
/// one. A /64 is what one subscriber is given, and a host can take any address
/// in its own at will, so counting each apart would give it a fresh allowance
/// with every address.
pub(crate) fn client(addr: u128) -> u128 {
    if is_v4(addr) {
        addr
    } else {
        addr & (!0u128 << 64)
    }
}

pub(crate) fn is_v4(addr: u128) -> bool {
    addr >> 32 == 0xffff
}

pub(crate) fn to_ip(addr: u128) -> IpAddr {
    Ipv6Addr::from(addr).to_canonical()
}

/// Keeps the first `prefix` bits of a 128-bit address.
fn mask(addr: u128, prefix: u32) -> u128 {
    match prefix {
        0 => 0,
        p if p >= 128 => addr,
        p => addr & !(u128::MAX >> p),
    }
}

/// The network an address belongs to, at the configured prefix lengths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prefixes {
    pub v4: u8,
    pub v6: u8,
}

impl Prefixes {
    /// `ip`'s network as one integer, as the shield counts networks.
    pub fn network_of(&self, ip: IpAddr) -> u128 {
        self.network(canonical(ip))
    }

    pub fn network(&self, addr: u128) -> u128 {
        if is_v4(addr) {
            mask(addr, 96 + self.v4 as u32)
        } else {
            mask(addr, self.v6 as u32)
        }
    }

    /// Prefix length of `addr`'s network, in the notation of its family.
    pub fn prefix_len(&self, addr: u128) -> u8 {
        if is_v4(addr) {
            self.v4
        } else {
            self.v6
        }
    }
}

/// Addresses and networks. Expected to hold a handful of entries.
#[derive(Debug, Clone, Default)]
pub struct AllowList(Vec<(u128, u32)>);

impl AllowList {
    pub fn parse(entries: &[String]) -> Result<Self, String> {
        let mut nets = Vec::with_capacity(entries.len());
        for entry in entries {
            let bad = || format!("allow: \"{entry}\" is not an address or CIDR network");
            let (ip, len) = match entry.split_once('/') {
                Some((ip, len)) => (ip, Some(len.parse::<u32>().map_err(|_| bad())?)),
                None => (entry.as_str(), None),
            };
            let ip: IpAddr = ip.trim().parse().map_err(|_| bad())?;
            let (addr, prefix) = match ip {
                IpAddr::V4(_) => {
                    let len = len.unwrap_or(32);
                    if len > 32 {
                        return Err(bad());
                    }
                    (canonical(ip), 96 + len)
                }
                IpAddr::V6(_) => {
                    let len = len.unwrap_or(128);
                    if len > 128 {
                        return Err(bad());
                    }
                    (canonical(ip), len)
                }
            };
            nets.push((mask(addr, prefix), prefix));
        }
        Ok(Self(nets))
    }

    pub fn contains(&self, addr: u128) -> bool {
        self.0.iter().any(|&(net, prefix)| mask(addr, prefix) == net)
    }

    pub fn has(&self, ip: IpAddr) -> bool {
        self.contains(canonical(ip))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> u128 {
        canonical(s.parse().unwrap())
    }

    #[test]
    fn v4_and_mapped_v6_are_the_same_address() {
        assert_eq!(addr("1.2.3.4"), addr("::ffff:1.2.3.4"));
        assert!(is_v4(addr("1.2.3.4")));
        assert!(!is_v4(addr("2001:db8::1")));
        assert_eq!(to_ip(addr("1.2.3.4")), "1.2.3.4".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn networks_clear_host_bits() {
        let p = Prefixes { v4: 24, v6: 48 };
        assert_eq!(p.network(addr("1.2.3.4")), addr("1.2.3.0"));
        assert_eq!(p.network(addr("1.2.3.4")), p.network(addr("1.2.3.200")));
        assert_ne!(p.network(addr("1.2.3.4")), p.network(addr("1.2.4.4")));
        assert_eq!(p.network(addr("2001:db8:1:2::1")), addr("2001:db8:1::"));
    }

    #[test]
    fn allow_list_matches_networks_and_addresses() {
        let list = AllowList::parse(&["10.0.0.0/8".into(), "192.0.2.7".into(), "2001:db8::/32".into()]).unwrap();
        assert!(list.contains(addr("10.200.1.1")));
        assert!(list.contains(addr("192.0.2.7")));
        assert!(!list.contains(addr("192.0.2.8")));
        assert!(list.contains(addr("2001:db8:ffff::1")));
        assert!(!list.contains(addr("11.0.0.1")));
        assert!(AllowList::parse(&["10.0.0.0/33".into()]).is_err());
        assert!(AllowList::parse(&["nonsense".into()]).is_err());
    }
}
