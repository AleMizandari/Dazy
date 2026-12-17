//! Request bodies on their way in. While a client is still sending one, the
//! request holds a connection to the origin, and content inspection holds
//! what has arrived in memory; a client that sends slowly, or stops, keeps
//! both for as long as it is allowed to. So:
//! - each address (an IPv6 /64) may have only so many uploads under way, and
//!   only so many bytes held for it, and each network (as the shield groups
//!   addresses) and all addresses together likewise: one IPv6 /48 holds
//!   thousands of /64s, so a cap per address alone does not stop one owner;
//! - on HTTP/2, where Pingora has no timeout for reading a body, a body that
//!   is being held and stops arriving ends its connection.
//!
//! Memory is bounded by the caps themselves: there is one entry per address
//! and per network with an upload under way, and one per upload being watched.

use crate::tls::Closer;
use waf_shield::Prefixes;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Why an upload, or more of its body, was not taken on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The address has too many uploads under way, or too much held.
    Address,
    /// Its network does.
    Network,
    /// All addresses together do.
    Everyone,
}

#[derive(Debug, Clone, Copy)]
pub struct Caps {
    /// Uploads under way, per address, per network and in all. 0: no limit.
    pub per_ip: usize,
    pub per_network: usize,
    pub total: usize,
    /// Bytes held for inspection, per address, per network and in all. 0: no limit.
    pub hold_per_ip: usize,
    pub hold_per_network: usize,
    pub hold_total: usize,
    pub networks: Prefixes,
}

/// What one address, or one network, has taken.
#[derive(Default)]
struct Taken {
    uploads: usize,
    held: usize,
}

/// An upload whose body is held and may stop arriving.
struct Watch {
    /// When its body last arrived, in milliseconds since the registry started.
    last_ms: AtomicU64,
    fired: AtomicBool,
    closer: Closer,
    ip: IpAddr,
}

/// Kept in the shard of the network, so an address and its network are
/// counted under one lock.
#[derive(Default)]
struct Shard {
    clients: HashMap<u128, Taken>,
    networks: HashMap<u128, Taken>,
    watched: HashMap<u64, Arc<Watch>>,
}

pub struct Uploads {
    caps: Caps,
    uploads: AtomicUsize,
    held: AtomicUsize,
    shards: Box<[Mutex<Shard>]>,
    next_id: AtomicU64,
    epoch: Instant,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// An address as uploads are counted: IPv6 by its /64, which is one subscriber.
fn key(ip: IpAddr) -> u128 {
    match ip.to_canonical() {
        IpAddr::V4(v4) => u128::from(v4.to_ipv6_mapped()),
        IpAddr::V6(v6) => u128::from(v6) & (!0u128 << 64),
    }
}

/// Takes `n` from a counter that may not pass `cap` (0: no cap).
fn take(counter: &AtomicUsize, n: usize, cap: usize) -> bool {
    if counter.fetch_add(n, Relaxed) + n > cap && cap > 0 {
        counter.fetch_sub(n, Relaxed);
        return false;
    }
    true
}

impl Uploads {
    pub fn new(caps: Caps) -> Self {
        Self {
            caps,
            uploads: AtomicUsize::new(0),
            held: AtomicUsize::new(0),
            shards: (0..64).map(|_| Mutex::default()).collect(),
            next_id: AtomicU64::new(0),
            epoch: Instant::now(),
        }
    }

    fn shard(&self, net: u128) -> &Mutex<Shard> {
        let mixed = (net ^ (net >> 64)) as u64;
        &self.shards[(mixed.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 58) as usize]
    }

    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// A request with a body is about to go to the origin.
    pub fn begin(self: &Arc<Self>, ip: IpAddr) -> Result<Upload, Refused> {
        let (key, net) = (key(ip), self.caps.networks.network_of(ip));
        if !take(&self.uploads, 1, self.caps.total) {
            return Err(Refused::Everyone);
        }
        let mut shard = lock(self.shard(net));
        let over = |taken: Option<&Taken>, cap: usize| cap > 0 && taken.is_some_and(|t| t.uploads >= cap);
        let refused = if over(shard.clients.get(&key), self.caps.per_ip) {
            Some(Refused::Address)
        } else if over(shard.networks.get(&net), self.caps.per_network) {
            Some(Refused::Network)
        } else {
            None
        };
        if let Some(refused) = refused {
            drop(shard);
            self.uploads.fetch_sub(1, Relaxed);
            return Err(refused);
        }
        shard.clients.entry(key).or_default().uploads += 1;
        shard.networks.entry(net).or_default().uploads += 1;
        drop(shard);
        Ok(Upload { uploads: self.clone(), ip, key, net, held: 0, id: self.next_id.fetch_add(1, Relaxed), watch: None })
    }

    /// Uploads under way and bytes held, for all addresses.
    pub fn in_flight(&self) -> (usize, usize) {
        (self.uploads.load(Relaxed), self.held.load(Relaxed))
    }

    /// Ends the connections of the watched uploads whose body has not arrived
    /// for `idle`, and returns their addresses. Called about once a second.
    pub fn stalled(&self, idle: Duration) -> Vec<IpAddr> {
        let now = self.now_ms();
        let mut found = Vec::new();
        for shard in self.shards.iter() {
            let shard = lock(shard);
            found.extend(shard.watched.values().filter(|w| now.saturating_sub(w.last_ms.load(Relaxed)) >= idle.as_millis() as u64).cloned());
        }
        // outside the locks: closing wakes the connection's reader
        found
            .into_iter()
            .filter(|watch| !watch.fired.swap(true, Relaxed))
            .map(|watch| {
                watch.closer.close();
                watch.ip
            })
            .collect()
    }

    #[cfg(test)]
    fn entries(&self) -> (usize, usize) {
        self.shards.iter().map(|s| lock(s)).fold((0, 0), |(c, w), s| (c + s.clients.len() + s.networks.len(), w + s.watched.len()))
    }
}

/// One upload under way. Dropping it gives back everything it took.
pub struct Upload {
    uploads: Arc<Uploads>,
    ip: IpAddr,
    key: u128,
    net: u128,
    held: usize,
    id: u64,
    watch: Option<Arc<Watch>>,
}

impl Upload {
    /// `bytes` more of the body are kept in memory until it has been inspected.
    pub fn hold(&mut self, bytes: usize) -> Result<(), Refused> {
        let caps = self.uploads.caps;
        if !take(&self.uploads.held, bytes, caps.hold_total) {
            return Err(Refused::Everyone);
        }
        let mut shard = lock(self.uploads.shard(self.net));
        let Shard { clients, networks, .. } = &mut *shard;
        let client = clients.get_mut(&self.key).expect("an upload under way has its address's entry");
        let network = networks.get_mut(&self.net).expect("an upload under way has its network's entry");
        let over = |taken: &Taken, cap: usize| cap > 0 && taken.held + bytes > cap;
        let refused = if over(client, caps.hold_per_ip) {
            Some(Refused::Address)
        } else if over(network, caps.hold_per_network) {
            Some(Refused::Network)
        } else {
            None
        };
        if let Some(refused) = refused {
            drop(shard);
            self.uploads.held.fetch_sub(bytes, Relaxed);
            return Err(refused);
        }
        client.held += bytes;
        network.held += bytes;
        self.held += bytes;
        Ok(())
    }

    /// The held part has been inspected and is on its way out.
    pub fn release_held(&mut self) {
        if self.held == 0 && self.watch.is_none() {
            return;
        }
        let mut shard = lock(self.uploads.shard(self.net));
        let Shard { clients, networks, watched } = &mut *shard;
        for taken in [clients.get_mut(&self.key), networks.get_mut(&self.net)].into_iter().flatten() {
            taken.held -= self.held;
        }
        if self.watch.take().is_some() {
            watched.remove(&self.id);
        }
        drop(shard);
        self.uploads.held.fetch_sub(self.held, Relaxed);
        self.held = 0;
    }

    /// The body is no longer watched.
    pub fn unwatch(&mut self) {
        if self.watch.take().is_some() {
            lock(self.uploads.shard(self.net)).watched.remove(&self.id);
        }
    }

    /// Has the registry end the connection (through `closer`) if the body
    /// stops arriving while it is held. For protocols without a read timeout.
    pub fn watch(&mut self, closer: Closer) {
        if self.watch.is_some() {
            return self.arrived();
        }
        let watch = Arc::new(Watch { last_ms: AtomicU64::new(self.uploads.now_ms()), fired: AtomicBool::new(false), closer, ip: self.ip });
        lock(self.uploads.shard(self.net)).watched.insert(self.id, watch.clone());
        self.watch = Some(watch);
    }

    /// More of the body arrived.
    pub fn arrived(&self) {
        if let Some(watch) = &self.watch {
            watch.last_ms.store(self.uploads.now_ms(), Relaxed);
        }
    }

    /// The registry ended this upload's connection because its body stalled.
    pub fn stalled(&self) -> bool {
        self.watch.as_ref().is_some_and(|w| w.fired.load(Relaxed))
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        let mut shard = lock(self.uploads.shard(self.net));
        let Shard { clients, networks, watched } = &mut *shard;
        for (map, key) in [(clients, self.key), (networks, self.net)] {
            if let Some(taken) = map.get_mut(&key) {
                taken.held -= self.held;
                taken.uploads -= 1;
                if taken.uploads == 0 {
                    map.remove(&key);
                }
            }
        }
        if self.watch.is_some() {
            watched.remove(&self.id);
        }
        drop(shard);
        self.uploads.held.fetch_sub(self.held, Relaxed);
        self.uploads.uploads.fetch_sub(1, Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NETWORKS: Prefixes = Prefixes { v4: 24, v6: 48 };
    const CAPS: Caps = Caps { per_ip: 4, per_network: 0, total: 100, hold_per_ip: 1000, hold_per_network: 0, hold_total: 5000, networks: NETWORKS };

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn an_address_has_only_so_many_uploads_and_so_much_held() {
        let uploads = Arc::new(Uploads::new(CAPS));
        let a = ip("203.0.113.1");
        let mut held: Vec<Upload> = (0..4).map(|_| uploads.begin(a).unwrap()).collect();
        assert_eq!(uploads.begin(a).err(), Some(Refused::Address));
        // someone else is not affected, nor is the rest of an IPv4 network
        assert!(uploads.begin(ip("203.0.113.2")).is_ok());
        // an IPv6 /64 is one address
        let v6: Vec<Upload> = (0..4).map(|n| uploads.begin(ip(&format!("2001:db8:1:2::{n}"))).unwrap()).collect();
        assert_eq!(uploads.begin(ip("2001:db8:1:2:ffff::1")).err(), Some(Refused::Address));
        assert!(uploads.begin(ip("2001:db8:1:3::1")).is_ok());
        drop(v6);

        assert!(held[0].hold(600).is_ok());
        assert!(held[1].hold(400).is_ok());
        assert_eq!(held[2].hold(1).err(), Some(Refused::Address));
        // inspected and passed on: the room is the address's again
        held[0].release_held();
        assert!(held[2].hold(600).is_ok());
        // an upload that ends gives back its place and what it held
        held.truncate(2);
        assert_eq!(uploads.in_flight(), (2, 400));
        assert!(uploads.begin(a).is_ok());
        drop(held);
        assert_eq!(uploads.in_flight(), (0, 0));
        assert_eq!(uploads.entries(), (0, 0));
    }

    #[test]
    fn a_flood_of_addresses_meets_the_caps_for_everyone_and_leaves_nothing_behind() {
        let uploads = Arc::new(Uploads::new(CAPS));
        let mut taken = Vec::new();
        let mut refused = 0;
        for n in 0..10_000u32 {
            match uploads.begin(IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + n))) {
                Ok(upload) => taken.push(upload),
                Err(why) => {
                    assert_eq!(why, Refused::Everyone);
                    refused += 1;
                }
            }
        }
        assert_eq!((taken.len(), refused), (100, 9_900));
        // a hundred addresses, all in one /24
        assert_eq!(uploads.entries().0, 101);
        // each holds a little: together they may hold only so much
        let held = taken.iter_mut().filter_map(|u| u.hold(100).ok()).count();
        assert_eq!(held, 50);
        assert_eq!(taken[99].hold(100).err(), Some(Refused::Everyone));
        assert_eq!(uploads.in_flight(), (100, 5000));
        drop(taken);
        assert_eq!(uploads.in_flight(), (0, 0));
        assert_eq!(uploads.entries(), (0, 0));
    }

    #[test]
    fn no_caps_means_no_limits() {
        let uploads = Arc::new(Uploads::new(Caps { per_ip: 0, per_network: 0, total: 0, hold_per_ip: 0, hold_per_network: 0, hold_total: 0, networks: NETWORKS }));
        let mut all: Vec<Upload> = (0..500).map(|_| uploads.begin(ip("203.0.113.1")).unwrap()).collect();
        assert!(all.iter_mut().all(|u| u.hold(1 << 20).is_ok()));
    }

    #[test]
    fn one_network_of_many_addresses_cannot_take_every_upload_or_all_the_room() {
        let caps = Caps { per_ip: 4, per_network: 10, total: 100, hold_per_ip: 1000, hold_per_network: 2000, hold_total: 50_000, networks: NETWORKS };
        let uploads = Arc::new(Uploads::new(caps));
        // a /48 is 65536 /64s, each one address with its own allowance
        let mut flood = Vec::new();
        let mut refused = 0;
        for subnet in 0..1000u32 {
            for n in 0..4 {
                match uploads.begin(ip(&format!("2001:db8:7:{subnet:x}::{n}"))) {
                    Ok(upload) => flood.push(upload),
                    Err(why) => {
                        assert_eq!(why, Refused::Network);
                        refused += 1;
                    }
                }
            }
        }
        assert_eq!((flood.len(), refused), (10, 3990));
        // nor may it hold more than its network's share, however it spreads it
        // (four uploads to each /64)
        assert!(flood[0].hold(1000).is_ok() && flood[4].hold(1000).is_ok());
        assert_eq!(flood[8].hold(1).err(), Some(Refused::Network));
        // everyone else still gets theirs, in the next /48 and in IPv4
        let others: Vec<Upload> = (0..10).map(|n| uploads.begin(ip(&format!("2001:db8:8:{n}::1"))).unwrap()).collect();
        let mut v4: Vec<Upload> = (0..4).flat_map(|net| (1..=2).map(move |h| format!("198.51.{net}.{h}"))).map(|a| uploads.begin(ip(&a)).unwrap()).collect();
        assert!(v4.iter_mut().all(|u| u.hold(1000).is_ok()));
        // an IPv4 /24 is one network too
        let mut v4_net: Vec<Upload> = (1..=10).map(|h| uploads.begin(ip(&format!("203.0.113.{h}"))).unwrap()).collect();
        assert_eq!(uploads.begin(ip("203.0.113.200")).err(), Some(Refused::Network));
        // an address over its own cap is told so first, whatever its network
        let a = ip("192.0.2.1");
        let _four: Vec<Upload> = (0..4).map(|_| uploads.begin(a).unwrap()).collect();
        assert_eq!(uploads.begin(a).err(), Some(Refused::Address));
        // and the room is given back when they end
        v4_net.truncate(9);
        assert!(uploads.begin(ip("203.0.113.200")).is_ok());
        drop((flood, others, v4, v4_net, _four));
        assert_eq!(uploads.in_flight(), (0, 0));
        assert_eq!(uploads.entries(), (0, 0));
    }

    #[test]
    fn a_held_body_that_stops_arriving_ends_its_connection() {
        let uploads = Arc::new(Uploads::new(CAPS));
        let (stalling, steady, unwatched) = (Closer::default(), Closer::default(), Closer::default());
        let mut a = uploads.begin(ip("203.0.113.1")).unwrap();
        let mut b = uploads.begin(ip("203.0.113.2")).unwrap();
        let _c = uploads.begin(ip("203.0.113.3")).unwrap();
        a.watch(stalling.clone());
        b.watch(steady.clone());
        assert!(uploads.stalled(Duration::from_millis(40)).is_empty());
        std::thread::sleep(Duration::from_millis(60));
        b.arrived();
        assert_eq!(uploads.stalled(Duration::from_millis(40)), [ip("203.0.113.1")]);
        assert!(stalling.closing() && !steady.closing() && !unwatched.closing());
        assert!(a.stalled() && !b.stalled());
        // told once
        assert!(uploads.stalled(Duration::from_millis(40)).is_empty());
        // once its body is inspected and passed on, an upload is not watched
        b.release_held();
        std::thread::sleep(Duration::from_millis(60));
        assert!(uploads.stalled(Duration::from_millis(40)).is_empty());
        drop((a, b));
        // the third upload's address and its network
        assert_eq!(uploads.entries(), (2, 0));
    }
}
