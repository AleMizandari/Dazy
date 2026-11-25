//! Request bodies on their way in. While a client is still sending one, the
//! request holds a connection to the origin, and content inspection holds
//! what has arrived in memory; a client that sends slowly, or stops, keeps
//! both for as long as it is allowed to. So:
//! - each address (an IPv6 /64) may have only so many uploads under way, and
//!   only so many bytes held for it, and all addresses together likewise;
//! - on HTTP/2, where Pingora has no timeout for reading a body, a body that
//!   is being held and stops arriving ends its connection.
//!
//! Memory is bounded by the caps themselves: there is one entry per address
//! with an upload under way, and one per upload being watched.

use crate::tls::Closer;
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
    /// All addresses together do.
    Everyone,
}

#[derive(Debug, Clone, Copy)]
pub struct Caps {
    /// Uploads under way, per address and in all. 0: no limit.
    pub per_ip: usize,
    pub total: usize,
    /// Bytes held for inspection, per address and in all. 0: no limit.
    pub hold_per_ip: usize,
    pub hold_total: usize,
}

#[derive(Default)]
struct Client {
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

#[derive(Default)]
struct Shard {
    clients: HashMap<u128, Client>,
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

    fn shard(&self, key: u128) -> &Mutex<Shard> {
        // the low bits of an IPv4 address, or of an IPv6 /64, vary the most
        let mixed = (key ^ (key >> 64)) as u64;
        &self.shards[(mixed.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 58) as usize]
    }

    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// A request with a body is about to go to the origin.
    pub fn begin(self: &Arc<Self>, ip: IpAddr) -> Result<Upload, Refused> {
        let key = key(ip);
        if !take(&self.uploads, 1, self.caps.total) {
            return Err(Refused::Everyone);
        }
        let mut shard = lock(self.shard(key));
        let client = shard.clients.entry(key).or_default();
        if self.caps.per_ip > 0 && client.uploads >= self.caps.per_ip {
            drop(shard);
            self.uploads.fetch_sub(1, Relaxed);
            return Err(Refused::Address);
        }
        client.uploads += 1;
        drop(shard);
        Ok(Upload { uploads: self.clone(), ip, key, held: 0, id: self.next_id.fetch_add(1, Relaxed), watch: None })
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
        self.shards.iter().map(|s| lock(s)).fold((0, 0), |(c, w), s| (c + s.clients.len(), w + s.watched.len()))
    }
}

/// One upload under way. Dropping it gives back everything it took.
pub struct Upload {
    uploads: Arc<Uploads>,
    ip: IpAddr,
    key: u128,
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
        let mut shard = lock(self.uploads.shard(self.key));
        let client = shard.clients.get_mut(&self.key).expect("an upload under way has its address's entry");
        if caps.hold_per_ip > 0 && client.held + bytes > caps.hold_per_ip {
            drop(shard);
            self.uploads.held.fetch_sub(bytes, Relaxed);
            return Err(Refused::Address);
        }
        client.held += bytes;
        self.held += bytes;
        Ok(())
    }

    /// The held part has been inspected and is on its way out.
    pub fn release_held(&mut self) {
        if self.held == 0 && self.watch.is_none() {
            return;
        }
        let mut shard = lock(self.uploads.shard(self.key));
        if let Some(client) = shard.clients.get_mut(&self.key) {
            client.held -= self.held;
        }
        if self.watch.take().is_some() {
            shard.watched.remove(&self.id);
        }
        drop(shard);
        self.uploads.held.fetch_sub(self.held, Relaxed);
        self.held = 0;
    }

    /// The body is no longer watched.
    pub fn unwatch(&mut self) {
        if self.watch.take().is_some() {
            lock(self.uploads.shard(self.key)).watched.remove(&self.id);
        }
    }

    /// Has the registry end the connection (through `closer`) if the body
    /// stops arriving while it is held. For protocols without a read timeout.
    pub fn watch(&mut self, closer: Closer) {
        if self.watch.is_some() {
            return self.arrived();
        }
        let watch = Arc::new(Watch { last_ms: AtomicU64::new(self.uploads.now_ms()), fired: AtomicBool::new(false), closer, ip: self.ip });
        lock(self.uploads.shard(self.key)).watched.insert(self.id, watch.clone());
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
        let mut shard = lock(self.uploads.shard(self.key));
        if let Some(client) = shard.clients.get_mut(&self.key) {
            client.held -= self.held;
            client.uploads -= 1;
            if client.uploads == 0 {
                shard.clients.remove(&self.key);
            }
        }
        if self.watch.is_some() {
            shard.watched.remove(&self.id);
        }
        drop(shard);
        self.uploads.held.fetch_sub(self.held, Relaxed);
        self.uploads.uploads.fetch_sub(1, Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAPS: Caps = Caps { per_ip: 4, total: 100, hold_per_ip: 1000, hold_total: 5000 };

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
        assert_eq!(uploads.entries().0, 100);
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
        let uploads = Arc::new(Uploads::new(Caps { per_ip: 0, total: 0, hold_per_ip: 0, hold_total: 0 }));
        let mut all: Vec<Upload> = (0..500).map(|_| uploads.begin(ip("203.0.113.1")).unwrap()).collect();
        assert!(all.iter_mut().all(|u| u.hold(1 << 20).is_ok()));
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
        assert_eq!(uploads.entries(), (1, 0));
    }
}
