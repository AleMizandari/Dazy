//! Rates kept by each server alone: per client, so that guessing and flooding
//! cost the guesser and not the fleet. An IPv6 client is its /64.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::Instant;

const MAX_CLIENTS: usize = 10_000;
/// Clients forgotten at once when the table is full.
const EVICT: usize = MAX_CLIENTS / 10;

struct Bucket {
    tokens: f64,
    at: Instant,
}

pub struct Rate {
    per_sec: f64,
    burst: f64,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
}

fn client(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(v6.to_bits() & !u128::from(u64::MAX))),
        v4 => v4,
    }
}

impl Rate {
    fn new(per_minute: f64, burst: f64) -> Self {
        Self { per_sec: per_minute / 60.0, burst, buckets: Mutex::default() }
    }

    pub fn allow(&self, ip: IpAddr) -> bool {
        let (now, ip) = (Instant::now(), client(ip));
        let mut buckets = self.buckets.lock().expect("buckets");
        if buckets.len() >= MAX_CLIENTS && !buckets.contains_key(&ip) {
            self.make_room(&mut buckets, now);
        }
        let bucket = buckets.entry(ip).or_insert(Bucket { tokens: self.burst, at: now });
        bucket.tokens = self.tokens(bucket, now);
        bucket.at = now;
        let allowed = bucket.tokens >= 1.0;
        if allowed {
            bucket.tokens -= 1.0;
        }
        allowed
    }

    fn tokens(&self, bucket: &Bucket, now: Instant) -> f64 {
        (bucket.tokens + now.duration_since(bucket.at).as_secs_f64() * self.per_sec).min(self.burst)
    }

    /// Forgets the clients whose buckets are full, and if that is not enough
    /// the fullest: forgetting them gives back the least.
    fn make_room(&self, buckets: &mut HashMap<IpAddr, Bucket>, now: Instant) {
        buckets.retain(|_, b| self.tokens(b, now) < self.burst);
        if buckets.len() < MAX_CLIENTS {
            return;
        }
        let mut fullness: Vec<(f64, IpAddr)> = buckets.iter().map(|(ip, b)| (self.tokens(b, now), *ip)).collect();
        fullness.select_nth_unstable_by(EVICT - 1, |a, b| b.0.total_cmp(&a.0));
        for (_, ip) in &fullness[..EVICT] {
            buckets.remove(ip);
        }
    }
}

pub struct Limits {
    /// Every request.
    pub requests: Rate,
    /// Passwords, codes and invitations tried.
    pub guesses: Rate,
}

impl Default for Limits {
    fn default() -> Self {
        Self { requests: Rate::new(600.0, 200.0), guesses: Rate::new(10.0, 10.0) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nth(i: u32) -> IpAddr {
        IpAddr::from((0x0a00_0000 + i).to_be_bytes())
    }

    #[test]
    fn an_address_gets_its_burst_and_no_more() {
        let rate = Rate::new(10.0, 10.0);
        let (a, b): (IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        assert_eq!((0..20).filter(|_| rate.allow(a)).count(), 10);
        assert!(rate.allow(b));
    }

    #[test]
    fn a_slash_64_is_one_client() {
        let rate = Rate::new(10.0, 10.0);
        let allowed = (0..20u16).filter(|i| rate.allow(format!("2001:db8::{i:x}").parse().unwrap())).count();
        assert_eq!(allowed, 10);
        assert!(rate.allow("2001:db8:0:1::1".parse().unwrap()));
    }

    #[test]
    fn a_flood_of_addresses_never_locks_out_a_newcomer() {
        let rate = Rate::new(1.0, 200.0);
        let spent: IpAddr = "198.51.100.1".parse().unwrap();
        while rate.allow(spent) {}
        for i in 0..3 * MAX_CLIENTS as u32 {
            rate.allow(nth(i));
            if i % 1000 == 0 {
                assert!(rate.allow(IpAddr::from([192, 0, 2, (i / 1000) as u8])), "a fresh client after {i} others");
            }
        }
        assert!(rate.buckets.lock().unwrap().len() <= MAX_CLIENTS);
        assert!(!rate.allow(spent), "a spent client is kept while fuller ones are forgotten");
    }
}
