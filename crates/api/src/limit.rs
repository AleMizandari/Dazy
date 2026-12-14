//! Rates kept by each server alone: per client address, so that guessing and
//! flooding cost the guesser and not the fleet.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

const MAX_ADDRESSES: usize = 10_000;

struct Bucket {
    tokens: f64,
    at: Instant,
}

pub struct Rate {
    per_sec: f64,
    burst: f64,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
}

impl Rate {
    fn new(per_minute: f64, burst: f64) -> Self {
        Self { per_sec: per_minute / 60.0, burst, buckets: Mutex::default() }
    }

    pub fn allow(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut buckets = self.buckets.lock().expect("buckets");
        if buckets.len() >= MAX_ADDRESSES && !buckets.contains_key(&ip) {
            let (per_sec, burst) = (self.per_sec, self.burst);
            buckets.retain(|_, b| b.tokens + now.duration_since(b.at).as_secs_f64() * per_sec < burst);
            if buckets.len() >= MAX_ADDRESSES {
                return false;
            }
        }
        let bucket = buckets.entry(ip).or_insert(Bucket { tokens: self.burst, at: now });
        bucket.tokens = (bucket.tokens + now.duration_since(bucket.at).as_secs_f64() * self.per_sec).min(self.burst);
        bucket.at = now;
        let allowed = bucket.tokens >= 1.0;
        if allowed {
            bucket.tokens -= 1.0;
        }
        allowed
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

    #[test]
    fn an_address_gets_its_burst_and_no_more() {
        let rate = Rate::new(10.0, 10.0);
        let (a, b): (IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        assert_eq!((0..20).filter(|_| rate.allow(a)).count(), 10);
        assert!(rate.allow(b));
    }
}
