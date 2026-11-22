//! In-memory rate limiting: exact per-key counters over a sliding window.
//!
//! The estimate is Cloudflare's: the previous window's count, weighted by how much
//! of it still overlaps the last `period`, plus the current window's count. It needs
//! two numbers per key and never lets a burst straddle a window boundary unnoticed.

use quick_cache::sync::Cache;
use std::hash::{BuildHasher, Hash, Hasher, RandomState};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Limit {
    /// Requests allowed per `period`.
    pub requests: u32,
    pub period: Duration,
    /// Once over the limit, keep refusing for this long. Zero refuses only while
    /// the rate stays above the limit.
    pub timeout: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Decision {
    Allow,
    /// Refuse, and tell the client when trying again makes sense.
    Limited { retry_after: Duration },
}

#[derive(Default)]
struct Counter {
    /// Index of the window `current` belongs to.
    window: u64,
    current: u32,
    previous: u32,
    /// Milliseconds since the limiter started; 0 = not blocked.
    blocked_until_ms: u64,
}

pub struct RateLimiter {
    counters: Cache<u64, Arc<Mutex<Counter>>>,
    started: Instant,
    /// Randomly seeded, so clients cannot craft keys that collide.
    hasher: RandomState,
}

impl RateLimiter {
    /// `max_keys` bounds memory; the least recently used counters go first.
    pub fn new(max_keys: usize) -> Self {
        Self {
            counters: Cache::new(max_keys.max(1)),
            started: Instant::now(),
            hasher: RandomState::new(),
        }
    }

    /// Identifies one counter: a scope (the rule) plus what is being counted (an IP, a path, ...).
    pub fn key<'a>(&self, scope: &str, parts: impl IntoIterator<Item = &'a [u8]>) -> u64 {
        let mut h = self.hasher.build_hasher();
        scope.hash(&mut h);
        for part in parts {
            part.hash(&mut h);
        }
        h.finish()
    }

    /// Counts one request against `key` and says whether it may proceed.
    pub fn check(&self, key: u64, limit: &Limit) -> Decision {
        self.check_at(key, limit, self.started.elapsed())
    }

    fn check_at(&self, key: u64, limit: &Limit, now: Duration) -> Decision {
        let counter = self
            .counters
            .get_or_insert_with(&key, || Ok::<_, ()>(Arc::default()))
            .expect("infallible");
        // Held for a few instructions, and only contended by requests sharing this key
        let mut c = counter.lock().unwrap();

        let now_ms = now.as_millis() as u64;
        if now_ms < c.blocked_until_ms {
            return Decision::Limited {
                retry_after: Duration::from_millis(c.blocked_until_ms - now_ms),
            };
        }

        let period_ms = (limit.period.as_millis() as u64).max(1);
        let window = now_ms / period_ms;
        if window != c.window {
            // Anything older than the previous window no longer counts
            c.previous = if window == c.window + 1 { c.current } else { 0 };
            c.current = 0;
            c.window = window;
        }
        let into_window = now_ms % period_ms;
        let carried = c.previous as u64 * (period_ms - into_window) / period_ms;
        if carried + c.current as u64 >= limit.requests as u64 {
            let timeout_ms = limit.timeout.as_millis() as u64;
            if timeout_ms > 0 {
                c.blocked_until_ms = now_ms + timeout_ms;
                return Decision::Limited { retry_after: limit.timeout };
            }
            // Refused requests are not counted, so a client that backs off recovers
            return Decision::Limited {
                retry_after: Duration::from_millis(period_ms - into_window),
            };
        }
        c.current += 1;
        Decision::Allow
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: u64 = 1;

    fn limit(requests: u32, period_secs: u64, timeout_secs: u64) -> Limit {
        Limit {
            requests,
            period: Duration::from_secs(period_secs),
            timeout: Duration::from_secs(timeout_secs),
        }
    }

    fn at(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    fn allowed(rl: &RateLimiter, key: u64, l: &Limit, ms: u64) -> bool {
        rl.check_at(key, l, at(ms)) == Decision::Allow
    }

    #[test]
    fn allows_up_to_the_limit_then_refuses() {
        let rl = RateLimiter::new(100);
        let l = limit(5, 10, 0);
        assert!((0..5).all(|i| allowed(&rl, KEY, &l, i)));
        assert_eq!(rl.check_at(KEY, &l, at(4000)), Decision::Limited { retry_after: at(6000) });
        // other keys are unaffected
        assert!(allowed(&rl, 2, &l, 4000));
    }

    #[test]
    fn window_slides_instead_of_resetting() {
        let rl = RateLimiter::new(100);
        let l = limit(10, 10, 0);
        assert!((0..10).all(|_| allowed(&rl, KEY, &l, 9_000)));
        // 1s into the next window, 90% of the old burst still counts: room for one
        assert!(allowed(&rl, KEY, &l, 11_000));
        assert!(!allowed(&rl, KEY, &l, 11_000));
        // halfway through, half of it has aged out
        assert!((0..4).all(|_| allowed(&rl, KEY, &l, 15_000)));
        assert!(!allowed(&rl, KEY, &l, 15_000));
        // two windows later the burst is forgotten
        assert!((0..10).all(|_| allowed(&rl, KEY, &l, 35_000)));
    }

    #[test]
    fn timeout_keeps_refusing_after_the_rate_drops() {
        let rl = RateLimiter::new(100);
        let l = limit(2, 1, 60);
        assert!(allowed(&rl, KEY, &l, 0) && allowed(&rl, KEY, &l, 0));
        assert_eq!(rl.check_at(KEY, &l, at(10)), Decision::Limited { retry_after: at(60_000) });
        assert_eq!(rl.check_at(KEY, &l, at(30_010)), Decision::Limited { retry_after: at(30_000) });
        assert!(allowed(&rl, KEY, &l, 60_010));
    }

    #[test]
    fn keys_depend_on_scope_and_parts() {
        let rl = RateLimiter::new(100);
        let key = |scope, parts: &[&[u8]]| rl.key(scope, parts.iter().copied());
        assert_eq!(key("rule", &[b"1.2.3.4"]), key("rule", &[b"1.2.3.4"]));
        assert_ne!(key("rule", &[b"1.2.3.4"]), key("other", &[b"1.2.3.4"]));
        assert_ne!(key("rule", &[b"1.2.3.4"]), key("rule", &[b"1.2.3.5"]));
        // part boundaries matter
        assert_ne!(key("rule", &[b"ab", b"c"]), key("rule", &[b"a", b"bc"]));
    }

    #[test]
    fn concurrent_requests_are_counted_exactly() {
        let rl = Arc::new(RateLimiter::new(100));
        let l = limit(1000, 3600, 0);
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let rl = rl.clone();
                std::thread::spawn(move || (0..500).filter(|_| rl.check(KEY, &l) == Decision::Allow).count())
            })
            .collect();
        let allowed: usize = threads.into_iter().map(|t| t.join().unwrap()).sum();
        assert_eq!(allowed, 1000);
    }
}
