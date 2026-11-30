//! Per-client counters, each packed into one atomic word and updated with a
//! compare-and-swap loop: no lock, and no allocation once the client is known.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

/// Tokens are kept in thousandths, so slow refill rates still accrue between calls.
const SCALE: f64 = 1000.0;
/// Marks a bucket that has been used; an unused one is full.
const USED: u64 = 1 << 63;
const TOKENS: u64 = 0x7fff_ffff;
/// Two threads' clocks for one bucket are never further apart than this.
const RACE_MS: u32 = 60_000;

/// A token bucket. Rate and size are passed on every call, so limits can tighten
/// during an attack without touching stored state.
///
/// Layout: bit 63 = used, bits 32..63 = tokens in thousandths, bits 0..32 = time of the
/// last refill in milliseconds (wrapping).
#[derive(Default)]
pub(crate) struct Bucket(AtomicU64);

impl Bucket {
    /// Takes `cost` tokens, or says how long until they are there. Refused requests take
    /// nothing, so a client that backs off recovers at the refill rate.
    pub fn take(&self, now_ms: u64, per_sec: f64, burst: f64, cost: f64) -> Result<(), Duration> {
        let now = now_ms as u32;
        let cap = ((burst * SCALE) as u64).min(TOKENS);
        // a request never costs more than a full bucket, or it could never pass
        let need = ((cost * SCALE) as u64).min(cap);
        // thousandths of a token per millisecond equals tokens per second
        let per_ms = per_sec;
        let mut cur = self.0.load(Relaxed);
        loop {
            let (tokens, stamp) = if cur & USED == 0 {
                (cap, now)
            } else {
                ((cur >> 32) & TOKENS, cur as u32)
            };
            let elapsed = now.wrapping_sub(stamp);
            // Another thread may have stamped a slightly later time: that is no
            // refill. Only slightly: a bucket left alone for weeks has a stamp
            // just as far from `now` the other way round, and is full again.
            let (elapsed, stamp) = if elapsed > u32::MAX - RACE_MS { (0, stamp) } else { (elapsed, now) };
            let available = (tokens + (elapsed as f64 * per_ms) as u64).min(cap);
            if available < need {
                let wait_ms = ((need - available) as f64 / per_ms).ceil() as u64;
                return Err(Duration::from_millis(wait_ms.max(1)));
            }
            let next = USED | (available - need) << 32 | stamp as u64;
            match self.0.compare_exchange_weak(cur, next, Relaxed, Relaxed) {
                Ok(_) => return Ok(()),
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Strikes: seconds in which a client was refused, counted from the first one in a
/// window of fixed length.
///
/// Layout: bits 32..64 = second the window started, bits 16..32 = count, bits 0..16 =
/// low bits of the last second struck.
#[derive(Default)]
pub(crate) struct Strikes(AtomicU64);

impl Strikes {
    /// Records a refusal at second `now_s`. Returns the new count when this call added a
    /// strike, `None` when this second was already struck.
    pub fn strike(&self, now_s: u32, window_s: u32) -> Option<u32> {
        let mut cur = self.0.load(Relaxed);
        loop {
            let (start, count, last) = unpack(cur);
            let expired = count == 0 || now_s.saturating_sub(start) >= window_s;
            if !expired && last == now_s as u16 {
                return None;
            }
            let (start, count) = if expired { (now_s, 1) } else { (start, (count + 1).min(0xffff)) };
            let next = (start as u64) << 32 | (count as u64) << 16 | now_s as u16 as u64;
            match self.0.compare_exchange_weak(cur, next, Relaxed, Relaxed) {
                Ok(_) => return Some(count),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Strikes still within their window.
    pub fn count(&self, now_s: u32, window_s: u32) -> u32 {
        let (start, count, _) = unpack(self.0.load(Relaxed));
        if now_s.saturating_sub(start) >= window_s {
            0
        } else {
            count
        }
    }

    pub fn clear(&self) {
        self.0.store(0, Relaxed);
    }
}

fn unpack(v: u64) -> (u32, u32, u16) {
    ((v >> 32) as u32, (v >> 16) as u32 & 0xffff, v as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_starts_full_and_refills_at_rate() {
        let b = Bucket::default();
        // 10/s, burst 5
        for _ in 0..5 {
            assert!(b.take(1000, 10.0, 5.0, 1.0).is_ok());
        }
        assert_eq!(b.take(1000, 10.0, 5.0, 1.0), Err(Duration::from_millis(100)));
        // 100 ms buys one token
        assert!(b.take(1100, 10.0, 5.0, 1.0).is_ok());
        assert!(b.take(1100, 10.0, 5.0, 1.0).is_err());
        // a long pause refills to the burst, not beyond
        for _ in 0..5 {
            assert!(b.take(60_000, 10.0, 5.0, 1.0).is_ok());
        }
        assert!(b.take(60_000, 10.0, 5.0, 1.0).is_err());
    }

    #[test]
    fn a_bucket_left_alone_for_weeks_is_full_again() {
        const DAY: u64 = 86_400_000;
        for idle in [20 * DAY, 30 * DAY, 45 * DAY, 60 * DAY, 400 * DAY] {
            let b = Bucket::default();
            for _ in 0..5 {
                assert!(b.take(1000, 10.0, 5.0, 1.0).is_ok());
            }
            assert!(b.take(1000 + idle, 10.0, 5.0, 1.0).is_ok(), "after {} days", idle / DAY);
            // and it refills from there on
            for _ in 0..4 {
                assert!(b.take(1000 + idle, 10.0, 5.0, 1.0).is_ok());
            }
            assert!(b.take(1000 + idle, 10.0, 5.0, 1.0).is_err());
            assert!(b.take(1100 + idle, 10.0, 5.0, 1.0).is_ok(), "after {} days", idle / DAY);
        }
        // a stamp another thread set a moment ahead is still no refill
        let b = Bucket::default();
        for _ in 0..5 {
            assert!(b.take(1000, 10.0, 5.0, 1.0).is_ok());
        }
        assert!(b.take(990, 10.0, 5.0, 1.0).is_err());
    }

    #[test]
    fn slow_rates_accrue_fractions() {
        let b = Bucket::default();
        assert!(b.take(0, 0.5, 1.0, 1.0).is_ok());
        assert_eq!(b.take(1000, 0.5, 1.0, 1.0), Err(Duration::from_millis(1000)));
        assert!(b.take(2000, 0.5, 1.0, 1.0).is_ok());
    }

    #[test]
    fn smaller_burst_applies_at_once() {
        let b = Bucket::default();
        assert!(b.take(0, 100.0, 100.0, 1.0).is_ok());
        // tightened to a quarter: what is left above the new size is gone
        for _ in 0..25 {
            assert!(b.take(0, 25.0, 25.0, 1.0).is_ok());
        }
        assert!(b.take(0, 25.0, 25.0, 1.0).is_err());
    }

    #[test]
    fn earlier_timestamps_from_other_threads_do_not_refill() {
        let b = Bucket::default();
        assert!(b.take(5000, 1.0, 1.0, 1.0).is_ok());
        assert!(b.take(4990, 1.0, 1.0, 1.0).is_err());
    }

    #[test]
    fn strikes_count_seconds_within_a_window() {
        let s = Strikes::default();
        assert_eq!(s.strike(10, 60), Some(1));
        assert_eq!(s.strike(10, 60), None);
        assert_eq!(s.strike(11, 60), Some(2));
        assert_eq!(s.count(30, 60), 2);
        // window over: the count starts again
        assert_eq!(s.count(70, 60), 0);
        assert_eq!(s.strike(70, 60), Some(1));
        s.clear();
        assert_eq!(s.count(70, 60), 0);
    }
}
