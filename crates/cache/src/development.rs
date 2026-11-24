//! Development mode: a site's requests go past the cache to the origin, for a
//! while, so changes show at once. It ends by itself, so it cannot be left on
//! by mistake. It is switched from the admin listener and is not kept across
//! restarts.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::RwLock;
use std::time::{Duration, Instant};

/// How long development mode lasts unless told otherwise, and at most.
pub const DEFAULT_LENGTH: Duration = Duration::from_secs(3 * 3600);
pub const MAX_LENGTH: Duration = Duration::from_secs(24 * 3600);

#[derive(Default)]
pub struct DevelopmentMode {
    /// Site names, and when their development mode ends.
    sites: RwLock<HashMap<String, Instant>>,
    /// Whether any site may be in development mode: most of the time none
    /// is, and then no request takes the lock.
    any: AtomicBool,
}

impl DevelopmentMode {
    /// Turns it on for `site` for `length` (at most `MAX_LENGTH`) from `now`;
    /// a zero length turns it off. Returns when it ends.
    pub fn set(&self, site: &str, length: Duration, now: Instant) -> Option<Instant> {
        let mut sites = self.sites.write().unwrap_or_else(|e| e.into_inner());
        sites.retain(|_, until| *until > now);
        let until = (!length.is_zero()).then(|| now + length.min(MAX_LENGTH));
        match until {
            Some(until) => drop(sites.insert(site.to_string(), until)),
            None => drop(sites.remove(site)),
        }
        self.any.store(!sites.is_empty(), Ordering::Release);
        until
    }

    /// Whether `site` is in development mode at `now`.
    pub fn active(&self, site: &str, now: Instant) -> bool {
        if !self.any.load(Ordering::Acquire) {
            return false;
        }
        self.sites.read().unwrap_or_else(|e| e.into_inner()).get(site).is_some_and(|until| *until > now)
    }

    /// The sites in development mode, and how long each has left.
    pub fn list(&self, now: Instant) -> Vec<(String, Duration)> {
        let sites = self.sites.read().unwrap_or_else(|e| e.into_inner());
        let mut list: Vec<(String, Duration)> = sites.iter().filter(|(_, until)| **until > now).map(|(site, until)| (site.clone(), *until - now)).collect();
        list.sort();
        list
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_ends_by_itself_and_can_be_ended() {
        let mode = DevelopmentMode::default();
        let start = Instant::now();
        assert!(!mode.active("shop", start));
        mode.set("shop", Duration::from_secs(60), start);
        mode.set("blog", Duration::from_secs(600), start);
        assert!(mode.active("shop", start + Duration::from_secs(59)));
        assert!(!mode.active("shop", start + Duration::from_secs(60)));
        assert!(!mode.active("other", start));
        assert_eq!(mode.list(start + Duration::from_secs(100)), vec![("blog".to_string(), Duration::from_secs(500))]);

        mode.set("blog", Duration::ZERO, start + Duration::from_secs(100));
        assert!(!mode.active("blog", start + Duration::from_secs(100)));
        assert!(!mode.any.load(Ordering::Acquire), "nothing left on");

        let until = mode.set("shop", Duration::from_secs(1_000_000), start).unwrap();
        assert_eq!(until - start, MAX_LENGTH);
    }
}
