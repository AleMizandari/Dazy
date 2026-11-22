//! Hostname -> value lookup with exact and single-label wildcard (`*.example.com`) patterns.
//! Used for both SNI certificate selection and request routing.

use std::collections::HashMap;

pub struct HostMap<T> {
    exact: HashMap<Box<str>, T>,
    /// Keyed by the suffix after `*.`
    wildcard: HashMap<Box<str>, T>,
}

impl<T> Default for HostMap<T> {
    fn default() -> Self {
        Self {
            exact: HashMap::new(),
            wildcard: HashMap::new(),
        }
    }
}

impl<T> HostMap<T> {
    /// Returns `false` if the pattern was already present (the old value is kept).
    pub fn insert(&mut self, pattern: &str, value: T) -> bool {
        let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
        let (map, key) = match pattern.strip_prefix("*.") {
            Some(suffix) => (&mut self.wildcard, suffix),
            None => (&mut self.exact, pattern.as_str()),
        };
        if map.contains_key(key) {
            return false;
        }
        map.insert(key.into(), value);
        true
    }

    /// `host` may carry a port and any letter case. Allocation-free for lowercase input.
    pub fn get(&self, host: &str) -> Option<&T> {
        let host = strip_port(host).trim_end_matches('.');
        if host.bytes().any(|b| b.is_ascii_uppercase()) {
            return self.get_normalized(&host.to_ascii_lowercase());
        }
        self.get_normalized(host)
    }

    fn get_normalized(&self, host: &str) -> Option<&T> {
        if let Some(v) = self.exact.get(host) {
            return Some(v);
        }
        let (_, parent) = host.split_once('.')?;
        self.wildcard.get(parent)
    }
}

pub fn strip_port(host: &str) -> &str {
    if host.starts_with('[') {
        // IPv6 literal: keep through the closing bracket
        return host.find(']').map_or(host, |i| &host[..=i]);
    }
    host.rsplit_once(':').map_or(host, |(h, _)| h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup() {
        let mut m = HostMap::default();
        assert!(m.insert("Example.com", 1));
        assert!(m.insert("*.example.com", 2));
        assert!(!m.insert("example.com.", 3));

        assert_eq!(m.get("example.com"), Some(&1));
        assert_eq!(m.get("EXAMPLE.com:8443"), Some(&1));
        assert_eq!(m.get("example.com."), Some(&1));
        assert_eq!(m.get("api.example.com"), Some(&2));
        // wildcard covers exactly one label
        assert_eq!(m.get("a.b.example.com"), None);
        assert_eq!(m.get("other.org"), None);
        assert_eq!(m.get("[::1]:443"), None);
    }
}
