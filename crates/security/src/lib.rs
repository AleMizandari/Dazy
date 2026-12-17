//! Who is on the other end: client fingerprints, IP reputation and bot scoring.
//! Nothing here knows about the proxy; it works on bytes, addresses and strings.

pub mod behaviour;
pub mod bot;
pub mod challenge;
pub mod h2_fingerprint;
pub mod ipintel;
pub mod ja4db;
pub mod packed;
pub mod sensor;
pub mod tls_fingerprint;
pub mod ua;
pub mod verified_bots;

/// Whether two MACs are the same, compared without stopping at the first difference.
pub(crate) fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    #[test]
    fn same_wants_every_byte_and_the_length() {
        assert!(super::same(b"abcd", b"abcd"));
        assert!(!super::same(b"abcd", b"abce"));
        assert!(!super::same(b"abc", b"abcd"), "a prefix is not the tag");
        assert!(!super::same(b"", b"abcd"));
    }
}
