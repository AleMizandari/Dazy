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
