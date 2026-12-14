//! Tokens, hashes, sealed values, passwords and authenticator codes.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const TOTP_STEP: u64 = 30;

pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    getrandom::getrandom(&mut bytes).expect("the system's random source");
    bytes
}

pub fn token() -> String {
    B64.encode(random::<32>())
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256(text: &str) -> String {
    hex(&Sha256::digest(text.as_bytes()))
}

pub fn same(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

fn argon() -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(19 * 1024, 2, 1, None).expect("valid parameters"))
}

pub fn hash_password(password: &str) -> String {
    let salt = SaltString::encode_b64(&random::<16>()).expect("a salt");
    argon().hash_password(password.as_bytes(), &salt).expect("hashing").to_string()
}

/// Whether `password` is the one `hash` was made from. An empty hash takes
/// as long and says no, so an unknown name cannot be told by the time.
pub fn verify_password(password: &str, hash: &str) -> bool {
    static DECOY: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| hash_password("decoy"));
    let real = !hash.is_empty();
    let parsed = PasswordHash::new(if real { hash } else { &DECOY });
    let ok = parsed.is_ok_and(|parsed| argon().verify_password(password.as_bytes(), &parsed).is_ok());
    ok && real
}

#[derive(Serialize, Deserialize)]
struct Sealed<T> {
    purpose: String,
    expires: u64,
    value: T,
}

fn mac(key: &[u8], body: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("any key length");
    mac.update(body.as_bytes());
    B64.encode(mac.finalize().into_bytes())
}

/// `value`, signed with the fleet's secret for one purpose, until `expires`.
pub fn seal<T: Serialize>(key: &[u8], purpose: &str, expires: u64, value: T) -> String {
    let body = B64.encode(serde_json::to_vec(&Sealed { purpose: purpose.into(), expires, value }).expect("JSON"));
    let mac = mac(key, &body);
    format!("{body}.{mac}")
}

pub fn open<T: DeserializeOwned>(key: &[u8], purpose: &str, now: u64, sealed: &str) -> Option<T> {
    let (body, tag) = sealed.split_once('.')?;
    if key.is_empty() || !same(&mac(key, body), tag) {
        return None;
    }
    let sealed: Sealed<T> = serde_json::from_slice(&B64.decode(body).ok()?).ok()?;
    (sealed.purpose == purpose && sealed.expires > now).then_some(sealed.value)
}

pub fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2).filter_map(|i| u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()).collect()
}

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(5) {
        let mut buffer = [0u8; 5];
        buffer[..chunk.len()].copy_from_slice(chunk);
        let bits = u64::from_be_bytes([0, 0, 0, buffer[0], buffer[1], buffer[2], buffer[3], buffer[4]]);
        for i in 0..(chunk.len() * 8).div_ceil(5) {
            out.push(BASE32[((bits >> (35 - 5 * i)) & 31) as usize] as char);
        }
    }
    out
}

pub fn unbase32(text: &str) -> Option<Vec<u8>> {
    let (mut bits, mut count, mut out) = (0u64, 0, Vec::new());
    for c in text.bytes().filter(|c| *c != b'=') {
        let value = BASE32.iter().position(|b| *b == c.to_ascii_uppercase())? as u64;
        bits = (bits << 5) | value;
        count += 5;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    Some(out)
}

/// The six-digit code for one time step (RFC 6238, SHA-1).
pub fn totp(secret: &[u8], step: u64) -> String {
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(secret).expect("any key length");
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0xf) as usize;
    let number = u32::from_be_bytes([digest[offset] & 0x7f, digest[offset + 1], digest[offset + 2], digest[offset + 3]]);
    format!("{:06}", number % 1_000_000)
}

/// The time step `code` is for, if it is for this one or the one before or after.
pub fn totp_step(secret_base32: &str, code: &str, now: u64) -> Option<u64> {
    let secret = unbase32(secret_base32)?;
    let current = now / TOTP_STEP;
    let code = code.trim();
    [current.saturating_sub(1), current, current + 1].into_iter().find(|step| same(&totp(&secret, *step), code))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_match_the_rfc() {
        let secret = b"12345678901234567890";
        assert_eq!(totp(secret, 59 / 30), "287082");
        assert_eq!(totp(secret, 1111111109 / 30), "081804");
        assert_eq!(totp(secret, 2000000000 / 30), "279037");
        let encoded = base32(secret);
        assert_eq!(encoded, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(unbase32(&encoded).unwrap(), secret);
        assert_eq!(totp_step(&encoded, "287082", 59), Some(1));
        assert_eq!(totp_step(&encoded, "287082", 59 + 90), None);
    }

    #[test]
    fn a_sealed_value_opens_once_for_its_purpose_and_in_time() {
        let key = random::<32>();
        let sealed = seal(&key, "login", 100, "ann");
        assert_eq!(open::<String>(&key, "login", 99, &sealed).as_deref(), Some("ann"));
        assert!(open::<String>(&key, "login", 100, &sealed).is_none());
        assert!(open::<String>(&key, "enrol", 99, &sealed).is_none());
        assert!(open::<String>(&random::<32>(), "login", 99, &sealed).is_none());
        let (body, _) = sealed.split_once('.').unwrap();
        assert!(open::<String>(&key, "login", 99, &format!("{body}.AAAA")).is_none());
    }

    #[test]
    fn passwords() {
        let hash = hash_password("correct horse battery");
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password("correct horse battery", &hash));
        assert!(!verify_password("wrong", &hash));
        assert!(!verify_password("anything", ""));
    }
}
