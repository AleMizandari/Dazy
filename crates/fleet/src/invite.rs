//! Invitations: a one-time secret and the fingerprint of the fleet's
//! authority, given to a new server as one token. The inviting side keeps
//! only a hash of the secret, until it is used or expires.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PREFIX: &str = "dz1_";
pub const LIFETIME: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invite {
    pub secret: [u8; 32],
    pub authority: [u8; 32],
}

impl Invite {
    pub fn new(authority: [u8; 32]) -> Result<Self, String> {
        let mut secret = [0; 32];
        getrandom::getrandom(&mut secret).map_err(|e| e.to_string())?;
        Ok(Self { secret, authority })
    }

    pub fn encode(&self) -> String {
        format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode([self.secret, self.authority].concat()))
    }

    pub fn decode(token: &str) -> Result<Self, String> {
        let bytes = token.trim().strip_prefix(PREFIX).and_then(|body| URL_SAFE_NO_PAD.decode(body).ok());
        let bytes: [u8; 64] = bytes.and_then(|b| b.try_into().ok()).ok_or("not an invitation")?;
        let (secret, authority) = bytes.split_at(32);
        Ok(Self { secret: secret.try_into().expect("32 bytes"), authority: authority.try_into().expect("32 bytes") })
    }
}

/// Invitations not yet used, as the inviting side keeps them.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Outstanding(Vec<Pending>);

#[derive(Debug, Serialize, Deserialize)]
struct Pending {
    hash: [u8; 32],
    expires: u64,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

impl Outstanding {
    pub fn add(&mut self, invite: &Invite) {
        self.0.retain(|p| p.expires > now());
        self.0.push(Pending { hash: Sha256::digest(invite.secret).into(), expires: now() + LIFETIME.as_secs() });
    }

    /// Whether `secret` was a live invitation; it is one no longer.
    pub fn redeem(&mut self, secret: &[u8; 32]) -> bool {
        let hash: [u8; 32] = Sha256::digest(secret).into();
        let now = now();
        let live = self.0.iter().any(|p| p.expires > now && same(&p.hash, &hash));
        self.0.retain(|p| p.expires > now && !same(&p.hash, &hash));
        live
    }
}

fn same(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0, |diff, (x, y)| diff | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_carries_the_secret_and_the_authority() {
        let invite = Invite::new([7; 32]).unwrap();
        let token = invite.encode();
        assert!(token.starts_with("dz1_") && token.len() == 4 + 86);
        assert_eq!(Invite::decode(&format!(" {token}\n")).unwrap(), invite);
        assert!(Invite::decode(&token[..40]).is_err());
        assert!(Invite::decode(&token.replace("dz1_", "dz2_")).is_err());
    }

    #[test]
    fn an_invitation_is_good_once() {
        let mut outstanding = Outstanding::default();
        let invite = Invite::new([0; 32]).unwrap();
        outstanding.add(&invite);
        assert!(!outstanding.redeem(&[9; 32]));
        assert!(outstanding.redeem(&invite.secret));
        assert!(!outstanding.redeem(&invite.secret));
    }

    #[test]
    fn an_expired_invitation_is_refused() {
        let invite = Invite::new([0; 32]).unwrap();
        let mut outstanding = Outstanding(vec![Pending { hash: Sha256::digest(invite.secret).into(), expires: now() - 1 }]);
        assert!(!outstanding.redeem(&invite.secret));
    }
}
