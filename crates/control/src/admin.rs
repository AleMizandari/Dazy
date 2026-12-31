//! Who may use the dashboard and the API: users, their sessions, API keys,
//! and the audit log, kept by the fleet like its configuration.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAX_USERS: usize = 100;
pub const MAX_SESSIONS: usize = 1000;
pub const MAX_KEYS: usize = 1000;
pub const MAX_AUDIT: usize = 10_000;
/// Failed logins, kept apart so that they cannot push the audit log out.
pub const MAX_REFUSED: usize = 1000;
pub const MAX_PASSKEYS: usize = 10;
pub const MAX_NONCES: usize = 10_000;
/// Tasks kept for servers that were away to catch up on.
pub const MAX_TASKS: usize = 100;
pub const MAX_DEVELOPMENT: usize = 1000;
/// Failed logins to one account from one network within `LOCK_SECS` that
/// lock that network out of it for as long.
pub const LOCK_AFTER: usize = 10;
/// Failed logins to one account from anywhere that lock it for everyone:
/// it takes many networks.
pub const LOCK_ALL_AFTER: usize = 100;
pub const LOCK_SECS: u64 = 900;
/// Networks with failed logins kept for each account.
pub const MAX_LOCK_NETWORKS: usize = 100;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Admin,
    Owner,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Read,
    Config,
    Rules,
    Bans,
    Users,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    /// SHA-256 of the link's token.
    pub hash: String,
    pub expires: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Passkey {
    pub id: String,
    pub name: String,
    /// The credential as the WebAuthn library keeps it: a public key, never a secret.
    pub credential: serde_json::Value,
    pub created: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct User {
    pub name: String,
    pub role: Role,
    /// Argon2id, in PHC form; empty until the invitation is taken.
    pub password: String,
    /// The authenticator app's secret, base32.
    pub totp: Option<String>,
    /// The last time step a code was taken for: a code is good once.
    pub totp_step: u64,
    pub passkeys: Vec<Passkey>,
    /// SHA-256 of each unused recovery code.
    pub recovery: Vec<String>,
    pub invite: Option<Invite>,
    /// Failed logins from anywhere, and until when they lock everyone out.
    pub failures: Vec<u64>,
    pub locked_until: u64,
    /// Failed logins by the network they came from, as `network` names it.
    #[serde(default)]
    pub networks: BTreeMap<String, Lockout>,
    pub created: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Lockout {
    pub failures: Vec<u64>,
    pub locked_until: u64,
}

impl User {
    pub fn is_active(&self) -> bool {
        !self.password.is_empty() && (self.totp.is_some() || !self.passkeys.is_empty())
    }

    /// Until when sign-ins from `network` are refused, if they are.
    pub fn locked(&self, network: &str, at: u64) -> Option<u64> {
        let until = self.networks.get(network).map_or(0, |n| n.locked_until).max(self.locked_until);
        (until > at).then_some(until)
    }

    fn failed(&mut self, network: &str, at: u64) {
        fail(&mut self.failures, &mut self.locked_until, at, LOCK_ALL_AFTER);
        self.networks.retain(|_, n| n.locked_until > at || n.failures.iter().any(|t| t + LOCK_SECS > at));
        if !self.networks.contains_key(network) && self.networks.len() >= MAX_LOCK_NETWORKS {
            let stalest = self.networks.iter().min_by_key(|(_, n)| n.failures.last().copied().unwrap_or(0).max(n.locked_until)).map(|(k, _)| k.clone());
            self.networks.remove(&stalest.unwrap_or_default());
        }
        let lockout = self.networks.entry(network.into()).or_default();
        fail(&mut lockout.failures, &mut lockout.locked_until, at, LOCK_AFTER);
    }
}

fn fail(failures: &mut Vec<u64>, locked_until: &mut u64, at: u64, after: usize) {
    failures.retain(|t| *t + LOCK_SECS > at);
    failures.push(at);
    if failures.len() >= after {
        *locked_until = at + LOCK_SECS;
        failures.clear();
    }
}

/// The network a client counts as for lockouts: wide enough that changing
/// address does not leave it.
pub fn network(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => format!("{}/24", Ipv4Addr::from(v4.to_bits() & !0xff)),
        IpAddr::V6(v6) => format!("{}/48", Ipv6Addr::from(v6.to_bits() & !(u128::MAX >> 48))),
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Session {
    pub user: String,
    pub csrf: String,
    pub created: u64,
    pub seen: u64,
    pub expires: u64,
    pub from: String,
    /// Until when it may do what needs the password and second factor again.
    pub sudo_until: u64,
    /// The server it was last used through.
    #[serde(default)]
    pub via: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ApiKey {
    pub id: String,
    pub name: String,
    pub user: String,
    /// SHA-256 of the key's secret part.
    pub hash: String,
    pub scopes: Vec<Scope>,
    pub created: u64,
    pub expires: Option<u64>,
    pub last_used: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Audit {
    pub time: u64,
    /// The user, `key:<id>`, or `root@<server>` for the command line.
    pub actor: String,
    pub from: String,
    /// The server the request came through.
    pub via: String,
    pub action: String,
    pub target: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Admin {
    /// Signs what the API hands out to come back with (login steps, enrolments), hex.
    pub secret: String,
    pub users: BTreeMap<String, User>,
    /// By the SHA-256 of the session's token.
    pub sessions: BTreeMap<String, Session>,
    pub keys: BTreeMap<String, ApiKey>,
    pub audit: VecDeque<Audit>,
    /// Failed logins' audit entries.
    #[serde(default)]
    pub refused: VecDeque<Audit>,
    /// Challenges answered, until they expire: each answer is good once.
    #[serde(default)]
    pub nonces: BTreeMap<String, u64>,
    /// What every server's proxy is to do once, oldest first.
    #[serde(default)]
    pub tasks: VecDeque<Task>,
    /// Sites whose requests skip the cache, until when, by site name.
    #[serde(default)]
    pub development: BTreeMap<String, Development>,
}

/// Something every server's proxy does once, numbered so that each server
/// knows which it has done.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Task {
    pub id: u64,
    pub time: u64,
    pub work: Work,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Work {
    /// Empties the cache of what `purge` names, as the proxy's admin
    /// listener takes it: `{"hosts": [...]}`, `{"url": ...}`, ...
    Purge { purge: serde_json::Value },
    /// Lifts a ban.
    Lift { ip: String, network: bool },
    /// Takes a server out of the fleet: the only way the others take it out.
    Remove { id: String },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Development {
    pub until: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Op {
    /// A new user, or with `reset` an existing one started over: no password
    /// or second factor, only an invitation to set them. `secret` is kept if
    /// there is none yet.
    Invite { name: String, role: Role, invite: Invite, secret: String, reset: bool },
    /// The invitation taken: password and second factor set together.
    Activate { name: String, invite_hash: String, password: String, totp: Option<String>, passkey: Option<Passkey>, recovery: Vec<String> },
    RemoveUser { name: String },
    SetRole { name: String, role: Role },
    /// Signs the user out everywhere but in the session `keep`, the one the
    /// change was made from.
    SetPassword {
        name: String,
        password: String,
        #[serde(default)]
        keep: Option<String>,
    },
    SetTotp { name: String, totp: Option<String> },
    AddPasskey { name: String, passkey: Passkey },
    RemovePasskey { name: String, id: String },
    SetRecovery { name: String, recovery: Vec<String> },
    LoginFailed {
        name: String,
        #[serde(default)]
        network: String,
    },
    Unlock { name: String },
    /// Opens a session for a login whose second factor was a code: it is
    /// taken here, so it cannot be used twice, on any server.
    OpenSession { hash: String, session: Session, totp_step: Option<u64>, recovery: Option<String>, nonce: Option<(String, u64)> },
    CloseSession { hash: String },
    TouchSession {
        hash: String,
        seen: u64,
        #[serde(default)]
        via: String,
    },
    Sudo { hash: String, until: u64, totp_step: Option<u64>, nonce: Option<(String, u64)> },
    AddKey { key: ApiKey },
    RevokeKey { id: String },
    TouchKey { id: String, at: u64 },
    /// Every server's proxy is to do this once.
    AddTask { work: Work },
    /// The site's requests skip the cache until `until`; 0 ends it.
    Development { site: String, until: u64 },
    /// Only the audit entry: a refused login, say.
    Note,
}

impl Admin {
    pub fn user(&self, name: &str) -> Result<&User, String> {
        self.users.get(name).ok_or_else(|| format!("no user {name}"))
    }

    fn user_mut(&mut self, name: &str) -> Result<&mut User, String> {
        self.users.get_mut(name).ok_or_else(|| format!("no user {name}"))
    }

    fn owners(&self) -> usize {
        self.users.values().filter(|u| u.role == Role::Owner).count()
    }

    fn take_nonce(&mut self, nonce: Option<&(String, u64)>, at: u64) -> Result<(), String> {
        self.nonces.retain(|_, expires| *expires > at);
        let Some((nonce, expires)) = nonce else { return Ok(()) };
        if self.nonces.contains_key(nonce) {
            return Err("that answer was used already".into());
        }
        if self.nonces.len() >= MAX_NONCES {
            return Err("too many sign-ins at once: try again in a minute".into());
        }
        self.nonces.insert(nonce.clone(), *expires);
        Ok(())
    }

    fn close_sessions_of(&mut self, name: &str) {
        self.sessions.retain(|_, s| s.user != name);
    }

    /// Applies `op` at time `at`, with its audit entry whatever the outcome.
    pub fn apply(&mut self, op: &Op, at: u64, audit: Option<&Audit>) -> Result<(), String> {
        let done = self.run(op, at);
        if let Some(entry) = audit {
            let refused = matches!(op, Op::LoginFailed { .. });
            let mut entry = entry.clone();
            entry.ok = done.is_ok() && !refused;
            if let Err(e) = &done {
                entry.detail = if entry.detail.is_empty() { e.clone() } else { format!("{}: {e}", entry.detail) };
            }
            let (log, max) = match refused {
                true => (&mut self.refused, MAX_REFUSED),
                false => (&mut self.audit, MAX_AUDIT),
            };
            log.push_back(entry);
            while log.len() > max {
                log.pop_front();
            }
        }
        self.sessions.retain(|_, s| s.expires > at);
        self.nonces.retain(|_, expires| *expires > at);
        done
    }

    fn run(&mut self, op: &Op, at: u64) -> Result<(), String> {
        match op {
            Op::Invite { name, role, invite, secret, reset } => {
                if self.secret.is_empty() {
                    self.secret = secret.clone();
                }
                if self.users.contains_key(name) && !reset {
                    return Err(format!("there is a user {name} already"));
                }
                if !self.users.contains_key(name) && self.users.len() >= MAX_USERS {
                    return Err(format!("there are {MAX_USERS} users already"));
                }
                if self.users.get(name).is_some_and(|u| u.role == Role::Owner) && *role != Role::Owner && self.owners() == 1 {
                    return Err("the last owner stays an owner".into());
                }
                self.close_sessions_of(name);
                self.keys.retain(|_, k| k.user != *name);
                let created = self.users.get(name).map_or(at, |u| u.created);
                let user = User {
                    name: name.clone(),
                    role: *role,
                    password: String::new(),
                    totp: None,
                    totp_step: 0,
                    passkeys: Vec::new(),
                    recovery: Vec::new(),
                    invite: Some(invite.clone()),
                    failures: Vec::new(),
                    locked_until: 0,
                    networks: BTreeMap::new(),
                    created,
                };
                self.users.insert(name.clone(), user);
                Ok(())
            }
            Op::Activate { name, invite_hash, password, totp, passkey, recovery } => {
                let user = self.user_mut(name)?;
                match &user.invite {
                    Some(invite) if invite.hash == *invite_hash && invite.expires > at => {}
                    _ => return Err("the invitation is used, expired or for someone else".into()),
                }
                if password.is_empty() || (totp.is_none() && passkey.is_none()) {
                    return Err("a password and a second factor are both needed".into());
                }
                user.password = password.clone();
                user.totp = totp.clone();
                user.passkeys = passkey.iter().cloned().collect();
                user.recovery = recovery.clone();
                user.invite = None;
                Ok(())
            }
            Op::RemoveUser { name } => {
                if self.user(name)?.role == Role::Owner && self.owners() == 1 {
                    return Err("the last owner cannot be removed".into());
                }
                self.users.remove(name);
                self.close_sessions_of(name);
                self.keys.retain(|_, k| k.user != *name);
                Ok(())
            }
            Op::SetRole { name, role } => {
                if self.user(name)?.role == Role::Owner && *role != Role::Owner && self.owners() == 1 {
                    return Err("the last owner stays an owner".into());
                }
                self.user_mut(name)?.role = *role;
                let allowed = scopes_of(*role);
                for key in self.keys.values_mut().filter(|k| k.user == *name) {
                    key.scopes.retain(|s| allowed.contains(s));
                }
                Ok(())
            }
            Op::SetPassword { name, password, keep } => {
                self.user_mut(name)?.password = password.clone();
                self.sessions.retain(|id, s| s.user != *name || keep.as_ref() == Some(id));
                Ok(())
            }
            Op::SetTotp { name, totp } => {
                let user = self.user_mut(name)?;
                if totp.is_none() && user.passkeys.is_empty() {
                    return Err("the last second factor cannot be removed".into());
                }
                user.totp = totp.clone();
                user.totp_step = 0;
                Ok(())
            }
            Op::AddPasskey { name, passkey } => {
                let user = self.user_mut(name)?;
                if user.passkeys.len() >= MAX_PASSKEYS {
                    return Err(format!("{MAX_PASSKEYS} passkeys at most"));
                }
                user.passkeys.retain(|p| p.id != passkey.id);
                user.passkeys.push(passkey.clone());
                Ok(())
            }
            Op::RemovePasskey { name, id } => {
                let user = self.user_mut(name)?;
                if user.totp.is_none() && user.passkeys.len() == 1 && user.passkeys[0].id == *id {
                    return Err("the last second factor cannot be removed".into());
                }
                user.passkeys.retain(|p| p.id != *id);
                Ok(())
            }
            Op::SetRecovery { name, recovery } => {
                self.user_mut(name)?.recovery = recovery.clone();
                Ok(())
            }
            Op::LoginFailed { name, network } => {
                self.user_mut(name)?.failed(network, at);
                Ok(())
            }
            Op::Unlock { name } => {
                let user = self.user_mut(name)?;
                user.locked_until = 0;
                user.failures.clear();
                user.networks.clear();
                Ok(())
            }
            Op::OpenSession { hash, session, totp_step, recovery, nonce } => {
                let network = session.from.parse().map_or_else(|_| session.from.clone(), network);
                if self.user(&session.user)?.locked(&network, at).is_some() {
                    return Err("the account is locked".into());
                }
                self.take_nonce(nonce.as_ref(), at)?;
                let user = self.user_mut(&session.user)?;
                take_factor(user, *totp_step, recovery.as_deref())?;
                user.failures.clear();
                user.networks.remove(&network);
                if self.sessions.len() >= MAX_SESSIONS {
                    if let Some(oldest) = self.sessions.iter().min_by_key(|(_, s)| s.seen).map(|(h, _)| h.clone()) {
                        self.sessions.remove(&oldest);
                    }
                }
                self.sessions.insert(hash.clone(), session.clone());
                Ok(())
            }
            Op::CloseSession { hash } => {
                self.sessions.remove(hash);
                Ok(())
            }
            Op::TouchSession { hash, seen, via } => {
                if let Some(session) = self.sessions.get_mut(hash) {
                    session.seen = session.seen.max(*seen);
                    if !via.is_empty() {
                        session.via = via.clone();
                    }
                }
                Ok(())
            }
            Op::Sudo { hash, until, totp_step, nonce } => {
                let name = self.sessions.get(hash).ok_or("the session has ended")?.user.clone();
                self.take_nonce(nonce.as_ref(), at)?;
                take_factor(self.user_mut(&name)?, *totp_step, None)?;
                if let Some(session) = self.sessions.get_mut(hash) {
                    session.sudo_until = *until;
                }
                Ok(())
            }
            Op::AddKey { key } => {
                if self.keys.len() >= MAX_KEYS {
                    return Err(format!("there are {MAX_KEYS} keys already"));
                }
                let allowed = scopes_of(self.user(&key.user)?.role);
                if key.scopes.iter().any(|s| !allowed.contains(s)) {
                    return Err("a key cannot do more than its user".into());
                }
                self.keys.insert(key.id.clone(), key.clone());
                Ok(())
            }
            Op::RevokeKey { id } => self.keys.remove(id).map(drop).ok_or_else(|| format!("no key {id}")),
            Op::TouchKey { id, at } => {
                if let Some(key) = self.keys.get_mut(id) {
                    key.last_used = key.last_used.max(*at);
                }
                Ok(())
            }
            Op::AddTask { work } => {
                let id = self.tasks.back().map_or(1, |t| t.id + 1);
                self.tasks.push_back(Task { id, time: at, work: work.clone() });
                while self.tasks.len() > MAX_TASKS {
                    self.tasks.pop_front();
                }
                Ok(())
            }
            Op::Development { site, until } => {
                self.development.retain(|_, d| d.until > at);
                if *until <= at {
                    self.development.remove(site);
                } else if self.development.len() >= MAX_DEVELOPMENT && !self.development.contains_key(site) {
                    return Err(format!("{MAX_DEVELOPMENT} sites are in development mode already"));
                } else {
                    self.development.insert(site.clone(), Development { until: *until });
                }
                Ok(())
            }
            Op::Note => Ok(()),
        }
    }
}

/// A code's time step is good once; a recovery code is good once.
fn take_factor(user: &mut User, totp_step: Option<u64>, recovery: Option<&str>) -> Result<(), String> {
    if let Some(step) = totp_step {
        if step <= user.totp_step {
            return Err("that code was used already".into());
        }
        user.totp_step = step;
    }
    if let Some(code) = recovery {
        let before = user.recovery.len();
        user.recovery.retain(|c| c != code);
        if user.recovery.len() == before {
            return Err("that recovery code was used already".into());
        }
    }
    Ok(())
}

/// What a role may give its API keys.
pub fn scopes_of(role: Role) -> &'static [Scope] {
    match role {
        Role::Viewer => &[Scope::Read],
        Role::Admin => &[Scope::Read, Scope::Config, Scope::Rules, Scope::Bans],
        Role::Owner => &[Scope::Read, Scope::Config, Scope::Rules, Scope::Bans, Scope::Users],
    }
}

#[cfg(test)]
mod tests;
