use super::*;

fn invite(admin: &mut Admin, name: &str, role: Role, reset: bool) -> Result<(), String> {
    let op = Op::Invite { name: name.into(), role, invite: Invite { hash: format!("h-{name}"), expires: 100 }, secret: "s".into(), reset };
    admin.apply(&op, 10, None)
}

fn activate(admin: &mut Admin, name: &str) -> Result<(), String> {
    let op = Op::Activate { name: name.into(), invite_hash: format!("h-{name}"), password: "p".into(), totp: Some("T".into()), passkey: None, recovery: vec!["r1".into()] };
    admin.apply(&op, 20, None)
}

fn session(user: &str, expires: u64) -> Session {
    Session { user: user.into(), csrf: "c".into(), created: 20, seen: 20, expires, from: String::new(), sudo_until: 0, via: String::new() }
}

fn open(admin: &mut Admin, hash: &str, at: u64, step: Option<u64>, recovery: Option<&str>) -> Result<(), String> {
    let op = Op::OpenSession { hash: hash.into(), session: session("ann", at + 1000), totp_step: step, recovery: recovery.map(Into::into), nonce: None };
    admin.apply(&op, at, None)
}

#[test]
fn an_invitation_is_taken_once_and_in_time() {
    let mut admin = Admin::default();
    invite(&mut admin, "ann", Role::Owner, false).unwrap();
    assert_eq!(admin.secret, "s");
    assert!(invite(&mut admin, "ann", Role::Viewer, false).is_err(), "an invitation must not take over a user");
    let late = Op::Activate { name: "ann".into(), invite_hash: "h-ann".into(), password: "p".into(), totp: Some("T".into()), passkey: None, recovery: vec![] };
    assert!(admin.apply(&late, 100, None).is_err());
    let no_factor = Op::Activate { name: "ann".into(), invite_hash: "h-ann".into(), password: "p".into(), totp: None, passkey: None, recovery: vec![] };
    assert!(admin.apply(&no_factor, 20, None).is_err());
    activate(&mut admin, "ann").unwrap();
    assert!(admin.user("ann").unwrap().is_active());
    assert!(activate(&mut admin, "ann").is_err());
}

#[test]
fn a_code_or_recovery_code_opens_one_session() {
    let mut admin = Admin::default();
    invite(&mut admin, "ann", Role::Owner, false).unwrap();
    activate(&mut admin, "ann").unwrap();
    open(&mut admin, "a", 30, Some(5), None).unwrap();
    assert!(open(&mut admin, "b", 31, Some(5), None).is_err(), "the same code twice");
    assert!(open(&mut admin, "b", 31, Some(4), None).is_err(), "an older code");
    open(&mut admin, "b", 32, None, Some("r1")).unwrap();
    assert!(open(&mut admin, "c", 33, None, Some("r1")).is_err());
    assert_eq!(admin.sessions.len(), 2);
    admin.apply(&Op::Note, 5000, None).unwrap();
    assert!(admin.sessions.is_empty(), "expired sessions are dropped");
}

fn fail(admin: &mut Admin, ip: &str, at: u64) {
    let op = Op::LoginFailed { name: "ann".into(), network: network(ip.parse().unwrap()) };
    admin.apply(&op, at, Some(&Audit { actor: "ann".into(), action: "login".into(), from: ip.into(), ..Audit::default() })).unwrap();
}

fn open_from(admin: &mut Admin, hash: &str, ip: &str, at: u64, step: u64) -> Result<(), String> {
    let op = Op::OpenSession { hash: hash.into(), session: Session { from: ip.into(), ..session("ann", at + 1000) }, totp_step: Some(step), recovery: None, nonce: None };
    admin.apply(&op, at, None)
}

#[test]
fn failures_lock_out_their_network_and_not_the_owner() {
    let mut admin = Admin::default();
    invite(&mut admin, "ann", Role::Owner, false).unwrap();
    activate(&mut admin, "ann").unwrap();
    for at in 0..LOCK_AFTER as u64 {
        fail(&mut admin, &format!("198.51.100.{at}"), 100 + at);
    }
    assert!(open_from(&mut admin, "a", "198.51.100.200", 200, 1).unwrap_err().contains("locked"), "the guessers' /24 is locked out");
    assert!(admin.user("ann").unwrap().locked(&network("2001:db8::1".parse().unwrap()), 200).is_none());
    open_from(&mut admin, "a", "192.0.2.1", 200, 1).unwrap();
    assert!(open_from(&mut admin, "b", "198.51.100.200", 100 + LOCK_SECS + 10, 2).is_ok(), "until the lock runs out");
    fail(&mut admin, "198.51.100.1", 2000);
    admin.apply(&Op::Unlock { name: "ann".into() }, 2001, None).unwrap();
    assert!(admin.user("ann").unwrap().networks.is_empty());
}

#[test]
fn failures_from_many_networks_lock_everyone_out_and_are_bounded() {
    let mut admin = Admin::default();
    invite(&mut admin, "ann", Role::Owner, false).unwrap();
    activate(&mut admin, "ann").unwrap();
    for i in 0..LOCK_ALL_AFTER as u64 {
        fail(&mut admin, &format!("10.{}.{}.1", i / 256, i % 256), 100);
    }
    assert!(open_from(&mut admin, "a", "192.0.2.1", 101, 1).unwrap_err().contains("locked"));
    assert!(admin.user("ann").unwrap().networks.len() <= MAX_LOCK_NETWORKS);
}

#[test]
fn failed_logins_do_not_push_out_the_audit_log() {
    let mut admin = Admin::default();
    invite(&mut admin, "ann", Role::Owner, false).unwrap();
    activate(&mut admin, "ann").unwrap();
    let entry = Audit { actor: "ann".into(), action: "user.remove".into(), ..Audit::default() };
    admin.apply(&Op::Note, 1, Some(&entry)).unwrap();
    for at in 0..MAX_AUDIT as u64 + 5 {
        fail(&mut admin, "203.0.113.1", at);
    }
    assert_eq!(admin.audit.len(), 1);
    assert_eq!(admin.audit[0].action, "user.remove");
    assert_eq!(admin.refused.len(), MAX_REFUSED);
}

#[test]
fn a_network_is_a_v4_slash_24_or_a_v6_slash_48() {
    assert_eq!(network("192.0.2.77".parse().unwrap()), "192.0.2.0/24");
    assert_eq!(network("::ffff:192.0.2.77".parse().unwrap()), "192.0.2.0/24");
    assert_eq!(network("2001:db8:1:2:3::4".parse().unwrap()), "2001:db8:1::/48");
}

#[test]
fn the_last_owner_stays() {
    let mut admin = Admin::default();
    invite(&mut admin, "ann", Role::Owner, false).unwrap();
    assert!(admin.apply(&Op::RemoveUser { name: "ann".into() }, 30, None).is_err());
    assert!(admin.apply(&Op::SetRole { name: "ann".into(), role: Role::Admin }, 30, None).is_err());
    assert!(invite(&mut admin, "ann", Role::Viewer, true).is_err());
    invite(&mut admin, "bob", Role::Owner, false).unwrap();
    admin.apply(&Op::SetRole { name: "ann".into(), role: Role::Admin }, 30, None).unwrap();
}

#[test]
fn a_key_never_does_more_than_its_user() {
    let mut admin = Admin::default();
    invite(&mut admin, "ann", Role::Owner, false).unwrap();
    invite(&mut admin, "vic", Role::Viewer, false).unwrap();
    let key = |user: &str, scopes: Vec<Scope>| ApiKey { id: format!("k-{user}"), name: "ci".into(), user: user.into(), hash: "h".into(), scopes, created: 0, expires: None, last_used: 0 };
    assert!(admin.apply(&Op::AddKey { key: key("vic", vec![Scope::Config]) }, 30, None).is_err());
    invite(&mut admin, "bob", Role::Admin, false).unwrap();
    admin.apply(&Op::AddKey { key: key("bob", vec![Scope::Read, Scope::Rules]) }, 30, None).unwrap();
    admin.apply(&Op::SetRole { name: "bob".into(), role: Role::Viewer }, 31, None).unwrap();
    assert_eq!(admin.keys["k-bob"].scopes, vec![Scope::Read], "a demoted user's keys lose what the role no longer has");
    admin.apply(&Op::RemoveUser { name: "bob".into() }, 32, None).unwrap();
    assert!(admin.keys.is_empty());
}

#[test]
fn everything_is_audited_and_the_log_is_bounded() {
    let mut admin = Admin::default();
    let entry = Audit { actor: "ann".into(), action: "user.remove".into(), ..Audit::default() };
    assert!(admin.apply(&Op::RemoveUser { name: "nobody".into() }, 1, Some(&entry)).is_err());
    let logged = admin.audit.back().unwrap();
    assert!(!logged.ok && logged.detail.contains("no user"));
    for at in 0..MAX_AUDIT as u64 + 5 {
        admin.apply(&Op::Note, at, Some(&entry)).unwrap();
    }
    assert_eq!(admin.audit.len(), MAX_AUDIT);
}

#[test]
fn a_passkey_answer_opens_one_session() {
    let mut admin = Admin::default();
    invite(&mut admin, "ann", Role::Owner, false).unwrap();
    activate(&mut admin, "ann").unwrap();
    let open = |admin: &mut Admin, hash: &str, at| {
        let op = Op::OpenSession { hash: hash.into(), session: session("ann", at + 1000), totp_step: None, recovery: None, nonce: Some(("n1".into(), 300)) };
        admin.apply(&op, at, None)
    };
    open(&mut admin, "a", 30).unwrap();
    assert!(open(&mut admin, "b", 31).is_err());
    assert!(admin.nonces.contains_key("n1"));
    admin.apply(&Op::Note, 300, None).unwrap();
    assert!(admin.nonces.is_empty(), "spent challenges are forgotten once they expire");
}

#[test]
fn tasks_are_numbered_and_bounded_and_development_mode_ends() {
    let mut admin = Admin::default();
    for _ in 0..MAX_TASKS + 5 {
        admin.apply(&Op::AddTask { work: Work::Lift { ip: "192.0.2.1".into(), network: false } }, 10, None).unwrap();
    }
    assert_eq!(admin.tasks.len(), MAX_TASKS);
    assert_eq!((admin.tasks.front().unwrap().id, admin.tasks.back().unwrap().id), (6, MAX_TASKS as u64 + 5));

    let dev = |site: &str, until| Op::Development { site: site.into(), until };
    admin.apply(&dev("a", 100), 10, None).unwrap();
    admin.apply(&dev("b", 50), 10, None).unwrap();
    assert_eq!(admin.development.len(), 2);
    admin.apply(&dev("a", 0), 20, None).unwrap();
    assert_eq!(admin.development.keys().collect::<Vec<_>>(), ["b"]);
    admin.apply(&Op::Note, 60, None).unwrap();
    admin.apply(&dev("c", 200), 60, None).unwrap();
    assert_eq!(admin.development.keys().collect::<Vec<_>>(), ["c"], "an ended one is forgotten");
}

#[test]
fn a_new_password_ends_every_other_session() {
    let mut admin = Admin::default();
    invite(&mut admin, "ann", Role::Owner, false).unwrap();
    activate(&mut admin, "ann").unwrap();
    open(&mut admin, "laptop", 30, Some(5), None).unwrap();
    open(&mut admin, "stolen", 32, None, Some("r1")).unwrap();
    let change = Op::SetPassword { name: "ann".into(), password: "p2".into(), keep: Some("laptop".into()) };
    admin.apply(&change, 40, None).unwrap();
    assert_eq!(admin.sessions.keys().collect::<Vec<_>>(), ["laptop"]);
    // set by another way in, such as a key: no session stays
    admin.apply(&Op::SetPassword { name: "ann".into(), password: "p3".into(), keep: None }, 41, None).unwrap();
    assert!(admin.sessions.is_empty());
}
