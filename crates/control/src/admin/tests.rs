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

#[test]
fn failures_lock_the_account() {
    let mut admin = Admin::default();
    invite(&mut admin, "ann", Role::Owner, false).unwrap();
    activate(&mut admin, "ann").unwrap();
    for at in 0..LOCK_AFTER as u64 {
        admin.apply(&Op::LoginFailed { name: "ann".into() }, 100 + at, None).unwrap();
    }
    assert!(open(&mut admin, "a", 200, Some(1), None).unwrap_err().contains("locked"));
    admin.apply(&Op::Unlock { name: "ann".into() }, 201, None).unwrap();
    open(&mut admin, "a", 202, Some(1), None).unwrap();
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
