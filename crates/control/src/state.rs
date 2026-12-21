//! What the fleet agrees on: versions of its shared settings, each whole.
//! Versions are shared rather than copied, and a file the same in many
//! versions is kept, and written, once.

use crate::admin::{Admin, Audit, Op};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::sync::Arc;

pub const MAX_DOC: usize = 16 << 20;
pub const HISTORY: usize = 100;
/// Versions are let go, oldest first, past this many bytes of their own,
/// each file counted once: with many sites a version is large.
pub const MAX_HISTORY_BYTES: usize = 64 << 20;

/// A file's content, shared by the versions that have it.
pub type Blob = Arc<[u8]>;

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Doc {
    /// The shared part of `waf.yaml`.
    pub yaml: String,
    pub rules: String,
    /// Certificates, keys and other files the settings name as `file:NAME`.
    #[serde(with = "files")]
    pub files: BTreeMap<String, Blob>,
}

/// A file as base64, read also as the array of numbers it was once written as.
#[derive(Deserialize)]
#[serde(untagged)]
enum Body {
    Text(String),
    Bytes(Vec<u8>),
}

impl Body {
    fn blob<E: serde::de::Error>(self) -> Result<Blob, E> {
        match self {
            Self::Text(text) => B64.decode(text).map(Into::into).map_err(E::custom),
            Self::Bytes(bytes) => Ok(bytes.into()),
        }
    }
}

struct Text<'a>(&'a [u8]);

impl Serialize for Text<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&B64.encode(self.0))
    }
}

mod files {
    use super::{Blob, Body, Text};
    use serde::{Deserialize, Deserializer, Serializer};
    use std::collections::BTreeMap;

    pub fn serialize<S: Serializer>(files: &BTreeMap<String, Blob>, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(files.iter().map(|(name, body)| (name, Text(body))))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, Blob>, D::Error> {
        BTreeMap::<String, Body>::deserialize(d)?.into_iter().map(|(name, body)| Ok((name, body.blob()?))).collect()
    }
}

impl Doc {
    pub fn size(&self) -> usize {
        self.yaml.len() + self.rules.len() + self.files.iter().map(|(name, body)| name.len() + body.len()).sum::<usize>()
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// The version this change was made on: it is refused if that is no longer the current one.
    pub base: u64,
    pub doc: Doc,
    pub author: String,
    pub message: String,
    pub time: u64,
    /// The client's address, for the audit log.
    #[serde(default)]
    pub from: String,
    /// The server the change came through.
    #[serde(default)]
    pub via: String,
    /// The files are the base version's, and were not sent again.
    #[serde(default)]
    pub same_files: bool,
}

impl fmt::Display for Change {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "change on version {} by {}", self.base, self.author)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Change(Change),
    /// The whole history, for a fleet started again from one server: taken only by an empty state.
    Seed(State),
    Admin { op: Op, at: u64, audit: Option<Audit> },
}

impl fmt::Display for Command {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Change(change) => change.fmt(f),
            Self::Seed(state) => write!(f, "seed at version {}", state.version()),
            Self::Admin { op, .. } => write!(f, "{op:?}"),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Saved(u64),
    Conflict { current: u64 },
    TooLarge,
    Done,
    Refused(String),
    None,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Version {
    pub version: u64,
    pub doc: Doc,
    pub author: String,
    pub message: String,
    pub time: u64,
}

/// Cloned for every reader: what it holds is shared, not copied.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// Oldest first; the last is the current version.
    pub history: VecDeque<Arc<Version>>,
    pub admin: Arc<Admin>,
}

/// A version as stored: its files by their place in `Stored::files`.
#[derive(Serialize, Deserialize)]
struct StoredVersion {
    version: u64,
    yaml: String,
    rules: String,
    files: BTreeMap<String, usize>,
    author: String,
    message: String,
    time: u64,
}

#[derive(Serialize, Deserialize)]
struct Stored {
    /// Every file of every version, each content once, as base64.
    files: Vec<String>,
    history: Vec<StoredVersion>,
    admin: Arc<Admin>,
}

/// The state as it was written before files were kept once.
#[derive(Deserialize)]
struct Whole {
    history: VecDeque<Version>,
    #[serde(default)]
    admin: Admin,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Written {
    Stored(Stored),
    Whole(Box<Whole>),
}

impl Serialize for State {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut files: Vec<String> = Vec::new();
        let mut seen: HashMap<*const u8, usize> = HashMap::new();
        let mut by_content: HashMap<&[u8], usize> = HashMap::new();
        let history = self
            .history
            .iter()
            .map(|v| {
                let refs = v
                    .doc
                    .files
                    .iter()
                    .map(|(name, body)| {
                        let at = *seen.entry(body.as_ptr()).or_insert_with(|| {
                            *by_content.entry(body).or_insert_with(|| {
                                files.push(B64.encode(body));
                                files.len() - 1
                            })
                        });
                        (name.clone(), at)
                    })
                    .collect();
                StoredVersion { version: v.version, yaml: v.doc.yaml.clone(), rules: v.doc.rules.clone(), files: refs, author: v.author.clone(), message: v.message.clone(), time: v.time }
            })
            .collect();
        Stored { files, history, admin: self.admin.clone() }.serialize(s)
    }
}

impl<'de> Deserialize<'de> for State {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        match Written::deserialize(d)? {
            Written::Whole(whole) => Ok(Self { history: whole.history.into_iter().map(Arc::new).collect(), admin: Arc::new(whole.admin) }),
            Written::Stored(stored) => {
                let files = stored.files.into_iter().map(|text| B64.decode(text).map(Blob::from).map_err(D::Error::custom)).collect::<Result<Vec<_>, _>>()?;
                let history = stored
                    .history
                    .into_iter()
                    .map(|v| {
                        let refs = v.files.into_iter().map(|(name, at)| Ok((name, files.get(at).cloned().ok_or_else(|| D::Error::custom("a file that is not there"))?))).collect::<Result<_, D::Error>>()?;
                        Ok(Arc::new(Version { version: v.version, doc: Doc { yaml: v.yaml, rules: v.rules, files: refs }, author: v.author, message: v.message, time: v.time }))
                    })
                    .collect::<Result<_, D::Error>>()?;
                Ok(Self { history, admin: stored.admin })
            }
        }
    }
}

impl State {
    pub fn current(&self) -> Option<&Version> {
        self.history.back().map(|v| &**v)
    }

    pub fn version(&self) -> u64 {
        self.current().map_or(0, |v| v.version)
    }

    pub fn get(&self, version: u64) -> Option<&Version> {
        self.history.iter().find(|v| v.version == version).map(|v| &**v)
    }

    pub fn run(&mut self, command: &Command) -> Outcome {
        match command {
            Command::Change(change) => self.apply(change),
            Command::Seed(seed) if self.history.is_empty() => {
                *self = seed.clone();
                Outcome::Saved(self.version())
            }
            Command::Seed(_) => Outcome::Conflict { current: self.version() },
            Command::Admin { op, at, audit } => match Arc::make_mut(&mut self.admin).apply(op, *at, audit.as_ref()) {
                Ok(()) => Outcome::Done,
                Err(reason) => Outcome::Refused(reason),
            },
        }
    }

    pub fn apply(&mut self, change: &Change) -> Outcome {
        let current = self.version();
        if change.base != current {
            return Outcome::Conflict { current };
        }
        // a file that did not change is the one already kept
        let before = self.current().map(|v| v.doc.files.clone()).unwrap_or_default();
        let mut doc = change.doc.clone();
        if change.same_files {
            doc.files = before;
        } else {
            for (name, body) in doc.files.iter_mut() {
                if let Some(kept) = before.get(name).filter(|kept| kept[..] == body[..]) {
                    *body = kept.clone();
                }
            }
        }
        if doc.size() > MAX_DOC {
            return Outcome::TooLarge;
        }
        let version = current + 1;
        let entry = Audit {
            time: change.time,
            actor: change.author.clone(),
            from: change.from.clone(),
            via: change.via.clone(),
            action: "config.change".into(),
            target: format!("version {version}"),
            ok: true,
            detail: change.message.clone(),
        };
        Arc::make_mut(&mut self.admin).apply(&Op::Note, change.time, Some(&entry)).ok();
        self.history.push_back(Arc::new(Version { version, doc, author: change.author.clone(), message: change.message.clone(), time: change.time }));
        while self.history.len() > HISTORY || (self.history.len() > 1 && self.bytes() > MAX_HISTORY_BYTES) {
            self.history.pop_front();
        }
        Outcome::Saved(version)
    }

    /// What the history holds, each file once.
    fn bytes(&self) -> usize {
        let mut files: HashMap<*const u8, usize> = HashMap::new();
        let texts: usize = self.history.iter().map(|v| v.doc.yaml.len() + v.doc.rules.len()).sum();
        for v in &self.history {
            for body in v.doc.files.values() {
                files.insert(body.as_ptr(), body.len());
            }
        }
        texts + files.values().sum::<usize>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(base: u64, yaml: &str) -> Change {
        Change { base, doc: Doc { yaml: yaml.into(), ..Doc::default() }, author: "t".into(), message: String::new(), time: 0, from: String::new(), via: String::new(), same_files: false }
    }

    #[test]
    fn a_change_on_an_old_version_is_refused() {
        let mut state = State::default();
        assert_eq!(state.apply(&change(0, "a")), Outcome::Saved(1));
        assert_eq!(state.apply(&change(1, "b")), Outcome::Saved(2));
        assert_eq!(state.apply(&change(1, "c")), Outcome::Conflict { current: 2 });
        assert_eq!(state.current().unwrap().doc.yaml, "b");
    }

    #[test]
    fn history_and_size_are_bounded() {
        let mut state = State::default();
        for base in 0..150 {
            state.apply(&change(base, "x"));
        }
        assert_eq!((state.history.len(), state.version()), (HISTORY, 150));
        assert!(state.get(50).is_none() && state.get(51).is_some());
        assert_eq!(state.apply(&change(150, &"y".repeat(MAX_DOC + 1))), Outcome::TooLarge);
        assert_eq!(state.version(), 150);
    }

    fn with_file(base: u64, yaml: &str, file: &[u8]) -> Change {
        let mut c = change(base, yaml);
        c.doc.files.insert("cert.pem".into(), file.into());
        c
    }

    #[test]
    fn a_file_is_kept_and_written_once_however_many_versions_have_it() {
        let mut state = State::default();
        let cert = vec![7u8; 100_000];
        state.apply(&with_file(0, "a", &cert));
        state.apply(&with_file(1, "b", &cert));
        let mut same = change(2, "c");
        same.same_files = true;
        state.apply(&same);
        let bodies: Vec<_> = state.history.iter().map(|v| v.doc.files["cert.pem"].as_ptr()).collect();
        assert!(bodies.windows(2).all(|w| w[0] == w[1]), "one copy in memory");
        let written = serde_json::to_string(&state).unwrap();
        assert!(written.len() < 150_000, "one copy written: {} bytes", written.len());
        let read: State = serde_json::from_str(&written).unwrap();
        assert_eq!(read, state);
        assert_eq!(read.history[0].doc.files["cert.pem"].as_ptr(), read.history[2].doc.files["cert.pem"].as_ptr());
    }

    #[test]
    fn the_state_as_it_was_written_before_is_read() {
        let old = r#"{"history":[{"version":1,"doc":{"yaml":"a","rules":"","files":{"k":[1,2,3]}},"author":"t","message":"","time":0}],"admin":{"secret":"","users":{},"sessions":{},"keys":{},"audit":[]}}"#;
        let state: State = serde_json::from_str(old).unwrap();
        assert_eq!(&state.current().unwrap().doc.files["k"][..], &[1, 2, 3]);
    }

    #[test]
    fn history_is_bounded_by_its_size_too() {
        let mut state = State::default();
        let big = "x".repeat(MAX_HISTORY_BYTES / 10);
        for base in 0..30 {
            state.apply(&change(base, &format!("{base}{big}")));
        }
        assert!(state.bytes() <= MAX_HISTORY_BYTES && state.history.len() >= 9, "{} versions", state.history.len());
        assert_eq!(state.version(), 30);
    }
}
