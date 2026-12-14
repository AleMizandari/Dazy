//! What the fleet agrees on: versions of its shared settings, each whole.

use crate::admin::{Admin, Audit, Op};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;

pub const MAX_DOC: usize = 4 << 20;
pub const HISTORY: usize = 100;

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Doc {
    /// The shared part of `waf.yaml`.
    pub yaml: String,
    pub rules: String,
    /// Certificates, keys and other files the settings name as `file:NAME`.
    pub files: BTreeMap<String, Vec<u8>>,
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

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// Oldest first; the last is the current version.
    pub history: VecDeque<Version>,
    #[serde(default)]
    pub admin: Admin,
}

impl State {
    pub fn current(&self) -> Option<&Version> {
        self.history.back()
    }

    pub fn version(&self) -> u64 {
        self.current().map_or(0, |v| v.version)
    }

    pub fn get(&self, version: u64) -> Option<&Version> {
        self.history.iter().find(|v| v.version == version)
    }

    pub fn run(&mut self, command: &Command) -> Outcome {
        match command {
            Command::Change(change) => self.apply(change),
            Command::Seed(seed) if self.history.is_empty() => {
                *self = seed.clone();
                Outcome::Saved(self.version())
            }
            Command::Seed(_) => Outcome::Conflict { current: self.version() },
            Command::Admin { op, at, audit } => match self.admin.apply(op, *at, audit.as_ref()) {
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
        if change.doc.size() > MAX_DOC {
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
        self.admin.apply(&Op::Note, change.time, Some(&entry)).ok();
        self.history.push_back(Version {
            version,
            doc: change.doc.clone(),
            author: change.author.clone(),
            message: change.message.clone(),
            time: change.time,
        });
        while self.history.len() > HISTORY {
            self.history.pop_front();
        }
        Outcome::Saved(version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(base: u64, yaml: &str) -> Change {
        Change { base, doc: Doc { yaml: yaml.into(), ..Doc::default() }, author: "t".into(), message: String::new(), time: 0, from: String::new(), via: String::new() }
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
}
