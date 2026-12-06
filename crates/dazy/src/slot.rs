//! The two places an instance runs from. One serves; the other takes the next
//! release and receives the listening sockets from the first.

use crate::paths;
use std::path::PathBuf;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Slot {
    A,
    B,
}

impl Slot {
    pub const ALL: [Slot; 2] = [Slot::A, Slot::B];

    pub fn name(self) -> &'static str {
        match self {
            Slot::A => "a",
            Slot::B => "b",
        }
    }

    pub fn other(self) -> Slot {
        match self {
            Slot::A => Slot::B,
            Slot::B => Slot::A,
        }
    }

    pub fn unit(self) -> String {
        format!("dazy@{}.service", self.name())
    }

    /// A link to the release this slot runs.
    pub fn link(self) -> PathBuf {
        PathBuf::from(paths::ROOT).join(self.name())
    }

    /// Read by the unit: while it exists, the instance starts by taking the sockets over.
    pub fn handoff_file(self) -> PathBuf {
        PathBuf::from(paths::RUN).join(format!("{}.handoff", self.name()))
    }
}
