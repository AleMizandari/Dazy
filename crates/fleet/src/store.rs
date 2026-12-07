//! The fleet's files on a server: its identity, the authority, the members it
//! knows of, and the invitations it has given out.

use crate::identity::{Authority, Identity};
use crate::invite::Outstanding;
use crate::wire::Member;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
}

#[derive(Clone)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn is_set_up(&self) -> bool {
        self.path("node.json").exists()
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn read(&self, name: &str) -> Result<String, String> {
        fs::read_to_string(self.path(name)).map_err(|e| format!("{}: {e}", self.path(name).display()))
    }

    fn read_json<T: DeserializeOwned>(&self, name: &str) -> Result<T, String> {
        serde_json::from_str(&self.read(name)?).map_err(|e| format!("{}: {e}", self.path(name).display()))
    }

    /// Replaces the file in one step; secrets are readable by their owner only.
    fn write(&self, name: &str, content: &str, secret: bool) -> Result<(), String> {
        fs::create_dir_all(&self.dir).map_err(|e| format!("{}: {e}", self.dir.display()))?;
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700)).map_err(|e| format!("{}: {e}", self.dir.display()))?;
        let fresh = self.path(&format!(".{name}.new"));
        let mode = if secret { 0o600 } else { 0o644 };
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(&fresh)
            .and_then(|mut file| std::io::Write::write_all(&mut file, content.as_bytes()))
            .and_then(|()| fs::rename(&fresh, self.path(name)))
            .map_err(|e| format!("{}: {e}", self.path(name).display()))
    }

    fn write_json(&self, name: &str, value: &impl Serialize) -> Result<(), String> {
        self.write(name, &serde_json::to_string_pretty(value).expect("serializable"), false)
    }

    pub fn node(&self) -> Result<Node, String> {
        self.read_json("node.json")
    }

    pub fn save_node(&self, node: &Node) -> Result<(), String> {
        self.write_json("node.json", node)
    }

    pub fn authority(&self) -> Result<Authority, String> {
        Ok(Authority { cert: self.read("authority.pem")?, key: self.read("authority.key")? })
    }

    pub fn save_authority(&self, authority: &Authority) -> Result<(), String> {
        self.write("authority.pem", &authority.cert, false)?;
        self.write("authority.key", &authority.key, true)
    }

    pub fn identity(&self) -> Result<Identity, String> {
        Ok(Identity { cert: self.read("node.pem")?, key: self.read("node.key")? })
    }

    pub fn save_identity(&self, identity: &Identity) -> Result<(), String> {
        self.write("node.pem", &identity.cert, false)?;
        self.write("node.key", &identity.key, true)
    }

    pub fn members(&self) -> Result<Vec<Member>, String> {
        match self.path("members.json").exists() {
            true => self.read_json("members.json"),
            false => Ok(Vec::new()),
        }
    }

    /// Does nothing once the fleet's files are gone: the server has left.
    pub fn save_members(&self, members: &[Member]) -> Result<(), String> {
        match self.is_set_up() {
            true => self.write_json("members.json", &members),
            false => Ok(()),
        }
    }

    /// Changes the outstanding invitations under a lock: the command line adds
    /// them while the running server redeems them.
    pub fn invitations<T>(&self, change: impl FnOnce(&mut Outstanding) -> T) -> Result<T, String> {
        let lock_path = self.path("invitations.lock");
        let lock = fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(&lock_path);
        let lock = lock.map_err(|e| format!("{}: {e}", lock_path.display()))?;
        lock.lock().map_err(|e| format!("{}: {e}", lock_path.display()))?;
        let mut outstanding = match self.path("invitations.json").exists() {
            true => self.read_json("invitations.json")?,
            false => Outstanding::default(),
        };
        let result = change(&mut outstanding);
        self.write("invitations.json", &serde_json::to_string(&outstanding).expect("serializable"), true)?;
        Ok(result)
    }
}
