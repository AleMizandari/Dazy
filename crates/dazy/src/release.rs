//! Releases on disk: one folder each under /opt/dazy/releases, named by
//! version and the proxy binary's checksum.

use crate::{cmd, paths};
use std::fs;
use std::path::{Path, PathBuf};

const REQUIRED: [&str; 3] = ["waf-proxy", "dazy", "model"];
const OPTIONAL: [&str; 1] = ["sensor"];

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Release {
    pub id: String,
}

impl Release {
    pub fn dir(&self) -> PathBuf {
        Path::new(paths::RELEASES).join(&self.id)
    }

    pub fn proxy(&self) -> PathBuf {
        self.dir().join("waf-proxy")
    }

    /// Copies the release unpacked at `source` into place, unless it is there already.
    pub fn import(source: &Path) -> Result<Self, String> {
        if let Some(missing) = REQUIRED.iter().find(|entry| !source.join(entry).exists()) {
            return Err(format!("{} is not a Dazy release: no {missing}", source.display()));
        }
        let release = Self { id: format!("{}-{}", env!("CARGO_PKG_VERSION"), checksum(&source.join("waf-proxy"))?) };
        if release.dir().exists() {
            return Ok(release);
        }
        let staging = Path::new(paths::RELEASES).join(format!(".{}", release.id));
        let _ = fs::remove_dir_all(&staging);
        fs::create_dir_all(&staging).map_err(|e| format!("{}: {e}", staging.display()))?;
        for entry in REQUIRED.iter().chain(&OPTIONAL).filter(|entry| source.join(entry).exists()) {
            cmd::run("cp", &["-a", &source.join(entry).to_string_lossy(), &staging.to_string_lossy()])?;
        }
        cmd::run("chown", &["-R", "root:root", &staging.to_string_lossy()])?;
        fs::rename(&staging, release.dir()).map_err(|e| format!("{}: {e}", release.dir().display()))?;
        Ok(release)
    }

    /// The release a link (a slot's, or `previous`) points to.
    pub fn linked(link: &Path) -> Option<Self> {
        let target = fs::read_link(link).ok()?;
        let release = Self { id: target.file_name()?.to_str()?.to_string() };
        release.dir().exists().then_some(release)
    }

    pub fn link(&self, link: &Path) -> Result<(), String> {
        let fresh = link.with_extension("new");
        let _ = fs::remove_file(&fresh);
        std::os::unix::fs::symlink(self.dir(), &fresh)
            .and_then(|()| fs::rename(&fresh, link))
            .map_err(|e| format!("{}: {e}", link.display()))
    }
}

fn checksum(file: &Path) -> Result<String, String> {
    let sum = cmd::output("sha256sum", &[&file.to_string_lossy()])?;
    Ok(sum.chars().take(12).collect())
}

/// Removes every release but those given.
pub fn prune(keep: &[Release]) {
    let Ok(entries) = fs::read_dir(paths::RELEASES) else { return };
    for entry in entries.flatten() {
        if !keep.iter().any(|release| release.dir() == entry.path()) {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}
