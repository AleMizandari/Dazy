//! What an installation needs besides a release: the account, the folders,
//! a first configuration and its secrets.

use crate::release::Release;
use crate::{cmd, paths, settings};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

const STARTER_CONFIG: &str = include_str!("../files/waf.yaml");
const SECRETS: [&str; 2] = ["WAF_ADMIN_TOKEN", "WAF_SENSOR_SECRET"];

pub fn account() -> Result<(), String> {
    if cmd::succeeds("id", &["-u", paths::USER]) {
        return Ok(());
    }
    cmd::run("useradd", &["--system", "--no-create-home", "--home-dir", paths::STATE, "--shell", "/usr/sbin/nologin", paths::USER])
}

pub fn folders() -> Result<(), String> {
    for dir in [paths::RELEASES, paths::ETC] {
        fs::create_dir_all(dir).map_err(|e| format!("{dir}: {e}"))?;
    }
    for dir in [paths::STATE, paths::CACHE] {
        fs::create_dir_all(dir).map_err(|e| format!("{dir}: {e}"))?;
        cmd::run("chown", &[&format!("{0}:{0}", paths::USER), dir])?;
    }
    Ok(())
}

fn random_hex(bytes: usize) -> Result<String, String> {
    let mut buffer = vec![0u8; bytes];
    fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buffer)).map_err(|e| format!("/dev/urandom: {e}"))?;
    Ok(buffer.iter().map(|b| format!("{b:02x}")).collect())
}

/// Created with its mode, so that a secret is never readable by others.
fn write_new(path: &str, content: &str, mode: u32) -> Result<bool, String> {
    let mut file = match fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => return Ok(false),
        Err(e) => return Err(format!("{path}: {e}")),
    };
    file.write_all(content.as_bytes())
        .and_then(|()| file.set_permissions(fs::Permissions::from_mode(mode)))
        .map_err(|e| format!("{path}: {e}"))?;
    Ok(true)
}

/// The environment the service runs with.
pub fn secrets() -> Result<Vec<(String, String)>, String> {
    let file = fs::read_to_string(paths::ENV).map_err(|e| format!("{}: {e}", paths::ENV))?;
    let pairs = file.lines().filter(|line| !line.trim_start().starts_with('#')).filter_map(|line| line.split_once('='));
    Ok(pairs.map(|(name, value)| (name.trim().to_string(), value.trim().to_string())).collect())
}

/// A release built without the browser sensor starts without its section.
fn starter_config(with_sensor: bool) -> String {
    if with_sensor {
        STARTER_CONFIG.to_string()
    } else {
        settings::without_section(STARTER_CONFIG, "sensor")
    }
}

const SHIELD_STATE: &str = "/var/lib/dazy/shield-state.json";

/// `config` with `server.shield_state` set, if it has none: a configuration
/// from an earlier release learns the usual load again at every reload. The
/// line goes in as text, so that what is written around it stays as it is.
fn with_shield_state(config: &str) -> Option<String> {
    let doc: serde_yaml::Mapping = serde_yaml::from_str(config).ok()?;
    let server = doc.get("server");
    if server.and_then(|s| s.get("shield_state")).is_some() {
        return None;
    }
    let mut out = String::with_capacity(config.len() + 64);
    let mut lines = config.split_inclusive('\n').peekable();
    let mut placed = false;
    while let Some(line) = lines.next() {
        out.push_str(line);
        if !placed && server.is_some() && line.trim_end() == "server:" {
            let next = lines.clone().find(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'));
            let indent = next.map_or(2, |l| l.len() - l.trim_start().len()).max(1);
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(&format!("{}shield_state: {SHIELD_STATE}\n", " ".repeat(indent)));
            placed = true;
        }
    }
    if server.is_none() {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&format!("\nserver:\n  shield_state: {SHIELD_STATE}\n"));
        placed = true;
    }
    let done: serde_yaml::Mapping = serde_yaml::from_str(&out).ok()?;
    (placed && done.get("server").and_then(|s| s.get("shield_state")).is_some()).then_some(out)
}

/// Brings a configuration from an earlier release up to what this one sets.
pub fn complete_configuration() -> Result<(), String> {
    let Ok(config) = fs::read_to_string(paths::CONFIG) else { return Ok(()) };
    let Some(completed) = with_shield_state(&config) else { return Ok(()) };
    let fresh = format!("{}.new", paths::CONFIG);
    fs::write(&fresh, completed)
        .and_then(|()| fs::set_permissions(&fresh, fs::metadata(paths::CONFIG)?.permissions()))
        .and_then(|()| fs::rename(&fresh, paths::CONFIG))
        .map_err(|e| format!("{}: {e}", paths::CONFIG))?;
    println!("Added `shield_state` to {}, so a reload keeps the usual load learned.", paths::CONFIG);
    Ok(())
}

/// Writes the starter configuration and fresh secrets where there are none; returns whether it did.
pub fn configuration(release: &Release) -> Result<bool, String> {
    let mut secrets = String::new();
    for name in SECRETS {
        secrets.push_str(&format!("{name}={}\n", random_hex(32)?));
    }
    write_new(paths::ENV, &secrets, 0o600)?;
    write_new(paths::CONFIG, &starter_config(release.dir().join("sensor/manifest.json").exists()), 0o644)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_starter_has_the_sensor_when_the_release_does() {
        let sections = |with| serde_yaml::from_str::<serde_yaml::Mapping>(&starter_config(with)).unwrap();
        let (with, without) = (sections(true), sections(false));
        assert!(with.contains_key("sensor") && !without.contains_key("sensor"));
        assert_eq!(with.len(), without.len() + 1);
    }

    #[test]
    fn an_earlier_configuration_gets_the_shield_state_and_keeps_the_rest() {
        let earlier = "# mine\nserver:\n    upgrade_sock: /run/dazy/upgrade.sock   # kept\n\nsites: []\n";
        let completed = with_shield_state(earlier).unwrap();
        assert_eq!(completed, "# mine\nserver:\n    shield_state: /var/lib/dazy/shield-state.json\n    upgrade_sock: /run/dazy/upgrade.sock   # kept\n\nsites: []\n");
        assert_eq!(with_shield_state(&completed), None, "added once");
        assert_eq!(with_shield_state(STARTER_CONFIG), None, "the starter has it");
        let without_server = with_shield_state("sites: []").unwrap();
        assert!(without_server.ends_with("server:\n  shield_state: /var/lib/dazy/shield-state.json\n"));
        assert_eq!(with_shield_state("server: {threads: 4}\n"), None, "left alone when it cannot be done as text");
        assert_eq!(with_shield_state("not: [yaml"), None);
    }

    #[test]
    fn a_secret_is_created_private_and_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("env");
        let path = path.to_str().unwrap();
        assert!(write_new(path, "A=1\n", 0o600).unwrap());
        assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(!write_new(path, "A=2\n", 0o600).unwrap());
        assert_eq!(fs::read_to_string(path).unwrap(), "A=1\n");
    }
}
