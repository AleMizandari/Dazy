//! What an installation needs besides a release: the account, the folders,
//! a first configuration and its secrets.

use crate::{cmd, paths};
use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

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

fn write_new(path: &str, content: &str, mode: u32) -> Result<bool, String> {
    if Path::new(path).exists() {
        return Ok(false);
    }
    fs::write(path, content)
        .and_then(|()| fs::set_permissions(path, fs::Permissions::from_mode(mode)))
        .map_err(|e| format!("{path}: {e}"))?;
    Ok(true)
}

/// The environment the service runs with.
pub fn secrets() -> Result<Vec<(String, String)>, String> {
    let file = fs::read_to_string(paths::ENV).map_err(|e| format!("{}: {e}", paths::ENV))?;
    let pairs = file.lines().filter(|line| !line.trim_start().starts_with('#')).filter_map(|line| line.split_once('='));
    Ok(pairs.map(|(name, value)| (name.trim().to_string(), value.trim().to_string())).collect())
}

/// Writes the starter configuration and fresh secrets where there are none; returns whether it did.
pub fn configuration() -> Result<bool, String> {
    let mut secrets = String::new();
    for name in SECRETS {
        secrets.push_str(&format!("{name}={}\n", random_hex(32)?));
    }
    write_new(paths::ENV, &secrets, 0o600)?;
    write_new(paths::CONFIG, STARTER_CONFIG, 0o644)
}
