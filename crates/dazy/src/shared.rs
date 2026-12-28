//! The fleet's shared settings on this server: the files the proxy reads, a
//! version written only after the release's own proxy has checked it, and the
//! local configuration made to read them.

use crate::release::Release;
use crate::slot::Slot;
use crate::{paths, service, settings};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use waf_control::{write_file, Doc, PeerStatus, State};

/// Settings that belong to each server, as the proxy has them.
pub const LOCAL: [&str; 13] = ["server", "listeners", "rules", "cache", "admin", "fleet", "stats", "events", "firewall", "ja4_database", "shared", "dashboard_listen", "acme_webroot"];

fn live(name: &str) -> PathBuf {
    Path::new(paths::SHARED).join(name)
}

pub fn serving() -> Option<Release> {
    Release::linked(&service::serving().unwrap_or(Slot::A).link())
}

fn top_level_key(line: &str) -> Option<&str> {
    if line.starts_with([' ', '\t', '#', '-']) {
        return None;
    }
    let key = line.split(':').next()?.trim_end();
    (!key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') && line[key.len()..].starts_with(':')).then_some(key)
}

/// The top-level sections of a configuration, each with the comments above it.
fn sections(config: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut pending = String::new();
    for line in config.split_inclusive('\n') {
        match top_level_key(line) {
            Some(key) => out.push((key.to_string(), std::mem::take(&mut pending) + line)),
            None if line.trim().is_empty() || line.starts_with('#') => pending.push_str(line),
            None => match out.last_mut() {
                Some((_, text)) => {
                    text.push_str(&std::mem::take(&mut pending));
                    text.push_str(line);
                }
                None => pending.push_str(line),
            },
        }
    }
    out
}

/// The part of a configuration the fleet would share.
pub fn shared_part(config: &str) -> String {
    sections(config).into_iter().filter(|(key, _)| !LOCAL.contains(&key.as_str())).map(|(_, text)| text).collect::<String>().trim_end().to_string() + "\n"
}

/// The local configuration, made to take its shared settings from the fleet.
pub fn localize(config: &str) -> String {
    let mut out = config.to_string();
    for (key, _) in sections(config).into_iter().filter(|(key, _)| !LOCAL.contains(&key.as_str())) {
        out = settings::without_section(&out, &key);
    }
    out = settings::with_section(&out, "rules", &format!("  path: {}\n  reload_secs: 2\n", live("rules.yaml").display()));
    settings::with_section(&out, "shared", &format!("  config: {}\n  files: {}\n", live("settings.yaml").display(), live("files").display()))
}

pub fn is_localized(config: &str) -> bool {
    sections(config).iter().any(|(key, _)| key == "shared")
}

/// Before a reload: once this server has a version, the local configuration reads it.
pub fn localize_config() -> Result<(), String> {
    if !live("version").exists() {
        return Ok(());
    }
    let config = settings::config()?;
    if is_localized(&config) {
        return Ok(());
    }
    let backup = format!("{}.before-shared", paths::CONFIG);
    fs::write(&backup, &config).map_err(|e| format!("{backup}: {e}"))?;
    settings::write(paths::CONFIG, &localize(&config))?;
    println!("{} now takes the fleet's settings from {}; it was kept as {backup}.", paths::CONFIG, paths::SHARED);
    Ok(())
}

fn write_doc(dir: &Path, doc: &Doc) -> Result<(), String> {
    let at = |e: std::io::Error| format!("{}: {e}", dir.display());
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(dir.join("files")).map_err(at)?;
    fs::write(dir.join("settings.yaml"), &doc.yaml).map_err(at)?;
    fs::write(dir.join("rules.yaml"), &doc.rules).map_err(at)?;
    for (name, body) in &doc.files {
        if !valid_name(name) {
            return Err(format!("a shared file's name is letters, digits, '.', '_' and '-': {name}"));
        }
        fs::write(dir.join("files").join(name), body).map_err(at)?;
    }
    Ok(())
}

pub fn valid_name(name: &str) -> bool {
    !name.is_empty() && !name.starts_with('.') && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// Has this server's proxy read `doc` with its own local settings.
pub fn check(doc: &Doc) -> Result<(), String> {
    written_out(Path::new(paths::SHARED), doc, check_in)
}

/// `doc` in a folder of its own under `root` while `read` runs: the agent
/// checks a change being saved and puts another in place at the same time.
fn written_out<T>(root: &Path, doc: &Doc, read: impl FnOnce(&Path) -> Result<T, String>) -> Result<T, String> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = root.join(format!(".check-{}-{}", std::process::id(), NEXT.fetch_add(1, Relaxed)));
    let result = write_doc(&dir, doc).and_then(|()| read(&dir));
    let _ = fs::remove_dir_all(&dir);
    result
}

fn check_in(dir: &Path) -> Result<(), String> {
    let release = serving().ok_or("Dazy is not running")?;
    let local = dir.join("local.yaml");
    fs::write(&local, localize(&settings::config()?)).map_err(|e| format!("{}: {e}", local.display()))?;
    let arg = |name: &str| dir.join(name).to_string_lossy().into_owned();
    let mut proxy = Command::new(release.proxy());
    proxy
        .args(["-c", &arg("local.yaml"), "--check", "--shared-config", &arg("settings.yaml"), "--shared-files", &arg("files"), "--rules", &arg("rules.yaml")])
        .current_dir(release.dir());
    let out = proxy.output().map_err(|e| format!("{}: {e}", release.proxy().display()))?;
    if out.status.success() {
        return Ok(());
    }
    let error = String::from_utf8_lossy(&out.stderr);
    let reason = error.lines().filter(|line| !line.contains(" INFO ")).collect::<Vec<_>>().join("\n");
    Err(reason.trim().trim_start_matches("error: ").replace(&dir.to_string_lossy().into_owned(), "shared").to_string())
}

pub fn applied() -> u64 {
    fs::read_to_string(live("version")).ok().and_then(|v| v.trim().parse().ok()).unwrap_or(0)
}

fn read_live(name: &str) -> Option<Vec<u8>> {
    fs::read(live(name)).ok()
}

fn live_files() -> BTreeMap<String, Vec<u8>> {
    let Ok(entries) = fs::read_dir(live("files")) else { return BTreeMap::new() };
    entries.flatten().filter_map(|e| Some((e.file_name().into_string().ok()?, fs::read(e.path()).ok()?))).collect()
}

/// Puts the current version in place, if it is newer than the one here and this server's proxy takes it.
pub fn apply(state: &State) -> PeerStatus {
    let release = serving().map(|r| r.id).unwrap_or_default();
    let status = |applied, error| PeerStatus { name: crate::agent::host(), release: release.clone(), applied, error };
    let Some(current) = state.current() else { return status(applied(), None) };
    if current.version <= applied() {
        return status(applied(), None);
    }
    match check(&current.doc).and_then(|()| install(current.version, &current.doc)) {
        Ok(()) => {
            log::info!("version {} is in place", current.version);
            status(current.version, None)
        }
        Err(e) => {
            log::warn!("version {} was not put in place: {e}", current.version);
            status(applied(), Some(e))
        }
    }
}

fn put(path: &Path, body: &[u8]) -> Result<(), String> {
    write_file(path, body).map_err(|e| format!("{}: {e}", path.display()))
}

/// The settings but for their sites. The proxy takes a change of its sites,
/// and of the shared files, while it runs; anything else needs a new process.
fn beyond_sites(text: &str) -> Option<serde_yaml::Mapping> {
    let mut settings: serde_yaml::Mapping = serde_yaml::from_str::<Option<_>>(text).ok()?.unwrap_or_default();
    settings.remove("sites");
    Some(settings)
}

fn install(version: u64, doc: &Doc) -> Result<(), String> {
    fs::create_dir_all(live("files")).map_err(|e| format!("{}: {e}", live("files").display()))?;
    let before = read_live("settings.yaml").and_then(|b| String::from_utf8(b).ok());
    let reload = before.as_deref().and_then(beyond_sites).is_none_or(|b| Some(b) != beyond_sites(&doc.yaml)) || !settings::config().is_ok_and(|c| is_localized(&c));
    for (name, body) in &doc.files {
        put(&live("files").join(name), body)?;
    }
    for (name, _) in live_files().into_iter().filter(|(name, _)| !doc.files.contains_key(name)) {
        let _ = fs::remove_file(live("files").join(name));
    }
    put(&live("settings.yaml"), doc.yaml.as_bytes())?;
    put(&live("rules.yaml"), doc.rules.as_bytes())?;
    put(&live("version"), version.to_string().as_bytes())?;
    if reload {
        put(&live("reload"), version.to_string().as_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = "# Dazy\n\nserver:\n  upgrade_sock: /run/dazy/upgrade.sock\n\n# the site\nsites:\n  - hosts: [a.test]\n    upstreams: [\"127.0.0.1:1\"]\n\nlimits:\n  keepalive_requests: 7 # few\nrules:\n  path: /etc/dazy/rules.yaml\n";

    #[test]
    fn the_shared_part_keeps_its_comments() {
        assert_eq!(shared_part(CONFIG), "\n# the site\nsites:\n  - hosts: [a.test]\n    upstreams: [\"127.0.0.1:1\"]\n\nlimits:\n  keepalive_requests: 7 # few\n");
    }

    #[test]
    fn the_local_part_reads_the_shared_files() {
        let local = localize(CONFIG);
        assert!(!local.contains("sites:") && !local.contains("limits:"));
        assert!(local.starts_with("# Dazy\n\nserver:\n  upgrade_sock: /run/dazy/upgrade.sock\n"));
        assert!(local.contains("rules:\n  path: /var/lib/dazy/shared/rules.yaml\n"));
        assert!(local.contains("shared:\n  config: /var/lib/dazy/shared/settings.yaml\n  files: /var/lib/dazy/shared/files\n"));
        assert!(is_localized(&local) && !is_localized(CONFIG));
        assert_eq!(localize(&local), local);
    }

    #[test]
    fn only_a_change_beyond_the_sites_needs_a_new_process() {
        let a = "# the fleet\nshield: { allow: [] }\nsites:\n  - hosts: [a.test]\n";
        assert_eq!(beyond_sites(a), beyond_sites("shield: { allow: [] }\nsites:\n  - hosts: [a.test, b.test]\n  - hosts: [c.test]\n"));
        assert_ne!(beyond_sites(a), beyond_sites("shield: { allow: [10.0.0.0/8] }\nsites: []\n"));
        assert!(beyond_sites("sites: [").is_none());
    }

    #[test]
    fn checks_at_the_same_time_keep_their_own_files() {
        let root = tempfile::tempdir().unwrap();
        let doc = |rules: &str| Doc { rules: rules.into(), ..Doc::default() };
        let rules = |dir: &Path| fs::read_to_string(dir.join("rules.yaml")).map_err(|e| e.to_string());
        let outer = written_out(root.path(), &doc("# one"), |dir| {
            assert_eq!(written_out(root.path(), &doc("# two"), rules).as_deref(), Ok("# two"));
            rules(dir)
        });
        assert_eq!(outer.as_deref(), Ok("# one"));
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
    }

    #[test]
    fn shared_file_names_stay_in_their_folder() {
        assert!(valid_name("shop-fullchain.pem"));
        assert!(!valid_name("../x") && !valid_name(".hidden") && !valid_name("a/b") && !valid_name(""));
    }
}
