//! The systemd side: the units, and moving the listening sockets from the
//! serving instance to a new one without closing them.

use crate::slot::Slot;
use crate::{cmd, paths};
use std::fs;
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};

const TUNE_UNIT_NAME: &str = "dazy-tune.service";
pub const AGENT_UNIT_NAME: &str = "dazy-agent.service";
const APPLY_PATH_NAME: &str = "dazy-apply.path";
const FILES: [(&str, &str); 7] = [
    (paths::PROXY_UNIT, include_str!("../files/dazy@.service")),
    (paths::TUNE_UNIT, include_str!("../files/dazy-tune.service")),
    (paths::AGENT_UNIT, include_str!("../files/dazy-agent.service")),
    (paths::APPLY_PATH_UNIT, include_str!("../files/dazy-apply.path")),
    (paths::APPLY_UNIT, include_str!("../files/dazy-apply.service")),
    (paths::TMPFILES, include_str!("../files/tmpfiles.conf")),
    (paths::NEEDRESTART, include_str!("../files/needrestart.conf")),
];

fn systemctl(args: &[&str]) -> Result<(), String> {
    cmd::run("systemctl", args)
}

fn property(unit: &str, name: &str) -> String {
    cmd::output("systemctl", &["show", unit, "--property", name, "--value"]).unwrap_or_default()
}

fn wait(what: &str, limit: Duration, done: impl Fn() -> Result<bool, String>) -> Result<(), String> {
    let started = Instant::now();
    while !done()? {
        if started.elapsed() > limit {
            return Err(format!("gave up waiting for {what} after {} s", limit.as_secs()));
        }
        sleep(Duration::from_millis(200));
    }
    Ok(())
}

pub fn install_units() -> Result<(), String> {
    for (path, content) in FILES {
        if let Some(parent) = Path::new(path).parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        fs::write(path, content).map_err(|e| format!("{path}: {e}"))?;
    }
    cmd::run("systemd-tmpfiles", &["--create", paths::TMPFILES])?;
    systemctl(&["daemon-reload"])?;
    systemctl(&["enable", "--quiet", TUNE_UNIT_NAME])
}

/// The agent runs the program just installed; the reloads it asks for start from here on.
pub fn start_agent() -> Result<(), String> {
    systemctl(&["enable", "--quiet", "--now", APPLY_PATH_NAME])?;
    systemctl(&["enable", "--quiet", AGENT_UNIT_NAME])?;
    systemctl(&["restart", AGENT_UNIT_NAME])
}

pub fn remove_units() -> Result<(), String> {
    for slot in Slot::ALL {
        let _ = systemctl(&["disable", "--quiet", "--now", &slot.unit()]);
    }
    let _ = systemctl(&["disable", "--quiet", TUNE_UNIT_NAME]);
    let _ = systemctl(&["disable", "--quiet", "--now", AGENT_UNIT_NAME, APPLY_PATH_NAME]);
    for (path, _) in FILES {
        let _ = fs::remove_file(path);
    }
    systemctl(&["daemon-reload"])
}

pub fn state(slot: Slot) -> String {
    property(&slot.unit(), "ActiveState")
}

pub fn is_serving(slot: Slot) -> bool {
    state(slot) == "active"
}

/// The slot started at boot.
pub fn enabled() -> Option<Slot> {
    Slot::ALL.into_iter().find(|slot| cmd::succeeds("systemctl", &["is-enabled", "--quiet", &slot.unit()]))
}

/// The slot taking traffic. After a hand-over both run for a while: the one started at boot is it.
pub fn serving() -> Option<Slot> {
    let enabled = enabled();
    Slot::ALL.into_iter().filter(|slot| is_serving(*slot)).max_by_key(|slot| Some(*slot) == enabled)
}

/// Fails once systemd has had to start the instance again.
fn still_starting(slot: Slot) -> Result<(), String> {
    match property(&slot.unit(), "NRestarts").as_str() {
        "0" => Ok(()),
        _ => Err("the new instance failed to start".into()),
    }
}

pub fn details(slot: Slot) -> (String, String) {
    (property(&slot.unit(), "ActiveEnterTimestamp"), property(&slot.unit(), "NRestarts"))
}

/// An instance that handed its sockets over keeps its open connections for a while.
pub fn wait_until_stopped(slot: Slot) -> Result<(), String> {
    wait("the previous instance to finish", Duration::from_secs(90), || Ok(matches!(state(slot).as_str(), "inactive" | "failed")))
}

pub fn stop(slot: Slot) {
    let _ = systemctl(&["stop", &slot.unit()]);
}

pub fn start(slot: Slot) -> Result<(), String> {
    systemctl(&["start", &slot.unit()]).map_err(|e| format!("{e}\nsee: journalctl -u {}", slot.unit()))
}

pub struct HandOverFailure {
    pub reason: String,
    /// Asked for its sockets, the serving instance exits whether or not they were taken.
    pub serving_instance_exits: bool,
}

/// Starts `to` and has `from` pass it the listening sockets: no connection is refused in between.
pub fn hand_over(from: Slot, to: Slot) -> Result<(), HandOverFailure> {
    let _ = fs::remove_file(paths::UPGRADE_SOCK);
    let prepared = fs::write(to.handoff_file(), "HANDOFF=--upgrade\n").map_err(|e| format!("{}: {e}", to.handoff_file().display()));
    let mut asked = false;
    let handed = prepared.and_then(|()| await_request(to)).and_then(|()| {
        asked = true;
        pass_sockets(from, to)
    });
    let _ = fs::remove_file(to.handoff_file());
    handed.map_err(|reason| {
        stop(to);
        HandOverFailure { reason: format!("{reason}\nsee: journalctl -u {}", to.unit()), serving_instance_exits: asked }
    })
}

fn await_request(to: Slot) -> Result<(), String> {
    systemctl(&["start", "--no-block", &to.unit()])?;
    wait("the new instance to ask for the sockets", Duration::from_secs(30), || {
        still_starting(to)?;
        Ok(Path::new(paths::UPGRADE_SOCK).exists())
    })
}

fn pass_sockets(from: Slot, to: Slot) -> Result<(), String> {
    systemctl(&["kill", "--signal=SIGQUIT", "--kill-who=main", &from.unit()])?;
    wait("the new instance to be ready", Duration::from_secs(60), || {
        still_starting(to)?;
        Ok(is_serving(to))
    })
}

/// Makes `slot` the one started at boot.
pub fn enable_only(slot: Slot) -> Result<(), String> {
    let _ = systemctl(&["disable", "--quiet", &slot.other().unit()]);
    systemctl(&["enable", "--quiet", &slot.unit()])
}
