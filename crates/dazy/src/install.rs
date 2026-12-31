//! The commands that change what runs: install, reload, rollback, uninstall.

use crate::release::{self, Release};
use crate::slot::Slot;
use crate::{cmd, doctor, paths, service, setup, shared, tune};
use std::fs;
use std::path::Path;
use std::process::Command;

fn step(title: &str) {
    println!("{title}");
}

/// Has the release's own proxy read the configuration, as the service would run it.
fn validate(release: &Release) -> Result<(), String> {
    let mut proxy = Command::new("setpriv");
    proxy
        .args(["--reuid", paths::USER, "--regid", paths::USER, "--init-groups"])
        .arg(release.proxy())
        .args(["-c", paths::CONFIG, "-t"])
        .current_dir(release.dir())
        .envs(setup::secrets()?);
    cmd::checked(&mut proxy).map(drop).map_err(|e| {
        let reason = e.lines().last().unwrap_or_default().trim_start_matches("error: ");
        format!("the configuration was refused: {reason}")
    })
}

/// Puts `release` in the idle slot and moves traffic to it.
fn serve(release: &Release) -> Result<(), String> {
    validate(release)?;
    let target = service::enabled().or(service::serving()).map_or(Slot::A, Slot::other);
    service::wait_until_stopped(target)?;
    release.link(&target.link())?;
    let Some(current) = service::serving() else {
        service::stop(target.other());
        service::start(target)?;
        return service::enable_only(target);
    };
    let serving = Release::linked(&current.link());
    match service::hand_over(current, target) {
        Ok(()) => service::enable_only(target),
        Err(failure) => {
            if let Some(serving) = serving.filter(|_| failure.serving_instance_exits) {
                serve_again(&serving, target)?;
            }
            Err(format!("{}\nthe release from before is serving", failure.reason))
        }
    }
}

/// Starts what served before in `target`, beside the instance that is exiting.
fn serve_again(release: &Release, target: Slot) -> Result<(), String> {
    release.link(&target.link())?;
    service::start(target)?;
    service::enable_only(target)
}

fn serving_release() -> Option<Release> {
    Release::linked(&service::serving()?.link())
}

fn kept() -> Vec<Release> {
    let links = Slot::ALL.map(Slot::link).into_iter().chain([paths::PREVIOUS.into()]);
    links.filter_map(|link| Release::linked(&link)).collect()
}

/// Replaces the programs in one step each: one may be running.
fn install_cli(release: &Release) -> Result<(), String> {
    for (name, path) in [("dazy", paths::CLI), ("waf-events", paths::EVENTS_CLI)] {
        let program = release.dir().join(name);
        // releases before 0.4.1 have no waf-events
        if name != "dazy" && !program.exists() {
            continue;
        }
        let fresh = format!("{path}.new");
        fs::copy(program, &fresh).and_then(|_| fs::rename(&fresh, path)).map_err(|e| format!("{path}: {e}"))?;
    }
    Ok(())
}

pub fn install(source: &Path) -> Result<(), String> {
    step("Checking the machine");
    doctor::run()?;
    step("Installing");
    setup::account()?;
    setup::folders()?;
    let release = Release::import(source)?;
    let first_configuration = setup::configuration(&release)?;
    setup::complete_configuration()?;
    // The tuning unit, started with the proxy, runs it. An upgrade replaces it
    // only once the new release serves.
    if !Path::new(paths::CLI).exists() {
        install_cli(&release)?;
    }
    service::install_units()?;
    step("Tuning");
    tune::apply()?;
    step("Starting");
    let before = serving_release();
    shared::localize_config()?;
    serve(&release)?;
    if let Some(before) = before.filter(|before| *before != release) {
        before.link(Path::new(paths::PREVIOUS))?;
    }
    install_cli(&release)?;
    service::start_agent()?;
    release::prune(&kept());
    println!("Dazy {} is serving.", release.id);
    if first_configuration {
        println!("It protects a placeholder site: set yours in {}, then run `dazy reload`.", paths::CONFIG);
    }
    Ok(())
}

pub fn reload() -> Result<(), String> {
    let release = serving_release().ok_or("Dazy is not running: `dazy install` starts it")?;
    shared::localize_config()?;
    serve(&release)?;
    println!("Dazy {} is serving the new configuration.", release.id);
    Ok(())
}

pub fn rollback() -> Result<(), String> {
    let previous = Release::linked(Path::new(paths::PREVIOUS)).ok_or("there is no previous release")?;
    let current = serving_release();
    serve(&previous)?;
    if let Some(current) = current {
        current.link(Path::new(paths::PREVIOUS))?;
    }
    println!("Dazy {} is serving again.", previous.id);
    Ok(())
}

pub fn uninstall(purge: bool) -> Result<(), String> {
    crate::fleet::leave_quietly();
    service::remove_units()?;
    tune::undo()?;
    let mut removed = vec![paths::ROOT, paths::CLI, paths::EVENTS_CLI, paths::RUN, crate::fleet::DIR, paths::CONTROL, paths::SHARED];
    if purge {
        removed.extend([paths::ETC, paths::STATE, paths::CACHE]);
    }
    for path in removed {
        let _ = fs::remove_dir_all(path).or_else(|_| fs::remove_file(path));
    }
    if purge {
        let _ = cmd::run("userdel", &[paths::USER]);
        println!("Dazy is removed.");
    } else {
        println!("Dazy is removed. Its configuration and data stay in {}, {} and {}.", paths::ETC, paths::STATE, paths::CACHE);
    }
    Ok(())
}

pub fn status() -> Result<(), String> {
    let Some(slot) = service::serving().or(service::enabled()) else {
        println!("Dazy is not installed as a service.");
        return Ok(());
    };
    let release = Release::linked(&slot.link()).map_or("unknown".into(), |r| r.id);
    let (since, restarts) = service::details(slot);
    println!("state     {}", service::state(slot));
    println!("release   {release} (slot {})", slot.name());
    println!("since     {since}");
    println!("restarts  {restarts}");
    if let Some(previous) = Release::linked(Path::new(paths::PREVIOUS)) {
        println!("previous  {}", previous.id);
    }
    Ok(())
}
