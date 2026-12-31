//! Hours that are over, on disk: the analytics of the last days, at a fixed
//! cost in memory whatever their length.
//!
//! Each hour is a folder named by its start, holding every site's report
//! (`s-NAME.zst`), all sites together (`all.zst`), and each site's totals in
//! one small file (`totals.json`), which is what the list of sites and the
//! comparisons with the stretch before read. An hour is written aside and
//! renamed, so a reader never sees half of one. The oldest go first, by age
//! and by the disk they take together.

use crate::report::{Report, Totals};
use crate::{HourDone, StatsConfig};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Where all sites together are, in an hour's totals.
pub const ALL: &str = "*";
const LEVEL: i32 = 3;

/// A site's file name: its name with anything but letters, digits, '.', '-'
/// and '_' written as %XX.
fn file_of(site: &str) -> String {
    let mut name = String::from("s-");
    for b in site.bytes() {
        if b.is_ascii_alphanumeric() || b"._-".contains(&b) {
            name.push(b as char);
        } else {
            name.push_str(&format!("%{b:02X}"));
        }
    }
    name + ".zst"
}

fn write_zst(path: &Path, report: &Report) -> io::Result<()> {
    let json = serde_json::to_vec(report).map_err(io::Error::other)?;
    fs::write(path, zstd::encode_all(&json[..], LEVEL)?)
}

fn read_zst(path: &Path) -> io::Result<Report> {
    let json = zstd::decode_all(fs::File::open(path)?)?;
    serde_json::from_slice(&json).map_err(io::Error::other)
}

/// The hours there are, oldest first.
fn hours(dir: &Path) -> Vec<(u64, PathBuf)> {
    let Ok(entries) = fs::read_dir(dir) else { return Vec::new() };
    let mut all: Vec<(u64, PathBuf)> = entries.flatten().filter_map(|e| Some((e.file_name().to_str()?.parse().ok()?, e.path()))).collect();
    all.sort_unstable_by_key(|(at, _)| *at);
    all
}

fn size(dir: &Path) -> u64 {
    fs::read_dir(dir).map_or(0, |entries| entries.flatten().filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum())
}

/// Writes the hours that are over, then lets the oldest go.
pub fn write(cfg: &StatsConfig, done: Vec<HourDone>, now: u64) -> io::Result<()> {
    let Some(dir) = &cfg.dir else { return Ok(()) };
    let dir = Path::new(dir);
    fs::create_dir_all(dir)?;
    let mut by_hour: BTreeMap<u64, Vec<HourDone>> = BTreeMap::new();
    for hour in done {
        by_hour.entry(hour.at).or_default().push(hour);
    }
    for (at, sites) in by_hour {
        // the instance a reload starts may write the same hour as the one stopping
        let aside = dir.join(format!(".{at}.{}", std::process::id()));
        let _ = fs::remove_dir_all(&aside);
        fs::create_dir_all(&aside)?;
        // an hour written before (the proxy restarted within it) is added to
        let before = dir.join(at.to_string());
        let mut all = read_zst(&before.join("all.zst")).unwrap_or_default();
        let mut totals: BTreeMap<String, Totals> = fs::read(before.join("totals.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        totals.remove(ALL);
        for hour in sites {
            let mut report = read_zst(&before.join(file_of(&hour.site))).unwrap_or_default();
            report.merge(hour.report, cfg.top);
            write_zst(&aside.join(file_of(&hour.site)), &report)?;
            totals.insert(hour.site.to_string(), report.totals());
            all.merge(report, cfg.top);
        }
        // the sites of the earlier write that this one did not have
        if let Ok(entries) = fs::read_dir(&before) {
            for entry in entries.flatten() {
                let target = aside.join(entry.file_name());
                if entry.file_name().to_str().is_some_and(|n| n.starts_with("s-")) && !target.exists() {
                    fs::copy(entry.path(), target)?;
                }
            }
        }
        let mut sum = Totals::default();
        for t in totals.values() {
            sum.add(t);
        }
        totals.insert(ALL.to_string(), sum);
        write_zst(&aside.join("all.zst"), &all)?;
        fs::write(aside.join("totals.json"), serde_json::to_vec(&totals).map_err(io::Error::other)?)?;
        let _ = fs::remove_dir_all(&before);
        fs::rename(&aside, &before)?;
    }
    prune(cfg, dir, now);
    Ok(())
}

/// Lets go of the hours older than the days kept, then of the oldest until
/// what is left fits.
fn prune(cfg: &StatsConfig, dir: &Path, now: u64) {
    let oldest = now.saturating_sub(u64::from(cfg.days) * 86_400);
    // hours being written are set aside as `.HOUR.PID`; one left by a crash is long over
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let at = name.to_str().and_then(|n| n.strip_prefix('.')).and_then(|n| n.split('.').next()).and_then(|n| n.parse::<u64>().ok());
        if at.is_some_and(|at| at + 7200 < now) {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
    let mut kept: Vec<(u64, PathBuf, u64)> = Vec::new();
    for (at, path) in hours(dir) {
        if at < oldest {
            let _ = fs::remove_dir_all(&path);
        } else {
            let bytes = size(&path);
            kept.push((at, path, bytes));
        }
    }
    let mut total: u64 = kept.iter().map(|(_, _, b)| b).sum();
    for (_, path, bytes) in kept {
        if total <= cfg.max_bytes {
            break;
        }
        let _ = fs::remove_dir_all(&path);
        total -= bytes;
    }
}

/// The hours from `from` up to `to` (Unix times on the hour) of a site, or
/// of all sites, added together.
pub fn read(cfg: &StatsConfig, site: Option<&str>, from: u64, to: u64) -> Report {
    let mut sum = Report::default();
    let Some(dir) = &cfg.dir else { return sum };
    let file = site.map_or_else(|| "all.zst".to_string(), file_of);
    for (at, path) in hours(Path::new(dir)) {
        if at >= from && at < to {
            if let Ok(report) = read_zst(&path.join(&file)) {
                sum.merge(report, cfg.top);
            }
        }
    }
    sum
}

/// Each site's totals over the hours from `from` up to `to`, and all sites'
/// under [`ALL`].
pub fn totals(cfg: &StatsConfig, from: u64, to: u64) -> BTreeMap<String, Totals> {
    let mut sum: BTreeMap<String, Totals> = BTreeMap::new();
    let Some(dir) = &cfg.dir else { return sum };
    for (at, path) in hours(Path::new(dir)) {
        if at >= from && at < to {
            let Some(hour) = fs::read(path.join("totals.json")).ok().and_then(|b| serde_json::from_slice::<BTreeMap<String, Totals>>(&b).ok()) else { continue };
            for (site, t) in hour {
                sum.entry(site).or_default().add(&t);
            }
        }
    }
    sum
}
