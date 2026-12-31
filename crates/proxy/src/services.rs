//! Background jobs that run beside the proxy.

use async_trait::async_trait;
use log::{info, warn};
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

/// Keeps content inspection's learning going: closes its time windows and
/// writes what was learned to disk.
pub struct WaapLearning(pub &'static crate::waap::Waap);

#[async_trait]
impl BackgroundService for WaapLearning {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        const CHECK: Duration = Duration::from_secs(60);
        const SAVE_EVERY: Duration = Duration::from_secs(600);
        let started = std::time::Instant::now();
        let mut saved = started;
        let waap = &self.0;
        let save = |waap: &crate::waap::Waap| {
            if let Err(e) = waap.save() {
                warn!("content inspection: learned state not saved: {e}");
            }
        };
        waap.tick(Duration::ZERO);
        loop {
            tokio::select! {
                _ = tokio::time::sleep(CHECK) => {}
                _ = shutdown.changed() => break,
            }
            let closed = waap.tick(started.elapsed());
            if closed || saved.elapsed() >= SAVE_EVERY {
                save(waap);
                saved = std::time::Instant::now();
            }
        }
        save(waap);
    }
}

/// Keeps the shield's clock: windows, baselines, attack state, expiring bans.
/// Says when a site, or the proxy as a whole, goes under attack and when the
/// attack ends.
pub struct ShieldTicker {
    pub shield: Arc<waf_shield::Shield>,
    /// The sites, to report on each.
    pub routes: crate::routes::Live,
    /// Where the usual load learned is kept across restarts.
    pub state: Option<String>,
}

/// A saved usual load older than this is not taken: the traffic may have changed.
const SHIELD_STATE_FRESH: Duration = Duration::from_secs(600);

fn unix_now() -> u64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

#[derive(serde::Serialize, serde::Deserialize)]
struct ShieldState {
    saved_at: u64,
    baselines: waf_shield::Baselines,
}

/// Has the shield go on from the usual load saved at `path`, if it is recent.
pub fn resume_shield(shield: &waf_shield::Shield, path: &str) {
    let Ok(text) = std::fs::read(path) else { return };
    match serde_json::from_slice::<ShieldState>(&text) {
        Ok(state) if unix_now().saturating_sub(state.saved_at) <= SHIELD_STATE_FRESH.as_secs() => {
            info!("shield: going on from the usual load saved {}s ago", unix_now().saturating_sub(state.saved_at));
            shield.resume(state.baselines);
        }
        Ok(_) => {}
        Err(e) => warn!("shield: {path}: {e}"),
    }
}

impl ShieldTicker {
    fn save(&self) {
        let Some(path) = &self.state else { return };
        let state = ShieldState { saved_at: unix_now(), baselines: self.shield.baselines() };
        let tmp = format!("{path}.tmp");
        let written = serde_json::to_vec(&state).map_err(std::io::Error::other).and_then(|json| std::fs::write(&tmp, json)).and_then(|()| std::fs::rename(&tmp, path));
        if let Err(e) = written {
            warn!("shield: {path} not written: {e}");
        }
    }

    fn report(&self, scope: Option<&str>, was: &mut Option<std::time::Instant>) {
        let Some(status) = self.shield.status(scope) else { return };
        let name = scope.unwrap_or("all sites");
        match (status.under_attack, *was) {
            (true, None) => {
                let throttled: Vec<String> = status.throttled.iter().map(|h| format!("{} {} ({:.0}/s)", h.dimension.as_str(), h.value, h.rate)).collect();
                warn!(
                    "attack on {name}: {:.0} requests/s against a usual {:.0}/s (threshold {:.0}/s); throttled: {}",
                    status.rate,
                    status.baseline,
                    status.threshold,
                    if throttled.is_empty() { "nothing yet".to_string() } else { throttled.join(", ") }
                );
                *was = Some(std::time::Instant::now());
            }
            (false, Some(since)) => {
                info!("attack on {name} over after {}s; now {:.0} requests/s", since.elapsed().as_secs(), status.rate);
                *was = None;
            }
            _ => {}
        }
    }

    fn report_connections(&self, was: &mut Option<std::time::Instant>) {
        let status = self.shield.connection_status();
        match (status.under_attack, *was) {
            (true, None) => {
                warn!("connection flood: {:.0} new connections/s against a usual {:.0}/s (threshold {:.0}/s)", status.rate, status.baseline, status.threshold);
                *was = Some(std::time::Instant::now());
            }
            (false, Some(since)) => {
                info!("connection flood over after {}s; now {:.0} new connections/s", since.elapsed().as_secs(), status.rate);
                *was = None;
            }
            _ => {}
        }
    }
}

#[async_trait]
impl BackgroundService for ShieldTicker {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let (mut all, mut connections) = (None, None);
        let mut sites: std::collections::HashMap<String, Option<std::time::Instant>> = Default::default();
        // often enough that the instance a reload starts, before this one stops, finds it fresh
        const SAVE_EVERY: u32 = 10;
        let mut ticks = 0u32;
        loop {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                _ = shutdown.changed() => break,
            }
            self.shield.tick(std::time::Instant::now());
            ticks += 1;
            if ticks.is_multiple_of(SAVE_EVERY) {
                self.save();
            }
            self.report(None, &mut all);
            self.report_connections(&mut connections);
            let routes = self.routes.load();
            sites.retain(|name, _| routes.named.iter().any(|s| &s.name == name));
            for site in &routes.named {
                self.report(Some(&site.name), sites.entry(site.name.clone()).or_default());
            }
        }
        self.save();
    }
}

/// Ends the HTTP/2 connections of uploads whose body is held for inspection
/// and has stopped arriving, and gives their addresses a strike. HTTP/1 has a
/// read timeout for this; Pingora's HTTP/2 has none.
pub struct UploadWatch {
    pub uploads: Arc<crate::uploads::Uploads>,
    pub shield: Option<Arc<waf_shield::Shield>>,
    /// How long a body may not arrive.
    pub idle: Duration,
}

#[async_trait]
impl BackgroundService for UploadWatch {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let (mut ended, mut summed) = (0usize, std::time::Instant::now());
        loop {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                _ = shutdown.changed() => return,
            }
            let stalled = self.uploads.stalled(self.idle);
            ended += stalled.len();
            if let Some(shield) = &self.shield {
                for ip in stalled {
                    shield.strike(ip, waf_shield::Reason::SlowBody, std::time::Instant::now());
                }
            }
            if summed.elapsed() >= Duration::from_secs(60) {
                if ended > 0 {
                    let (uploads, held) = self.uploads.in_flight();
                    warn!("{ended} uploads ended in the last {}s because their body stopped arriving; now {uploads} under way, {held} bytes held", summed.elapsed().as_secs());
                }
                (ended, summed) = (0, std::time::Instant::now());
            }
        }
    }
}

/// Drains the IP lookup queue.
pub struct VerifiedBotsLists(pub &'static waf_security::verified_bots::VerifiedBots);

#[async_trait]
impl BackgroundService for VerifiedBotsLists {
    async fn start(&self, shutdown: ShutdownWatch) {
        self.0.run(shutdown).await
    }
}

pub struct IpIntelService(pub waf_security::ipintel::Worker);

#[async_trait]
impl BackgroundService for IpIntelService {
    async fn start(&self, shutdown: ShutdownWatch) {
        self.0.run(shutdown).await
    }
}

/// Ends the TLS handshakes that take too long, and says once a minute how
/// many it ended.
pub struct HandshakeWatch {
    pub handshakes: Arc<crate::handshakes::Handshakes>,
    pub stats: Option<Arc<waf_stats::Stats>>,
}

#[async_trait]
impl BackgroundService for HandshakeWatch {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut before = self.handshakes.counts();
        let mut said = before;
        let mut summed = std::time::Instant::now();
        loop {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                _ = shutdown.changed() => return,
            }
            self.handshakes.sweep(std::time::Instant::now());
            let now = self.handshakes.counts();
            if let Some(stats) = &self.stats {
                for _ in before.timed_out..now.timed_out {
                    stats.connection_refused("handshake-timeout");
                }
                for _ in before.pushed_out..now.pushed_out {
                    stats.connection_refused("handshakes-full");
                }
            }
            before = now;
            if summed.elapsed() >= Duration::from_secs(60) {
                let (late, pushed) = (now.timed_out - said.timed_out, now.pushed_out - said.pushed_out);
                if late + pushed > 0 {
                    warn!("handshakes: {late} connections reset for not finishing their TLS handshake in time, {pushed} to make room for newer ones, in the last 60s; {} under way", self.handshakes.waiting());
                }
                said = now;
                summed = std::time::Instant::now();
            }
        }
    }
}

/// Says once a minute what the event log could not keep, and has what is
/// held written out when the proxy stops.
pub struct EventsWatch {
    pub events: Arc<waf_events::Events>,
}

#[async_trait]
impl BackgroundService for EventsWatch {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut before = self.events.counts();
        loop {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(60)) => {}
                _ = shutdown.changed() => break,
            }
            let now = self.events.counts();
            let (dropped, failed) = (now.dropped - before.dropped, now.failed - before.failed);
            if dropped > 0 {
                warn!("events: {dropped} not kept in the last minute, the writer could not keep up ({} written)", now.written - before.written);
            }
            if failed > 0 {
                warn!("events: {failed} not written in the last minute: {}", self.events.take_error().unwrap_or_default());
            }
            before = now;
        }
        // waits for the disk, so not on a thread that serves requests
        let events = self.events.clone();
        let _ = tokio::task::spawn_blocking(move || events.flush()).await;
    }
}

/// Closes each second of the traffic counters and, when a file is set, writes
/// what they hold there with the shield's attack state: the live view.
pub struct StatsWriter {
    pub stats: Arc<waf_stats::Stats>,
    pub shield: Option<Arc<waf_shield::Shield>>,
    /// The sites, for the shield's state of each.
    pub routes: crate::routes::Live,
}

/// Values per breakdown in the file.
const STATS_LARGEST: usize = 25;

fn shield_state(shield: &waf_shield::Shield, site: Option<&str>) -> Option<serde_json::Value> {
    let status = shield.status(site)?;
    let hitters = |list: Vec<waf_shield::HeavyHitter>| -> Vec<serde_json::Value> {
        list.into_iter()
            .map(|h| serde_json::json!({ "dimension": h.dimension.as_str(), "value": h.value, "rate": h.rate, "share": h.share, "throttled": h.throttled }))
            .collect()
    };
    Some(serde_json::json!({
        "under_attack": status.under_attack,
        "attack_secs": status.attack_since.map(|at| at.elapsed().as_secs()),
        "rate": status.rate,
        "baseline": status.baseline,
        "threshold": status.threshold,
        "throttled": hitters(status.throttled),
        "heavy_hitters": hitters(shield.heavy_hitters(site)),
    }))
}

impl StatsWriter {
    fn write(&self, path: &str) -> std::io::Result<()> {
        let mut shield = serde_json::Map::new();
        if let Some(s) = &self.shield {
            if let Some(all) = shield_state(s, None) {
                shield.insert("(all)".into(), all);
            }
            for site in &self.routes.load().named {
                if let Some(state) = shield_state(s, Some(&site.name)) {
                    shield.insert(site.name.clone(), state);
                }
            }
        }
        let live = serde_json::json!({ "counters": self.stats.snapshot(STATS_LARGEST), "shield": shield });
        // written aside and renamed, so a reader never sees half a file
        let tmp = format!("{path}.tmp");
        std::fs::write(&tmp, serde_json::to_vec(&live)?)?;
        std::fs::rename(&tmp, path)
    }
}

#[async_trait]
impl BackgroundService for StatsWriter {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut failing = false;
        // on the second whatever the work in between takes
        let mut every = tokio::time::interval(Duration::from_secs(1));
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let stopping = tokio::select! {
                _ = every.tick() => false,
                _ = shutdown.changed() => true,
            };
            let now = unix_now();
            if stopping {
                // the hour under way is not lost with this instance
                self.stats.finish(now);
            } else {
                self.stats.tick(now);
            }
            let hours = self.stats.take_hours();
            if !hours.is_empty() {
                let cfg = self.stats.config().clone();
                // the hours are compressed and written off the async threads
                match tokio::task::spawn_blocking(move || waf_stats::hours::write(&cfg, hours, now)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => warn!("stats: the hour not written to {}: {e}", self.stats.config().dir.as_deref().unwrap_or("")),
                    Err(e) => warn!("stats: {e}"),
                }
            }
            if stopping {
                return;
            }
            let Some(path) = &self.stats.config().file else { continue };
            match self.write(path) {
                // said once, not every second
                Err(e) if !failing => {
                    warn!("stats: {path} not written: {e}");
                    failing = true;
                }
                Err(_) => {}
                Ok(()) => failing = false,
            }
        }
    }
}
