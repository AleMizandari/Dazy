//! Background jobs that run beside the proxy.

use arc_swap::ArcSwap;
use async_trait::async_trait;
use log::{info, warn};
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use crate::actions::Policy;

pub fn modified(path: &str) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// Picks up edits to the rules file without a restart.
pub struct RulesReloader {
    pub path: String,
    pub interval: Duration,
    pub policy: Arc<ArcSwap<Policy>>,
    /// Modification time of the version currently loaded.
    pub loaded: Option<SystemTime>,
    /// The challenge action cannot work without the sensor.
    pub sensor_enabled: bool,
}

#[async_trait]
impl BackgroundService for RulesReloader {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut loaded = self.loaded;
        loop {
            tokio::select! {
                _ = tokio::time::sleep(self.interval) => {}
                _ = shutdown.changed() => return,
            }
            let now = modified(&self.path);
            if now == loaded {
                continue;
            }
            // Remember the attempt either way, so a broken file is reported once, not every tick
            loaded = now;
            match Policy::load(&self.path) {
                Ok(policy) => {
                    if policy.uses_challenge() && !self.sensor_enabled {
                        warn!("rules use the challenge action but the sensor is off: those requests are refused");
                    }
                    info!("rules reloaded: {} active", policy.rules.len());
                    self.policy.store(Arc::new(policy));
                }
                Err(e) => warn!("rules not reloaded, keeping the previous set: {e}"),
            }
        }
    }
}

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
pub struct ShieldTicker(pub Arc<waf_shield::Shield>);

#[async_trait]
impl BackgroundService for ShieldTicker {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        loop {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                _ = shutdown.changed() => return,
            }
            self.0.tick(std::time::Instant::now());
        }
    }
}

/// Drains the IP lookup queue.
pub struct IpIntelService(pub waf_security::ipintel::Worker);

#[async_trait]
impl BackgroundService for IpIntelService {
    async fn start(&self, shutdown: ShutdownWatch) {
        self.0.run(shutdown).await
    }
}
