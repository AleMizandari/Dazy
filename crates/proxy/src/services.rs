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

/// Drains the IP lookup queue.
pub struct IpIntelService(pub waf_security::ipintel::Worker);

#[async_trait]
impl BackgroundService for IpIntelService {
    async fn start(&self, shutdown: ShutdownWatch) {
        self.0.run(shutdown).await
    }
}
