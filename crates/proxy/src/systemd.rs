//! Tells systemd when the proxy is ready, alive and stopping (`Type=notify`,
//! `WatchdogSec=`). Does nothing when not started by systemd.

use async_trait::async_trait;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use std::os::unix::net::UnixDatagram;
use std::time::Duration;

fn notify(state: &str) {
    let Ok(socket) = std::env::var("NOTIFY_SOCKET") else { return };
    if let Err(e) = UnixDatagram::unbound().and_then(|s| s.send_to(state.as_bytes(), &socket)) {
        log::warn!("systemd: {state} not sent to {socket}: {e}");
    }
}

/// Half the interval systemd expects a sign of life in.
fn watchdog_interval() -> Option<Duration> {
    let micros: u64 = std::env::var("WATCHDOG_USEC").ok()?.parse().ok()?;
    (micros > 0).then(|| Duration::from_micros(micros / 2))
}

pub struct Notifier;

#[async_trait]
impl BackgroundService for Notifier {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        notify("READY=1");
        let interval = watchdog_interval();
        loop {
            tokio::select! {
                _ = tokio::time::sleep(interval.unwrap_or(Duration::MAX)) => notify("WATCHDOG=1"),
                _ = shutdown.changed() => break,
            }
        }
        notify("STOPPING=1");
    }
}
