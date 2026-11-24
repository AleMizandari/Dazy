//! The process logger: env_logger, except for the lines Pingora writes per
//! failed connection or request, which a flood would turn into millions:
//! - a failed TLS handshake, including each one the shield refuses at the
//!   ClientHello;
//! - a response that could not be sent because the client was gone, reset its
//!   HTTP/2 stream, or read too slowly.
//!
//! Each costs more to write than the refusal it reports. They are counted and
//! summed up once a minute, with the latest one as an example. Errors towards
//! the origin are not among them: those stay one line each.

use log::{Log, Metadata, Record};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

const SUMMARY_EVERY: Duration = Duration::from_secs(60);

/// Lines of one kind, counted instead of written.
struct Counted {
    what: &'static str,
    count: AtomicU64,
    /// When the last summary was written, in seconds since the logger started.
    summed_at: AtomicU64,
}

impl Counted {
    const fn new(what: &'static str) -> Self {
        Self { what, count: AtomicU64::new(0), summed_at: AtomicU64::new(0) }
    }

    fn add(&self, now: u64, record: &Record) {
        self.count.fetch_add(1, Relaxed);
        let last = self.summed_at.load(Relaxed);
        if now >= last + SUMMARY_EVERY.as_secs() && self.summed_at.compare_exchange(last, now, Relaxed, Relaxed).is_ok() {
            let n = self.count.swap(0, Relaxed);
            log::warn!("{n} {} in the last {}s; the latest: {}", self.what, now - last, record.args());
        }
    }
}

struct Logger {
    inner: env_logger::Logger,
    epoch: Instant,
    handshakes: Counted,
    clients: Counted,
}

fn is_handshake_failure(record: &Record) -> bool {
    record.target() == "pingora_core::services::listening" && record.args().to_string().starts_with("Downstream handshake")
}

/// An error in answering a client that went away or would not read: what a
/// flood leaves behind, not a fault of ours or of the origin.
fn is_client_gone(record: &Record) -> bool {
    if record.level() != log::Level::Error || !record.target().starts_with("pingora") {
        return false;
    }
    let text = record.args().to_string();
    !text.contains("Upstream")
        && ["downstream", "Downstream", "Broken pipe", "Connection reset", "WriteTimedout", "H2 handshake error"]
            .iter()
            .any(|sign| text.contains(sign))
}

impl Log for Logger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        self.inner.enabled(metadata)
    }

    fn log(&self, record: &Record) {
        let counted = if is_handshake_failure(record) {
            &self.handshakes
        } else if is_client_gone(record) {
            &self.clients
        } else {
            return self.inner.log(record);
        };
        counted.add(self.epoch.elapsed().as_secs(), record);
    }

    fn flush(&self) {
        self.inner.flush();
    }
}

pub fn init() {
    let inner = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info,pingora_cache::meta=error")).build();
    let max = inner.filter();
    let logger = Logger {
        inner,
        epoch: Instant::now(),
        handshakes: Counted::new("TLS handshakes failed or were refused"),
        clients: Counted::new("responses not delivered (client gone, stream reset or too slow to read)"),
    };
    if log::set_boxed_logger(Box::new(logger)).is_ok() {
        log::set_max_level(max);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(level: log::Level, target: &str, text: &str, f: impl FnOnce(&Record) -> bool) -> bool {
        f(&Record::builder().level(level).target(target).args(format_args!("{text}")).build())
    }

    #[test]
    fn what_a_flood_leaves_behind_is_counted_and_origin_errors_are_not() {
        for (target, text) in [
            ("pingora_proxy", "Fail to filter request:  WriteError context: while writing h2 response to downstream cause: user error: unexpected frame type"),
            ("pingora_proxy::proxy_trait", "failed to send error response to downstream:  WriteError"),
            ("pingora_proxy::proxy_cache", "Fail to serve cache: Downstream H2Error context: cannot reserve capacity"),
            ("pingora_proxy", "Fail to filter request:  WriteError context: while writing body cause: Broken pipe (os error 32)"),
            ("pingora_proxy", "Fail to filter request:  WriteTimedout context: writing body, timeout: 30s"),
            ("pingora_core::apps", "H2 handshake error  HandshakeError context: connection closed before reading preface"),
        ] {
            assert!(record(log::Level::Error, target, text, is_client_gone), "{text}");
        }
        for (level, target, text) in [
            (log::Level::Error, "pingora_proxy", "Fail to proxy: Upstream ConnectRefused context: while connecting to downstream peer"),
            (log::Level::Error, "pingora_proxy", "Fail to proxy: Upstream ReadTimedout"),
            (log::Level::Error, "waf_proxy::proxy", "response to downstream failed"),
            (log::Level::Warn, "pingora_proxy", "downstream closed"),
        ] {
            assert!(!record(level, target, text, is_client_gone), "{text}");
        }
    }
}
