//! The process logger: env_logger, except for Pingora's line per failed TLS
//! handshake. A handshake flood, or the shield refusing one at the ClientHello,
//! would otherwise write an error line per connection: millions of them, each
//! costing more than the refusal. They are counted and summed up once a minute.

use log::{Log, Metadata, Record};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

const SUMMARY_EVERY: Duration = Duration::from_secs(60);

struct Logger {
    inner: env_logger::Logger,
    epoch: Instant,
    failed: AtomicU64,
    /// When the last summary was written, in seconds since `epoch`.
    summed_at: AtomicU64,
}

fn is_handshake_failure(record: &Record) -> bool {
    record.target() == "pingora_core::services::listening" && record.args().to_string().starts_with("Downstream handshake")
}

impl Log for Logger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        self.inner.enabled(metadata)
    }

    fn log(&self, record: &Record) {
        if !is_handshake_failure(record) {
            return self.inner.log(record);
        }
        self.failed.fetch_add(1, Relaxed);
        let now = self.epoch.elapsed().as_secs();
        let last = self.summed_at.load(Relaxed);
        if now >= last + SUMMARY_EVERY.as_secs() && self.summed_at.compare_exchange(last, now, Relaxed, Relaxed).is_ok() {
            let failed = self.failed.swap(0, Relaxed);
            log::warn!("{failed} TLS handshakes failed or were refused in the last {}s; the latest: {}", now - last, record.args());
        }
    }

    fn flush(&self) {
        self.inner.flush();
    }
}

pub fn init() {
    let inner = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info,pingora_cache::meta=error")).build();
    let max = inner.filter();
    let logger = Logger { inner, epoch: Instant::now(), failed: AtomicU64::new(0), summed_at: AtomicU64::new(0) };
    if log::set_boxed_logger(Box::new(logger)).is_ok() {
        log::set_max_level(max);
    }
}
