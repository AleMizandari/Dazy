//! Connections that have been accepted and have not finished their TLS
//! handshake: counted, and held to a deadline.
//!
//! Pingora waits a minute for a handshake and counts nothing until it is done,
//! so whoever opens connections and then says nothing, or stops halfway, holds
//! memory and a file descriptor for each of them, as many as they care to
//! open. Here a connection is taken into the shield's count of open
//! connections as soon as it is accepted, has to send a whole TLS record
//! before any TLS state is made for it, and is closed if its handshake is not
//! done in time. No more than a set number wait at once: beyond it the one
//! waiting longest makes room, which costs an attacker's idle connection and
//! not the visitor who has just arrived and will be done in a moment.
//!
//! A connection ended here is reset, not closed: a close waits in the kernel
//! for an answer from the other side, which those clients never give.

use async_trait::async_trait;
use pingora::listeners::PreTlsProcess;
use pingora::protocols::l4::stream::Stream;
use pingora::protocols::raw_connect::ProxyDigest;
use pingora::protocols::{GetProxyDigest, GetSocketDigest};
use pingora::upstreams::peer::{Tracer, Tracing};
use pingora::{Error, ErrorType, OrErr, Result};
use std::cell::Cell;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use waf_shield::{ConnectionGuard, Shield};
use waf_stats::Stats;
use crate::filter::Admission;

/// The largest TLS record: 2^14 bytes and what encryption may add.
const MAX_RECORD: usize = (1 << 14) + 256;
/// A record of the handshake protocol, which is how every TLS connection begins.
const HANDSHAKE_RECORD: u8 = 22;

/// Why a handshake ended, where that makes a difference to the client's standing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The client would not have our certificate, and said so.
    CertificateRefused,
    /// It asked for a name that is not served here, or for none.
    Nameless,
}

thread_local! {
    /// How the handshake being read on this thread ended. Pingora drops such a
    /// connection before the thread goes on to anything else, so what
    /// `Held::drop` finds here is its own.
    static ENDING: Cell<Option<Ending>> = const { Cell::new(None) };
}

pub fn ended_by(ending: Ending) {
    ENDING.set(Some(ending));
}

/// How the handshake that has just ended on this thread did, if it was said.
pub fn take_ending() -> Option<Ending> {
    ENDING.take()
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Has the kernel answer the client with a reset when the socket is closed,
/// and forget the connection there and then.
pub fn reset_on_close(fd: RawFd) {
    let linger = libc::linger { l_onoff: 1, l_linger: 0 };
    // Safety: `linger` outlives the call, and its size is given.
    unsafe {
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_LINGER, std::ptr::addr_of!(linger).cast(), std::mem::size_of::<libc::linger>() as libc::socklen_t);
    }
}

/// Whether the client has closed or reset the connection: the end of what it
/// sent is there to read, or the reset.
fn client_left(fd: RawFd) -> bool {
    let mut byte = 0u8;
    // Safety: `fd` is an open socket and `byte` outlives the call; MSG_PEEK
    // leaves what is there to be read.
    let n = unsafe { libc::recv(fd, std::ptr::addr_of_mut!(byte).cast(), 1, libc::MSG_PEEK | libc::MSG_DONTWAIT) };
    n == 0 || (n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECONNRESET))
}

/// One connection whose handshake is under way.
#[derive(Debug)]
pub struct Pending {
    since: Instant,
    ip: Option<IpAddr>,
    /// The connection's socket, for as long as it is open.
    fd: Mutex<Option<RawFd>>,
    /// The handshake is over, one way or the other.
    done: AtomicBool,
    /// The client sent something: a probe that connects and leaves without a
    /// word, as monitors and health checks do, costs nothing and is no strike.
    spoke: AtomicBool,
    /// The client closed the connection before its handshake was done.
    left: AtomicBool,
}

impl Pending {
    /// Ends the connection under whoever is waiting to read from it.
    fn cut(&self) {
        // held across the calls: the socket is closed only after `closed` took
        // the descriptor away under this lock, so it is still this connection's
        if let Some(fd) = *lock(&self.fd) {
            reset_on_close(fd);
            // Safety: `fd` is an open socket, see above.
            unsafe {
                libc::shutdown(fd, libc::SHUT_RDWR);
            }
        }
    }

    /// The socket is about to be closed. One whose handshake is not done is
    /// looked at first: whether the client closed it, or is still there.
    fn closed(&self) {
        let Some(fd) = lock(&self.fd).take() else { return };
        if !self.done.load(Relaxed) && client_left(fd) {
            self.left.store(true, Relaxed);
        }
    }
}

/// What was done about handshakes that did not finish.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counts {
    /// Closed for taking longer than allowed.
    pub timed_out: u64,
    /// Closed to make room for newer ones.
    pub pushed_out: u64,
}

/// The handshakes under way.
#[derive(Debug)]
pub struct Handshakes {
    /// How long one may take. `None`: as long as Pingora lets it.
    timeout: Option<Duration>,
    /// How many may be under way at once (0: any number).
    max: usize,
    /// In the order they began. Finished ones stay until they reach the
    /// front, or until there are too many of them.
    queue: Mutex<VecDeque<Arc<Pending>>>,
    waiting: AtomicUsize,
    timed_out: AtomicU64,
    pushed_out: AtomicU64,
    /// Told of the addresses whose handshakes come to nothing.
    shield: Option<Arc<Shield>>,
}

impl Handshakes {
    pub fn new(timeout: Option<Duration>, max: usize, shield: Option<Arc<Shield>>) -> Self {
        Self { timeout, max, queue: Mutex::default(), waiting: AtomicUsize::new(0), timed_out: AtomicU64::new(0), pushed_out: AtomicU64::new(0), shield }
    }

    /// A connection that was opened and never got through its handshake: what
    /// was sent was not TLS, or stopped, or the client went away. One is
    /// nothing; an address that keeps at it is banned like any other.
    fn failed(&self, pending: &Pending, now: Instant) {
        if let (Some(shield), Some(ip)) = (&self.shield, pending.ip) {
            shield.strike(ip, waf_shield::Reason::Handshake, now);
        }
    }

    /// The client turned our certificate down, as a browser does with one that
    /// has expired, or hung up without a word partway through. That costs no
    /// more than a finished handshake nothing is asked on, and counts like
    /// one: only during a flood.
    fn turned_down(&self, pending: &Pending, now: Instant) {
        if let (Some(shield), Some(ip)) = (&self.shield, pending.ip) {
            shield.empty_connection(ip, now);
        }
    }

    /// The client wants a site that is not here, as whoever floods the bare
    /// address does.
    fn nameless(&self, pending: &Pending, now: Instant) {
        if let (Some(shield), Some(ip)) = (&self.shield, pending.ip) {
            shield.nameless_handshake(ip, now);
        }
    }

    /// A connection just accepted. When this is one too many, the one that has
    /// waited longest is closed.
    fn begin(&self, fd: RawFd, ip: Option<IpAddr>, now: Instant) -> Arc<Pending> {
        let pending = Arc::new(Pending { since: now, ip, fd: Mutex::new(Some(fd)), done: AtomicBool::new(false), spoke: AtomicBool::new(false), left: AtomicBool::new(false) });
        let mut queue = lock(&self.queue);
        queue.push_back(pending.clone());
        let waiting = self.waiting.fetch_add(1, Relaxed) + 1;
        if self.max > 0 && waiting > self.max {
            while let Some(oldest) = queue.pop_front() {
                if self.end(&oldest) {
                    oldest.cut();
                    self.pushed_out.fetch_add(1, Relaxed);
                    break;
                }
            }
        }
        // finished ones behind one still waiting: never more than a few times
        // what may wait
        if queue.len() > self.max.max(1024) * 4 {
            queue.retain(|p| !p.done.load(Relaxed));
        }
        pending
    }

    /// The handshake is over; true the first time it is said.
    fn end(&self, pending: &Pending) -> bool {
        let first = !pending.done.swap(true, Relaxed);
        if first {
            self.waiting.fetch_sub(1, Relaxed);
        }
        first
    }

    /// The connection made it through its handshake.
    pub fn finished(&self, pending: &Pending) {
        self.end(pending);
    }

    /// Closes the connections whose handshake has taken too long.
    pub fn sweep(&self, now: Instant) {
        let mut late = Vec::new();
        {
            let mut queue = lock(&self.queue);
            while let Some(oldest) = queue.front() {
                let over = self.timeout.is_some_and(|t| now.saturating_duration_since(oldest.since) >= t);
                if !over && !oldest.done.load(Relaxed) {
                    break;
                }
                let oldest = queue.pop_front().expect("seen at the front");
                if self.end(&oldest) {
                    late.push(oldest);
                }
            }
        }
        self.timed_out.fetch_add(late.len() as u64, Relaxed);
        for pending in late {
            pending.cut();
            self.failed(&pending, now);
        }
    }

    /// Handshakes under way now.
    pub fn waiting(&self) -> usize {
        self.waiting.load(Relaxed)
    }

    pub fn counts(&self) -> Counts {
        Counts { timed_out: self.timed_out.load(Relaxed), pushed_out: self.pushed_out.load(Relaxed) }
    }

    /// The connection's handshake, if the stream is one that came through the [`Gate`].
    pub fn of(stream: &(impl GetProxyDigest + ?Sized)) -> Option<Arc<Pending>> {
        stream.get_proxy_digest()?.user_data.as_ref()?.downcast_ref::<Arc<Pending>>().cloned()
    }
}

/// Goes with the connection for as long as it is open, and is told when it closes.
struct Held {
    pending: Arc<Pending>,
    handshakes: Arc<Handshakes>,
    /// The connection's place among the open ones.
    _open: Option<ConnectionGuard>,
}

impl std::fmt::Debug for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Held").field("pending", &self.pending).finish_non_exhaustive()
    }
}

impl Tracing for Held {
    fn on_connected(&self) {}

    fn on_disconnected(&self) {
        self.pending.closed();
    }

    fn boxed_clone(&self) -> Box<dyn Tracing> {
        // the place among the open connections stays with the connection itself
        Box::new(Held { pending: self.pending.clone(), handshakes: self.handshakes.clone(), _open: None })
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let ending = take_ending();
        // still under way when the connection went: it never finished
        if self.handshakes.end(&self.pending) && self.pending.spoke.load(Relaxed) {
            let now = Instant::now();
            match ending {
                Some(Ending::CertificateRefused) => self.handshakes.turned_down(&self.pending, now),
                Some(Ending::Nameless) => self.handshakes.nameless(&self.pending, now),
                // as a browser does with a connection it opened ahead and did not need
                None if self.pending.left.load(Relaxed) => self.handshakes.turned_down(&self.pending, now),
                None => self.handshakes.failed(&self.pending, now),
            }
        }
    }
}

/// What every connection to a TLS listener goes through between being
/// accepted and its handshake.
pub struct Gate {
    pub handshakes: Arc<Handshakes>,
    pub admission: Arc<Admission>,
    pub shield: Option<Arc<Shield>>,
    pub stats: Option<Arc<Stats>>,
}

impl Gate {
    fn refuse(&self, stream: &Stream, reason: &'static str) -> Result<()> {
        if let Some(stats) = &self.stats {
            stats.connection_refused(reason);
        }
        refused(stream, reason)
    }
}

fn refused(stream: &Stream, reason: &'static str) -> Result<()> {
    reset_on_close(stream.as_raw_fd());
    Error::e_explain(ErrorType::Custom("ConnectionRefused"), reason)
}

#[async_trait]
impl PreTlsProcess for Gate {
    async fn process(&self, stream: &mut Stream) -> Result<()> {
        let peer = stream.get_socket_digest().and_then(|d| d.peer_addr().and_then(|a| a.as_inet()).map(|a| a.ip()));
        if let Some(reason) = peer.and_then(|ip| self.admission.refuses(ip)) {
            return refused(stream, reason);
        }
        let open = match (&self.shield, peer) {
            (Some(shield), Some(ip)) => match shield.open_connection(ip) {
                Some(open) => Some(open),
                None => return self.refuse(stream, "open-connections"),
            },
            _ => None,
        };
        let pending = self.handshakes.begin(stream.as_raw_fd(), peer, Instant::now());
        stream.tracer = Some(Tracer(Box::new(Held { pending: pending.clone(), handshakes: self.handshakes.clone(), _open: open })));
        // the way to find the handshake again from the connection, once TLS is around it
        let unused = pingora::http::ResponseHeader::build(200, Some(0))?;
        stream.set_proxy_digest(ProxyDigest::new(Box::new(unused), Some(Box::new(pending.clone()))));

        // The client's first record, whole, before TLS gets to see any of it:
        // what is not TLS is turned away here, and what trickles in costs no
        // more than these bytes while it does.
        let mut record = vec![0u8; 5];
        let first = stream.read(&mut record).await.or_err(ErrorType::ReadError, "before the TLS handshake")?;
        if first == 0 {
            return Error::e_explain(ErrorType::ConnectionClosed, "before the TLS handshake");
        }
        pending.spoke.store(true, Relaxed);
        stream.read_exact(&mut record[first..]).await.or_err(ErrorType::ReadError, "before the TLS handshake")?;
        let len = usize::from(u16::from_be_bytes([record[3], record[4]]));
        if record[0] != HANDSHAKE_RECORD || record[1] != 3 || len == 0 || len > MAX_RECORD {
            return self.refuse(stream, "not-tls");
        }
        while record.len() < 5 + len {
            // as it comes: a length is only a claim
            let have = record.len();
            record.resize((5 + len).min(have + 4096), 0);
            let n = stream.read(&mut record[have..]).await.or_err(ErrorType::ReadError, "before the TLS handshake")?;
            if n == 0 {
                return Error::e_explain(ErrorType::ConnectionClosed, "before the TLS handshake");
            }
            record.truncate(have + n);
        }
        stream.rewind(&record);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    /// A connected pair: the server's end as the registry holds it, and the client's.
    fn pair() -> (UnixStream, UnixStream) {
        UnixStream::pair().unwrap()
    }

    fn ended(client: &mut UnixStream) -> bool {
        client.set_nonblocking(true).unwrap();
        matches!(client.read(&mut [0u8; 1]), Ok(0))
    }

    #[test]
    fn an_address_whose_handshakes_come_to_nothing_is_banned() {
        let start = Instant::now();
        let shield = Arc::new(Shield::new(waf_shield::ShieldConfig::default(), start).unwrap());
        let handshakes = Arc::new(Handshakes::new(Some(Duration::from_secs(1)), 0, Some(shield.clone())));
        let (stalls, finishes, leaves): (IpAddr, IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap(), "192.0.2.3".parse().unwrap());
        let banned = |ip, at| shield.client_status(ip, at).banned_for.is_some();
        for second in 0..5 {
            let now = start + Duration::from_secs(second);
            let (stalled, _client) = pair();
            handshakes.begin(stalled.as_raw_fd(), Some(stalls), now);
            let (good, _client) = pair();
            let done = handshakes.begin(good.as_raw_fd(), Some(finishes), now);
            handshakes.finished(&done);
            assert!(!banned(stalls, now), "one that stalls now and then is not banned");
            handshakes.sweep(now + Duration::from_secs(1));
        }
        let after = start + Duration::from_secs(6);
        assert!(banned(stalls, after));
        assert!(!banned(finishes, after));

        // gone before its handshake was done: the connection's end says so,
        // unless the client never said a word, as a monitor checking the port
        for spoke in [false, true] {
            let (gone, _client) = pair();
            let pending = handshakes.begin(gone.as_raw_fd(), Some(leaves), Instant::now());
            pending.spoke.store(spoke, Relaxed);
            drop(Held { pending, handshakes: handshakes.clone(), _open: None });
        }
        assert_eq!(shield.client_status(leaves, Instant::now()).strikes, 1);

        // one that hangs up partway through, as a browser may, is not struck;
        // one we gave up on while it was still there is
        let browser: IpAddr = "192.0.2.5".parse().unwrap();
        for (hangs_up, strikes) in [(true, 0), (false, 1)] {
            let (gone, client) = pair();
            let pending = handshakes.begin(gone.as_raw_fd(), Some(browser), Instant::now());
            pending.spoke.store(true, Relaxed);
            if hangs_up {
                drop(client);
            }
            let held = Held { pending, handshakes: handshakes.clone(), _open: None };
            held.on_disconnected();
            drop(held);
            assert_eq!(shield.client_status(browser, Instant::now()).strikes, strikes, "hangs up: {hangs_up}");
        }

        // one that would not have our certificate is not struck, and the next
        // to go on this thread is not taken for another
        let visitor: IpAddr = "192.0.2.4".parse().unwrap();
        for (refuses, strikes) in [(true, 0), (false, 1)] {
            let (gone, _client) = pair();
            let pending = handshakes.begin(gone.as_raw_fd(), Some(visitor), Instant::now());
            pending.spoke.store(true, Relaxed);
            if refuses {
                ended_by(Ending::CertificateRefused);
            }
            drop(Held { pending, handshakes: handshakes.clone(), _open: None });
            assert_eq!(shield.client_status(visitor, Instant::now()).strikes, strikes);
        }
    }

    #[test]
    fn a_handshake_that_takes_too_long_is_cut() {
        let handshakes = Handshakes::new(Some(Duration::from_secs(10)), 0, None);
        let start = Instant::now();
        let (slow, mut slow_client) = pair();
        let (quick, mut quick_client) = pair();
        let (late, mut late_client) = pair();
        let _slow = handshakes.begin(slow.as_raw_fd(), None, start);
        let done = handshakes.begin(quick.as_raw_fd(), None, start);
        let _late = handshakes.begin(late.as_raw_fd(), None, start + Duration::from_secs(5));
        handshakes.finished(&done);
        assert_eq!(handshakes.waiting(), 2);

        handshakes.sweep(start + Duration::from_secs(9));
        assert!(!ended(&mut slow_client));
        handshakes.sweep(start + Duration::from_secs(10));
        assert!(ended(&mut slow_client));
        assert!(!ended(&mut quick_client), "it finished in time");
        assert!(!ended(&mut late_client), "it began later");
        assert_eq!((handshakes.waiting(), handshakes.counts().timed_out), (1, 1));

        handshakes.sweep(start + Duration::from_secs(15));
        assert!(ended(&mut late_client));
        assert_eq!((handshakes.waiting(), handshakes.counts().timed_out), (0, 2));
        assert!(lock(&handshakes.queue).is_empty());
    }

    #[test]
    fn one_too_many_pushes_out_the_one_waiting_longest() {
        let handshakes = Handshakes::new(Some(Duration::from_secs(10)), 2, None);
        let now = Instant::now();
        let (first, mut first_client) = pair();
        let (second, mut second_client) = pair();
        let (third, mut third_client) = pair();
        let first_pending = handshakes.begin(first.as_raw_fd(), None, now);
        let _second = handshakes.begin(second.as_raw_fd(), None, now);
        // the first is through: it is not the one to go
        handshakes.finished(&first_pending);
        let (fourth, mut fourth_client) = pair();
        let _third = handshakes.begin(third.as_raw_fd(), None, now);
        let _fourth = handshakes.begin(fourth.as_raw_fd(), None, now);
        assert!(!ended(&mut first_client));
        assert!(ended(&mut second_client));
        assert!(!ended(&mut third_client) && !ended(&mut fourth_client));
        assert_eq!((handshakes.waiting(), handshakes.counts().pushed_out), (2, 1));
    }

    #[test]
    fn a_closed_connection_is_left_alone() {
        let handshakes = Handshakes::new(Some(Duration::from_secs(1)), 0, None);
        let now = Instant::now();
        let (server, mut client) = pair();
        let pending = handshakes.begin(server.as_raw_fd(), None, now);
        // As when the stream is dropped: told first, closed after. Its number
        // then goes to the next socket opened, which must not be touched; the
        // socket is kept open here to stand for that one.
        pending.closed();
        handshakes.sweep(now + Duration::from_secs(2));
        assert!(!ended(&mut client));
        drop(server);
    }

    #[test]
    fn what_is_kept_stays_bounded_whatever_arrives() {
        let handshakes = Handshakes::new(Some(Duration::from_secs(3600)), 100, None);
        let now = Instant::now();
        let (server, _client) = pair();
        // one that never finishes at the front, and a flood behind it that does
        for i in 0..200_000 {
            let pending = handshakes.begin(server.as_raw_fd(), None, now);
            if i > 0 {
                handshakes.finished(&pending);
            }
        }
        assert!(lock(&handshakes.queue).len() <= 1024 * 4 + 1, "{}", lock(&handshakes.queue).len());
        assert_eq!(handshakes.waiting(), 1);
        // and a flood that never finishes: all but the newest hundred are cut
        for _ in 0..200_000 {
            handshakes.begin(server.as_raw_fd(), None, now);
        }
        assert_eq!(handshakes.waiting(), 100);
        assert!(lock(&handshakes.queue).len() <= 1024 * 4 + 1);
        assert_eq!(handshakes.counts().pushed_out, 200_001 - 100);
    }
}
