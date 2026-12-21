//! The h2 library hides what the HTTP/2 fingerprint needs, so we watch the first
//! decrypted bytes of the connection as they pass through to it. Being in the
//! way of every read, this is also where a connection the proxy wants closed
//! is ended: Pingora cannot close an HTTP/2 connection from a request, nor
//! any connection that has not sent one.

use async_trait::async_trait;
use pingora::apps::ServerApp;
use pingora::protocols::raw_connect::ProxyDigest;
use pingora::protocols::tls::{SslDigest, TlsRef};
use pingora::protocols::{
    GetProxyDigest, GetSocketDigest, GetTimingDigest, Peek, Shutdown, SocketDigest, Ssl, Stream,
    TimingDigest, UniqueID, UniqueIDType, ALPN,
};
use pingora::server::ShutdownWatch;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use waf_security::h2_fingerprint::{fingerprint, MAX_CAPTURE, PREFACE};
use crate::tls::{Closer, Connection};

/// Passes all I/O through untouched while copying the first bytes read from the client.
struct H2Capture {
    inner: Stream,
    /// TLS digest carrying the [`Connection`], whose fingerprint is filled in.
    digest: Option<Arc<SslDigest>>,
    /// Whether the connection is to be closed, and its header clock.
    closer: Option<Closer>,
    /// Still taking the fingerprint.
    capturing: bool,
    buf: Vec<u8>,
    /// On HTTP/1: how long a request header has to arrive, from its first byte.
    header_limit: Option<Duration>,
}

impl H2Capture {
    fn connection(&self) -> Option<&Connection> {
        self.digest.as_ref()?.extension.get::<Connection>()
    }

    fn observe(&mut self, data: &[u8]) {
        let room = MAX_CAPTURE - self.buf.len();
        self.buf.extend_from_slice(&data[..data.len().min(room)]);
        let last = data.is_empty() || self.buf.len() >= MAX_CAPTURE;
        let done = match fingerprint(&self.buf, last) {
            Some(fp) => {
                if let Some(c) = self.connection() {
                    let _ = c.client.h2.set(fp);
                }
                true
            }
            // not h2 after all, or nothing more to learn
            None => last || !PREFACE.starts_with(&self.buf[..self.buf.len().min(PREFACE.len())]),
        };
        if done {
            self.capturing = false;
            self.buf = Vec::new();
        }
    }
}

impl AsyncRead for H2Capture {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // what the client sends next is not read: the end of the stream ends
        // the connection, and every request still open on it
        if self.closer.as_ref().is_some_and(Closer::closing) {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if res.is_pending() {
            // waiting for the client: to be woken if the connection is closed meanwhile
            if let Some(closer) = &self.closer {
                closer.waiting(cx.waker());
            }
        }
        if let (Some(limit), Poll::Ready(Ok(())), true) = (self.header_limit, &res, buf.filled().len() > before) {
            if let Some(closer) = &self.closer {
                closer.bytes_arrived(limit);
            }
        }
        if self.capturing && matches!(res, Poll::Ready(Ok(()))) {
            let this = &mut *self;
            this.observe(&buf.filled()[before..]);
        }
        res
    }
}

impl AsyncWrite for H2Capture {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

impl std::fmt::Debug for H2Capture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.fmt(f)
    }
}

#[async_trait]
impl Shutdown for H2Capture {
    async fn shutdown(&mut self) {
        self.inner.shutdown().await
    }
}

impl UniqueID for H2Capture {
    fn id(&self) -> UniqueIDType {
        self.inner.id()
    }
}

impl Ssl for H2Capture {
    fn get_ssl(&self) -> Option<&TlsRef> {
        self.inner.get_ssl()
    }

    fn get_ssl_digest(&self) -> Option<Arc<SslDigest>> {
        self.inner.get_ssl_digest()
    }

    fn selected_alpn_proto(&self) -> Option<ALPN> {
        self.inner.selected_alpn_proto()
    }
}

impl GetTimingDigest for H2Capture {
    fn get_timing_digest(&self) -> Vec<Option<TimingDigest>> {
        self.inner.get_timing_digest()
    }

    fn get_read_pending_time(&self) -> Duration {
        self.inner.get_read_pending_time()
    }

    fn get_write_pending_time(&self) -> Duration {
        self.inner.get_write_pending_time()
    }
}

impl GetProxyDigest for H2Capture {
    fn get_proxy_digest(&self) -> Option<Arc<ProxyDigest>> {
        self.inner.get_proxy_digest()
    }

    fn set_proxy_digest(&mut self, digest: ProxyDigest) {
        self.inner.set_proxy_digest(digest)
    }
}

impl GetSocketDigest for H2Capture {
    fn get_socket_digest(&self) -> Option<Arc<SocketDigest>> {
        self.inner.get_socket_digest()
    }

    fn set_socket_digest(&mut self, digest: SocketDigest) {
        self.inner.set_socket_digest(digest)
    }
}

#[async_trait]
impl Peek for H2Capture {
    async fn try_peek(&mut self, buf: &mut [u8]) -> io::Result<bool> {
        self.inner.try_peek(buf).await
    }
}

/// Marks a connection without TLS that has been let in, and keeps what a TLS
/// connection keeps in its [`Connection`].
pub struct Admitted(pub Closer);

/// Wraps the HTTP app so HTTP/2 connections get fingerprinted on their way in.
pub struct FingerprintApp<A> {
    pub app: Arc<A>,
    /// Counts each connection as open for as long as it lasts, so one address
    /// cannot hold more than the shield allows. A TLS connection has been
    /// counted since it was accepted (see `handshakes`).
    pub shield: Option<Arc<waf_shield::Shield>>,
    /// What a connection without TLS is asked on its way in; one with TLS
    /// was asked before its handshake.
    pub admission: Arc<crate::filter::Admission>,
    /// The TLS handshakes under way, to be told of each one that is done.
    pub handshakes: Arc<crate::handshakes::Handshakes>,
    /// How long a new connection has to send its first request, and on
    /// HTTP/1 every request header to arrive from its first byte. Pingora
    /// waits a minute for every piece of a header, so one sent a byte at a
    /// time, or never, holds its connection for as long as it likes.
    pub first_request: Option<Duration>,
}

#[async_trait]
impl<A: ServerApp + Send + Sync + 'static> ServerApp for FingerprintApp<A> {
    async fn process_new(self: &Arc<Self>, mut stream: Stream, shutdown: &ShutdownWatch) -> Option<Stream> {
        let peer = stream.get_socket_digest().and_then(|d| d.peer_addr().and_then(|a| a.as_inet()).map(|a| a.ip()));
        // a connection without TLS let in on an earlier pass is wrapped already
        let mut plain = None;
        let _open = match crate::handshakes::Handshakes::of(&*stream) {
            Some(handshake) => {
                self.handshakes.finished(&handshake);
                None
            }
            None => {
                // asked once: a connection kept alive comes by here for each request
                let known = stream.get_proxy_digest().is_some_and(|d| d.user_data.as_ref().is_some_and(|u| u.is::<Admitted>()));
                let admitted = match (peer, &self.shield) {
                    (Some(ip), _) if !known && self.admission.refuses(ip).is_some() => None,
                    (Some(ip), Some(shield)) => shield.open_connection(ip).map(Some),
                    _ => Some(None),
                };
                let Some(open) = admitted else {
                    #[cfg(unix)]
                    crate::handshakes::reset_on_close(stream.id());
                    return None;
                };
                if !known {
                    let closer = Closer::default();
                    if let Ok(unused) = pingora::http::ResponseHeader::build(200, Some(0)) {
                        stream.set_proxy_digest(ProxyDigest::new(Box::new(unused), Some(Box::new(Admitted(closer.clone())))));
                        plain = Some(closer);
                    }
                }
                open
            }
        };
        let capturing = matches!(stream.selected_alpn_proto(), Some(ALPN::H2));
        let digest = stream.get_ssl_digest();
        let closer = match &digest {
            Some(digest) => digest.extension.get::<Connection>().map(|c| c.closer().clone()),
            None => plain,
        };
        let stream: Stream = if digest.is_some() || closer.is_some() {
            Box::new(H2Capture {
                inner: stream,
                digest,
                closer: closer.clone(),
                capturing,
                buf: Vec::new(),
                // HTTP/2 has no header that could be told from the rest
                header_limit: self.first_request.filter(|_| !capturing),
            })
        } else {
            stream
        };
        let app = self.app.process_new(stream, shutdown);
        let Some(closer) = closer else {
            return app.await;
        };
        let done = match self.first_request {
            None => app.await,
            Some(first_request) => {
                tokio::pin!(app);
                tokio::select! {
                    biased;
                    done = &mut app => done,
                    _ = tokio::time::sleep(first_request) => {
                        if !closer.served() {
                            closer.close();
                        }
                        app.await
                    }
                }
            }
        };
        if let (false, Some(shield), Some(ip)) = (closer.served(), &self.shield, peer) {
            shield.empty_connection(ip, std::time::Instant::now());
        }
        done
    }

    async fn cleanup(&self) {
        self.app.cleanup().await
    }
}
