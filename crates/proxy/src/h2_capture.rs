//! The h2 library hides what the HTTP/2 fingerprint needs, so we watch the first
//! decrypted bytes of the connection as they pass through to it. Being in the
//! way of every read, this is also where an HTTP/2 connection the proxy wants
//! closed is ended: Pingora cannot close one from a request.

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
use crate::tls::Connection;

/// Passes all I/O through untouched while copying the first bytes read from the client.
struct H2Capture {
    inner: Stream,
    /// TLS digest carrying the [`Connection`]: its fingerprint to fill, and
    /// whether it is to be closed.
    digest: Arc<SslDigest>,
    /// Still taking the fingerprint.
    capturing: bool,
    buf: Vec<u8>,
}

impl H2Capture {
    fn connection(&self) -> Option<&Connection> {
        self.digest.extension.get::<Connection>()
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
        if self.connection().is_some_and(Connection::closing) {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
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

/// Wraps the HTTP app so HTTP/2 connections get fingerprinted on their way in.
pub struct FingerprintApp<A> {
    pub app: Arc<A>,
    /// Counts each connection as open for as long as it lasts, so one address
    /// cannot hold more than the shield allows.
    pub shield: Option<Arc<waf_shield::Shield>>,
}

#[async_trait]
impl<A: ServerApp + Send + Sync + 'static> ServerApp for FingerprintApp<A> {
    async fn process_new(self: &Arc<Self>, stream: Stream, shutdown: &ShutdownWatch) -> Option<Stream> {
        let peer = stream.get_socket_digest().and_then(|d| d.peer_addr().and_then(|a| a.as_inet()).map(|a| a.ip()));
        let _open = match (&self.shield, peer) {
            (Some(shield), Some(ip)) => Some(shield.open_connection(ip)?),
            _ => None,
        };
        let digest = stream
            .get_ssl_digest()
            .filter(|_| matches!(stream.selected_alpn_proto(), Some(ALPN::H2)));
        let stream: Stream = match digest {
            Some(digest) => Box::new(H2Capture {
                inner: stream,
                digest,
                capturing: true,
                buf: Vec::new(),
            }),
            None => stream,
        };
        self.app.process_new(stream, shutdown).await
    }

    async fn cleanup(&self) {
        self.app.cleanup().await
    }
}
