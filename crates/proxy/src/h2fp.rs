//! HTTP/2 client fingerprint in Akamai's format: `SETTINGS|WINDOW_UPDATE|PRIORITY|pseudo-header order`,
//! e.g. Chrome: `1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`.
//!
//! The h2 library hides these details, so we watch the first decrypted bytes of the
//! connection as they pass through to it.

use crate::fingerprint::ClientInfo;
use async_trait::async_trait;
use pingora::apps::ServerApp;
use pingora::protocols::tls::SslDigest;
use pingora::protocols::raw_connect::ProxyDigest;
use pingora::protocols::{
    GetProxyDigest, GetSocketDigest, GetTimingDigest, Peek, Shutdown, SocketDigest, Ssl, Stream,
    TimingDigest, UniqueID, UniqueIDType, ALPN,
};
use pingora::protocols::tls::TlsRef;
use pingora::server::ShutdownWatch;
use std::fmt::Write;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// Everything we need sits at the very start of the connection.
const MAX_CAPTURE: usize = 4096;

const FRAME_HEADERS: u8 = 0x1;
const FRAME_PRIORITY: u8 = 0x2;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_WINDOW_UPDATE: u8 = 0x8;
const FLAG_ACK: u8 = 0x1;
const FLAG_PADDED: u8 = 0x8;
const FLAG_PRIORITY: u8 = 0x20;

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// Returns the fingerprint once the first HEADERS frame has been seen.
/// `None` means more bytes are needed; with `last` set it never returns `None` for h2 input.
fn fingerprint(buf: &[u8], last: bool) -> Option<String> {
    if buf.len() < PREFACE.len() {
        return None;
    }
    let mut rest = buf.strip_prefix(PREFACE)?;

    let mut settings = String::new();
    let mut window = None;
    let mut priorities = String::new();
    let mut pseudo = String::new();
    let mut seen_headers = false;

    while rest.len() >= 9 {
        let len = be32(&[0, rest[0], rest[1], rest[2]]) as usize;
        let (ty, flags) = (rest[3], rest[4]);
        let stream = be32(&rest[5..9]) & 0x7fff_ffff;
        let avail = &rest[9..];
        if avail.len() < len && !(last && ty == FRAME_HEADERS) {
            break;
        }
        let payload = &avail[..len.min(avail.len())];

        match ty {
            FRAME_SETTINGS if flags & FLAG_ACK == 0 => {
                for s in payload.chunks_exact(6) {
                    let sep = if settings.is_empty() { "" } else { ";" };
                    let _ = write!(settings, "{sep}{}:{}", u16::from_be_bytes([s[0], s[1]]), be32(&s[2..]));
                }
            }
            FRAME_WINDOW_UPDATE if stream == 0 && window.is_none() && len == 4 => {
                window = Some(be32(payload) & 0x7fff_ffff);
            }
            FRAME_PRIORITY if len == 5 => {
                let dep = be32(payload);
                let sep = if priorities.is_empty() { "" } else { "," };
                let _ = write!(
                    priorities,
                    "{sep}{stream}:{}:{}:{}",
                    dep >> 31,
                    dep & 0x7fff_ffff,
                    payload[4] as u16 + 1
                );
            }
            FRAME_HEADERS => {
                let mut skip = 0;
                if flags & FLAG_PADDED != 0 {
                    skip += 1;
                }
                if flags & FLAG_PRIORITY != 0 {
                    skip += 5;
                }
                pseudo = pseudo_header_order(payload.get(skip..).unwrap_or(&[]));
                seen_headers = true;
                break;
            }
            _ => {}
        }
        rest = &avail[payload.len()..];
    }

    if !seen_headers && !last {
        return None;
    }
    let window = window.map_or("00".to_string(), |w| w.to_string());
    let priorities = if priorities.is_empty() { "0" } else { &priorities };
    Some(format!("{settings}|{window}|{priorities}|{pseudo}"))
}

/// HPACK integer with an N-bit prefix (RFC 7541 §5.1).
fn hpack_int(b: &mut &[u8], prefix_bits: u8) -> Option<usize> {
    let mask = (1usize << prefix_bits) - 1;
    let (first, mut tail) = b.split_first()?;
    let mut value = *first as usize & mask;
    if value == mask {
        let mut shift = 0;
        loop {
            let (byte, t) = tail.split_first()?;
            tail = t;
            value += (*byte as usize & 0x7f) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                break;
            }
            if shift > 21 {
                return None;
            }
        }
    }
    *b = tail;
    Some(value)
}

/// Reads an HPACK string; returns it only when it is not Huffman-coded.
fn hpack_string<'a>(b: &mut &'a [u8]) -> Option<Option<&'a [u8]>> {
    let huffman = *b.first()? & 0x80 != 0;
    let len = hpack_int(b, 7)?;
    if b.len() < len {
        return None;
    }
    let (s, tail) = b.split_at(len);
    *b = tail;
    Some((!huffman).then_some(s))
}

/// Walks the start of a header block and reports pseudo-headers in the order sent,
/// as `m`ethod, `a`uthority, `s`cheme, `p`ath. Values are skipped, never decoded.
fn pseudo_header_order(mut block: &[u8]) -> String {
    let mut order = String::new();
    let b = &mut block;
    while let Some(&first) = b.first() {
        let name_index = if first & 0x80 != 0 {
            hpack_int(b, 7) // indexed field
        } else if first & 0xe0 == 0x20 {
            if hpack_int(b, 5).is_none() {
                break; // table size update
            }
            continue;
        } else {
            let bits = if first & 0x40 != 0 { 6 } else { 4 };
            hpack_int(b, bits) // literal field
        };
        let Some(name_index) = name_index else { break };

        // Static table entries 1-7 are the request pseudo-headers
        let tag = match name_index {
            0 => match hpack_string(b) {
                Some(Some(b":method")) => 'm',
                Some(Some(b":authority")) => 'a',
                Some(Some(b":scheme")) => 's',
                Some(Some(b":path")) => 'p',
                _ => break,
            },
            1 => 'a',
            2 | 3 => 'm',
            4 | 5 => 'p',
            6 | 7 => 's',
            _ => break,
        };
        if first & 0x80 == 0 && hpack_string(b).is_none() {
            break; // literal value ran past the captured bytes
        }
        if !order.is_empty() {
            order.push(',');
        }
        order.push(tag);
        if order.len() >= 15 {
            break;
        }
    }
    order
}

/// Passes all I/O through untouched while copying the first bytes read from the client.
struct H2Capture {
    inner: Stream,
    /// TLS digest carrying the [`ClientInfo`] to fill; `None` once done.
    target: Option<Arc<SslDigest>>,
    buf: Vec<u8>,
}

impl H2Capture {
    fn observe(&mut self, data: &[u8]) {
        let Some(digest) = &self.target else { return };
        let room = MAX_CAPTURE - self.buf.len();
        self.buf.extend_from_slice(&data[..data.len().min(room)]);
        let last = data.is_empty() || self.buf.len() >= MAX_CAPTURE;
        let done = match fingerprint(&self.buf, last) {
            Some(fp) => {
                if let Some(info) = digest.extension.get::<ClientInfo>() {
                    let _ = info.h2.set(fp);
                }
                true
            }
            // not h2 after all, or nothing more to learn
            None => last || !PREFACE.starts_with(&self.buf[..self.buf.len().min(PREFACE.len())]),
        };
        if done {
            self.target = None;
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
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if self.target.is_some() && matches!(res, Poll::Ready(Ok(()))) {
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
pub struct FingerprintApp<A>(pub Arc<A>);

#[async_trait]
impl<A: ServerApp + Send + Sync + 'static> ServerApp for FingerprintApp<A> {
    async fn process_new(self: &Arc<Self>, stream: Stream, shutdown: &ShutdownWatch) -> Option<Stream> {
        let digest = stream
            .get_ssl_digest()
            .filter(|_| matches!(stream.selected_alpn_proto(), Some(ALPN::H2)));
        let stream: Stream = match digest {
            Some(digest) => Box::new(H2Capture {
                inner: stream,
                target: Some(digest),
                buf: Vec::new(),
            }),
            None => stream,
        };
        self.0.process_new(stream, shutdown).await
    }

    async fn cleanup(&self) {
        self.0.cleanup().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(ty: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let mut v = (payload.len() as u32).to_be_bytes()[1..].to_vec();
        v.extend([ty, flags]);
        v.extend(stream.to_be_bytes());
        v.extend(payload);
        v
    }

    fn settings(pairs: &[(u16, u32)]) -> Vec<u8> {
        let body: Vec<u8> = pairs
            .iter()
            .flat_map(|(id, v)| [id.to_be_bytes().to_vec(), v.to_be_bytes().to_vec()].concat())
            .collect();
        frame(FRAME_SETTINGS, 0, 0, &body)
    }

    #[test]
    fn chrome_like() {
        let mut headers = vec![0x80, 0, 0, 0, 255]; // priority block carried in HEADERS
        headers.push(0x82); // :method GET
        headers.extend([0x41, 3, b'a', b'.', b'b']); // :authority, literal value
        headers.push(0x87); // :scheme https
        headers.push(0x84); // :path /
        headers.extend([0x7a, 2, b'u', b'a']); // user-agent ends the pseudo-headers

        let mut conn = PREFACE.to_vec();
        conn.extend(settings(&[(1, 65536), (2, 0), (4, 6291456), (6, 262144)]));
        conn.extend(frame(FRAME_WINDOW_UPDATE, 0, 0, &15663105u32.to_be_bytes()));
        let complete_up_to_headers = conn.len();
        conn.extend(frame(FRAME_HEADERS, 0x24, 1, &headers));

        let expected = "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p";
        assert_eq!(fingerprint(&conn, false).as_deref(), Some(expected));
        // waits while the HEADERS frame is still in flight
        assert_eq!(fingerprint(&conn[..complete_up_to_headers], false), None);
        assert_eq!(fingerprint(&conn[..conn.len() - 3], false), None);
        assert_eq!(fingerprint(&conn[..10], false), None);
    }

    #[test]
    fn firefox_like_priorities() {
        let mut conn = PREFACE.to_vec();
        conn.extend(settings(&[(1, 65536), (4, 131072), (5, 16384)]));
        conn.extend(frame(FRAME_WINDOW_UPDATE, 0, 0, &12517377u32.to_be_bytes()));
        conn.extend(frame(FRAME_PRIORITY, 0, 3, &[0, 0, 0, 0, 200]));
        conn.extend(frame(FRAME_PRIORITY, 0, 5, &[0x80, 0, 0, 3, 100]));
        conn.extend(frame(FRAME_HEADERS, 0x4, 7, &[0x82, 0x84, 0x41, 1, b'x', 0x87]));
        assert_eq!(
            fingerprint(&conn, false).as_deref(),
            Some("1:65536;4:131072;5:16384|12517377|3:0:0:201,5:1:3:101|m,p,a,s")
        );
    }

    #[test]
    fn not_h2_or_truncated() {
        assert_eq!(fingerprint(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", true), None);
        let mut conn = PREFACE.to_vec();
        conn.extend(settings(&[(3, 100)]));
        assert_eq!(fingerprint(&conn, true).as_deref(), Some("3:100|00|0|"));
    }
}
