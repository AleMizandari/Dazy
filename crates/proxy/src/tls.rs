//! Downstream TLS: certificates are picked per connection from the ClientHello SNI.

use crate::hostmap::HostMap;
use async_trait::async_trait;
use log::{debug, error, warn};
use pingora::listeners::TlsAccept;
use pingora::protocols::tls::TlsRef;
use pingora::tls::ext;
use pingora::tls::pkey::{Id, PKey, Private};
use pingora::tls::ssl::{ClientHello, NameType, SelectCertError, Ssl, SslContextBuilder, SslMethod};
use pingora::tls::x509::X509;
use std::any::Any;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Mutex};
use std::task::Waker;
use std::time::{Duration, Instant};
use waf_security::ja4db::{self, Kind};
use waf_security::tls_fingerprint::ClientInfo;
use waf_shield::{Decision, Handshake, Shield};
use waf_stats::Stats;

type InfoIndex = boring::ex_data::Index<Ssl, Arc<Connection>>;

/// What connections measure time from.
static STARTED: LazyLock<Instant> = LazyLock::new(Instant::now);

/// Refusals on one connection after which it is closed: a client that keeps
/// being refused is made to connect again, through the connection limits.
const REFUSALS_BEFORE_CLOSE: u32 = 50;

#[derive(Default)]
struct Closing {
    closing: AtomicBool,
    /// A request has arrived on the connection.
    served: AtomicBool,
    /// A request is being served: what the client sends now is its body.
    in_request: AtomicBool,
    /// When the header of the next request began to arrive, in milliseconds
    /// since the process started; 0 while none has.
    header_since: AtomicU64,
    /// Whoever is waiting to read from the connection, to be told.
    reader: Mutex<Option<Waker>>,
}

/// Ends a connection from outside its own requests: HTTP/2 on its next read,
/// every stream with it (see `h2_capture`). A reader waiting for the client is
/// woken, so a connection the client has gone quiet on ends as well.
#[derive(Clone, Default)]
pub struct Closer(Arc<Closing>);

impl Closer {
    pub fn close(&self) {
        self.0.closing.store(true, Relaxed);
        let reader = self.0.reader.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(reader) = reader {
            reader.wake();
        }
    }

    pub fn closing(&self) -> bool {
        self.0.closing.load(Relaxed)
    }

    /// Whether a request has arrived on the connection.
    pub fn served(&self) -> bool {
        self.0.served.load(Relaxed)
    }

    /// Bytes arrived on an HTTP/1 connection. Between requests they are the
    /// next request's header, which has `limit` from its first byte to be
    /// complete: sent a byte at a time it would otherwise never time out,
    /// since every byte is in time for the next read.
    pub fn bytes_arrived(&self, limit: Duration) {
        if self.0.in_request.load(Relaxed) {
            return;
        }
        let now = (STARTED.elapsed().as_millis() as u64).max(1);
        match self.0.header_since.load(Relaxed) {
            0 => self.0.header_since.store(now, Relaxed),
            since if now - since > limit.as_millis() as u64 => self.close(),
            _ => {}
        }
    }

    /// The connection's reader is about to wait for the client.
    pub fn waiting(&self, reader: &Waker) {
        let mut slot = self.0.reader.lock().unwrap_or_else(|e| e.into_inner());
        if !slot.as_ref().is_some_and(|known| known.will_wake(reader)) {
            *slot = Some(reader.clone());
        }
        drop(slot);
        // closed between the reader's check and its going to wait
        if self.closing() {
            reader.wake_by_ref();
        }
    }
}

/// One TLS connection as the proxy keeps it: what the client's handshake gave
/// away, and whether the connection is to end.
pub struct Connection {
    pub client: ClientInfo,
    closer: Closer,
    refused: AtomicU32,
}

impl Connection {
    pub fn new(client: ClientInfo) -> Self {
        Self { client, closer: Closer::default(), refused: AtomicU32::new(0) }
    }

    /// Ends the connection: HTTP/2 on its next read, every stream with it
    /// (see `h2_capture`); HTTP/1 is ended by not keeping it alive.
    pub fn close(&self) {
        self.closer.close();
    }

    pub fn closing(&self) -> bool {
        self.closer.closing()
    }

    /// A request's header is complete and the request is being served.
    pub fn request_began(&self) {
        let state = &self.closer.0;
        if !state.served.load(Relaxed) {
            state.served.store(true, Relaxed);
        }
        state.in_request.store(true, Relaxed);
        state.header_since.store(0, Relaxed);
    }

    /// Bytes arrived on the connection, which is HTTP/1: see [`Closer::bytes_arrived`].
    pub fn bytes_arrived(&self, limit: Duration) {
        self.closer.bytes_arrived(limit);
    }

    /// The request is over: what arrives next is the next one's header.
    pub fn request_ended(&self) {
        self.closer.0.in_request.store(false, Relaxed);
    }

    /// The connection's reader is about to wait for the client.
    pub fn reader_waiting(&self, reader: &Waker) {
        self.closer.waiting(reader);
    }

    /// For ending the connection later, from somewhere else.
    pub fn closer(&self) -> Closer {
        self.closer.clone()
    }

    /// Counts a request refused on this connection; true once there were
    /// enough that the connection should end.
    pub fn refused(&self) -> bool {
        self.refused.fetch_add(1, Relaxed) + 1 >= REFUSALS_BEFORE_CLOSE
    }
}

/// Slot on each TLS connection where its fingerprints are kept during the handshake.
static INFO_INDEX: LazyLock<InfoIndex> =
    LazyLock::new(|| Ssl::new_ex_index().expect("allocate SSL ex_data index"));

/// The BoringSSL ClientHello hook: fingerprints the client, and aborts the
/// handshakes the shield refuses before the key exchange, the expensive part.
pub struct HandshakeGuard {
    pub shield: Option<Arc<Shield>>,
    /// Site name by host, for the SNI.
    pub routes: crate::routes::Live,
    pub stats: Option<Arc<Stats>>,
}

impl HandshakeGuard {
    pub fn on_client_hello(&self, mut hello: ClientHello<'_>) -> Result<(), SelectCertError> {
        let Some(info) = ClientInfo::from_client_hello(hello.as_bytes()) else {
            return Ok(());
        };
        let sni = hello.servername(NameType::HOST_NAME);
        debug!("client hello: ja4={} ja3={} sni={}", info.ja4, info.ja3, sni.unwrap_or("-"));
        let routes = self.routes.load();
        let site = sni.and_then(|name| routes.hosts.get(name)).map(String::as_str);
        if let Some(shield) = &self.shield {
            let handshake = Handshake {
                site,
                ja4: &info.ja4,
                browser: ja4db::db().browser_like(&info.ja4),
                tool: info.known.is_some_and(|known| known.kind != Kind::Browser),
            };
            if let Decision::Drop { reason } = shield.check_handshake(&handshake, Instant::now()) {
                debug!("handshake refused ({}): ja4={} sni={}", reason.as_str(), info.ja4, sni.unwrap_or("-"));
                if let Some(stats) = &self.stats {
                    stats.handshake(site.unwrap_or(""), Some(reason.as_str()));
                }
                return Err(SelectCertError::ERROR);
            }
        }
        if let Some(stats) = &self.stats {
            stats.handshake(site.unwrap_or(""), None);
        }
        hello.ssl_mut().set_ex_data(*INFO_INDEX, Arc::new(Connection::new(info)));
        Ok(())
    }
}

pub struct CertKey {
    leaf: X509,
    chain: Vec<X509>,
    key: PKey<Private>,
}

impl CertKey {
    pub fn load(cert_path: &str, key_path: &str) -> Result<Self, String> {
        let cert_pem = std::fs::read(cert_path).map_err(|e| format!("read {cert_path}: {e}"))?;
        let key_pem = std::fs::read(key_path).map_err(|e| format!("read {key_path}: {e}"))?;
        let mut certs = X509::stack_from_pem(&cert_pem)
            .map_err(|e| format!("parse {cert_path}: {e}"))?
            .into_iter();
        let leaf = certs
            .next()
            .ok_or_else(|| format!("{cert_path}: no certificate found"))?;
        let key = PKey::private_key_from_pem(&key_pem)
            .map_err(|e| format!("parse {key_path}: {e}"))?;
        // Installed the way each handshake installs them, so a key that parses but
        // cannot be used (explicit curve parameters, not the certificate's) fails
        // here, at startup and with `-t`, rather than on every handshake.
        let mut check = SslContextBuilder::new(SslMethod::tls()).map_err(|e| e.to_string())?;
        check
            .set_certificate(&leaf)
            .and_then(|_| check.set_private_key(&key))
            .and_then(|_| check.check_private_key())
            .map_err(|e| format!("{key_path}: not usable with {cert_path}: {e}"))?;
        if key.id() == Id::RSA {
            warn!("{cert_path}: an RSA certificate; a new TLS connection costs the proxy about 2.5 times what it does with ECDSA (P-256)");
        }
        Ok(Self {
            leaf,
            chain: certs.collect(),
            key,
        })
    }
}

pub struct CertStore {
    pub by_host: HostMap<Arc<CertKey>>,
    /// Served when SNI is absent or matches nothing.
    pub fallback: Arc<CertKey>,
}

/// Picks the certificate by the SNI, from the sites as they are now: the
/// public listeners', or with `private` the dashboard's on `dashboard_listen`.
pub struct SniResolver {
    pub routes: crate::routes::Live,
    pub private: bool,
}

#[async_trait]
impl TlsAccept for SniResolver {
    async fn certificate_callback(&self, ssl: &mut TlsRef) {
        let routes = self.routes.load();
        let Some(store) = (if self.private { &routes.private_certs } else { &routes.certs }) else { return };
        let ck = ssl
            .servername(NameType::HOST_NAME)
            .and_then(|name| store.by_host.get(name))
            .unwrap_or(&store.fallback);

        let res = ext::ssl_use_certificate(ssl, &ck.leaf)
            .and_then(|_| ext::ssl_use_private_key(ssl, &ck.key))
            .and_then(|_| {
                ck.chain
                    .iter()
                    .try_for_each(|c| ext::ssl_add_chain_cert(ssl, c))
            });
        if let Err(e) = res {
            error!("failed to install certificate for handshake: {e}");
        }
    }

    /// Hands the fingerprints taken at ClientHello over to the HTTP layer.
    async fn handshake_complete_callback(&self, ssl: &TlsRef) -> Option<Arc<dyn Any + Send + Sync>> {
        let info: Arc<dyn Any + Send + Sync> = ssl.ex_data(*INFO_INDEX).cloned()?;
        Some(info)
    }
}
