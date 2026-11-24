//! Downstream TLS: certificates are picked per connection from the ClientHello SNI.

use crate::hostmap::HostMap;
use async_trait::async_trait;
use log::error;
use pingora::listeners::TlsAccept;
use pingora::protocols::tls::TlsRef;
use pingora::tls::ext;
use pingora::tls::pkey::{PKey, Private};
use pingora::tls::ssl::{ClientHello, NameType, Ssl, SslContextBuilder, SslMethod};
use pingora::tls::x509::X509;
use std::any::Any;
use std::sync::{Arc, LazyLock};
use waf_security::tls_fingerprint::ClientInfo;

type InfoIndex = boring::ex_data::Index<Ssl, Arc<ClientInfo>>;

/// Slot on each TLS connection where its fingerprints are kept during the handshake.
static INFO_INDEX: LazyLock<InfoIndex> =
    LazyLock::new(|| Ssl::new_ex_index().expect("allocate SSL ex_data index"));

/// BoringSSL ClientHello hook: fingerprint and stash the result on the connection.
pub fn on_client_hello(mut hello: ClientHello<'_>) {
    if let Some(info) = ClientInfo::from_client_hello(hello.as_bytes()) {
        hello.ssl_mut().set_ex_data(*INFO_INDEX, Arc::new(info));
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

pub struct SniResolver(pub Arc<CertStore>);

#[async_trait]
impl TlsAccept for SniResolver {
    async fn certificate_callback(&self, ssl: &mut TlsRef) {
        let store = &self.0;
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
