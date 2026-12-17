//! The fleet's certificate authority and each server's certificate. Every
//! connection between servers is TLS 1.3 with both sides' certificates
//! checked against the authority; a server joining shows none, and is let say
//! nothing but its invitation.

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring, CryptoProvider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Every server's certificate also names this, for a server joining that
/// does not yet know whom it reaches.
pub const ANY_MEMBER: &str = "member.fleet.dazy";

pub fn server_name(id: &str) -> String {
    format!("{id}.fleet.dazy")
}

/// Whether `cert`, already checked against the authority, was issued to server `id`.
pub fn certifies(cert: &CertificateDer, id: &str) -> bool {
    let (Ok(cert), Ok(name)) = (webpki::EndEntityCert::try_from(cert), ServerName::try_from(server_name(id))) else {
        return false;
    };
    cert.verify_is_valid_for_subject_name(&name).is_ok()
}

#[derive(Clone)]
pub struct Authority {
    pub cert: String,
    pub key: String,
}

#[derive(Clone)]
pub struct Identity {
    pub cert: String,
    pub key: String,
}

impl Authority {
    pub fn create() -> Result<Self, String> {
        let key = KeyPair::generate().map_err(|e| e.to_string())?;
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, "Dazy fleet");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
        Ok(Self { cert: cert.pem(), key: key.serialize_pem() })
    }

    pub fn fingerprint(&self) -> Result<[u8; 32], String> {
        Ok(fingerprint(&der(&self.cert)?))
    }

    pub fn issue(&self, id: &str) -> Result<Identity, String> {
        let authority_key = KeyPair::from_pem(&self.key).map_err(|e| e.to_string())?;
        let issuer = Issuer::from_ca_cert_pem(&self.cert, authority_key).map_err(|e| e.to_string())?;
        let key = KeyPair::generate().map_err(|e| e.to_string())?;
        let params = CertificateParams::new(vec![server_name(id), ANY_MEMBER.into()]).map_err(|e| e.to_string())?;
        let cert = params.signed_by(&key, &issuer).map_err(|e| e.to_string())?;
        Ok(Identity { cert: cert.pem(), key: key.serialize_pem() })
    }

    fn roots(&self) -> Result<RootCertStore, String> {
        let mut roots = RootCertStore::empty();
        roots.add(der(&self.cert)?).map_err(|e| e.to_string())?;
        Ok(roots)
    }
}

fn fingerprint(cert: &CertificateDer) -> [u8; 32] {
    Sha256::digest(cert.as_ref()).into()
}

fn der(pem: &str) -> Result<CertificateDer<'static>, String> {
    CertificateDer::from_pem_slice(pem.as_bytes()).map_err(|e| format!("a certificate: {e}"))
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

/// What a server presents: its certificate, then the authority's.
fn chain(identity: &Identity, authority: &Authority) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let key = PrivateKeyDer::from_pem_slice(identity.key.as_bytes()).map_err(|e| format!("a key: {e}"))?;
    Ok((vec![der(&identity.cert)?, der(&authority.cert)?], key))
}

pub fn server_config(identity: &Identity, authority: &Authority) -> Result<ServerConfig, String> {
    with_clients(identity, authority, true)
}

/// For a service that only the fleet's servers may use.
pub fn members_only_config(identity: &Identity, authority: &Authority) -> Result<ServerConfig, String> {
    with_clients(identity, authority, false)
}

fn with_clients(identity: &Identity, authority: &Authority, strangers: bool) -> Result<ServerConfig, String> {
    let builder = WebPkiClientVerifier::builder_with_provider(Arc::new(authority.roots()?), provider());
    let verifier = if strangers { builder.allow_unauthenticated() } else { builder }.build().map_err(|e| e.to_string())?;
    let (certs, key) = chain(identity, authority)?;
    ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|e| e.to_string())
}

pub fn client_config(identity: &Identity, authority: &Authority) -> Result<ClientConfig, String> {
    let (certs, key) = chain(identity, authority)?;
    ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_root_certificates(authority.roots()?)
        .with_client_auth_cert(certs, key)
        .map_err(|e| e.to_string())
}

/// For a server joining: trusts the authority whose fingerprint the invitation
/// carries, which the inviting server presents with its own certificate.
pub fn join_config(authority: [u8; 32]) -> Result<ClientConfig, String> {
    let verifier = Arc::new(PinnedAuthority { fingerprint: authority, provider: provider() });
    Ok(ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

#[derive(Debug)]
struct PinnedAuthority {
    fingerprint: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedAuthority {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer,
        intermediates: &[CertificateDer],
        server_name: &ServerName,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let pinned = intermediates.iter().find(|cert| fingerprint(cert) == self.fingerprint);
        let Some(authority) = pinned else {
            return Err(rustls::Error::General("not the fleet the invitation is for".into()));
        };
        let mut roots = RootCertStore::empty();
        roots.add(authority.clone().into_owned())?;
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
            .build()
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        verifier.verify_server_cert(end_entity, &[], server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2".into()))
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_certificate_names_one_server() {
        let authority = Authority::create().unwrap();
        let issued = authority.issue("0123456789abcdef").unwrap();
        let cert = der(&issued.cert).unwrap();
        assert!(certifies(&cert, "0123456789abcdef"));
        assert!(!certifies(&cert, "fedcba9876543210"));
    }
}
