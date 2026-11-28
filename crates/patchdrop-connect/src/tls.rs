//! rustls client setup that records the server certificate so an untrusted
//! one can be shown in a trust prompt, and that honours a pinned fingerprint.

use crate::cert::{normalize_fingerprint, sha256_hex};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::sync::{Arc, Mutex, OnceLock};

/// What happened during certificate verification.
#[derive(Debug, Default, Clone)]
pub(crate) struct Seen {
    /// The leaf certificate the server presented.
    pub leaf: Option<Vec<u8>>,
    /// A pin was set and the certificate did not match it.
    pub pin_mismatch: bool,
    /// The certificate was accepted because it matched the pin.
    pub pinned_ok: bool,
}

#[derive(Debug)]
struct Verifier {
    inner: Arc<WebPkiServerVerifier>,
    provider: Arc<CryptoProvider>,
    pin: Option<String>,
    seen: Arc<Mutex<Seen>>,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let mut seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
        seen.leaf = Some(end_entity.as_ref().to_vec());
        if let Some(pin) = &self.pin {
            if sha256_hex(end_entity.as_ref()) == *pin {
                seen.pinned_ok = true;
                return Ok(ServerCertVerified::assertion());
            }
            seen.pin_mismatch = true;
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        drop(seen);
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn system_roots() -> &'static Vec<CertificateDer<'static>> {
    static ROOTS: OnceLock<Vec<CertificateDer<'static>>> = OnceLock::new();
    ROOTS.get_or_init(|| rustls_native_certs::load_native_certs().certs)
}

/// Build a client config. `extra_roots` are additional trusted CA
/// certificates (DER). When `use_system_roots` is false only the Mozilla
/// bundle and `extra_roots` are trusted (used by tests).
pub(crate) fn client_config(
    pin: Option<&str>,
    extra_roots: &[Vec<u8>],
    use_system_roots: bool,
) -> Result<(Arc<rustls::ClientConfig>, Arc<Mutex<Seen>>), String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if use_system_roots {
        for c in system_roots() {
            let _ = roots.add(c.clone());
        }
    }
    for der in extra_roots {
        roots
            .add(CertificateDer::from(der.clone()))
            .map_err(|e| format!("extra root certificate: {e}"))?;
    }
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| e.to_string())?;
    let seen = Arc::new(Mutex::new(Seen::default()));
    let verifier = Verifier {
        inner,
        provider: provider.clone(),
        pin: pin.map(normalize_fingerprint).filter(|p| !p.is_empty()),
        seen: seen.clone(),
    };
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    Ok((Arc::new(cfg), seen))
}

/// Server name for SNI / verification. IP literals are accepted.
pub(crate) fn server_name(host: &str) -> Result<ServerName<'static>, String> {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    ServerName::try_from(h.to_string()).map_err(|e| format!("invalid server name {h:?}: {e}"))
}
