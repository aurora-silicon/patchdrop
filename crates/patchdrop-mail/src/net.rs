//! TCP + rustls transport shared by the IMAP and SMTP clients: implicit TLS,
//! STARTTLS upgrades, loopback-only plain text and certificate pinning.

use crate::config::{is_loopback, Security};
use crate::error::{MailError, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Connect timeout for every mail connection.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Read/write timeout once connected.
pub const IO_TIMEOUT: Duration = Duration::from_secs(90);

/// Lowercase hex SHA-256 of a certificate (DER), the format stored in
/// `trusted_cert_sha256`.
pub fn cert_sha256(der: &[u8]) -> String {
    hex(ring::digest::digest(&ring::digest::SHA256, der).as_ref())
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn normalize_pin(p: &str) -> String {
    p.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_ascii_lowercase()
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Verdict {
    Ok,
    PinMismatch(String),
    Untrusted(String),
}

#[derive(Debug)]
struct Verifier {
    pin: Option<String>,
    webpki: Arc<WebPkiServerVerifier>,
    provider: Arc<CryptoProvider>,
    verdict: Mutex<Option<Verdict>>,
}

impl Verifier {
    fn set(&self, v: Verdict) {
        *self.verdict.lock().unwrap_or_else(|e| e.into_inner()) = Some(v);
    }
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
        let fp = cert_sha256(end_entity.as_ref());
        if let Some(pin) = &self.pin {
            // An explicitly trusted certificate: exactly this one, nothing else.
            if normalize_pin(pin) == fp {
                self.set(Verdict::Ok);
                return Ok(ServerCertVerified::assertion());
            }
            self.set(Verdict::PinMismatch(fp));
            return Err(rustls::Error::General("certificate pin mismatch".into()));
        }
        match self.webpki.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(v) => {
                self.set(Verdict::Ok);
                Ok(v)
            }
            Err(e) => {
                self.set(Verdict::Untrusted(fp));
                Err(e)
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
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
        rustls::crypto::verify_tls13_signature(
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

/// A connection that is either plain TCP or TLS.
pub(crate) enum Conn {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Conn {
    pub(crate) fn is_tls(&self) -> bool {
        matches!(self, Conn::Tls(_))
    }
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Conn::Plain(s) => s.read(buf),
            Conn::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Conn::Plain(s) => s.write(buf),
            Conn::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Conn::Plain(s) => s.flush(),
            Conn::Tls(s) => s.flush(),
        }
    }
}

fn tcp(host: &str, port: u16) -> Result<TcpStream> {
    let err = |detail: String| MailError::Connect {
        host: host.to_string(),
        port,
        detail,
    };
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|_| {
            err("The server name couldn't be found. Check the spelling, or your internet connection.".into())
        })?
        .collect();
    let mut last = String::from("No address found for the server.");
    for a in addrs {
        match TcpStream::connect_timeout(&a, CONNECT_TIMEOUT) {
            Ok(s) => {
                let _ = s.set_read_timeout(Some(IO_TIMEOUT));
                let _ = s.set_write_timeout(Some(IO_TIMEOUT));
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                last = "The server didn't answer in time (a firewall, or the wrong port?).".into()
            }
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                last =
                    "The server refused the connection (wrong port, or the service isn't running?)."
                        .into()
            }
            Err(e) => last = e.to_string(),
        }
    }
    Err(err(last))
}

/// Open a TCP connection, with TLS from the start for [`Security::ImplicitTls`].
/// For [`Security::StartTls`] the caller upgrades with [`upgrade`] after the
/// protocol's STARTTLS command.
pub(crate) fn connect(
    host: &str,
    port: u16,
    security: Security,
    pin: Option<&str>,
) -> Result<Conn> {
    if security == Security::PlainLoopbackOnly && !is_loopback(host) {
        return Err(MailError::Config(format!(
            "PatchDrop only talks to a mail server without encryption when it runs on this computer (like Proton Mail Bridge). {host} is not on this computer: use TLS or STARTTLS."
        )));
    }
    let s = tcp(host, port)?;
    match security {
        Security::ImplicitTls => upgrade(s, host, pin),
        _ => Ok(Conn::Plain(s)),
    }
}

/// Run the TLS handshake over an existing TCP connection.
pub(crate) fn upgrade(mut sock: TcpStream, host: &str, pin: Option<&str>) -> Result<Conn> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let webpki = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map_err(|e| MailError::Tls {
            host: host.into(),
            detail: e.to_string(),
        })?;
    let verifier = Arc::new(Verifier {
        pin: pin
            .map(str::to_string)
            .filter(|p| !normalize_pin(p).is_empty()),
        webpki,
        provider: provider.clone(),
        verdict: Mutex::new(None),
    });
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| MailError::Tls {
            host: host.into(),
            detail: e.to_string(),
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    let name = ServerName::try_from(
        host.trim_start_matches('[')
            .trim_end_matches(']')
            .to_string(),
    )
    .map_err(|_| MailError::Config(format!("{host} is not a valid server name.")))?;
    let mut conn = ClientConnection::new(Arc::new(cfg), name).map_err(|e| MailError::Tls {
        host: host.into(),
        detail: e.to_string(),
    })?;
    while conn.is_handshaking() {
        if let Err(e) = conn.complete_io(&mut sock) {
            let verdict = verifier
                .verdict
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            return Err(match verdict {
                Some(Verdict::PinMismatch(sha256)) => MailError::PinMismatch {
                    host: host.into(),
                    sha256,
                },
                Some(Verdict::Untrusted(sha256)) => MailError::UntrustedCertificate {
                    host: host.into(),
                    sha256,
                },
                _ => MailError::Tls {
                    host: host.into(),
                    detail: format!(
                        "{e}. The server may not support TLS on this port (try STARTTLS, or the other port)."
                    ),
                },
            });
        }
    }
    Ok(Conn::Tls(Box::new(StreamOwned::new(conn, sock))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_refused_off_loopback() {
        let e = connect("imap.example.org", 143, Security::PlainLoopbackOnly, None)
            .err()
            .unwrap();
        assert!(e.to_string().contains("without encryption"), "{e}");
    }

    #[test]
    fn pins_normalize() {
        assert_eq!(normalize_pin("AB:cd:01"), "abcd01");
        assert_eq!(cert_sha256(b"").len(), 64);
    }
}
