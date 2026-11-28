//! In-process mock servers for tests: an iCloud-like IMAP server (implicit
//! TLS, STARTTLS or plain, with a self-signed rcgen certificate), an
//! iCloud-like SMTP submission server that only accepts the account's own
//! addresses as senders, and a lore/public-inbox HTTP server serving
//! mbox.gz. Nothing touches the real network: everything binds 127.0.0.1.
//!
//! Available in this crate's unit tests and, for other crates, with the
//! `testkit` feature.

#![allow(missing_docs)]

mod imap;
mod lore;
mod smtp;

pub use imap::{MockFolder, MockImap, MockMsg, MockStore};
pub use lore::MockLore;
pub use smtp::{Delivered, MockSmtp};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConnection, StreamOwned};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

/// The account the mock servers know.
#[derive(Debug, Clone)]
pub struct MockAccount {
    /// Primary address: the only accepted login.
    pub primary: String,
    /// App-specific password.
    pub app_password: String,
    /// Addresses the account may send as (aliases, custom domain). The
    /// primary is always allowed.
    pub aliases: Vec<String>,
    /// OAuth token accepted for XOAUTH2, if any.
    pub oauth_token: Option<String>,
    /// Advertise LOGINDISABLED so clients must use AUTHENTICATE PLAIN.
    pub login_disabled: bool,
}

impl MockAccount {
    /// An iCloud+ account with a custom-domain alias.
    pub fn icloud(primary: &str, app_password: &str, aliases: &[&str]) -> Self {
        MockAccount {
            primary: primary.into(),
            app_password: app_password.into(),
            aliases: aliases.iter().map(|s| s.to_string()).collect(),
            oauth_token: None,
            login_disabled: false,
        }
    }

    fn may_send_as(&self, addr: &str) -> bool {
        let a = addr.trim().trim_matches(['<', '>']).to_ascii_lowercase();
        a == self.primary.to_ascii_lowercase()
            || self.aliases.iter().any(|x| x.to_ascii_lowercase() == a)
    }

    fn check_login(&self, user: &str, pass: &str) -> bool {
        user.eq_ignore_ascii_case(&self.primary) && pass == self.app_password
    }

    fn check_xoauth2(&self, decoded: &[u8]) -> bool {
        let s = String::from_utf8_lossy(decoded);
        let mut user = "";
        let mut tok = "";
        for part in s.split('\x01') {
            if let Some(u) = part.strip_prefix("user=") {
                user = u;
            }
            if let Some(t) = part.strip_prefix("auth=Bearer ") {
                tok = t;
            }
        }
        user.eq_ignore_ascii_case(&self.primary) && self.oauth_token.as_deref() == Some(tok)
    }
}

/// A self-signed certificate for 127.0.0.1 / localhost.
pub struct TestCert {
    /// DER certificate.
    pub cert_der: Vec<u8>,
    key_der: Vec<u8>,
    /// Hex SHA-256 of the certificate, for `trusted_cert_sha256`.
    pub sha256: String,
}

impl TestCert {
    /// Generate a fresh certificate.
    pub fn new() -> Self {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
            .expect("rcgen");
        let cert_der = ck.cert.der().to_vec();
        TestCert {
            sha256: crate::net::cert_sha256(&cert_der),
            cert_der,
            key_der: ck.key_pair.serialize_der(),
        }
    }

    fn server_config(&self) -> Arc<rustls::ServerConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("versions")
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(self.cert_der.clone())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone())),
                )
                .expect("cert"),
        )
    }
}

impl Default for TestCert {
    fn default() -> Self {
        Self::new()
    }
}

/// Server side of a mock connection.
pub(crate) enum SConn {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ServerConnection, TcpStream>>),
    /// Placeholder while a connection is being upgraded.
    Gone,
}

impl SConn {
    pub(crate) fn tls(sock: TcpStream, cert: &TestCert) -> io::Result<SConn> {
        let conn = ServerConnection::new(cert.server_config()).map_err(io::Error::other)?;
        Ok(SConn::Tls(Box::new(StreamOwned::new(conn, sock))))
    }
}

impl Read for SConn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            SConn::Plain(s) => s.read(buf),
            SConn::Tls(s) => s.read(buf),
            SConn::Gone => Err(io::ErrorKind::NotConnected.into()),
        }
    }
}

impl Write for SConn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            SConn::Plain(s) => s.write(buf),
            SConn::Tls(s) => s.write(buf),
            SConn::Gone => Err(io::ErrorKind::NotConnected.into()),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            SConn::Plain(s) => s.flush(),
            SConn::Tls(s) => s.flush(),
            SConn::Gone => Ok(()),
        }
    }
}

/// An RFC 822 test message. `refs` is the thread ancestry, oldest first;
/// its last entry becomes In-Reply-To.
#[allow(clippy::too_many_arguments)]
pub fn message(
    msgid: &str,
    from: &str,
    to: &str,
    cc: &str,
    subject: &str,
    date: &str,
    refs: &[&str],
    body: &str,
) -> Vec<u8> {
    let mut s = format!(
        "From: {from}\r\nTo: {to}\r\n{}Subject: {subject}\r\nDate: {date}\r\nMessage-ID: <{msgid}>\r\n",
        if cc.is_empty() { String::new() } else { format!("Cc: {cc}\r\n") }
    );
    if let Some(p) = refs.last() {
        let r: Vec<String> = refs.iter().map(|r| format!("<{r}>")).collect();
        s.push_str(&format!(
            "In-Reply-To: <{p}>\r\nReferences: {}\r\n",
            r.join("\r\n ")
        ));
    }
    s.push_str("Content-Type: text/plain; charset=utf-8\r\n\r\n");
    s.push_str(&body.replace('\n', "\r\n"));
    s.into_bytes()
}
