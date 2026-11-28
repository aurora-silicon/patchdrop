//! Connection settings and credentials for one mail account.
//!
//! These are deliberately small: the account model, autodiscovery and OAuth
//! live elsewhere (patchdrop-connect). This crate only needs to know where to
//! connect, how to protect the connection and how to log in.

use serde::{Deserialize, Serialize};
use std::fmt;

/// How the connection to a mail server is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Security {
    /// TLS from the first byte (IMAP 993, SMTP 465).
    ImplicitTls,
    /// Plain connection upgraded with STARTTLS before login (IMAP 143, SMTP 587).
    StartTls,
    /// No encryption. Only allowed to a server on this computer (Proton Mail
    /// Bridge and similar local bridges); refused for any other host.
    PlainLoopbackOnly,
}

/// IMAP server settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImapConfig {
    /// Host name or IP address.
    pub host: String,
    /// TCP port (usually 993 for implicit TLS, 143 for STARTTLS).
    pub port: u16,
    /// Transport protection.
    pub security: Security,
    /// The login identity (for iCloud: the primary address, never an alias).
    pub login: String,
    /// Hex SHA-256 of the server's certificate (DER) the user explicitly
    /// trusted. When set, only that certificate is accepted (self-hosted and
    /// bridge servers); when unset, normal web PKI validation applies.
    pub trusted_cert_sha256: Option<String>,
}

/// SMTP submission server settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtpConfig {
    /// Host name or IP address.
    pub host: String,
    /// TCP port (usually 587 for STARTTLS, 465 for implicit TLS).
    pub port: u16,
    /// Transport protection.
    pub security: Security,
    /// The login identity. This is separate from the address mail is sent as.
    pub login: String,
    /// See [`ImapConfig::trusted_cert_sha256`].
    pub trusted_cert_sha256: Option<String>,
}

/// A secret used to log in. `Debug` never prints the secret.
#[derive(Clone, PartialEq, Eq)]
pub enum Credential {
    /// A password or app-specific password.
    Password(String),
    /// An OAuth2 access token for SASL XOAUTH2 (Gmail, Microsoft 365, ...).
    XOAuth2 {
        /// The account the token was issued for.
        user: String,
        /// The bearer token.
        token: String,
    },
}

impl Credential {
    /// The secret part (password or token).
    pub fn secret(&self) -> &str {
        match self {
            Credential::Password(p) => p,
            Credential::XOAuth2 { token, .. } => token,
        }
    }

    /// Register the secret with the process-wide redactor so it never shows up
    /// in an error or log line, even if a server echoes it back.
    pub(crate) fn register(&self) {
        patchdrop_core::run::register_secret(self.secret());
    }
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Credential::Password(_) => f.write_str("Password(********)"),
            Credential::XOAuth2 { user, .. } => f
                .debug_struct("XOAuth2")
                .field("user", user)
                .field("token", &"********")
                .finish(),
        }
    }
}

/// True for hosts that are this computer.
pub fn is_loopback(host: &str) -> bool {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    h.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_prints_secrets() {
        let p = Credential::Password("app-pass-hunter2".into());
        let o = Credential::XOAuth2 {
            user: "me@example.org".into(),
            token: "ya29.secret-token".into(),
        };
        let s = format!("{p:?} {o:?} {:#?}", vec![p.clone(), o.clone()]);
        assert!(!s.contains("hunter2"), "{s}");
        assert!(!s.contains("secret-token"), "{s}");
        assert!(s.contains("me@example.org"));
    }

    #[test]
    fn loopback() {
        assert!(is_loopback("127.0.0.1"));
        assert!(is_loopback("localhost"));
        assert!(is_loopback("[::1]"));
        assert!(!is_loopback("imap.mail.me.com"));
        assert!(!is_loopback("10.0.0.1"));
    }
}
