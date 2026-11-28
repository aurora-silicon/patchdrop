//! Errors, always in plain English and always redacted.

use patchdrop_core::run::redact;

/// Everything that can go wrong in this crate. The `Display` text is meant for
/// the user; it never contains a password or token (see [`MailError::redacted`]).
#[derive(Debug, thiserror::Error)]
pub enum MailError {
    /// Could not reach the server at all (DNS, refused, timeout).
    #[error("Couldn't reach {host}:{port}. {detail}")]
    Connect {
        /// Server host.
        host: String,
        /// Server port.
        port: u16,
        /// What happened, in plain words.
        detail: String,
    },
    /// The TLS handshake failed for a reason other than an untrusted certificate.
    #[error("The secure connection to {host} failed: {detail}")]
    Tls {
        /// Server host.
        host: String,
        /// What happened.
        detail: String,
    },
    /// The server's certificate isn't trusted. The UI can show the fingerprint
    /// and offer to trust exactly this certificate.
    #[error("{host} presented a certificate PatchDrop can't verify (fingerprint SHA-256 {sha256}). Only trust it if this is your own server or a local bridge.")]
    UntrustedCertificate {
        /// Server host.
        host: String,
        /// Hex SHA-256 of the presented certificate.
        sha256: String,
    },
    /// The certificate doesn't match the one the user trusted earlier.
    #[error("{host}'s certificate changed (now SHA-256 {sha256}). This can mean someone is intercepting the connection; PatchDrop stopped.")]
    PinMismatch {
        /// Server host.
        host: String,
        /// Hex SHA-256 of the presented certificate.
        sha256: String,
    },
    /// The configuration asks for something unsafe or impossible.
    #[error("{0}")]
    Config(String),
    /// Login was refused.
    #[error("{0}")]
    Auth(String),
    /// The server answered NO/BAD or something we couldn't understand.
    #[error("The mail server refused {what}: {detail}")]
    Protocol {
        /// What we tried to do, in plain words.
        what: String,
        /// The server's text.
        detail: String,
    },
    /// A network read or write failed mid-session.
    #[error("The connection to the mail server broke: {0}")]
    Io(String),
    /// The local cache couldn't be read or written.
    #[error("{0}")]
    Cache(String),
    /// lore.kernel.org (or the configured public-inbox) failed.
    #[error("{0}")]
    Lore(String),
    /// Applying a series to a tree failed. Nothing in the user's branch changed.
    #[error("{0}")]
    Apply(String),
    /// The message was not sent (SMTP refused it, or a check blocked it).
    #[error("{0}")]
    Send(String),
}

impl MailError {
    /// Pass every string field through the process-wide secret redactor.
    pub fn redacted(self) -> Self {
        use MailError::*;
        match self {
            Connect { host, port, detail } => Connect {
                host,
                port,
                detail: redact(&detail),
            },
            Tls { host, detail } => Tls {
                host,
                detail: redact(&detail),
            },
            Config(s) => Config(redact(&s)),
            Auth(s) => Auth(redact(&s)),
            Protocol { what, detail } => Protocol {
                what,
                detail: redact(&detail),
            },
            Io(s) => Io(redact(&s)),
            Cache(s) => Cache(redact(&s)),
            Lore(s) => Lore(redact(&s)),
            Apply(s) => Apply(redact(&s)),
            Send(s) => Send(redact(&s)),
            e @ (UntrustedCertificate { .. } | PinMismatch { .. }) => e,
        }
    }
}

impl From<std::io::Error> for MailError {
    fn from(e: std::io::Error) -> Self {
        MailError::Io(redact(&e.to_string()))
    }
}

/// Result alias for this crate.
pub type Result<T, E = MailError> = std::result::Result<T, E>;
