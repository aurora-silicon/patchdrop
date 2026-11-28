//! PatchDrop's built-in mail client, focused on kernel work.
//!
//! * [`imap`]: a small synchronous IMAP client over rustls (implicit TLS,
//!   STARTTLS, loopback-only plain text for local bridges, certificate pins).
//! * [`cache`]: the encrypted local cache (per folder sync state, messages by
//!   Message-ID, queued read/unread changes).
//! * [`sync`]: incremental folder sync and pushing read/unread back.
//! * [`inbox`]: classify mail into kernel traffic, thread it (JWZ style) and
//!   merge IMAP with the lore "virtual inbox" ([`lore`]).
//! * [`compose`] and [`netiquette`]: replies that are always list-correct, and
//!   the plain-English check that runs before every send.
//! * [`apply`]: "Apply to my tree" with b4, on a new branch.
//! * `send` (feature `send` only): SMTP submission with the login/From split.
//!   Every send consumes a [`patchdrop_core::approval::HumanApproval`], which
//!   only the app's confirmation dialog can produce.
//!
//! Nothing here phones home: the only network peers are the user's own mail
//! servers and the configured public-inbox (lore.kernel.org by default).

pub mod apply;
pub mod cache;
pub mod compose;
pub mod config;
pub mod error;
pub mod imap;
pub mod inbox;
pub mod lore;
mod net;
pub mod netiquette;
#[cfg(feature = "send")]
pub mod send;
#[cfg(feature = "send")]
mod smtp;
pub mod sync;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

pub use config::{Credential, ImapConfig, Security, SmtpConfig};
pub use error::{MailError, Result};
pub use net::cert_sha256;

/// True when this build can send mail (the `send` feature).
pub const SEND_COMPILED: bool = cfg!(feature = "send");

// Without the `send` feature the send entry point doesn't exist at all.
// (This doc test is only generated when the feature is off.)
#[cfg_attr(
    not(feature = "send"),
    doc = "```compile_fail\nlet _ = patchdrop_mail::send::send_reply;\n```"
)]
#[doc(hidden)]
pub struct NoSendWithoutFeature;

#[cfg(test)]
mod tests_e2e;
#[cfg(test)]
mod tests_transport;

#[cfg(test)]
mod guard_tests {
    #[test]
    #[cfg(not(feature = "send"))]
    fn no_send_code_without_the_feature() {
        const { assert!(!crate::SEND_COMPILED) };
    }

    #[test]
    #[cfg(feature = "send")]
    fn send_code_with_the_feature() {
        const { assert!(crate::SEND_COMPILED) };
    }
}
