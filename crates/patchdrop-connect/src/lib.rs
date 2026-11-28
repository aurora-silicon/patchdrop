//! Account linking for PatchDrop.
//!
//! This crate knows how to connect a mail account from *any* provider so the
//! app can read kernel mail over IMAP and send over SMTP (or hand the
//! settings to b4 / git-send-email):
//!
//! * [`model`]: the account model ([`Account`], [`Endpoint`], [`AuthMethod`],
//!   [`SendAs`]). The login identity is kept apart from the From identities.
//!   No secrets live in these types; the app keeps them in the OS keychain.
//! * [`providers`]: a knowledge base of well-known providers (endpoints,
//!   sign-in methods, app-password help pages, plain-English hints).
//! * [`mod@discover`]: the autodiscovery chain (known domains, Mozilla ISPDB,
//!   autoconfig, Microsoft Autodiscover, DNS SRV, MX-based detection,
//!   manual entry).
//! * [`deliverability`]: SPF / DKIM / DMARC / MX checks for a From domain,
//!   with what kernel mailing lists will do with the mail.
//! * [`probe`]: step-by-step IMAP and SMTP connection diagnostics that never
//!   deliver mail.
//! * [`oauth`]: OAuth2 authorization code + PKCE with a loopback redirect and
//!   the XOAUTH2 SASL string.
//!
//! Everything here is synchronous; call it from a worker thread. Nothing
//! here sends telemetry: the only network traffic is DNS, the discovery URLs
//! listed in [`discover::DiscoveryUrls`], the token endpoints of the OAuth
//! provider the user picked, and the user's own mail servers.

mod autoconfig;
pub mod cert;
pub mod deliverability;
pub mod discover;
pub mod dns;
pub mod http;
pub mod model;
pub mod oauth;
pub mod probe;
pub mod providers;
pub mod secret;
mod tls;
mod wire;

pub use cert::CertInfo;
pub use deliverability::{check_domain, DeliverabilityReport};
pub use discover::{discover, Candidate, Confidence, Discovery, DiscoveryOptions, Source};
pub use dns::{Resolver, StaticResolver, SystemResolver};
pub use http::{Fetcher, UreqFetcher};
pub use model::{Account, AuthMethod, Endpoint, OAuthProvider, Security, SendAs, SendAsKind};
pub use probe::{probe_imap, probe_smtp, Credential, ProbeOptions, ProbeReport};

pub use providers::Provider;
pub use secret::Secret;

/// The domain part of an address, lower-cased, without a trailing dot.
/// `None` if the address has no `@` or an empty domain.
pub fn domain_of(address: &str) -> Option<String> {
    let addr = address.trim().trim_start_matches('<').trim_end_matches('>');
    let (_, d) = addr.rsplit_once('@')?;
    let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() || d.contains(char::is_whitespace) {
        None
    } else {
        Some(d)
    }
}

/// The local part of an address (before the last `@`).
pub fn local_part_of(address: &str) -> Option<String> {
    let addr = address.trim().trim_start_matches('<').trim_end_matches('>');
    let (l, _) = addr.rsplit_once('@')?;
    if l.is_empty() {
        None
    } else {
        Some(l.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_parts() {
        assert_eq!(
            domain_of("Jane@Example.ORG").as_deref(),
            Some("example.org")
        );
        assert_eq!(domain_of("<a@b.c.>").as_deref(), Some("b.c"));
        assert_eq!(domain_of("nope"), None);
        assert_eq!(domain_of("a@"), None);
        assert_eq!(
            local_part_of("jane+lkml@example.org").as_deref(),
            Some("jane+lkml")
        );
        assert_eq!(local_part_of("@x"), None);
    }
}
