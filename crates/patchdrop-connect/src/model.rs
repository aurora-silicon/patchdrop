//! The account model.
//!
//! An [`Account`] is what the user signs in with (`login`, servers and the
//! sign-in method); its [`SendAs`] identities are the addresses they can put
//! in `From:`. The two are separate on purpose: an iCloud+ user signs in as
//! `jane@icloud.com` but sends as `jane@example.dev`.
//!
//! No secret is ever stored in these types. The app keeps passwords and
//! tokens in the OS keychain, keyed by [`Account::id`].

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// How the connection to a server is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Security {
    /// TLS from the first byte (IMAP 993, SMTP 465).
    ImplicitTls,
    /// Plain connection upgraded with STARTTLS before signing in (IMAP 143, SMTP 587).
    StartTls,
    /// No encryption at all. Only allowed for servers on this computer, such
    /// as Proton Mail Bridge; refused for anything else.
    Plain,
}

/// One server: IMAP or SMTP.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Endpoint {
    /// Host name or IP literal.
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Transport security.
    pub security: Security,
    /// SHA-256 fingerprint (lower-case hex, colons optional) of a certificate
    /// the user explicitly trusted after a trust prompt (self-signed servers,
    /// Proton Bridge). When set, only that exact certificate is accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_cert_sha256: Option<String>,
}

impl Endpoint {
    /// A new endpoint without a pinned certificate.
    pub fn new(host: impl Into<String>, port: u16, security: Security) -> Self {
        Self {
            host: host.into(),
            port,
            security,
            trusted_cert_sha256: None,
        }
    }

    /// True if the host names this computer (`localhost`, `127.0.0.0/8`, `::1`).
    pub fn is_loopback(&self) -> bool {
        is_loopback_host(&self.host)
    }

    /// Whether this endpoint's security setting is acceptable. `Plain` is
    /// only allowed on loopback.
    pub fn security_allowed(&self) -> bool {
        self.security != Security::Plain || self.is_loopback()
    }
}

/// True if `host` names this computer.
pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    if h.eq_ignore_ascii_case("localhost") || h.to_ascii_lowercase().ends_with(".localhost") {
        return true;
    }
    h.parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

/// OAuth2 providers PatchDrop knows how to sign in with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthProvider {
    /// Google accounts (Gmail and Google Workspace).
    Google,
    /// Microsoft accounts: Microsoft 365 work/school and Outlook.com/Hotmail.
    Microsoft,
    /// Yahoo and AOL.
    Yahoo,
}

/// How PatchDrop signs in to the account.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuthMethod {
    /// A provider-generated app-specific password (iCloud, Gmail, Yahoo, Fastmail...).
    AppPassword,
    /// The normal account password, only ever sent over TLS.
    Password,
    /// "Sign in with ..." in the browser; XOAUTH2 on the wire.
    #[serde(rename = "oauth2")]
    OAuth2 {
        /// Which identity provider.
        provider: OAuthProvider,
    },
    /// Proton Mail Bridge running on this computer (its own generated password).
    Bridge,
    /// JMAP (RFC 8620) with an API token, e.g. Fastmail.
    Jmap {
        /// The JMAP session resource URL.
        session_url: String,
    },
}

impl AuthMethod {
    /// True if the secret for this method is a password-like string typed by
    /// the user (as opposed to an OAuth token set).
    pub fn uses_password(&self) -> bool {
        matches!(self, Self::AppPassword | Self::Password | Self::Bridge)
    }
}

/// What kind of From address an identity is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendAsKind {
    /// The account's own address.
    Primary,
    /// A provider alias of the same mailbox (e.g. an iCloud alias, a Gmail "Send mail as").
    Alias,
    /// An address on the user's own domain hosted by the provider (iCloud+, Workspace, Fastmail...).
    CustomDomain,
    /// `name+tag@domain`.
    PlusAddress,
    /// Any address on a catch-all domain.
    CatchAll,
}

/// An address the user can send as (the `From:` header and the SMTP envelope
/// sender). Also the identity used for `Signed-off-by:` and patatt.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SendAs {
    /// Display name, e.g. `Jane Doe`.
    pub name: String,
    /// Address, e.g. `jane@example.dev`.
    pub email: String,
    /// What sort of address it is.
    pub kind: SendAsKind,
}

impl SendAs {
    /// `Name <email>` for headers and trailers.
    pub fn address(&self) -> String {
        if self.name.trim().is_empty() {
            self.email.clone()
        } else {
            format!("{} <{}>", self.name, self.email)
        }
    }
}

/// A linked mail account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    /// Stable id; also the keychain key for this account's secret.
    pub id: String,
    /// What the user signs in with: for iCloud the PRIMARY iCloud address,
    /// for kernel.org the account user name, for Bridge the Bridge user name.
    pub login: String,
    /// Display name shown in the app (defaults to the primary identity's name).
    pub display_name: String,
    /// Where mail is read. `None` for send-only accounts (kernel.org SMTP).
    pub imap: Option<Endpoint>,
    /// Where mail is submitted.
    pub smtp: Endpoint,
    /// How PatchDrop signs in.
    pub auth: AuthMethod,
    /// Addresses the user can send as; the first one is the default.
    pub identities: Vec<SendAs>,
    /// Provider id from [`crate::providers`], if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
}

impl Account {
    /// The default From identity.
    pub fn default_identity(&self) -> Option<&SendAs> {
        self.identities.first()
    }

    /// Find the identity for an address (case-insensitive).
    pub fn identity_for(&self, email: &str) -> Option<&SendAs> {
        self.identities
            .iter()
            .find(|i| i.email.eq_ignore_ascii_case(email))
    }

    /// True if mail sent to `email` belongs to this user: any identity, a
    /// plus-address of one, or any address on a catch-all identity's domain.
    pub fn owns_address(&self, email: &str) -> bool {
        let e = email.trim().to_ascii_lowercase();
        if e.eq_ignore_ascii_case(&self.login) {
            return true;
        }
        let strip_plus = |a: &str| -> String {
            match a.rsplit_once('@') {
                Some((l, d)) => format!("{}@{d}", l.split('+').next().unwrap_or(l)),
                None => a.to_string(),
            }
        };
        self.identities.iter().any(|i| {
            let ie = i.email.to_ascii_lowercase();
            match i.kind {
                SendAsKind::CatchAll => crate::domain_of(&ie) == crate::domain_of(&e),
                _ => ie == e || strip_plus(&ie) == strip_plus(&e),
            }
        })
    }

    /// git-send-email / b4 settings for sending as `from` through this
    /// account, as `(key, value)` pairs for a `[sendemail]` section. The
    /// login goes into `smtpUser`, the chosen identity into `from`, so an
    /// iCloud+ alias or other send-as address works. No password is included.
    pub fn sendemail_settings(&self, from: &SendAs) -> Vec<(&'static str, String)> {
        let enc = match self.smtp.security {
            Security::ImplicitTls => "ssl",
            Security::StartTls => "tls",
            Security::Plain => "",
        };
        let mut v = vec![
            ("smtpServer", self.smtp.host.clone()),
            ("smtpServerPort", self.smtp.port.to_string()),
            ("smtpEncryption", enc.to_string()),
            ("smtpUser", self.login.clone()),
            ("from", from.address()),
            ("envelopeSender", from.email.clone()),
        ];
        if matches!(self.auth, AuthMethod::OAuth2 { .. }) {
            v.push(("smtpAuth", "XOAUTH2".to_string()));
        }
        v
    }

    /// Problems that make this account unusable, in plain English.
    pub fn validate(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.login.trim().is_empty() {
            out.push("Enter the address or user name you sign in with.".to_string());
        }
        for (what, ep) in [
            ("incoming (IMAP)", self.imap.as_ref()),
            ("outgoing (SMTP)", Some(&self.smtp)),
        ] {
            let Some(ep) = ep else { continue };
            if ep.host.trim().is_empty() {
                out.push(format!("The {what} server name is empty."));
            }
            if ep.port == 0 {
                out.push(format!("The {what} server port is missing."));
            }
            if !ep.security_allowed() {
                out.push(format!(
                    "The {what} server {} would be used without encryption. That is only allowed for a server on this computer, such as Proton Mail Bridge. Choose SSL/TLS or STARTTLS.",
                    ep.host
                ));
            }
        }
        if self.identities.is_empty() {
            out.push("Add at least one address to send from.".to_string());
        }
        for i in &self.identities {
            if crate::domain_of(&i.email).is_none() {
                out.push(format!("\"{}\" is not an email address.", i.email));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn icloud() -> Account {
        Account {
            id: "a1".into(),
            login: "jane@icloud.com".into(),
            display_name: "Jane".into(),
            imap: Some(Endpoint::new(
                "imap.mail.me.com",
                993,
                Security::ImplicitTls,
            )),
            smtp: Endpoint::new("smtp.mail.me.com", 587, Security::StartTls),
            auth: AuthMethod::AppPassword,
            identities: vec![
                SendAs {
                    name: "Jane Doe".into(),
                    email: "jane@example.dev".into(),
                    kind: SendAsKind::CustomDomain,
                },
                SendAs {
                    name: "Jane Doe".into(),
                    email: "jane@icloud.com".into(),
                    kind: SendAsKind::Primary,
                },
                SendAs {
                    name: "Jane Doe".into(),
                    email: "x@catch.dev".into(),
                    kind: SendAsKind::CatchAll,
                },
            ],
            provider: Some("icloud".into()),
        }
    }

    #[test]
    fn loopback_detection() {
        for h in [
            "127.0.0.1",
            "localhost",
            "::1",
            "[::1]",
            "127.1.2.3",
            "a.localhost",
        ] {
            assert!(is_loopback_host(h), "{h}");
        }
        for h in ["10.0.0.1", "example.org", "localhost.example.org", "::2"] {
            assert!(!is_loopback_host(h), "{h}");
        }
        assert!(!Endpoint::new("mail.example.org", 25, Security::Plain).security_allowed());
        assert!(Endpoint::new("127.0.0.1", 1025, Security::Plain).security_allowed());
    }

    #[test]
    fn identity_split_and_ownership() {
        let a = icloud();
        assert_eq!(a.default_identity().unwrap().email, "jane@example.dev");
        assert_eq!(
            a.default_identity().unwrap().address(),
            "Jane Doe <jane@example.dev>"
        );
        assert!(a.owns_address("JANE@example.dev"));
        assert!(a.owns_address("jane+lkml@example.dev"));
        assert!(a.owns_address("anything@catch.dev"));
        assert!(!a.owns_address("bob@example.dev"));
        assert!(a.validate().is_empty());
    }

    #[test]
    fn sendemail_split_login_and_from() {
        let a = icloud();
        let kv: std::collections::BTreeMap<_, _> =
            a.sendemail_settings(&a.identities[0]).into_iter().collect();
        assert_eq!(kv["smtpUser"], "jane@icloud.com");
        assert_eq!(kv["from"], "Jane Doe <jane@example.dev>");
        assert_eq!(kv["envelopeSender"], "jane@example.dev");
        assert_eq!(kv["smtpEncryption"], "tls");
        assert_eq!(kv["smtpServerPort"], "587");
        assert!(!kv.contains_key("smtpAuth"));
    }

    #[test]
    fn validate_refuses_plain_off_loopback() {
        let mut a = icloud();
        a.smtp = Endpoint::new("smtp.example.org", 25, Security::Plain);
        let v = a.validate();
        assert_eq!(v.len(), 1);
        assert!(v[0].contains("without encryption"));
    }

    #[test]
    fn serde_roundtrip() {
        let a = icloud();
        let j = serde_json::to_string(&a).unwrap();
        assert!(j.contains("\"kind\":\"app_password\""));
        let b: Account = serde_json::from_str(&j).unwrap();
        assert_eq!(a, b);
        let o = AuthMethod::OAuth2 {
            provider: OAuthProvider::Microsoft,
        };
        assert_eq!(
            serde_json::to_string(&o).unwrap(),
            r#"{"kind":"oauth2","provider":"microsoft"}"#
        );
    }
}
