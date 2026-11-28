//! What PatchDrop knows about well-known mail providers.
//!
//! Endpoint facts were checked on 2026-11-28 against the Mozilla ISPDB
//! (autoconfig.thunderbird.net), the providers' own autoconfig files and help
//! pages where available. Anything that could not be confirmed is worded as
//! "may" in the hints rather than stated as fact.

use crate::model::{AuthMethod, Endpoint, OAuthProvider, Security};
use serde::Serialize;

/// A server in the provider table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ServerSpec {
    /// Host name.
    pub host: &'static str,
    /// Port.
    pub port: u16,
    /// Transport security.
    pub security: Security,
}

impl ServerSpec {
    /// As an [`Endpoint`] (no pinned certificate).
    pub fn endpoint(&self) -> Endpoint {
        Endpoint::new(self.host, self.port, self.security)
    }
}

/// A sign-in method a provider supports (the static form of [`AuthMethod`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "provider", rename_all = "snake_case")]
pub enum AuthKind {
    /// App-specific password.
    AppPassword,
    /// Normal password over TLS.
    Password,
    /// Browser sign-in, XOAUTH2.
    #[serde(rename = "oauth2")]
    OAuth2(OAuthProvider),
    /// Proton Mail Bridge.
    Bridge,
    /// JMAP with an API token.
    Jmap,
}

impl AuthKind {
    /// The account-level [`AuthMethod`] for this kind.
    pub fn to_method(self, jmap_session_url: Option<&str>) -> AuthMethod {
        match self {
            Self::AppPassword => AuthMethod::AppPassword,
            Self::Password => AuthMethod::Password,
            Self::OAuth2(provider) => AuthMethod::OAuth2 { provider },
            Self::Bridge => AuthMethod::Bridge,
            Self::Jmap => AuthMethod::Jmap {
                session_url: jmap_session_url.unwrap_or_default().to_string(),
            },
        }
    }
}

/// What to type as the sign-in name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginRule {
    /// The full email address being added.
    FullAddress,
    /// The account's primary address, which may differ from the send-as
    /// address (iCloud+ custom domains and aliases). Ask for it when the
    /// typed address is not on one of the provider's own domains.
    PrimaryAddress,
    /// An account user name that is not an email address (kernel.org).
    UserName,
    /// The user name the Bridge app shows.
    BridgeUser,
}

/// One provider.
#[derive(Debug, Clone, Serialize)]
pub struct Provider {
    /// Stable id (`icloud`, `gmail`, ...).
    pub id: &'static str,
    /// Display name.
    pub name: &'static str,
    /// Address domains that belong to this provider.
    pub domains: &'static [&'static str],
    /// MX host suffixes that identify a domain hosted here (custom domains).
    pub mx_suffixes: &'static [&'static str],
    /// Incoming server (None: send-only).
    pub imap: Option<ServerSpec>,
    /// Outgoing server.
    pub smtp: ServerSpec,
    /// Alternative outgoing server (e.g. 587 STARTTLS when 465 is blocked).
    pub smtp_alt: Option<ServerSpec>,
    /// Servers for custom-domain (organisation) mailboxes, when different.
    pub custom_domain_imap: Option<ServerSpec>,
    /// See [`Provider::custom_domain_imap`].
    pub custom_domain_smtp: Option<ServerSpec>,
    /// Sign-in methods in order of preference.
    pub auth: &'static [AuthKind],
    /// What the sign-in name is.
    pub login: LoginRule,
    /// Where to create an app password (or the provider's password page).
    pub app_password_url: Option<&'static str>,
    /// One plain-English line telling the user how to sign in.
    pub sign_in_hint: &'static str,
    /// What to know about sending from aliases or other addresses.
    pub send_as_notes: &'static str,
    /// JMAP session URL, if the provider offers JMAP.
    pub jmap_session_url: Option<&'static str>,
    /// SPF `include:` targets a custom domain hosted here should publish.
    pub spf_includes: &'static [&'static str],
    /// DKIM selectors this provider uses for custom domains.
    pub dkim_selectors: &'static [&'static str],
    /// Name of the Sent folder, when it is not plain `Sent`.
    pub sent_folder: Option<&'static str>,
    /// True if users can bring their own domain.
    pub custom_domains: bool,
}

impl Provider {
    /// True if this provider supports the given auth kind.
    pub fn supports(&self, k: AuthKind) -> bool {
        self.auth.contains(&k)
    }
    /// The OAuth provider, if browser sign-in is supported.
    pub fn oauth(&self) -> Option<OAuthProvider> {
        self.auth.iter().find_map(|a| match a {
            AuthKind::OAuth2(p) => Some(*p),
            _ => None,
        })
    }
    /// IMAP endpoint for an address (custom-domain servers where they differ).
    pub fn imap_for(&self, custom_domain: bool) -> Option<Endpoint> {
        match (custom_domain, self.custom_domain_imap) {
            (true, Some(s)) => Some(s.endpoint()),
            _ => self.imap.map(|s| s.endpoint()),
        }
    }
    /// SMTP endpoint for an address (custom-domain servers where they differ).
    pub fn smtp_for(&self, custom_domain: bool) -> Endpoint {
        match (custom_domain, self.custom_domain_smtp) {
            (true, Some(s)) => s.endpoint(),
            _ => self.smtp.endpoint(),
        }
    }
    /// True if `domain` is one of the provider's own address domains.
    pub fn owns_domain(&self, domain: &str) -> bool {
        let d = domain.trim_end_matches('.').to_ascii_lowercase();
        self.domains.iter().any(|x| *x == d)
    }
    /// True if an MX host points at this provider.
    pub fn matches_mx(&self, mx_host: &str) -> bool {
        let h = mx_host.trim_end_matches('.').to_ascii_lowercase();
        self.mx_suffixes
            .iter()
            .any(|s| h == *s || h.ends_with(&format!(".{s}")))
    }
}

const fn s(host: &'static str, port: u16, security: Security) -> ServerSpec {
    ServerSpec {
        host,
        port,
        security,
    }
}
const TLS: Security = Security::ImplicitTls;
const STARTTLS: Security = Security::StartTls;

macro_rules! provider {
    ($($field:ident : $value:expr),* $(,)?) => {
        Provider {
            $($field: $value,)*
            ..BASE
        }
    };
}

const BASE: Provider = Provider {
    id: "",
    name: "",
    domains: &[],
    mx_suffixes: &[],
    imap: None,
    smtp: s("", 0, TLS),
    smtp_alt: None,
    custom_domain_imap: None,
    custom_domain_smtp: None,
    auth: &[AuthKind::Password],
    login: LoginRule::FullAddress,
    app_password_url: None,
    sign_in_hint: "",
    send_as_notes: "",
    jmap_session_url: None,
    spf_includes: &[],
    dkim_selectors: &[],
    sent_folder: None,
    custom_domains: false,
};

/// Every provider PatchDrop knows, most specific first.
pub static PROVIDERS: &[Provider] = &[
    provider! {
        id: "icloud",
        name: "iCloud Mail",
        domains: &["icloud.com", "me.com", "mac.com"],
        mx_suffixes: &["mail.icloud.com"],
        imap: Some(s("imap.mail.me.com", 993, TLS)),
        smtp: s("smtp.mail.me.com", 587, STARTTLS),
        auth: &[AuthKind::AppPassword],
        login: LoginRule::PrimaryAddress,
        app_password_url: Some("https://account.apple.com"),
        sign_in_hint: "Sign in with your primary iCloud address (for example you@icloud.com) and an app-specific password: go to account.apple.com, then Sign-In and Security > App-Specific Passwords. Your normal Apple Account password will not work.",
        send_as_notes: "You can send as any iCloud alias or iCloud+ custom-domain address on this account, but you always sign in with the primary iCloud address. Pick the address you want people to see as your From address; PatchDrop uses it for Signed-off-by too.",
        spf_includes: &["icloud.com"],
        dkim_selectors: &["sig1"],
        sent_folder: Some("Sent Messages"),
        custom_domains: true,
    },
    provider! {
        id: "gmail",
        name: "Gmail",
        domains: &["gmail.com", "googlemail.com"],
        mx_suffixes: &[],
        imap: Some(s("imap.gmail.com", 993, TLS)),
        smtp: s("smtp.gmail.com", 465, TLS),
        smtp_alt: Some(s("smtp.gmail.com", 587, STARTTLS)),
        auth: &[AuthKind::OAuth2(OAuthProvider::Google), AuthKind::AppPassword],
        app_password_url: Some("https://myaccount.google.com/apppasswords"),
        sign_in_hint: "Use \"Sign in with Google\". If that is not available, create an app password at myaccount.google.com/apppasswords (it needs 2-Step Verification turned on). Your normal Google password will not work.",
        send_as_notes: "To send from another address, add it first in Gmail settings under Accounts > Send mail as. Otherwise Gmail replaces the From address with your Gmail address.",
        spf_includes: &["_spf.google.com"],
        dkim_selectors: &["google"],
        sent_folder: Some("[Gmail]/Sent Mail"),
    },
    provider! {
        id: "google-workspace",
        name: "Google Workspace",
        mx_suffixes: &["google.com", "googlemail.com"],
        imap: Some(s("imap.gmail.com", 993, TLS)),
        smtp: s("smtp.gmail.com", 465, TLS),
        smtp_alt: Some(s("smtp.gmail.com", 587, STARTTLS)),
        auth: &[AuthKind::OAuth2(OAuthProvider::Google), AuthKind::AppPassword],
        app_password_url: Some("https://myaccount.google.com/apppasswords"),
        sign_in_hint: "Use \"Sign in with Google\" with your work or school address. App passwords only work if your administrator allows them and 2-Step Verification is on.",
        send_as_notes: "Aliases set up by your administrator, or addresses added under Gmail settings > Accounts > Send mail as, can be used as the From address. Anything else is replaced with your main address.",
        spf_includes: &["_spf.google.com"],
        dkim_selectors: &["google"],
        sent_folder: Some("[Gmail]/Sent Mail"),
        custom_domains: true,
    },
    provider! {
        id: "outlook",
        name: "Outlook.com / Hotmail",
        domains: &["outlook.com", "hotmail.com", "live.com", "msn.com", "hotmail.co.uk", "outlook.de", "outlook.fr", "hotmail.fr", "hotmail.de", "live.co.uk"],
        mx_suffixes: &["olc.protection.outlook.com"],
        imap: Some(s("outlook.office365.com", 993, TLS)),
        smtp: s("smtp-mail.outlook.com", 587, STARTTLS),
        auth: &[AuthKind::OAuth2(OAuthProvider::Microsoft)],
        app_password_url: Some("https://account.microsoft.com/security"),
        sign_in_hint: "Use \"Sign in with Microsoft\". Outlook.com no longer accepts a plain password from mail apps.",
        send_as_notes: "Only your Outlook.com address and aliases added to the same Microsoft account can be used as the From address.",
        sent_folder: Some("Sent"),
    },
    provider! {
        id: "microsoft365",
        name: "Microsoft 365 (work or school)",
        mx_suffixes: &["mail.protection.outlook.com"],
        imap: Some(s("outlook.office365.com", 993, TLS)),
        smtp: s("smtp.office365.com", 587, STARTTLS),
        auth: &[AuthKind::OAuth2(OAuthProvider::Microsoft)],
        sign_in_hint: "Use \"Sign in with Microsoft\" with your work or school address. Your organisation must allow IMAP and SMTP sign-in (SMTP AUTH); if it does not, ask your IT department to enable it for your mailbox.",
        send_as_notes: "Sending as another address needs \"Send As\" permission from your administrator. Without it the server refuses the message.",
        spf_includes: &["spf.protection.outlook.com"],
        dkim_selectors: &["selector1", "selector2"],
        custom_domains: true,
    },
    provider! {
        id: "fastmail",
        name: "Fastmail",
        domains: &["fastmail.com", "fastmail.fm", "fastmail.net", "fastmail.org", "fastmail.us", "fastmail.cn", "fastmail.co.uk", "messagingengine.com", "sent.com", "mailbox.cc"],
        mx_suffixes: &["messagingengine.com"],
        imap: Some(s("imap.fastmail.com", 993, TLS)),
        smtp: s("smtp.fastmail.com", 465, TLS),
        smtp_alt: Some(s("smtp.fastmail.com", 587, STARTTLS)),
        auth: &[AuthKind::AppPassword, AuthKind::Jmap],
        app_password_url: Some("https://www.fastmail.help/hc/en-us/articles/360058752854"),
        sign_in_hint: "Sign in with your Fastmail address and an app password (Settings > Privacy & Security > Manage app passwords and access). Your normal password will not work. The Basic plan does not include IMAP or SMTP.",
        send_as_notes: "Aliases, custom-domain addresses and wildcard (catch-all) addresses you set up in Fastmail can all be used as the From address.",
        jmap_session_url: Some("https://api.fastmail.com/jmap/session"),
        spf_includes: &["spf.messagingengine.com"],
        dkim_selectors: &["fm1", "fm2", "fm3"],
        custom_domains: true,
    },
    provider! {
        id: "proton",
        name: "Proton Mail (via Bridge)",
        domains: &["proton.me", "protonmail.com", "protonmail.ch", "pm.me"],
        mx_suffixes: &["protonmail.ch"],
        imap: Some(s("127.0.0.1", 1143, STARTTLS)),
        smtp: s("127.0.0.1", 1025, STARTTLS),
        auth: &[AuthKind::Bridge],
        login: LoginRule::BridgeUser,
        app_password_url: Some("https://proton.me/mail/bridge"),
        sign_in_hint: "Proton Mail works through the Proton Mail Bridge app (paid plans). Install and open Bridge, sign in there, then copy the user name and the Bridge password it shows. Your Proton password will not work here.",
        send_as_notes: "Any address on your Proton account, including custom-domain addresses, can be the From address. Bridge uses its own certificate, so PatchDrop asks you once to trust it.",
        spf_includes: &["_spf.protonmail.ch"],
        dkim_selectors: &["protonmail", "protonmail2", "protonmail3"],
        custom_domains: true,
    },
    provider! {
        id: "aol",
        name: "AOL Mail",
        domains: &["aol.com", "aim.com"],
        mx_suffixes: &["mx-aol.mail.gm0.yahoodns.net"],
        imap: Some(s("imap.aol.com", 993, TLS)),
        smtp: s("smtp.aol.com", 465, TLS),
        auth: &[AuthKind::AppPassword, AuthKind::OAuth2(OAuthProvider::Yahoo)],
        app_password_url: Some("https://login.aol.com/account/security"),
        sign_in_hint: "Create an app password in AOL Account Security (Generate app password) and use it with your AOL address. Your normal password will not work.",
        send_as_notes: "Only your AOL address can be used as the From address.",
    },
    provider! {
        id: "yahoo",
        name: "Yahoo Mail",
        domains: &["yahoo.com", "ymail.com", "rocketmail.com", "yahoo.co.uk", "yahoo.fr", "yahoo.de", "yahoo.it", "yahoo.es", "yahoo.ca", "yahoo.com.au", "yahoo.co.jp", "yahoo.co.in"],
        mx_suffixes: &["yahoodns.net"],
        imap: Some(s("imap.mail.yahoo.com", 993, TLS)),
        smtp: s("smtp.mail.yahoo.com", 465, TLS),
        auth: &[AuthKind::AppPassword, AuthKind::OAuth2(OAuthProvider::Yahoo)],
        app_password_url: Some("https://login.yahoo.com/account/security"),
        sign_in_hint: "Create an app password in Yahoo Account Security (Generate app password) and use it with your Yahoo address. Your normal password will not work.",
        send_as_notes: "Only your Yahoo address (and Yahoo-managed aliases) can be used as the From address.",
    },
    provider! {
        id: "zoho",
        name: "Zoho Mail",
        domains: &["zoho.com", "zohomail.com"],
        mx_suffixes: &["zoho.com", "zohomail.com"],
        imap: Some(s("imap.zoho.com", 993, TLS)),
        smtp: s("smtp.zoho.com", 465, TLS),
        smtp_alt: Some(s("smtp.zoho.com", 587, STARTTLS)),
        custom_domain_imap: Some(s("imappro.zoho.com", 993, TLS)),
        custom_domain_smtp: Some(s("smtppro.zoho.com", 465, TLS)),
        auth: &[AuthKind::AppPassword, AuthKind::Password],
        app_password_url: Some("https://accounts.zoho.com/home#security/app_password"),
        sign_in_hint: "Turn on IMAP Access in Zoho Mail settings first. If you use two-factor sign-in, create an app-specific password in Zoho Accounts > Security > App Passwords.",
        send_as_notes: "Aliases and custom-domain addresses added under Zoho Mail settings > Send Mail As can be used as the From address.",
        spf_includes: &["zoho.com"],
        dkim_selectors: &["zmail"],
        custom_domains: true,
    },
    provider! {
        id: "zoho-eu",
        name: "Zoho Mail (EU)",
        domains: &["zoho.eu", "zohomail.eu"],
        mx_suffixes: &["zoho.eu", "zohomail.eu"],
        imap: Some(s("imap.zoho.eu", 993, TLS)),
        smtp: s("smtp.zoho.eu", 465, TLS),
        smtp_alt: Some(s("smtp.zoho.eu", 587, STARTTLS)),
        custom_domain_imap: Some(s("imappro.zoho.eu", 993, TLS)),
        custom_domain_smtp: Some(s("smtppro.zoho.eu", 465, TLS)),
        auth: &[AuthKind::AppPassword, AuthKind::Password],
        app_password_url: Some("https://accounts.zoho.eu/home#security/app_password"),
        sign_in_hint: "Turn on IMAP Access in Zoho Mail settings first. If you use two-factor sign-in, create an app-specific password in Zoho Accounts > Security > App Passwords.",
        send_as_notes: "Aliases and custom-domain addresses added under Zoho Mail settings > Send Mail As can be used as the From address.",
        spf_includes: &["zoho.eu"],
        dkim_selectors: &["zmail"],
        custom_domains: true,
    },
    provider! {
        id: "zoho-in",
        name: "Zoho Mail (India)",
        domains: &["zoho.in", "zohomail.in"],
        mx_suffixes: &["zoho.in", "zohomail.in"],
        imap: Some(s("imap.zoho.in", 993, TLS)),
        smtp: s("smtp.zoho.in", 465, TLS),
        custom_domain_imap: Some(s("imappro.zoho.in", 993, TLS)),
        custom_domain_smtp: Some(s("smtppro.zoho.in", 465, TLS)),
        auth: &[AuthKind::AppPassword, AuthKind::Password],
        app_password_url: Some("https://accounts.zoho.in/home#security/app_password"),
        sign_in_hint: "Turn on IMAP Access in Zoho Mail settings first. If you use two-factor sign-in, create an app-specific password in Zoho Accounts > Security > App Passwords.",
        send_as_notes: "Aliases and custom-domain addresses added under Zoho Mail settings > Send Mail As can be used as the From address.",
        spf_includes: &["zoho.in"],
        dkim_selectors: &["zmail"],
        custom_domains: true,
    },
    provider! {
        id: "yandex",
        name: "Yandex Mail",
        domains: &["yandex.com", "yandex.ru", "ya.ru", "yandex.by", "yandex.kz", "yandex.ua", "narod.ru"],
        mx_suffixes: &["mx.yandex.net", "mx.yandex.ru"],
        imap: Some(s("imap.yandex.com", 993, TLS)),
        smtp: s("smtp.yandex.com", 465, TLS),
        auth: &[AuthKind::AppPassword],
        app_password_url: Some("https://id.yandex.com/security/app-passwords"),
        sign_in_hint: "Allow mail apps in Yandex Mail settings (Email clients), then create an app password at id.yandex.com > Security > App passwords.",
        send_as_notes: "Your Yandex address, its domain variants and Yandex 360 domain addresses can be used as the From address.",
        spf_includes: &["_spf.yandex.net"],
        dkim_selectors: &["mail"],
        custom_domains: true,
    },
    provider! {
        id: "gmx",
        name: "GMX (gmx.net / gmx.de)",
        domains: &["gmx.net", "gmx.de", "gmx.at", "gmx.ch"],
        mx_suffixes: &["gmx.net"],
        imap: Some(s("imap.gmx.net", 993, TLS)),
        smtp: s("mail.gmx.net", 465, TLS),
        smtp_alt: Some(s("mail.gmx.net", 587, STARTTLS)),
        auth: &[AuthKind::Password, AuthKind::AppPassword],
        sign_in_hint: "Turn on \"POP3/IMAP access\" in GMX settings first, then sign in with your address and password (or an app password if you use two-factor sign-in).",
        send_as_notes: "Only addresses on your GMX account can be used as the From address.",
    },
    provider! {
        id: "gmx-com",
        name: "GMX (gmx.com)",
        domains: &["gmx.com", "gmx.us", "gmx.co.uk", "gmx.fr", "gmx.es"],
        mx_suffixes: &["gmx.com"],
        imap: Some(s("imap.gmx.com", 993, TLS)),
        smtp: s("mail.gmx.com", 465, TLS),
        smtp_alt: Some(s("mail.gmx.com", 587, STARTTLS)),
        auth: &[AuthKind::Password, AuthKind::AppPassword],
        sign_in_hint: "Turn on \"POP3/IMAP access\" in GMX settings first, then sign in with your address and password (or an app password if you use two-factor sign-in).",
        send_as_notes: "Only addresses on your GMX account can be used as the From address.",
    },
    provider! {
        id: "mailcom",
        name: "mail.com",
        domains: &["mail.com", "email.com", "usa.com", "post.com", "consultant.com", "engineer.com", "techie.com", "myself.com"],
        mx_suffixes: &["mail.com"],
        imap: Some(s("imap.mail.com", 993, TLS)),
        smtp: s("smtp.mail.com", 587, STARTTLS),
        smtp_alt: Some(s("smtp.mail.com", 465, TLS)),
        auth: &[AuthKind::Password, AuthKind::AppPassword],
        sign_in_hint: "Turn on POP3/IMAP access in mail.com settings, then sign in with your address and password. IMAP may need a paid mail.com plan.",
        send_as_notes: "Only addresses on your mail.com account can be used as the From address.",
    },
    provider! {
        id: "posteo",
        name: "Posteo",
        domains: &["posteo.de", "posteo.net", "posteo.org", "posteo.eu", "posteo.at", "posteo.ch", "posteo.be", "posteo.uk", "posteo.us"],
        mx_suffixes: &["posteo.de"],
        imap: Some(s("posteo.de", 993, TLS)),
        smtp: s("posteo.de", 465, TLS),
        smtp_alt: Some(s("posteo.de", 587, STARTTLS)),
        auth: &[AuthKind::Password],
        sign_in_hint: "Sign in with your Posteo address and your Posteo password.",
        send_as_notes: "Aliases you created in Posteo can be used as the From address. Posteo does not host custom domains.",
    },
    provider! {
        id: "mailbox-org",
        name: "mailbox.org",
        domains: &["mailbox.org"],
        mx_suffixes: &["mailbox.org"],
        imap: Some(s("imap.mailbox.org", 993, TLS)),
        smtp: s("smtp.mailbox.org", 465, TLS),
        smtp_alt: Some(s("smtp.mailbox.org", 587, STARTTLS)),
        auth: &[AuthKind::Password, AuthKind::AppPassword],
        sign_in_hint: "Sign in with your mailbox.org address and password, or an application password if you turned on two-factor sign-in.",
        send_as_notes: "Aliases and custom-domain addresses set up in mailbox.org can be used as the From address.",
        spf_includes: &["mailbox.org"],
        dkim_selectors: &["MBO0001", "MBO0002", "MBO0003", "MBO0004"],
        custom_domains: true,
    },
    provider! {
        id: "purelymail",
        name: "Purelymail",
        domains: &["purelymail.com"],
        mx_suffixes: &["purelymail.com"],
        imap: Some(s("imap.purelymail.com", 993, TLS)),
        smtp: s("smtp.purelymail.com", 465, TLS),
        smtp_alt: Some(s("smtp.purelymail.com", 587, STARTTLS)),
        auth: &[AuthKind::Password, AuthKind::AppPassword],
        sign_in_hint: "Sign in with your Purelymail address and password (or an app password).",
        send_as_notes: "Any address on your Purelymail domains, including catch-all addresses, can be used as the From address.",
        spf_includes: &["_spf.purelymail.com"],
        dkim_selectors: &["purelymail1", "purelymail2", "purelymail3"],
        custom_domains: true,
    },
    provider! {
        id: "migadu",
        name: "Migadu",
        domains: &["migadu.com"],
        mx_suffixes: &["migadu.com"],
        imap: Some(s("imap.migadu.com", 993, TLS)),
        smtp: s("smtp.migadu.com", 465, TLS),
        auth: &[AuthKind::Password],
        sign_in_hint: "Sign in with the full mailbox address and its mailbox password.",
        send_as_notes: "Identities and wildcard addresses you set up for the mailbox in Migadu can be used as the From address.",
        spf_includes: &["spf.migadu.com"],
        dkim_selectors: &["key1", "key2", "key3"],
        custom_domains: true,
    },
    provider! {
        id: "kernel-org",
        name: "kernel.org",
        domains: &["kernel.org"],
        imap: None,
        smtp: s("mail.kernel.org", 465, TLS),
        auth: &[AuthKind::Password],
        login: LoginRule::UserName,
        app_password_url: Some("https://korg.docs.kernel.org/mail.html"),
        sign_in_hint: "Sign in with your kernel.org user name (not the email address) and the SMTP password from `ssh git@gitolite.kernel.org getsmtppass`. kernel.org has no IMAP, so add your other mailbox for reading replies.",
        send_as_notes: "Mail From your @kernel.org address must go through mail.kernel.org or it is rejected.",
    },
];

/// Look a provider up by id.
pub fn by_id(id: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.id == id)
}

/// The provider whose own domains include `domain`.
pub fn by_domain(domain: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.owns_domain(domain))
}

/// The provider an MX host points at.
pub fn by_mx(mx_host: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.matches_mx(mx_host))
}

/// The provider that runs a given IMAP/SMTP server host (used to word
/// diagnostics). Loopback ports 1143/1025 are treated as Proton Bridge.
pub fn by_server(host: &str, port: u16) -> Option<&'static Provider> {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if crate::model::is_loopback_host(&h) {
        return matches!(port, 1143 | 1025)
            .then(|| by_id("proton"))
            .flatten();
    }
    PROVIDERS.iter().find(|p| {
        [
            p.imap,
            Some(p.smtp),
            p.smtp_alt,
            p.custom_domain_imap,
            p.custom_domain_smtp,
        ]
        .iter()
        .flatten()
        .any(|sv| sv.host == h)
    })
}

/// Plain-English hints for the manual-entry form, field by field.
pub fn manual_entry_hints() -> &'static [(&'static str, &'static str)] {
    &[
        ("login", "The name you sign in to webmail with. Usually your full email address; some providers use just the part before the @."),
        ("imap_host", "The incoming mail server, often imap.<your domain> or mail.<your domain>. Your provider's help pages call it \"IMAP server\"."),
        ("imap_security", "Choose SSL/TLS for port 993, or STARTTLS for port 143. Never turn encryption off unless the server runs on this computer."),
        ("smtp_host", "The outgoing mail server, often smtp.<your domain> or mail.<your domain>. Your provider calls it \"SMTP server\"."),
        ("smtp_security", "Choose SSL/TLS for port 465, or STARTTLS for port 587. Port 25 is for servers talking to each other and is often blocked."),
        ("password", "If your provider offers app passwords, create one just for PatchDrop; it can be revoked without changing your real password."),
        ("self_signed", "If your own server uses a certificate you made yourself, PatchDrop shows its fingerprint and asks you once whether to trust it."),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_unique_and_fields_filled() {
        let mut ids: Vec<_> = PROVIDERS.iter().map(|p| p.id).collect();
        ids.sort();
        let n = ids.len();
        ids.dedup();
        assert_eq!(n, ids.len());
        for p in PROVIDERS {
            assert!(
                !p.name.is_empty() && !p.sign_in_hint.is_empty() && !p.send_as_notes.is_empty(),
                "{}",
                p.id
            );
            assert!(!p.auth.is_empty() && p.smtp.port != 0, "{}", p.id);
            if p.imap.is_none() {
                assert_eq!(p.id, "kernel-org");
            }
            for sv in [p.imap, Some(p.smtp), p.smtp_alt].into_iter().flatten() {
                assert!(sv.security != Security::Plain, "{}", p.id);
            }
        }
    }

    #[test]
    fn icloud_facts() {
        let p = by_domain("me.com").unwrap();
        assert_eq!(p.id, "icloud");
        assert_eq!(p.imap.unwrap(), s("imap.mail.me.com", 993, TLS));
        assert_eq!(p.smtp, s("smtp.mail.me.com", 587, STARTTLS));
        assert_eq!(p.login, LoginRule::PrimaryAddress);
        assert_eq!(by_mx("mx01.mail.icloud.com.").unwrap().id, "icloud");
        assert_eq!(by_mx("mx02.mail.icloud.com").unwrap().id, "icloud");
        assert!(p.sign_in_hint.contains("App-Specific Passwords"));
    }

    #[test]
    fn mx_detection() {
        assert_eq!(by_mx("aspmx.l.google.com").unwrap().id, "google-workspace");
        assert_eq!(by_mx("smtp.google.com").unwrap().id, "google-workspace");
        assert_eq!(
            by_mx("example-org.mail.protection.outlook.com").unwrap().id,
            "microsoft365"
        );
        assert_eq!(
            by_mx("in1-smtp.messagingengine.com").unwrap().id,
            "fastmail"
        );
        assert_eq!(by_mx("mailsec.protonmail.ch").unwrap().id, "proton");
        assert_eq!(by_mx("mx.zoho.eu").unwrap().id, "zoho-eu");
        assert_eq!(by_mx("mx-aol.mail.gm0.yahoodns.net").unwrap().id, "aol");
        assert_eq!(by_mx("mta5.am0.yahoodns.net").unwrap().id, "yahoo");
        assert_eq!(by_mx("aspmx1.migadu.com").unwrap().id, "migadu");
        assert!(by_mx("mx.example.org").is_none());
        assert!(by_mx("notgoogle.com").is_none());
    }

    #[test]
    fn server_lookup() {
        assert_eq!(by_server("smtp.mail.me.com", 587).unwrap().id, "icloud");
        assert_eq!(by_server("127.0.0.1", 1025).unwrap().id, "proton");
        assert!(by_server("127.0.0.1", 2525).is_none());
        assert_eq!(by_server("smtppro.zoho.com", 465).unwrap().id, "zoho");
    }

    #[test]
    fn zoho_custom_domain_servers() {
        let z = by_id("zoho").unwrap();
        assert_eq!(z.imap_for(true).unwrap().host, "imappro.zoho.com");
        assert_eq!(z.imap_for(false).unwrap().host, "imap.zoho.com");
        assert_eq!(z.smtp_for(true).host, "smtppro.zoho.com");
    }
}
