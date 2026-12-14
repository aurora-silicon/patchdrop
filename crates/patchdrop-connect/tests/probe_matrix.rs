//! Connection diagnostics against in-process mock servers. Every host name is
//! resolved by a fake resolver to 127.0.0.1; nothing touches the network.

mod common;

use base64::Engine;
use common::{Mock, MockConfig, Mode, Pki, B64};
use patchdrop_connect::dns::StaticResolver;
use patchdrop_connect::probe::{FailureKind, Step};
use patchdrop_connect::{
    probe_imap, probe_smtp, Credential, Endpoint, ProbeOptions, ProbeReport, Secret, Security,
};
use std::net::IpAddr;
use std::time::Duration;

const LOCAL: [u8; 4] = [127, 0, 0, 1];

fn resolver(hosts: &[&str]) -> StaticResolver {
    hosts.iter().fold(StaticResolver::new(), |r, h| {
        r.with_ip(h, IpAddr::from(LOCAL))
    })
}

fn opts<'a>(r: &'a StaticResolver, pki: Option<&Pki>) -> ProbeOptions<'a> {
    let mut o = ProbeOptions::new(r);
    o.timeout = Duration::from_secs(5);
    o.use_system_roots = false;
    if let Some(ca) = pki.and_then(|p| p.ca_der.clone()) {
        o.extra_roots.push(ca);
    }
    o
}

fn pw(s: &str) -> Credential {
    Credential::Password(Secret::new(s))
}

/// Nothing secret in any representation of the report.
fn assert_no_secret(rep: &ProbeReport, secrets: &[&str]) {
    let dumps = [format!("{rep:?}"), serde_json::to_string(rep).unwrap()];
    for s in secrets {
        for d in &dumps {
            assert!(!d.contains(s), "secret {s:?} leaked into report: {d}");
        }
    }
}

fn plain_blob(login: &str, pw: &str) -> String {
    B64.encode(format!("\0{login}\0{pw}"))
}

#[test]
fn imap_implicit_tls_auth_plain() {
    let pki = Pki::ca_signed(&["mail.example.test"]);
    let m = common::imap(
        MockConfig::new(Mode::ImplicitTls).user("jane@example.test", "pw-imap-1"),
        Some(&pki),
        1,
    );
    let r = resolver(&["mail.example.test"]);
    let ep = Endpoint::new("mail.example.test", m.port, Security::ImplicitTls);
    let rep = probe_imap(
        &ep,
        "jane@example.test",
        &pw("pw-imap-1"),
        &opts(&r, Some(&pki)),
    );
    assert!(rep.ok(), "{:#?}", rep.failure);
    let steps: Vec<Step> = rep.steps.iter().map(|s| s.step).collect();
    assert_eq!(
        steps,
        vec![Step::Dns, Step::Tcp, Step::Tls, Step::Greeting, Step::Auth]
    );
    assert!(rep.auth_mechanisms.contains(&"PLAIN".to_string()));
    assert!(rep.certificate.is_some());
    assert!(m
        .commands()
        .iter()
        .any(|c| c.contains("AUTHENTICATE PLAIN")));
    assert_no_secret(
        &rep,
        &["pw-imap-1", &plain_blob("jane@example.test", "pw-imap-1")],
    );
}

#[test]
fn imap_starttls_login_without_sasl_ir() {
    let pki = Pki::ca_signed(&["imap.example.test"]);
    let mut cfg = MockConfig::new(Mode::StartTls)
        .user("bob", "pw \"quoted\" \\ x")
        .mechs(&["LOGIN"]);
    cfg.sasl_ir = false;
    let m = common::imap(cfg, Some(&pki), 1);
    let r = resolver(&["imap.example.test"]);
    let ep = Endpoint::new("imap.example.test", m.port, Security::StartTls);
    let rep = probe_imap(&ep, "bob", &pw("pw \"quoted\" \\ x"), &opts(&r, Some(&pki)));
    assert!(rep.ok(), "{:#?}", rep.failure);
    assert!(rep.steps.iter().any(|s| s.step == Step::StartTls && s.ok));
    let cmds = m.commands();
    let starttls = cmds.iter().position(|c| c.ends_with("STARTTLS")).unwrap();
    let login = cmds.iter().position(|c| c.contains(" LOGIN ")).unwrap();
    assert!(starttls < login, "password only after TLS: {cmds:?}");
    assert_no_secret(&rep, &["pw \"quoted\""]);
}

#[test]
fn imap_xoauth2_ok_and_expired_token() {
    let pki = Pki::ca_signed(&["imap.gmail.com"]);
    let cfg = MockConfig::new(Mode::ImplicitTls)
        .token("jane@gmail.com", "ya29.good-token")
        .mechs(&["XOAUTH2", "PLAIN"]);
    let m = common::imap(cfg, Some(&pki), 2);
    let r = resolver(&["imap.gmail.com"]);
    let ep = Endpoint::new("imap.gmail.com", m.port, Security::ImplicitTls);
    let o = opts(&r, Some(&pki));
    let ok = probe_imap(
        &ep,
        "jane@gmail.com",
        &Credential::OAuth2Token(Secret::new("ya29.good-token")),
        &o,
    );
    assert!(ok.ok(), "{:#?}", ok.failure);
    let bad = probe_imap(
        &ep,
        "jane@gmail.com",
        &Credential::OAuth2Token(Secret::new("ya29.expired-token")),
        &o,
    );
    let f = bad.failure.as_ref().unwrap();
    assert_eq!(f.kind, FailureKind::OAuthRejected);
    assert!(
        f.message.contains("Sign in again with Google"),
        "{}",
        f.message
    );
    assert!(
        f.detail.contains("status"),
        "decoded XOAUTH2 error in detail: {}",
        f.detail
    );
    assert_no_secret(&bad, &["ya29.expired-token"]);
    assert!(!m.commands().is_empty());
}

#[test]
fn smtp_implicit_tls_plain_and_send_as() {
    let pki = Pki::ca_signed(&["smtp.example.test"]);
    let m = common::smtp(
        MockConfig::new(Mode::ImplicitTls).user("jane@example.test", "pw-smtp-1"),
        Some(&pki),
        1,
    );
    let r = resolver(&["smtp.example.test"]);
    let ep = Endpoint::new("smtp.example.test", m.port, Security::ImplicitTls);
    let rep = probe_smtp(
        &ep,
        "jane@example.test",
        &pw("pw-smtp-1"),
        "jane@example.test",
        &opts(&r, Some(&pki)),
    );
    assert!(rep.ok(), "{:#?}", rep.failure);
    assert!(rep
        .steps
        .iter()
        .any(|s| s.step == Step::SendAs && s.ok && s.message.contains("Nothing was sent")));
    let cmds = m.commands();
    assert!(
        cmds.iter().any(|c| c.starts_with("EHLO [")),
        "EHLO uses an address literal: {cmds:?}"
    );
    assert_no_secret(
        &rep,
        &["pw-smtp-1", &plain_blob("jane@example.test", "pw-smtp-1")],
    );
}

#[test]
fn smtp_starttls_auth_login() {
    let pki = Pki::ca_signed(&["smtp.example.test"]);
    let m = common::smtp(
        MockConfig::new(Mode::StartTls)
            .user("jane", "pw-login-2")
            .mechs(&["LOGIN"]),
        Some(&pki),
        1,
    );
    let r = resolver(&["smtp.example.test"]);
    let ep = Endpoint::new("smtp.example.test", m.port, Security::StartTls);
    let rep = probe_smtp(
        &ep,
        "jane",
        &pw("pw-login-2"),
        "jane",
        &opts(&r, Some(&pki)),
    );
    // "jane" is not an address: the send-as step refuses it plainly.
    let f = rep.failure.as_ref().unwrap();
    assert_eq!(f.step, Step::SendAs);
    assert!(f.message.contains("not a valid email address"));
    assert!(rep.steps.iter().any(|s| s.step == Step::Auth && s.ok));
    assert_no_secret(&rep, &["pw-login-2", &B64.encode("pw-login-2")]);
}

#[test]
fn smtp_xoauth2() {
    let pki = Pki::ca_signed(&["smtp.office365.com"]);
    let cfg = MockConfig::new(Mode::StartTls)
        .token("a@contoso.example", "eyJ0eXAi.m365")
        .mechs(&["LOGIN", "XOAUTH2"]);
    let m = common::smtp(cfg, Some(&pki), 2);
    let r = resolver(&["smtp.office365.com"]);
    let ep = Endpoint::new("smtp.office365.com", m.port, Security::StartTls);
    let o = opts(&r, Some(&pki));
    let ok = probe_smtp(
        &ep,
        "a@contoso.example",
        &Credential::OAuth2Token(Secret::new("eyJ0eXAi.m365")),
        "a@contoso.example",
        &o,
    );
    assert!(ok.ok(), "{:#?}", ok.failure);
    let bad = probe_smtp(
        &ep,
        "a@contoso.example",
        &Credential::OAuth2Token(Secret::new("eyJ0eXAi.revoked")),
        "a@contoso.example",
        &o,
    );
    let f = bad.failure.as_ref().unwrap();
    assert_eq!(f.kind, FailureKind::OAuthRejected);
    assert!(f.message.contains("Microsoft"), "{}", f.message);
    assert!(f.message.contains("SMTP AUTH"), "{}", f.message);
    assert_no_secret(&bad, &["eyJ0eXAi.revoked"]);
}

#[test]
fn self_signed_trust_prompt_then_pin() {
    let pki = Pki::self_signed(&["home.example.test"], "My Home Server");
    let m = common::imap(
        MockConfig::new(Mode::ImplicitTls).user("me", "pw-home"),
        Some(&pki),
        3,
    );
    let r = resolver(&["home.example.test"]);
    let mut ep = Endpoint::new("home.example.test", m.port, Security::ImplicitTls);
    let o = opts(&r, None);

    let first = probe_imap(&ep, "me", &pw("pw-home"), &o);
    let f = first.failure.as_ref().unwrap();
    assert_eq!(f.kind, FailureKind::CertUntrusted);
    assert_eq!(f.step, Step::Tls);
    let cert = f.certificate.as_ref().unwrap();
    assert!(cert.self_signed);
    assert!(cert.subject.contains("CN=My Home Server"));
    assert!(f.message.contains("self-signed"), "{}", f.message);
    assert!(f.message.contains("fingerprint"));
    // No password was ever sent.
    assert!(m.commands().is_empty());

    // The user checks the fingerprint and trusts it.
    ep.trusted_cert_sha256 = Some(cert.sha256_display.clone());
    let second = probe_imap(&ep, "me", &pw("pw-home"), &o);
    assert!(second.ok(), "{:#?}", second.failure);
    assert!(second.steps[2].message.contains("certificate you trusted"));

    // A different certificate later: refused as changed.
    ep.trusted_cert_sha256 = Some("00".repeat(32));
    let third = probe_imap(&ep, "me", &pw("pw-home"), &o);
    let f = third.failure.as_ref().unwrap();
    assert_eq!(f.kind, FailureKind::CertChanged);
    assert!(f.message.contains("has changed"));
}

#[test]
fn plain_only_on_loopback() {
    // Off loopback: refused before any connection, even if DNS points home.
    let r = resolver(&["mail.example.test"]);
    let m = common::smtp(MockConfig::new(Mode::Plain).user("u@x.test", "p"), None, 1);
    let ep = Endpoint::new("mail.example.test", m.port, Security::Plain);
    let rep = probe_smtp(&ep, "u@x.test", &pw("p"), "u@x.test", &opts(&r, None));
    assert_eq!(
        rep.failure.as_ref().unwrap().kind,
        FailureKind::PlainRefused
    );
    assert!(rep.steps.iter().all(|s| s.step == Step::Dns));
    assert!(m.commands().is_empty());

    // "localhost" that resolves elsewhere is refused too.
    let r2 = StaticResolver::new().with_ip("localhost", "192.0.2.1".parse().unwrap());
    let ep2 = Endpoint::new("localhost", m.port, Security::Plain);
    let rep2 = probe_smtp(&ep2, "u@x.test", &pw("p"), "u@x.test", &opts(&r2, None));
    assert_eq!(
        rep2.failure.as_ref().unwrap().kind,
        FailureKind::PlainRefused
    );

    // On loopback: allowed.
    let ep3 = Endpoint::new("127.0.0.1", m.port, Security::Plain);
    let rep3 = probe_smtp(&ep3, "u@x.test", &pw("p"), "u@x.test", &opts(&r, None));
    assert!(rep3.ok(), "{:#?}", rep3.failure);
}

#[test]
fn starttls_missing_means_no_password_sent() {
    let pki = Pki::ca_signed(&["mail.example.test"]);
    let mut cfg = MockConfig::new(Mode::StartTls).user("u@x.test", "pw-nostarttls");
    cfg.offer_starttls = false;
    let m = common::smtp(cfg, Some(&pki), 1);
    let r = resolver(&["mail.example.test"]);
    let ep = Endpoint::new("mail.example.test", m.port, Security::StartTls);
    let rep = probe_smtp(
        &ep,
        "u@x.test",
        &pw("pw-nostarttls"),
        "u@x.test",
        &opts(&r, Some(&pki)),
    );
    let f = rep.failure.as_ref().unwrap();
    assert_eq!(f.kind, FailureKind::NoStartTls);
    assert!(f.message.contains("won't send your password"));
    assert!(!m.commands().iter().any(|c| c.starts_with("AUTH")));
}

#[test]
fn implicit_tls_against_starttls_port() {
    let pki = Pki::ca_signed(&["mail.example.test"]);
    let m = common::smtp(MockConfig::new(Mode::StartTls), Some(&pki), 1);
    let r = resolver(&["mail.example.test"]);
    let ep = Endpoint::new("mail.example.test", m.port, Security::ImplicitTls);
    let rep = probe_smtp(&ep, "u", &Credential::None, "", &opts(&r, Some(&pki)));
    let f = rep.failure.as_ref().unwrap();
    assert_eq!(f.kind, FailureKind::TlsFailed);
    assert!(f.message.contains("STARTTLS"), "{}", f.message);
}

fn icloud_servers(pki: &Pki, conns: usize) -> (Mock, Mock) {
    let users = |c: MockConfig| {
        c.user("jane@icloud.com", "abcd-efgh-ijkl-mnop")
            .may_send_as("jane@icloud.com", "jane@example.dev")
    };
    let imap = common::imap(users(MockConfig::new(Mode::ImplicitTls)), Some(pki), conns);
    let smtp = common::smtp(users(MockConfig::new(Mode::StartTls)), Some(pki), conns);
    (imap, smtp)
}

#[test]
fn icloud_alias_from_split() {
    let pki = Pki::ca_signed(&["imap.mail.me.com", "smtp.mail.me.com"]);
    let (imap, smtp) = icloud_servers(&pki, 3);
    let r = resolver(&["imap.mail.me.com", "smtp.mail.me.com"]);
    let o = opts(&r, Some(&pki));
    let iep = Endpoint::new("imap.mail.me.com", imap.port, Security::ImplicitTls);
    let sep = Endpoint::new("smtp.mail.me.com", smtp.port, Security::StartTls);
    let secret = pw("abcd-efgh-ijkl-mnop");

    // Login = primary iCloud address, From = custom-domain alias.
    let i = probe_imap(&iep, "jane@icloud.com", &secret, &o);
    assert!(i.ok(), "{:#?}", i.failure);
    let s = probe_smtp(&sep, "jane@icloud.com", &secret, "jane@example.dev", &o);
    assert!(s.ok(), "{:#?}", s.failure);
    let cmds = smtp.commands();
    assert!(
        cmds.iter().any(|c| c == "MAIL FROM:<jane@example.dev>"),
        "{cmds:?}"
    );
    assert!(cmds.iter().any(|c| c == "RCPT TO:<jane@example.dev>"));

    // An address the account doesn't own: plain-English fix.
    let bad = probe_smtp(&sep, "jane@icloud.com", &secret, "jane@unowned.example", &o);
    let f = bad.failure.as_ref().unwrap();
    assert_eq!(f.kind, FailureKind::SendAsRejected);
    assert!(
        f.message
            .starts_with("iCloud won't send as jane@unowned.example"),
        "{}",
        f.message
    );
    assert!(f.message.contains("custom email domain"));
    assert!(f.message.contains("Keep signing in as jane@icloud.com"));
    assert!(
        f.detail.contains("550"),
        "technical detail kept: {}",
        f.detail
    );
    assert!(
        !f.message.contains("550"),
        "no raw protocol text in the main message"
    );

    // Nothing is ever delivered by a probe.
    for c in smtp.commands() {
        let v = c
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        assert!(v != "DATA" && v != "BDAT", "probe sent {c}");
    }
    assert_no_secret(&s, &["abcd-efgh-ijkl-mnop"]);
    assert_no_secret(&bad, &["abcd-efgh-ijkl-mnop"]);
}

#[test]
fn icloud_wrong_password_message() {
    let pki = Pki::ca_signed(&["imap.mail.me.com", "smtp.mail.me.com"]);
    let (imap, smtp) = icloud_servers(&pki, 1);
    let r = resolver(&["imap.mail.me.com", "smtp.mail.me.com"]);
    let o = opts(&r, Some(&pki));
    let wrong = pw("MyAppleAccountPassword!");
    let i = probe_imap(
        &Endpoint::new("imap.mail.me.com", imap.port, Security::ImplicitTls),
        "jane@icloud.com",
        &wrong,
        &o,
    );
    let f = i.failure.as_ref().unwrap();
    assert_eq!(f.kind, FailureKind::AuthRejected);
    assert!(f.message.starts_with("Your password was refused. iCloud needs an app-specific password, not your Apple Account password"), "{}", f.message);
    assert!(f.message.contains("account.apple.com"));
    assert!(f.message.contains("App-Specific Passwords"));
    assert!(f.detail.contains("AUTHENTICATIONFAILED"));
    let s = probe_smtp(
        &Endpoint::new("smtp.mail.me.com", smtp.port, Security::StartTls),
        "jane@icloud.com",
        &wrong,
        "jane@icloud.com",
        &o,
    );
    let f = s.failure.as_ref().unwrap();
    assert_eq!(f.kind, FailureKind::AuthRejected);
    assert!(f.message.contains("iCloud needs an app-specific password"));
    assert!(f.detail.contains("535"));
    assert_no_secret(&i, &["MyAppleAccountPassword!"]);
    assert_no_secret(
        &s,
        &[
            "MyAppleAccountPassword!",
            &plain_blob("jane@icloud.com", "MyAppleAccountPassword!"),
        ],
    );
}

#[test]
fn icloud_third_party_apple_id_message_and_local_part_retry() {
    let pki = Pki::ca_signed(&["imap.mail.me.com", "smtp.mail.me.com"]);
    let (imap, smtp) = icloud_servers(&pki, 1);
    let r = resolver(&["imap.mail.me.com", "smtp.mail.me.com"]);
    let o = opts(&r, Some(&pki));
    let pw_ok = pw("abcd-efgh-ijkl-mnop");

    // Non-iCloud Apple ID fails and does not echo it as the primary iCloud address.
    let i = probe_imap(
        &Endpoint::new("imap.mail.me.com", imap.port, Security::ImplicitTls),
        "jane@gmail.com",
        &pw_ok,
        &o,
    );
    let f = i.failure.as_ref().unwrap();
    assert_eq!(f.kind, FailureKind::AuthRejected);
    assert!(!f.message.contains("jane@gmail.com"), "{}", f.message);
    assert!(f.message.contains("@icloud.com"), "{}", f.message);
    assert!(
        f.message
            .contains("Settings > Apple Account > iCloud > iCloud Mail"),
        "{}",
        f.message
    );

    let s = probe_smtp(
        &Endpoint::new("smtp.mail.me.com", smtp.port, Security::StartTls),
        "jane@gmail.com",
        &pw_ok,
        "jane@example.dev",
        &o,
    );
    let f = s.failure.as_ref().unwrap();
    assert_eq!(f.kind, FailureKind::AuthRejected);
    assert!(!f.message.contains("jane@gmail.com"), "{}", f.message);
    assert!(f.message.contains("@icloud.com"), "{}", f.message);

    // Server that only accepts the bare name part succeeds via iCloud local-part retry.
    let bare_imap = common::imap(
        MockConfig::new(Mode::ImplicitTls).user("jane", "abcd-efgh-ijkl-mnop"),
        Some(&pki),
        1,
    );
    let bare_smtp = common::smtp(
        MockConfig::new(Mode::StartTls)
            .user("jane", "abcd-efgh-ijkl-mnop")
            .may_send_as("jane", "jane@example.dev"),
        Some(&pki),
        1,
    );
    let i_bare = probe_imap(
        &Endpoint::new("imap.mail.me.com", bare_imap.port, Security::ImplicitTls),
        "jane@icloud.com",
        &pw_ok,
        &o,
    );
    assert!(i_bare.ok(), "{:#?}", i_bare.failure);
    assert_eq!(i_bare.accepted_login.as_deref(), Some("jane"));
    let s_bare = probe_smtp(
        &Endpoint::new("smtp.mail.me.com", bare_smtp.port, Security::StartTls),
        "jane@icloud.com",
        &pw_ok,
        "jane@example.dev",
        &o,
    );
    assert!(s_bare.ok(), "{:#?}", s_bare.failure);
    assert_eq!(s_bare.accepted_login.as_deref(), Some("jane"));
    assert_no_secret(
        &i_bare,
        &[
            "abcd-efgh-ijkl-mnop",
            &plain_blob("jane", "abcd-efgh-ijkl-mnop"),
        ],
    );
    assert_no_secret(
        &s_bare,
        &[
            "abcd-efgh-ijkl-mnop",
            &plain_blob("jane", "abcd-efgh-ijkl-mnop"),
        ],
    );
}

#[test]
fn generic_wrong_password_message() {
    let pki = Pki::ca_signed(&["mail.example.test"]);
    let m = common::smtp(
        MockConfig::new(Mode::ImplicitTls).user("a@example.test", "right"),
        Some(&pki),
        1,
    );
    let r = resolver(&["mail.example.test"]);
    let rep = probe_smtp(
        &Endpoint::new("mail.example.test", m.port, Security::ImplicitTls),
        "a@example.test",
        &pw("wrong-pw-9"),
        "a@example.test",
        &opts(&r, Some(&pki)),
    );
    let f = rep.failure.as_ref().unwrap();
    assert_eq!(f.kind, FailureKind::AuthRejected);
    assert!(
        f.message
            .contains("refused the user name \"a@example.test\" or the password"),
        "{}",
        f.message
    );
    assert_no_secret(&rep, &["wrong-pw-9"]);
}

#[test]
fn proton_bridge() {
    let pki = Pki::self_signed(&["127.0.0.1"], "127.0.0.1");
    let cfg = |c: MockConfig| {
        c.user("jane@proton.me", "bridge-generated-pw")
            .may_send_as("jane@proton.me", "jane@custom.example")
    };
    let imap = common::imap(cfg(MockConfig::new(Mode::StartTls)), Some(&pki), 3);
    let smtp = common::smtp(cfg(MockConfig::new(Mode::StartTls)), Some(&pki), 1);
    let r = StaticResolver::new();
    let mut o = opts(&r, None);
    o.provider = Some("proton".into());
    let mut iep = Endpoint::new("127.0.0.1", imap.port, Security::StartTls);

    // Bridge's own certificate: trust prompt with Bridge wording.
    let first = probe_imap(&iep, "jane@proton.me", &pw("bridge-generated-pw"), &o);
    let f = first.failure.as_ref().unwrap();
    assert_eq!(f.kind, FailureKind::CertUntrusted);
    assert_eq!(f.step, Step::StartTls);
    assert!(
        f.message
            .contains("Proton Mail Bridge uses its own security certificate"),
        "{}",
        f.message
    );
    let fp = f.certificate.as_ref().unwrap().sha256.clone();

    iep.trusted_cert_sha256 = Some(fp.clone());
    let ok = probe_imap(&iep, "jane@proton.me", &pw("bridge-generated-pw"), &o);
    assert!(ok.ok(), "{:#?}", ok.failure);

    let wrong = probe_imap(&iep, "jane@proton.me", &pw("my-proton-password"), &o);
    let f = wrong.failure.as_ref().unwrap();
    assert!(
        f.message
            .contains("Bridge password is not your Proton password"),
        "{}",
        f.message
    );

    let mut sep = Endpoint::new("127.0.0.1", smtp.port, Security::StartTls);
    sep.trusted_cert_sha256 = Some(fp);
    let s = probe_smtp(
        &sep,
        "jane@proton.me",
        &pw("bridge-generated-pw"),
        "jane@custom.example",
        &o,
    );
    assert!(s.ok(), "{:#?}", s.failure);

    // Bridge not running.
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let down = probe_imap(
        &Endpoint::new("127.0.0.1", port, Security::StartTls),
        "jane@proton.me",
        &pw("x"),
        &o,
    );
    let f = down.failure.as_ref().unwrap();
    assert_eq!(f.kind, FailureKind::ConnectRefused);
    assert!(
        f.message.contains("Bridge doesn't seem to be running"),
        "{}",
        f.message
    );
}

#[test]
fn dns_failures_are_plain_english() {
    let r = StaticResolver::new().with_failure("down.example.test", "SERVFAIL");
    let o = opts(&r, None);
    let nx = probe_imap(
        &Endpoint::new("imap.typo.example.test", 993, Security::ImplicitTls),
        "a",
        &pw("x"),
        &o,
    );
    let f = nx.failure.as_ref().unwrap();
    assert_eq!(f.kind, FailureKind::DnsNotFound);
    assert!(f.message.contains("doesn't exist"));
    let down = probe_imap(
        &Endpoint::new("down.example.test", 993, Security::ImplicitTls),
        "a",
        &pw("x"),
        &o,
    );
    let f = down.failure.as_ref().unwrap();
    assert_eq!(f.kind, FailureKind::DnsFailed);
    assert!(f.message.contains("internet connection"));
    assert_eq!(f.detail, "SERVFAIL");
}

#[test]
fn connection_refused_and_wrong_protocol() {
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let r = resolver(&["mail.example.test"]);
    let rep = probe_smtp(
        &Endpoint::new("mail.example.test", port, Security::StartTls),
        "a",
        &Credential::None,
        "",
        &opts(&r, None),
    );
    let f = rep.failure.as_ref().unwrap();
    assert_eq!(f.kind, FailureKind::ConnectRefused);
    assert!(f.message.contains("465 with SSL/TLS, or 587 with STARTTLS"));

    // An IMAP server on the SMTP setting.
    let m = common::imap(MockConfig::new(Mode::Plain), None, 1);
    let rep = probe_smtp(
        &Endpoint::new("127.0.0.1", m.port, Security::Plain),
        "a",
        &Credential::None,
        "",
        &opts(&r, None),
    );
    let f = rep.failure.as_ref().unwrap();
    assert_eq!(f.kind, FailureKind::Protocol);
    assert!(f
        .message
        .contains("doesn't look like an outgoing (SMTP) mail server"));
}

#[test]
fn probe_never_sends_data_even_for_valid_sender() {
    // Full successful session: the exact command sequence ends with RSET/QUIT.
    let m = common::smtp(
        MockConfig::new(Mode::Plain).user("u@x.test", "pw-seq"),
        None,
        1,
    );
    let r = StaticResolver::new();
    let rep = probe_smtp(
        &Endpoint::new("127.0.0.1", m.port, Security::Plain),
        "u@x.test",
        &pw("pw-seq"),
        "u@x.test",
        &opts(&r, None),
    );
    assert!(rep.ok(), "{:#?}", rep.failure);
    let verbs: Vec<String> = m
        .commands()
        .iter()
        .map(|c| {
            c.split([' ', ':'])
                .next()
                .unwrap_or("")
                .to_ascii_uppercase()
        })
        .collect();
    assert_eq!(verbs, vec!["EHLO", "AUTH", "MAIL", "RCPT", "RSET", "QUIT"]);
    assert!(
        rep.transcript.iter().any(|l| l == "C: AUTH PLAIN ********"),
        "{:?}",
        rep.transcript
    );
}

#[test]
fn starttls_against_implicit_tls_port() {
    let pki = Pki::ca_signed(&["mail.example.test"]);
    let m = common::imap(MockConfig::new(Mode::ImplicitTls), Some(&pki), 1);
    let r = resolver(&["mail.example.test"]);
    let mut o = opts(&r, Some(&pki));
    o.timeout = Duration::from_millis(500);
    let rep = probe_imap(
        &Endpoint::new("mail.example.test", m.port, Security::StartTls),
        "a",
        &Credential::None,
        &o,
    );
    let f = rep.failure.as_ref().unwrap();
    assert_eq!(f.step, Step::Greeting);
    assert!(
        f.message
            .contains("expects SSL/TLS on this port instead of STARTTLS"),
        "{}",
        f.message
    );
}
