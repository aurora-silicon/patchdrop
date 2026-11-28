//! Transport, auth and error-message tests against the in-process mocks.

use crate::config::{Credential, Security};
use crate::error::MailError;
use crate::imap::{find_role, ImapClient, SpecialUse};
use crate::testkit::{message, MockAccount, MockImap};

const PRIMARY: &str = "dev.primary@icloud.com";
const APP_PW: &str = "abcd-efgh-ijkl-mnop";

fn acct() -> MockAccount {
    MockAccount::icloud(PRIMARY, APP_PW, &["dev@kernel-hacker.example"])
}

fn pw() -> Credential {
    Credential::Password(APP_PW.into())
}

#[test]
fn imap_over_every_transport() {
    for sec in [
        Security::ImplicitTls,
        Security::StartTls,
        Security::PlainLoopbackOnly,
    ] {
        let srv = MockImap::start(sec, acct());
        srv.add(
            "INBOX",
            &message(
                "a@x",
                "r@x.org",
                PRIMARY,
                "",
                "hi",
                "Fri, 27 Nov 2026 10:00:00 +0000",
                &[],
                "body\n",
            ),
            &[],
        );
        let mut c = ImapClient::connect(&srv.config(PRIMARY), &pw())
            .unwrap_or_else(|e| panic!("{sec:?}: {e}"));
        assert!(
            c.has_capability("SPECIAL-USE"),
            "{sec:?}: post-TLS capabilities"
        );
        let folders = c.list().unwrap();
        assert_eq!(
            find_role(&folders, SpecialUse::Sent).unwrap().name,
            "Sent Messages"
        );
        assert_eq!(
            find_role(&folders, SpecialUse::Trash).unwrap().name,
            "Deleted Messages"
        );
        let s = c.select("INBOX").unwrap();
        assert_eq!((s.uidvalidity, s.uidnext, s.exists), (1001, Some(2), 1));
        let f = c
            .uid_fetch("1:*", "UID FLAGS RFC822.SIZE BODY.PEEK[]")
            .unwrap();
        assert_eq!(f.len(), 1);
        assert!(f[0].body.as_ref().unwrap().starts_with(b"From: r@x.org"));
        assert_eq!(f[0].size, Some(f[0].body.as_ref().unwrap().len() as u32));
        c.uid_store_seen(&[1], true).unwrap();
        assert_eq!(srv.flags("INBOX", "a@x").unwrap(), vec!["\\Seen"]);
        c.append(
            "Drafts",
            &["\\Draft"],
            b"Message-ID: <d@x>\nSubject: d\n\nx\n",
        )
        .unwrap();
        assert_eq!(srv.messages("Drafts").len(), 1);
        assert!(
            srv.messages("Drafts")[0].windows(2).any(|w| w == b"\r\n"),
            "APPEND sends CRLF"
        );
        c.logout().unwrap();
    }
}

#[test]
fn plain_login_disabled_uses_authenticate_plain() {
    let mut a = acct();
    a.login_disabled = true;
    let srv = MockImap::start(Security::ImplicitTls, a);
    ImapClient::connect(&srv.config(PRIMARY), &pw()).unwrap();
    assert!(srv.log.lock().unwrap().iter().any(|c| c == "AUTHENTICATE"));
}

#[test]
fn xoauth2() {
    let mut a = acct();
    a.oauth_token = Some("ya29.good-token".into());
    let srv = MockImap::start(Security::ImplicitTls, a);
    let ok = Credential::XOAuth2 {
        user: PRIMARY.into(),
        token: "ya29.good-token".into(),
    };
    ImapClient::connect(&srv.config(PRIMARY), &ok).unwrap();
    let bad = Credential::XOAuth2 {
        user: PRIMARY.into(),
        token: "ya29.expired-token".into(),
    };
    let e = ImapClient::connect(&srv.config(PRIMARY), &bad).unwrap_err();
    let s = e.to_string();
    assert!(s.contains("refused or has expired"), "{s}");
    assert!(!s.contains("expired-token") && !format!("{e:?}").contains("expired-token"));
}

#[test]
fn certificate_pinning_and_untrusted_certs() {
    let srv = MockImap::start(Security::ImplicitTls, acct());
    // No pin: a self-signed certificate is not trusted, and the error carries
    // the fingerprint so the app can offer "trust this certificate".
    let mut cfg = srv.config(PRIMARY);
    cfg.trusted_cert_sha256 = None;
    match ImapClient::connect(&cfg, &pw()).unwrap_err() {
        MailError::UntrustedCertificate { sha256, .. } => assert_eq!(sha256, srv.cert.sha256),
        e => panic!("{e}"),
    }
    // A different pin: refused as a possible interception.
    cfg.trusted_cert_sha256 = Some("00".repeat(32));
    let e = ImapClient::connect(&cfg, &pw()).unwrap_err();
    assert!(matches!(e, MailError::PinMismatch { .. }), "{e}");
    assert!(e.to_string().contains("intercepting"));
    // Same pin, uppercase with colons: accepted.
    let colon: Vec<String> = srv
        .cert
        .sha256
        .as_bytes()
        .chunks(2)
        .map(|c| String::from_utf8_lossy(c).to_ascii_uppercase())
        .collect();
    cfg.trusted_cert_sha256 = Some(colon.join(":"));
    ImapClient::connect(&cfg, &pw()).unwrap();
}

#[test]
fn starttls_is_required_for_login() {
    // A server in plain mode doesn't offer STARTTLS: refuse rather than log in in the clear.
    let srv = MockImap::start(Security::PlainLoopbackOnly, acct());
    let mut cfg = srv.config(PRIMARY);
    cfg.security = Security::StartTls;
    let e = ImapClient::connect(&cfg, &pw()).unwrap_err();
    assert!(e.to_string().contains("doesn't offer STARTTLS"), "{e}");
}

#[test]
fn login_errors_are_plain_and_redacted() {
    let srv = MockImap::start(Security::ImplicitTls, acct());
    // Logging in with the alias (iCloud wants the primary address).
    let e = ImapClient::connect(&srv.config("dev@kernel-hacker.example"), &pw()).unwrap_err();
    let s = e.to_string();
    assert!(s.contains("didn't accept the login"), "{s}");
    assert!(!s.contains(APP_PW) && !format!("{e:?}").contains(APP_PW));
    // Wrong password, iCloud account: points at app-specific passwords.
    let wrong = Credential::Password("wrong-secret-pass".into());
    let e = ImapClient::connect(&srv.config(PRIMARY), &wrong).unwrap_err();
    let s = e.to_string();
    assert!(s.contains("app-specific password"), "{s}");
    assert!(!s.contains("wrong-secret-pass") && !format!("{e:?}").contains("wrong-secret-pass"));
}

#[test]
fn connection_refused_is_plain_english() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let cfg = crate::ImapConfig {
        host: "127.0.0.1".into(),
        port,
        security: Security::ImplicitTls,
        login: PRIMARY.into(),
        trusted_cert_sha256: None,
    };
    let e = ImapClient::connect(&cfg, &pw()).unwrap_err();
    assert!(e.to_string().contains("refused the connection"), "{e}");
}

#[cfg(feature = "send")]
mod smtp {
    use super::*;
    use crate::compose::{render, Draft, Identity};
    use crate::send::{send_reply, SentCopyResult};
    use crate::testkit::MockSmtp;
    use patchdrop_core::approval::{ApprovalGate, SendKind};

    fn draft(from: &str) -> Draft {
        Draft {
            id: format!("draft-{from}"),
            from: Identity {
                name: "Dev Hacker".into(),
                email: from.into(),
            },
            to: vec!["Rita Reviewer <rita@example.org>".into()],
            cc: vec!["linux-foo@vger.kernel.org".into()],
            subject: "Re: [PATCH] foo".into(),
            in_reply_to: Some("rita@example.org".into()),
            references: vec!["rita@example.org".into()],
            body: "On Fri, Rita wrote:\n> Why?\n\nBecause.\n.leading dot line\n".into(),
            wrap: 72,
            original_recipients: vec![],
        }
    }

    fn approve(gate: &ApprovalGate, id: &str) -> patchdrop_core::approval::HumanApproval {
        let r = gate.request(id, SendKind::ThreadReply, "ui", "");
        gate.confirm(&r.id).unwrap()
    }

    #[test]
    fn smtp_transports_and_the_alias_rule() {
        for sec in [Security::StartTls, Security::ImplicitTls] {
            let smtp = MockSmtp::start(sec, acct());
            let gate = ApprovalGate::new();
            let d = draft("dev@kernel-hacker.example");
            let out = render(&d, 1795867200).unwrap();
            let r = send_reply(
                &smtp.config(PRIMARY),
                &pw(),
                &out,
                approve(&gate, &d.id),
                None,
            )
            .unwrap_or_else(|e| panic!("{sec:?}: {e}"));
            assert_eq!(r.sent_copy, SentCopyResult::NotRequested);
            let got = smtp.delivered();
            assert_eq!(got.len(), 1);
            assert_eq!(got[0].mail_from, "dev@kernel-hacker.example");
            assert_eq!(got[0].login, PRIMARY);
            assert!(
                String::from_utf8_lossy(&got[0].data).contains("\r\n.leading dot line\r\n"),
                "dot-stuffing undone"
            );

            // A From the account doesn't own.
            let d = draft("someone@elsewhere.example");
            let out = render(&d, 1795867200).unwrap();
            let e = send_reply(
                &smtp.config(PRIMARY),
                &pw(),
                &out,
                approve(&gate, &d.id),
                None,
            )
            .unwrap_err();
            assert_eq!(
                e.to_string(),
                "iCloud didn't accept someone@elsewhere.example as a sender. Add it in iCloud Mail settings > Custom Email Domain / Email Aliases, or pick another From."
            );
            assert_eq!(smtp.delivered().len(), 1);
        }
    }

    #[test]
    fn smtp_auth_failure_is_redacted() {
        let smtp = MockSmtp::start(Security::StartTls, acct());
        let gate = ApprovalGate::new();
        let d = draft("dev@kernel-hacker.example");
        let out = render(&d, 0).unwrap();
        let wrong = Credential::Password("not-the-app-password".into());
        let e = send_reply(
            &smtp.config(PRIMARY),
            &wrong,
            &out,
            approve(&gate, &d.id),
            None,
        )
        .unwrap_err();
        let s = format!("{e} {e:?}");
        assert!(s.contains("app-specific password"), "{s}");
        assert!(!s.contains("not-the-app-password"));
        assert!(smtp
            .log
            .lock()
            .unwrap()
            .iter()
            .all(|l| !l.contains("not-the-app")));
    }

    #[test]
    fn approval_must_match_the_draft_and_kind() {
        let smtp = MockSmtp::start(Security::ImplicitTls, acct());
        let gate = ApprovalGate::new();
        let d = draft("dev@kernel-hacker.example");
        let out = render(&d, 0).unwrap();
        let e = send_reply(
            &smtp.config(PRIMARY),
            &pw(),
            &out,
            approve(&gate, "draft-other"),
            None,
        )
        .unwrap_err();
        assert!(e.to_string().contains("different message"));
        let r = gate.request(&d.id, SendKind::SubmitToMaintainers, "ui", "");
        let e = send_reply(
            &smtp.config(PRIMARY),
            &pw(),
            &out,
            gate.confirm(&r.id).unwrap(),
            None,
        )
        .unwrap_err();
        assert!(e.to_string().contains("not for a reply"));
        // HTML smuggled into a rendered message is refused at the last step.
        let mut bad = out.clone();
        bad.raw =
            b"From: dev@kernel-hacker.example\r\nContent-Type: text/html\r\n\r\n<p>hi</p>\r\n"
                .to_vec();
        let e = send_reply(
            &smtp.config(PRIMARY),
            &pw(),
            &bad,
            approve(&gate, &d.id),
            None,
        )
        .unwrap_err();
        assert!(e.to_string().contains("HTML"), "{e}");
        assert!(smtp.delivered().is_empty());
    }
}
