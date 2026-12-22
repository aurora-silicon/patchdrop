//! The app's mail glue end to end against mock iCloud IMAP/SMTP and lore
//! servers: link an iCloud+ custom-domain alias (login = primary address,
//! From = alias), sync, dedup with lore, reply, the human-click send, the
//! AI's draft-only path, and read flags back on the server.

use super::convert::{AccountSetup, UiDraft};
use super::*;
use crate::{Ctx, Settings};
use patchdrop_core::hub::{Backend, EventLog, Hub};
use patchdrop_core::workspace::{Paths, Workspace};
use patchdrop_mail::testkit::{message, MockAccount, MockImap, MockLore, MockSmtp};

const PRIMARY: &str = "pat.dev@icloud.com";
const ALIAS: &str = "pat@patchdrop.example";
const PW: &str = "abcd-efgh-ijkl-mnop";

fn rita() -> Vec<u8> {
    message(
        "rev-1@amd.example",
        "Rita Reviewer <rita@amd.example>",
        &format!("Pat Developer <{ALIAS}>"),
        "amd-gfx@lists.freedesktop.org",
        "Re: [PATCH 1/2] drm/radeon: load VCE firmware first",
        "Fri, 27 Nov 2026 10:00:00 +0000",
        &["vce-v1@patchdrop.example"],
        "On Thu, Pat Developer wrote:\n> Load the firmware before starting VCE.\n\nDoes this also happen after resume?\n\nReviewed-by: Rita Reviewer <rita@amd.example>\n",
    )
}

fn endpoint(port: u16, security: connect::Security, sha: &str) -> connect::Endpoint {
    connect::Endpoint {
        host: "127.0.0.1".into(),
        port,
        security,
        trusted_cert_sha256: Some(sha.into()),
    }
}

#[test]
fn icloud_alias_inbox_reply_and_guarded_send() {
    let tmp = tempfile::tempdir().unwrap();
    // Secrets go to 0600 files in the test dir instead of the OS keychain.
    std::env::set_var("PATCHDROP_SECRETS_DIR", tmp.path().join("secrets"));

    let account = MockAccount::icloud(PRIMARY, PW, &[ALIAS]);
    let imap = MockImap::start(patchdrop_mail::Security::ImplicitTls, account.clone());
    let smtp = MockSmtp::start(patchdrop_mail::Security::StartTls, account);
    imap.add("INBOX", &rita(), &[]);
    let lore = MockLore::start();
    lore.add(&rita());

    let paths = Paths::new(tmp.path().join("data"));
    let mut settings = Settings::default();
    settings.identity.name = "Pat Developer".into();
    let hub = Arc::new(
        Hub::new(
            Workspace::new(paths.clone(), settings.identity.clone()),
            Arc::new(EventLog::default()),
        )
        .unwrap(),
    );
    let app = Arc::new(Ctx {
        hub: hub.clone(),
        paths,
        settings: Mutex::new(settings),
        mcp_url: Mutex::new(None),
        _mcp: Mutex::new(None),
    });
    let mut m = MailCtx::new(app.clone());
    Arc::get_mut(&mut m).unwrap().lore = lore.base();
    *hub.mail.lock().unwrap() = Some(Arc::new(MailBridge(m.clone())));

    // --- Link: the login is the primary iCloud address, the From is the alias.
    let setup = AccountSetup {
        email: ALIAS.into(),
        name: "Pat Developer".into(),
        login: PRIMARY.into(),
        imap: endpoint(imap.port, connect::Security::ImplicitTls, &imap.cert.sha256),
        smtp: endpoint(smtp.port, connect::Security::StartTls, &smtp.cert.sha256),
        auth: "app_password".into(),
        provider: "icloud".into(),
        identities: vec![connect::SendAs {
            name: "Pat Developer".into(),
            email: ALIAS.into(),
            kind: connect::SendAsKind::CustomDomain,
        }],
    };
    m.save_account(setup, PW.into()).unwrap();
    // Patches had no way out yet, so they now use this account, as the alias:
    // the DCO sign-off and From follow the alias, the SMTP user stays the login.
    {
        let s = app.settings.lock().unwrap();
        assert_eq!(s.identity.email, ALIAS);
        match &s.identity.transport {
            Transport::Smtp { user, .. } => assert_eq!(user, PRIMARY),
            t => panic!("unexpected transport {t:?}"),
        }
    }
    assert_eq!(secrets::get(&format!("smtp:{ALIAS}")).as_deref(), Some(PW));
    // Nothing secret in the account file.
    let stored = std::fs::read_to_string(m.dir.join("accounts.json")).unwrap();
    assert!(!stored.contains(PW));

    // --- Sync: IMAP + lore, deduplicated by Message-ID.
    let problems = m.sync_all();
    assert!(problems.is_empty(), "{problems:?}");
    let inbox = m.inbox().unwrap();
    let msg = inbox.messages.get("rev-1@amd.example").expect("synced");
    assert!(
        msg.sources.imap && msg.sources.lore,
        "merged across IMAP and lore"
    );
    assert!(!msg.seen);
    let threads: Vec<_> = inbox.visible().collect();
    assert_eq!(threads.len(), 1);

    // --- The AI drafts through MCP: a draft, nothing sent.
    let d = hub
        .draft_mail_reply("rev-1@amd.example", "AI text", "mcp")
        .unwrap();
    assert_eq!(d["origin"], "mcp");
    assert!(hub
        .draft_mail_reply(
            "rev-1@amd.example",
            "x\nSigned-off-by: Pat Developer <pat@patchdrop.example>",
            "mcp"
        )
        .is_err());
    assert!(smtp.delivered().is_empty());

    // --- The human replies, bottom-posted under the quote.
    let sd = new_reply(&m, "rev-1@amd.example", None, "ui").unwrap();
    assert_eq!(sd.draft.from.email, ALIAS);
    let mut ui: UiDraft = convert::ui_draft(&sd);
    assert!(
        ui.cc
            .iter()
            .any(|c| c.contains("amd-gfx@lists.freedesktop.org")),
        "{:?}",
        ui.cc
    );
    ui.body = "On Fri, Rita Reviewer wrote:\n> Does this also happen after resume?\n\nYes; v2 moves the resume path to the same order.\n".into();
    let preview = m.request_send(ui.clone()).unwrap();
    assert!(preview
        .findings
        .iter()
        .all(|f| serde_json::to_value(f).unwrap()["severity"] != "block"));
    assert!(preview
        .raw
        .contains(&format!("From: Pat Developer <{ALIAS}>")));
    assert!(preview.raw.contains("In-Reply-To: <rev-1@amd.example>"));
    // Preparing the preview sends nothing.
    assert!(smtp.delivered().is_empty());

    // --- "No working mail?" saves the reply for git send-email, with LF line
    // ends: git would send a CR as part of the text.
    let saved = fallback_command(&m, &ui.id).unwrap();
    let file = std::fs::read_to_string(&saved.mbox_path).unwrap();
    assert!(!file.contains('\r'), "{file:?}");
    assert!(file.ends_with("\n\nYes; v2 moves the resume path to the same order.\n"));

    // --- The human clicked Send.
    let r = m.confirm_send(preview.request_id.clone()).unwrap();
    assert!(!r.delivered.is_empty());
    let got = smtp.delivered();
    assert_eq!(got.len(), 1);
    assert_eq!(
        got[0].login, PRIMARY,
        "authenticates as the primary iCloud address"
    );
    assert_eq!(got[0].mail_from, ALIAS, "envelope sender is the alias");
    let raw = String::from_utf8_lossy(&got[0].data);
    assert!(raw.contains("text/plain"));
    assert!(!raw.to_ascii_lowercase().contains("text/html"));
    assert!(raw.lines().all(|l| l.len() <= 78), "{raw}");
    // The approval was one-shot.
    assert!(m.confirm_send(preview.request_id).is_err());
    // A copy landed in iCloud's "Sent Messages".
    assert!(imap
        .messages("Sent Messages")
        .iter()
        .any(|x| String::from_utf8_lossy(x).contains("v2 moves the resume path")));

    // --- An alias iCloud doesn't own is refused in plain English.
    let sd2 = new_reply(&m, "rev-1@amd.example", Some("someone@else.example"), "ui").unwrap();
    let mut ui2 = convert::ui_draft(&sd2);
    ui2.body = "> Does this also happen after resume?\n\nYes.\n".into();
    let p2 = m.request_send(ui2).unwrap();
    let e = m.confirm_send(p2.request_id).unwrap_err();
    assert!(!e.contains(PW));
    assert!(
        e.to_ascii_lowercase().contains("someone@else.example") || e.contains("didn't accept"),
        "{e}"
    );
    assert_eq!(smtp.delivered().len(), 1);

    // --- Mark read: synced back to the server.
    m.with_cache(|c| c.set_seen("rev-1@amd.example", true).map_err(crate::err))
        .unwrap();
    assert!(m.sync_all().is_empty());
    let flags = imap.flags("INBOX", "rev-1@amd.example").unwrap();
    assert!(flags.iter().any(|f| f == "\\Seen"), "{flags:?}");
}
