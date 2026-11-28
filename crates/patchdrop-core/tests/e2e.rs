//! End-to-end: stage -> preflight -> test send (reflect) -> real send -> review
//! arrives on (mock) lore -> trailer harvest -> v2 reroll -> threaded reply.
//! Runs real git and b4 against a stub kernel tree, a mock SMTP server and a
//! mock lore/Patchwork. Skipped when b4 isn't available.

#![cfg(feature = "send")]

mod support;

use patchdrop_core::approval::SendKind;
use patchdrop_core::b4::B4;
use patchdrop_core::config::{Identity, SmtpEncryption, Transport};
use patchdrop_core::hub::{Backend, EventLog, Hub, Metadata, UiEvent};
use patchdrop_core::lore::{LoreClient, PatchworkClient};
use patchdrop_core::send::SendSecrets;
use patchdrop_core::thread::Status;
use patchdrop_core::workspace::{Paths, StageRequest, Workspace};
use std::sync::Arc;
use support::*;

const ME: &str = "Example Dev <dev@example.org>";

fn hub(
    dir: &std::path::Path,
    smtp: u16,
    http: &MockHttp,
    b4: std::path::PathBuf,
) -> (Hub, Arc<EventLog>) {
    let id = Identity {
        name: "Example Dev".into(),
        email: "dev@example.org".into(),
        transport: Transport::Smtp {
            server: "127.0.0.1".into(),
            port: smtp,
            encryption: SmtpEncryption::Plain,
            user: String::new(),
        },
    };
    let mut ws = Workspace::new(Paths::new(dir.join("data")), id);
    ws.b4 = Some(B4 {
        exe: b4,
        python: Default::default(),
        version: String::new(),
    });
    let log = Arc::new(EventLog::default());
    let mut h = Hub::new(ws, log.clone()).unwrap();
    h.lore = LoreClient { base: http.base() };
    h.patchwork = vec![PatchworkClient { base: http.base() }];
    (h, log)
}

#[test]
fn full_lifecycle() {
    let Some(b4) = find_b4() else {
        eprintln!("SKIP: b4 not found (set PATCHDROP_B4)");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let tree = kernel_tree(tmp.path());
    let smtp = MockSmtp::start();
    let http = MockHttp::start();
    let (hub, events) = hub(tmp.path(), smtp.port, &http, b4);
    hub.lock().kernel_tree = Some(tree.clone());

    // --- Drop
    let p = patch_file(tmp.path(), "0001-foo.patch", ME);
    let sub = hub
        .stage_patch(
            StageRequest {
                paths: vec![p],
                ..Default::default()
            },
            "ui",
        )
        .expect("stage");
    assert_eq!(sub.patches.len(), 1);
    assert_eq!(sub.title, "foo: return an error when the device is absent");
    let pf = sub.preflight.clone().unwrap();
    assert!(
        pf.autofixes.iter().any(|f| f.contains("trailing spaces")),
        "{:?}",
        pf.autofixes
    );
    assert!(pf.ok, "blockers: {:?}", pf.blockers);
    assert!(
        !sub.patches[0].diff.contains("ENODEV;   "),
        "whitespace was fixed"
    );
    let emails: Vec<_> = sub.recipients.iter().map(|r| r.email.as_str()).collect();
    assert_eq!(
        emails,
        [
            "alex@example.org",
            "rita@example.org",
            "foo-devel@lists.example.org"
        ]
    );
    assert!(events
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|e| matches!(e, UiEvent::Focus { .. })));

    // --- Remove a pill, switch to RFC, add testing notes
    hub.set_recipient(&sub.id, "rita@example.org", Some(true), None)
        .unwrap();
    hub.set_submission_metadata(
        &sub.id,
        Metadata {
            mode: Some(patchdrop_core::patch::Mode::Rfc),
            testing: Some("Booted on a fixture.".into()),
            ..Default::default()
        },
        "ui",
    )
    .unwrap();

    // --- Exact rendering (nothing sent)
    let rendered = hub.render(&sub.id).expect("render");
    assert!(
        rendered[0].subject.starts_with("[RFC PATCH]"),
        "{}",
        rendered[0].subject
    );
    let hdrs = format!("{:?} {:?}", rendered[0].to, rendered[0].cc);
    assert!(
        hdrs.contains("alex@example.org") && hdrs.contains("foo-devel@lists.example.org"),
        "{hdrs}"
    );
    assert!(
        !hdrs.contains("rita@example.org"),
        "removed pill must not be addressed: {hdrs}"
    );
    assert_eq!(smtp.delivered().len(), 0);

    // --- Send Test to Myself (reflect): headers populated, delivered only to me
    let req = hub
        .request_user_send_approval(&sub.id, SendKind::TestToMyself, "", "ui")
        .unwrap();
    let out = hub
        .confirm_send(&req.id, &SendSecrets::default())
        .expect("reflect");
    assert_eq!(out.kind, SendKind::TestToMyself);
    let d = smtp.delivered();
    assert_eq!(d.len(), 1, "one message for a single patch");
    assert_eq!(
        d[0].rcpt,
        vec!["dev@example.org"],
        "reflect delivers only to the sender"
    );
    assert!(
        d[0].data.contains("alex@example.org"),
        "To/Cc headers still populated for preview"
    );
    assert!(
        hub.confirm_send(&req.id, &SendSecrets::default()).is_err(),
        "approval is one-shot"
    );
    let after = hub.get(&sub.id).unwrap();
    assert!(after.versions[0].reflected_at.is_some());
    assert_eq!(after.status, Status::Draft);

    // --- A real submission is refused while checks have blockers
    hub.with_sub(&sub.id, |_, s| {
        s.preflight
            .as_mut()
            .unwrap()
            .blockers
            .push("test blocker".into());
        Ok(())
    })
    .unwrap();
    let req = hub
        .request_user_send_approval(&sub.id, SendKind::SubmitToMaintainers, "", "ui")
        .unwrap();
    let e = hub
        .confirm_send(&req.id, &SendSecrets::default())
        .unwrap_err();
    assert!(e.to_string().contains("sort out the checks"), "{e}");
    assert_eq!(smtp.delivered().len(), 1, "nothing sent");
    hub.with_sub(&sub.id, |_, s| {
        s.preflight.as_mut().unwrap().blockers.clear();
        Ok(())
    })
    .unwrap();

    // --- Real send
    let req = hub
        .request_user_send_approval(&sub.id, SendKind::SubmitToMaintainers, "", "ui")
        .unwrap();
    let out = hub
        .confirm_send(&req.id, &SendSecrets::default())
        .expect("send");
    let msgid = out.msgid.clone().expect("msgid recorded");
    let d = smtp.delivered();
    assert_eq!(d.len(), 2);
    let mut rc = d[1].rcpt.clone();
    rc.sort();
    assert!(
        rc.contains(&"alex@example.org".to_string())
            && rc.contains(&"foo-devel@lists.example.org".to_string()),
        "{rc:?}"
    );
    assert!(!rc.contains(&"rita@example.org".to_string()));
    assert_eq!(hub.get(&sub.id).unwrap().status, Status::Sent);

    // --- A review lands on lore
    let sent = &d[1].data;
    let thread = format!(
        "From mboxrd@z Thu Jan  1 00:00:00 1970\n{sent}\nFrom mboxrd@z Thu Jan  1 00:00:00 1970\n\
From: Alex Maintainer <alex@example.org>\nSubject: Re: [RFC PATCH] foo: return an error when the device is absent\n\
Date: Sat, 28 Nov 2026 12:00:00 +0000\nMessage-ID: <alex-r1@example.org>\nIn-Reply-To: <{msgid}>\nReferences: <{msgid}>\n\n\
On Fri, Dev wrote:\n> foo() reported success even without a device. Return -ENODEV.\n\nMakes sense.\n\n\
Reviewed-by: Alex Maintainer <alex@example.org>\n"
    );
    http.set(
        &format!(
            "/all/{}/t.mbox.gz",
            patchdrop_core::lore::encode_msgid(&msgid)
        ),
        &thread,
    );
    let disc = hub.get_rfc_discussion(&sub.id, true).expect("discussion");
    let tv = disc.thread.expect("thread");
    assert_eq!(tv.trailers.len(), 1);
    assert_eq!(disc.pending_trailers.len(), 1, "banner: 1 new approval tag");
    assert_eq!(hub.get(&sub.id).unwrap().status, Status::Acked);

    // --- Reroll to v2 with the harvested tag
    let v2 = hub
        .reroll(&sub.id, vec![], None, "Reworded the commit message")
        .expect("reroll");
    assert_eq!(v2.version, 2);
    assert!(
        v2.patches[0]
            .message
            .contains("Reviewed-by: Alex Maintainer <alex@example.org>"),
        "{}",
        v2.patches[0].message
    );
    assert!(
        v2.changelog.contains("Changes in v2:")
            && v2
                .changelog
                .contains(&format!("Link to v1: https://lore.kernel.org/r/{msgid}")),
        "{}",
        v2.changelog
    );
    assert!(v2.range_diff.is_some());
    assert!(v2.pending_trailers.is_empty());
    let r2 = hub.render(&sub.id).unwrap();
    assert!(r2[0].subject.contains("v2"), "{}", r2[0].subject);
    assert!(
        r2[0].raw.contains(&format!("In-Reply-To: <{msgid}>"))
            || r2.iter().any(|m| m.raw.contains(&msgid)),
        "v2 threads onto v1"
    );

    // --- Reply in the thread (interleaved, 75 columns, threaded)
    let draft = hub.draft_thread_reply(&sub.id, Some("alex-r1@example.org"), "Thanks for the review! I'll fold it into v2, which also rewords the description as you suggested earlier in the other thread so it reads better.", "ui").unwrap();
    assert_eq!(draft.in_reply_to, "alex-r1@example.org");
    assert!(draft
        .body
        .lines()
        .all(|l| l.starts_with('>') || l.chars().count() <= 75));
    let req = hub
        .request_user_send_approval(&sub.id, SendKind::ThreadReply, "", "ui")
        .unwrap();
    hub.confirm_send(&req.id, &SendSecrets::default())
        .expect("reply");
    let d = smtp.delivered();
    assert_eq!(d.len(), 3);
    assert!(d[2].data.contains("In-Reply-To: <alex-r1@example.org>"));
    assert!(d[2].data.contains("Subject: Re: [RFC PATCH] foo:"));

    hub.discard(&sub.id).unwrap();
    assert!(!sub.worktree.exists());
}
