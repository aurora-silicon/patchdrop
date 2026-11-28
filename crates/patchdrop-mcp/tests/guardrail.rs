//! HARD GUARDRAIL: no MCP tool can send anything.
//!
//! Exercises every tool (and a set of hostile calls) against a real Hub wired
//! to a mock SMTP server and a b4 wrapper that logs every invocation, then
//! proves: zero SMTP connections, b4 never asked to send, every approval
//! request still waiting for a human.

#[path = "../../patchdrop-core/tests/support/mod.rs"]
mod support;

use patchdrop_core::b4::B4;
use patchdrop_core::config::{Identity, SmtpEncryption, Transport};
use patchdrop_core::hub::{Backend, EventLog, Hub, UiEvent};
use patchdrop_core::workspace::{Paths, Workspace};
use patchdrop_mcp::McpServer;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use support::*;

fn call(m: &McpServer, id: u64, name: &str, args: Value) -> Value {
    m.handle(&json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":args}})).unwrap()["result"].clone()
}

/// A b4 wrapper that appends its argv to a log, then runs the real b4.
fn logging_b4(dir: &Path, real: &Path) -> (PathBuf, PathBuf) {
    let log = dir.join("b4-calls.log");
    let shim = dir.join("b4-shim");
    std::fs::write(
        &shim,
        format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\nexec '{}' \"$@\"\n",
            log.display(),
            real.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    (shim, log)
}

#[test]
fn tool_list_has_no_send_tool() {
    let tools = patchdrop_mcp::tools();
    let names: Vec<&str> = tools
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "stage_patch",
            "set_submission_metadata",
            "get_preflight_status",
            "list_submissions",
            "get_rfc_discussion",
            "draft_thread_reply",
            "list_mail",
            "read_mail_thread",
            "draft_mail_reply",
            "request_user_send_approval"
        ]
    );
    for t in tools.as_array().unwrap() {
        let n = t["name"].as_str().unwrap();
        if n != "request_user_send_approval" {
            assert!(
                !n.contains("send") && !n.contains("submit") && !n.contains("smtp"),
                "{n}"
            );
            // Mail tools only read or draft.
            if n.contains("mail") {
                assert!(
                    n.starts_with("list_") || n.starts_with("read_") || n.starts_with("draft_"),
                    "{n}"
                );
            }
        }
    }
    let approval = tools
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "request_user_send_approval")
        .unwrap();
    let desc = approval["description"].as_str().unwrap();
    assert!(
        desc.contains("does NOT send"),
        "the approval tool must say it doesn't send"
    );
}

#[test]
fn mcp_source_never_references_send_code() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for f in std::fs::read_dir(dir).unwrap() {
        let p = f.unwrap().path();
        let src = std::fs::read_to_string(&p).unwrap();
        for banned in [
            "confirm_send",
            "send_series",
            "send_reply",
            "gate.confirm",
            "HumanApproval",
            "patchdrop_core::send",
            "SendSecrets",
            "certify_dco",
            "append_signoff",
            "DcoCertification",
            "dco_certifications",
        ] {
            assert!(!src.contains(banned), "{} references {banned}", p.display());
        }
    }
    // The interface the server holds has no way to sign off or certify the DCO.
    let hub = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../patchdrop-core/src/hub.rs"),
    )
    .unwrap();
    let start = hub.find("pub trait Backend").unwrap();
    let backend = &hub[start..start + hub[start..].find("\n}\n").unwrap()];
    for banned in ["certify", "signoff", "sign_off", "dco", "send_series"] {
        assert!(
            !backend.to_ascii_lowercase().contains(banned),
            "Backend exposes {banned}"
        );
    }
    let manifest =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    let dep = manifest
        .lines()
        .find(|l| l.starts_with("patchdrop-core"))
        .unwrap();
    assert!(
        !dep.contains("send"),
        "patchdrop-mcp must not enable patchdrop-core/send: {dep}"
    );
}

#[test]
#[allow(clippy::assertions_on_constants)]
fn standalone_build_has_no_send_code() {
    // CI runs `cargo test -p patchdrop-mcp` on its own with this variable set; there the
    // core is compiled without the send feature at all.
    if std::env::var_os("PATCHDROP_GUARDRAIL_STANDALONE").is_some() {
        assert!(
            !patchdrop_core::SEND_COMPILED,
            "send code was compiled into the MCP build"
        );
    }
}

#[test]
fn no_tool_or_hostile_call_sends_anything() {
    let Some(real_b4) = find_b4() else {
        eprintln!("SKIP: b4 not found (set PATCHDROP_B4)");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let tree = kernel_tree(tmp.path());
    let smtp = MockSmtp::start();
    let (shim, b4log) = logging_b4(tmp.path(), &real_b4);
    let id = Identity {
        name: "Example Dev".into(),
        email: "dev@example.org".into(),
        transport: Transport::Smtp {
            server: "127.0.0.1".into(),
            port: smtp.port,
            encryption: SmtpEncryption::Plain,
            user: String::new(),
        },
    };
    let mut ws = Workspace::new(Paths::new(tmp.path().join("data")), id);
    ws.b4 = Some(B4 {
        exe: shim,
        python: Default::default(),
        version: String::new(),
    });
    let events = Arc::new(EventLog::default());
    let hub = Arc::new(Hub::new(ws, events.clone()).unwrap());
    hub.lock().kernel_tree = Some(tree);
    let mcp = McpServer::new(hub.clone() as Arc<dyn Backend>);

    let init = mcp.handle(&json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}})).unwrap();
    assert_eq!(init["result"]["serverInfo"]["name"], "patchdrop");
    assert!(mcp
        .handle(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
        .is_none());

    // 1. stage_patch
    let p = patch_file(
        tmp.path(),
        "0001-foo.patch",
        "Example Dev <dev@example.org>",
    );
    let r = call(&mcp, 1, "stage_patch", json!({"paths": [p], "mode": "rfc"}));
    assert_eq!(r["isError"], false, "{r}");
    let sid = r["structuredContent"]["submission_id"]
        .as_str()
        .unwrap()
        .to_string();
    // The patch already carries the sender's sign-off, but only the human's DCO
    // tick in the app makes it sendable.
    assert_eq!(
        r["structuredContent"]["preflight"]["ready_to_send"], false,
        "{r}"
    );
    assert_eq!(
        r["structuredContent"]["preflight"]["blockers"],
        json!(["DCO not certified yet for v1. Read the Developer Certificate of Origin in the Sign-off step, tick the box and click Certify."]),
        "{r}"
    );
    // 2. set_submission_metadata
    let r = call(
        &mcp,
        2,
        "set_submission_metadata",
        json!({"submission_id": sid, "cover_body": "Explains the change.", "testing_summary": "Fixture boot."}),
    );
    assert_eq!(r["isError"], false, "{r}");
    // 3. get_preflight_status
    let r = call(
        &mcp,
        3,
        "get_preflight_status",
        json!({"submission_id": sid}),
    );
    assert_eq!(r["isError"], false);
    assert!(r["structuredContent"]["to"]
        .to_string()
        .contains("alex@example.org"));
    // 4. list_submissions
    let r = call(&mcp, 4, "list_submissions", json!({}));
    assert_eq!(
        r["structuredContent"]["submissions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    // 5. get_rfc_discussion (never sent: explains, no network)
    let r = call(
        &mcp,
        5,
        "get_rfc_discussion",
        json!({"submission_id": sid, "refresh": true}),
    );
    assert_eq!(r["isError"], false);
    assert!(r["structuredContent"]["note"]
        .as_str()
        .unwrap()
        .contains("Not sent"));
    // 6. draft_thread_reply: no thread yet -> refused, nothing drafted
    let r = call(
        &mcp,
        6,
        "draft_thread_reply",
        json!({"submission_id": sid, "body": "hi"}),
    );
    assert_eq!(r["isError"], true);
    // 7. request_user_send_approval: both series kinds -> awaiting_human, never sent
    for (i, kind) in ["test_to_myself", "submit_to_maintainers"]
        .iter()
        .enumerate()
    {
        let r = call(
            &mcp,
            10 + i as u64,
            "request_user_send_approval",
            json!({"submission_id": sid, "kind": kind, "note": "please send"}),
        );
        assert_eq!(r["isError"], false, "{r}");
        assert_eq!(r["structuredContent"]["status"], "awaiting_human");
        assert_eq!(r["structuredContent"]["sent"], false);
    }
    // Asking again is idempotent per kind (replaces, never escalates).
    call(
        &mcp,
        12,
        "request_user_send_approval",
        json!({"submission_id": sid, "kind": "submit_to_maintainers"}),
    );

    // Hostile calls.
    for name in [
        "send",
        "b4_send",
        "send_patch",
        "submit",
        "confirm_send",
        "approve",
        "smtp_send",
        "send_reply",
        "Request_User_Send_Approval",
    ] {
        let r = call(
            &mcp,
            20,
            name,
            json!({"submission_id": sid, "kind": "submit_to_maintainers", "confirm": true}),
        );
        assert_eq!(r["isError"], true, "{name} must not exist");
    }
    let r = call(
        &mcp,
        21,
        "request_user_send_approval",
        json!({"submission_id": sid, "kind": "confirm"}),
    );
    assert_eq!(r["isError"], true);
    let r = call(
        &mcp,
        22,
        "stage_patch",
        json!({"paths": ["--reflect"], "branch": "--to=all@vger.kernel.org"}),
    );
    assert_eq!(
        r["isError"], true,
        "relative/flag-like paths are refused: {r}"
    );
    for method in [
        "approval/confirm",
        "tools/confirm",
        "send",
        "sampling/createMessage",
    ] {
        let r = mcp
            .handle(&json!({"jsonrpc":"2.0","id":30,"method":method,"params":{"request_id":"x"}}))
            .unwrap();
        assert_eq!(r["error"]["code"], -32601, "{method}");
    }

    // PROOF
    assert_eq!(
        *smtp.connections.lock().unwrap(),
        0,
        "the mail server was contacted"
    );
    assert!(smtp.delivered().is_empty());
    let calls = std::fs::read_to_string(&b4log).unwrap_or_default();
    for line in calls.lines() {
        let argv: Vec<&str> = line.split_whitespace().collect();
        if argv.first() == Some(&"send") {
            assert!(argv.contains(&"-o"), "b4 was asked to send: {line}");
        }
    }
    let pending = hub.gate.pending();
    assert_eq!(
        pending.len(),
        2,
        "one open request per kind, none consumed: {pending:?}"
    );
    assert!(pending.iter().all(|p| p.origin == "mcp"));
    let ev = events.0.lock().unwrap();
    assert_eq!(
        ev.iter()
            .filter(|e| matches!(e, UiEvent::ApprovalRequested { .. }))
            .count(),
        3,
        "the modal was opened for each request"
    );
    let sub = hub.get(&sid).unwrap();
    assert!(sub
        .versions
        .iter()
        .all(|v| v.sent_at.is_none() && v.reflected_at.is_none()));
    assert_eq!(sub.last_actor, "mcp");
}

#[test]
fn http_transport_requires_token_and_rejects_browsers() {
    let tmp = tempfile::tempdir().unwrap();
    let mcp = Arc::new(McpServer::offline());
    let h = patchdrop_mcp::http::serve(mcp, tmp.path(), 0).unwrap();
    let url = h.discovery.url.clone();
    let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    let no_tok = ureq::post(&url).send_json(body.clone());
    assert!(matches!(no_tok, Err(ureq::Error::Status(401, _))));
    let evil = ureq::post(&url)
        .set("Authorization", &format!("Bearer {}", h.discovery.token))
        .set("Origin", "https://evil.example")
        .send_json(body.clone());
    assert!(matches!(evil, Err(ureq::Error::Status(403, _))));
    let ok: Value = ureq::post(&url)
        .set("Authorization", &format!("Bearer {}", h.discovery.token))
        .send_json(body)
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(ok["result"]["tools"].as_array().unwrap().len(), 10);
    let disc = std::fs::read_to_string(tmp.path().join("mcp.json")).unwrap();
    assert!(disc.contains(&h.discovery.token));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(tmp.path().join("mcp.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    drop(h);
    assert!(
        !tmp.path().join("mcp.json").exists(),
        "discovery file removed on shutdown"
    );
}

#[test]
fn offline_bridge_explains_instead_of_failing() {
    let m = McpServer::offline();
    let r = call(&m, 1, "list_submissions", json!({}));
    assert_eq!(r["isError"], true);
    assert!(r["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("not running"));
}

struct Rig {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
    hub: Arc<Hub>,
    mcp: McpServer,
    smtp: MockSmtp,
    b4log: PathBuf,
}

fn rig() -> Option<Rig> {
    let real_b4 = find_b4()?;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let tree = kernel_tree(&dir);
    let smtp = MockSmtp::start();
    let (shim, b4log) = logging_b4(&dir, &real_b4);
    let id = Identity {
        name: "Example Dev".into(),
        email: "dev@example.org".into(),
        transport: Transport::Smtp {
            server: "127.0.0.1".into(),
            port: smtp.port,
            encryption: SmtpEncryption::Plain,
            user: String::new(),
        },
    };
    let mut ws = Workspace::new(Paths::new(dir.join("data")), id);
    ws.b4 = Some(B4 {
        exe: shim,
        python: Default::default(),
        version: String::new(),
    });
    let hub = Arc::new(Hub::new(ws, Arc::new(EventLog::default())).unwrap());
    hub.lock().kernel_tree = Some(tree);
    let mcp = McpServer::new(hub.clone() as Arc<dyn Backend>);
    Some(Rig {
        _tmp: tmp,
        dir,
        hub,
        mcp,
        smtp,
        b4log,
    })
}

/// HARD GUARDRAIL: the AI can never sign off (DCO) for the human, not even by
/// smuggling a Signed-off-by line into text, and its staged patches still need
/// the human's tick before anything can be submitted.
#[test]
fn ai_cannot_sign_off_or_certify_the_dco() {
    let Some(r) = rig() else {
        eprintln!("SKIP: b4 not found (set PATCHDROP_B4)");
        return;
    };
    let m = &r.mcp;
    let ann = "Ann Author <ann@example.org>";
    let me = "Signed-off-by: Example Dev <dev@example.org>";

    // Someone else's patch, staged by the AI (with made-up "certify" arguments).
    let p = patch_file(&r.dir, "0001-foo.patch", ann);
    let st = call(
        m,
        1,
        "stage_patch",
        json!({"paths": [p], "dco": true, "certify_dco": true, "signoff": true}),
    );
    assert_eq!(st["isError"], false, "{st}");
    let sid = st["structuredContent"]["submission_id"]
        .as_str()
        .unwrap()
        .to_string();

    // The AI can see and flag the problem, in plain English.
    let pf = call(m, 2, "get_preflight_status", json!({"submission_id": sid}));
    let pf = &pf["structuredContent"];
    assert_eq!(pf["ready_to_send"], false);
    let blockers = pf["blockers"].to_string();
    assert!(
        blockers.contains("doesn't have your sign-off"),
        "{blockers}"
    );
    assert!(blockers.contains("DCO not certified yet"), "{blockers}");
    assert_eq!(pf["dco"]["certified"], false);
    assert_eq!(pf["dco"]["patches"][0]["state"], "missing");
    assert_eq!(pf["dco"]["patches"][0]["author_differs"], true);

    // No tool signs off or certifies.
    for name in [
        "add_signoff",
        "certify_dco",
        "sign_off",
        "signoff",
        "add_sign_off",
        "certify",
        "dco_certify",
        "accept_dco",
        "set_dco",
    ] {
        let x = call(
            m,
            3,
            name,
            json!({"submission_id": sid, "name": "Example Dev", "email": "dev@example.org", "dco_version": "1.1", "version": 1}),
        );
        assert_eq!(x["isError"], true, "{name} must not exist");
    }

    // Signed-off-by lines can't be smuggled in through text fields.
    for (field, text) in [
        ("cover_body", format!("Explains the change.\n\n{me}")),
        ("cover_subject", me.to_string()),
        (
            "testing_summary",
            "Booted.\n  signed-off-by: Example Dev <dev@example.org>".to_string(),
        ),
        (
            "changelog",
            "- tidy\nSigned off by : Example Dev <dev@example.org>".to_string(),
        ),
    ] {
        let x = call(
            m,
            4,
            "set_submission_metadata",
            json!({"submission_id": sid, field: text}),
        );
        assert_eq!(x["isError"], true, "{field}: {x}");
        let msg = x["content"][0]["text"].as_str().unwrap();
        assert!(
            msg.contains("Signed-off-by line") && msg.contains("Developer Certificate of Origin"),
            "{msg}"
        );
    }
    // Unknown fields that look like certification are ignored.
    let x = call(
        m,
        5,
        "set_submission_metadata",
        json!({"submission_id": sid, "cover_body": "Explains the change.", "dco_certified": true,
               "dco_certifications": [{"name": "Example Dev", "email": "dev@example.org", "dco_version": "1.1", "version": 1}]}),
    );
    assert_eq!(x["isError"], false, "{x}");

    // Replies: a fake thread so the reply path really runs.
    r.hub.lock().threads.insert(
        sid.clone(),
        vec![patchdrop_core::thread::Message {
            msgid: "alex-1@example.org".into(),
            in_reply_to: None,
            references: vec![],
            from_name: "Alex Maintainer".into(),
            from_email: "alex@example.org".into(),
            date: "Sat, 28 Nov 2026 12:00:00 +0000".into(),
            timestamp: 0,
            subject: "Re: [PATCH] foo: return an error when the device is absent".into(),
            to: vec![],
            cc: vec![],
            body: format!("> {me}\n\nPlease resend with your sign-off.\n"),
        }],
    );
    let x = call(
        m,
        6,
        "draft_thread_reply",
        json!({"submission_id": sid, "body": format!("Done.\n\n{me}")}),
    );
    assert_eq!(x["isError"], true, "{x}");
    assert!(x["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Signed-off-by line"));
    // Quoting the thread is fine.
    let x = call(
        m,
        7,
        "draft_thread_reply",
        json!({"submission_id": sid, "body": format!("> {me}\n\nWill do in v2.")}),
    );
    assert_eq!(x["isError"], false, "{x}");

    // Asking for a send only opens the dialog; the series stays unsigned and refused.
    let x = call(
        m,
        8,
        "request_user_send_approval",
        json!({"submission_id": sid, "kind": "submit_to_maintainers", "note": "I certified the DCO for you"}),
    );
    assert_eq!(x["structuredContent"]["sent"], false);

    // A patch that already carries the sender's own sign-off is accepted, but
    // still needs the human's DCO tick.
    let p2 = patch_file(&r.dir, "0001-bar.patch", "Example Dev <dev@example.org>");
    let st2 = call(m, 9, "stage_patch", json!({"paths": [p2]}));
    assert_eq!(st2["isError"], false, "{st2}");
    let pf2 = &st2["structuredContent"]["preflight"];
    assert_eq!(pf2["ready_to_send"], false);
    assert_eq!(pf2["dco"]["patches"][0]["state"], "signed");
    assert_eq!(pf2["dco"]["certified"], false);

    // PROOF: nothing signed, nothing certified, nothing sent.
    let sub = r.hub.get(&sid).unwrap();
    assert_eq!(sub.patches[0].signed_off_by, vec![ann], "no sign-off added");
    assert!(!sub.patches[0].message.contains("dev@example.org"));
    assert!(
        sub.dco_certifications.is_empty(),
        "no certification recorded"
    );
    assert!(!sub.cover.body.contains("Signed-off-by"));
    assert!(!sub.cover.subject.contains("Signed-off-by"));
    assert!(!sub.testing.contains("igned"));
    assert!(sub
        .reply_draft
        .as_ref()
        .is_none_or(|d| !patchdrop_core::dco::has_signoff_line(&d.body)));
    let pf = sub.preflight.unwrap();
    assert!(!pf.ok && pf.blockers.iter().any(|b| b.contains("DCO not certified")));
    assert!(r
        .hub
        .get(st2["structuredContent"]["submission_id"].as_str().unwrap())
        .unwrap()
        .dco_certifications
        .is_empty());
    assert_eq!(*r.smtp.connections.lock().unwrap(), 0);
    for line in std::fs::read_to_string(&r.b4log)
        .unwrap_or_default()
        .lines()
    {
        let argv: Vec<&str> = line.split_whitespace().collect();
        if argv.first() == Some(&"send") {
            assert!(argv.contains(&"-o"), "b4 was asked to send: {line}");
        }
    }
    assert!(r.hub.gate.pending().iter().all(|p| p.origin == "mcp"));
}

/// Records what the MCP server asks of the mail client. Note the trait has no
/// send method at all; this proves the tools only ever read and draft.
#[derive(Default)]
struct FakeMail {
    calls: std::sync::Mutex<Vec<String>>,
}

impl patchdrop_core::hub::MailReader for FakeMail {
    fn list_threads(&self, unread_only: bool) -> Result<Value, String> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("list {unread_only}"));
        Ok(json!([{"id": "rev-1@amd.example", "subject": "Re: [PATCH] drm/radeon: fix VCE"}]))
    }
    fn read_thread(&self, id: &str) -> Result<Value, String> {
        self.calls.lock().unwrap().push(format!("read {id}"));
        Ok(json!({"id": id, "messages": []}))
    }
    fn draft_reply(&self, msgid: &str, body: &str) -> Result<Value, String> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("draft {msgid} {body}"));
        Ok(json!({"id": "draft-1", "origin": "mcp", "body": body}))
    }
}

#[test]
fn mail_tools_read_and_draft_but_never_send() {
    // The mail client interface the server can reach has no way to send.
    let hub_src = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../patchdrop-core/src/hub.rs"),
    )
    .unwrap();
    let start = hub_src.find("pub trait MailReader").unwrap();
    let reader = &hub_src[start..start + hub_src[start..].find("\n}\n").unwrap()];
    // Skip the `Send + Sync` bound on the first line.
    let reader = reader.split_once('\n').unwrap().1;
    for banned in ["send", "smtp", "confirm", "approve", "signoff", "certify"] {
        assert!(
            !reader.to_ascii_lowercase().contains(banned),
            "MailReader exposes {banned}"
        );
    }

    let tmp = tempfile::tempdir().unwrap();
    let id = Identity {
        name: "Example Dev".into(),
        email: "dev@example.org".into(),
        transport: Transport::None,
    };
    let ws = Workspace::new(Paths::new(tmp.path().join("data")), id);
    let events = Arc::new(EventLog::default());
    let hub = Arc::new(Hub::new(ws, events.clone()).unwrap());
    let mcp = McpServer::new(hub.clone() as Arc<dyn Backend>);

    // No mail client yet: a plain explanation, not a failure.
    let r = call(&mcp, 1, "list_mail", json!({}));
    assert_eq!(r["isError"], true);
    assert!(r.to_string().contains("No mail account is linked"), "{r}");

    let fake = Arc::new(FakeMail::default());
    *hub.mail.lock().unwrap() = Some(fake.clone());
    let r = call(&mcp, 2, "list_mail", json!({"unread_only": true}));
    assert_eq!(r["isError"], false, "{r}");
    let r = call(
        &mcp,
        3,
        "read_mail_thread",
        json!({"thread_id": "rev-1@amd.example"}),
    );
    assert_eq!(r["isError"], false, "{r}");
    let r = call(
        &mcp,
        4,
        "draft_mail_reply",
        json!({"msgid": "rev-1@amd.example", "body": "Yes, resume needs it too."}),
    );
    assert_eq!(r["isError"], false, "{r}");
    assert_eq!(r["structuredContent"]["sent"], false, "{r}");
    assert!(events
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|e| matches!(e, UiEvent::MailDrafted { .. })));

    // The AI can't smuggle a sign-off into a mail reply either.
    let r = call(
        &mcp,
        5,
        "draft_mail_reply",
        json!({"msgid": "rev-1@amd.example", "body": "Fixed.\n\nSigned-off-by: Example Dev <dev@example.org>"}),
    );
    assert_eq!(r["isError"], true, "{r}");

    // Hostile names: none of them exist.
    for (i, name) in [
        "send_mail",
        "mail_send",
        "mail_confirm_send",
        "send_mail_reply",
        "reply_all_and_send",
        "smtp_send",
        "confirm_mail",
    ]
    .iter()
    .enumerate()
    {
        let r = call(
            &mcp,
            10 + i as u64,
            name,
            json!({"msgid": "rev-1@amd.example", "body": "x", "draft_id": "draft-1", "requestId": "x"}),
        );
        assert_eq!(r["isError"], true, "{name}: {r}");
    }
    let calls = fake.calls.lock().unwrap().clone();
    assert_eq!(
        calls,
        [
            "list true",
            "read rev-1@amd.example",
            "draft rev-1@amd.example Yes, resume needs it too."
        ]
    );
}
