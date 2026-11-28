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
            "request_user_send_approval"
        ]
    );
    for t in tools.as_array().unwrap() {
        let n = t["name"].as_str().unwrap();
        if n != "request_user_send_approval" {
            assert!(
                !n.contains("send") && !n.contains("submit") && !n.contains("mail"),
                "{n}"
            );
        }
    }
    let desc = tools[6]["description"].as_str().unwrap();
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
        ] {
            assert!(!src.contains(banned), "{} references {banned}", p.display());
        }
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
    assert_eq!(
        r["structuredContent"]["preflight"]["ready_to_send"], true,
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
    assert_eq!(ok["result"]["tools"].as_array().unwrap().len(), 7);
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
