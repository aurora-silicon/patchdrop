//! PatchDrop's Model Context Protocol server.
//!
//! SAFETY GUARDRAIL: this server can stage, describe and draft, but it can
//! never send mail. It only holds an `Arc<dyn Backend>`, and `Backend` has no
//! send method; the strongest tool, `request_user_send_approval`, opens the
//! app's confirmation modal and returns at once. Sending needs a human click
//! in the app. This crate is built against `patchdrop-core` without its `send`
//! feature, so the send code isn't even compiled when it is built on its own.

use patchdrop_core::approval::SendKind;
use patchdrop_core::hub::{Backend, Metadata};
use patchdrop_core::patch::Mode;
use patchdrop_core::workspace::StageRequest;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;

pub const PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
pub const SERVER_NAME: &str = "patchdrop";

pub const INSTRUCTIONS: &str = "PatchDrop helps a human submit Linux kernel patches and RFCs. \
You can stage patches, fill in the cover letter and testing notes, read review threads and draft replies. \
You cannot send anything: request_user_send_approval only opens a confirmation dialog in the PatchDrop app, \
and the human decides there. Never claim something was sent unless the user confirms they clicked Send. \
You cannot sign off patches either: the Signed-off-by line certifies the Developer Certificate of Origin, which the human \
does themselves in the app's Sign-off step for every version. Text containing a Signed-off-by line is refused; \
get_preflight_status tells you when a sign-off or the DCO certification is still missing so you can point the user to it.";

/// The tools (seven for submissions, three read/draft-only for mail). Kept as data so the guardrail test can inspect them.
pub fn tools() -> Value {
    json!([
        {
            "name": "stage_patch",
            "title": "Stage patches in PatchDrop",
            "description": "Load .patch files, a folder of them, or a local git branch into PatchDrop, bring it to the front, and run the automatic checks (style, sign-off, recipients). Nothing is sent.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "paths": {"type": "array", "items": {"type": "string"}, "description": "Absolute paths of .patch files or folders containing them."},
                    "branch": {"type": "string", "description": "Name of a local branch in kernel_tree to stage instead of files."},
                    "kernel_tree": {"type": "string", "description": "Absolute path of the kernel source tree. Defaults to the one set in PatchDrop."},
                    "base": {"type": "string", "description": "Commit or branch the patches are based on (auto-detected if omitted)."},
                    "mode": {"type": "string", "enum": ["patch", "rfc"], "description": "'patch' for a fix ([PATCH]), 'rfc' for a design proposal ([RFC PATCH])."}
                }
            },
            "annotations": {"readOnlyHint": false, "destructiveHint": false, "openWorldHint": false}
        },
        {
            "name": "set_submission_metadata",
            "title": "Fill in cover letter and notes",
            "description": "Set the cover letter title/body, PATCH vs RFC mode, the subject's tree keyword, the testing summary, or the 'changes in this version' notes of a staged submission. The human sees the changes in the app. Nothing is sent. Signed-off-by lines are refused: only the human signs off.",
            "inputSchema": {
                "type": "object",
                "required": ["submission_id"],
                "properties": {
                    "submission_id": {"type": "string"},
                    "mode": {"type": "string", "enum": ["patch", "rfc"]},
                    "subject_prefix": {"type": "string", "description": "Keywords after PATCH in every subject, usually the target tree: 'net' gives [PATCH net 1/2], 'wireless' gives [PATCH wireless]. An empty string clears them."},
                    "cover_subject": {"type": "string", "description": "Cover letter title, e.g. 'drm/amdgpu: fix GFX7 on eGPUs'."},
                    "cover_body": {"type": "string", "description": "Plain-English explanation: the problem, the approach and trade-offs."},
                    "testing_summary": {"type": "string", "description": "What was tested and on which hardware."},
                    "changelog": {"type": "string", "description": "For v2+: what changed since the previous version, one item per line."}
                }
            },
            "annotations": {"readOnlyHint": false, "destructiveHint": false, "openWorldHint": false}
        },
        {
            "name": "get_preflight_status",
            "title": "Check a submission",
            "description": "Plain-English results of the style, sign-off and recipient checks for a staged submission, plus the detected To/Cc recipients. 'dco' shows each patch's sign-off state and whether the human has certified the Developer Certificate of Origin for this version (only they can, in the app).",
            "inputSchema": {"type": "object", "required": ["submission_id"], "properties": {"submission_id": {"type": "string"}}},
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "list_submissions",
            "title": "List submissions",
            "description": "All patches and RFCs in PatchDrop with their review status, CI/bot results, collected approval tags and unread replies.",
            "inputSchema": {"type": "object", "properties": {}},
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "get_rfc_discussion",
            "title": "Read the review discussion",
            "description": "The cleaned-up mailing list discussion of a submission: messages in order, inline review comments pinned to the code they quote, questions and suggestions, and collected Reviewed-by/Acked-by/Tested-by tags. Use refresh=true to download new replies from lore.kernel.org.",
            "inputSchema": {"type": "object", "required": ["submission_id"], "properties": {"submission_id": {"type": "string"}, "refresh": {"type": "boolean"}}},
            "annotations": {"readOnlyHint": true, "openWorldHint": true}
        },
        {
            "name": "draft_thread_reply",
            "title": "Draft a reply",
            "description": "Put a plain-text reply into PatchDrop's reply box for the human to review and edit. PatchDrop wraps it at 75 columns and threads it correctly. To answer point by point, include the quoted lines ('> ...') you are answering. Nothing is sent.",
            "inputSchema": {
                "type": "object",
                "required": ["submission_id", "body"],
                "properties": {
                    "submission_id": {"type": "string"},
                    "body": {"type": "string"},
                    "in_reply_to": {"type": "string", "description": "Message-ID being answered (defaults to the newest message from someone else)."}
                }
            },
            "annotations": {"readOnlyHint": false, "destructiveHint": false, "openWorldHint": false}
        },
        {
            "name": "list_mail",
            "title": "List kernel mail",
            "description": "Read the user's kernel-mail inbox in PatchDrop: replies to their patches, review requests, threads they are Cc'd on, CI bots, merged with lore.kernel.org. Read only.",
            "inputSchema": {"type": "object", "properties": {"unread_only": {"type": "boolean"}}},
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "read_mail_thread",
            "title": "Read a mail thread",
            "description": "Read one kernel-mail thread (by its id from list_mail, or any Message-ID in it). Read only.",
            "inputSchema": {"type": "object", "required": ["thread_id"], "properties": {"thread_id": {"type": "string"}}},
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        },
        {
            "name": "draft_mail_reply",
            "title": "Draft a mail reply",
            "description": "Create a list-correct reply draft (plain text, quoted, threaded, from the user's chosen address) to a message in the inbox, with your text under the quote. The draft waits in PatchDrop; only the human can send it. Nothing is sent.",
            "inputSchema": {"type": "object", "required": ["msgid", "body"], "properties": {"msgid": {"type": "string"}, "body": {"type": "string"}}},
            "annotations": {"readOnlyHint": false, "destructiveHint": false, "openWorldHint": false}
        },
        {
            "name": "request_user_send_approval",
            "title": "Ask the human to review and send",
            "description": "Open PatchDrop's confirmation dialog so the HUMAN can review exactly what will be sent and decide whether to click Send. This does NOT send anything and returns immediately; you will not get the human's decision. kind: 'test_to_myself' (a copy only to the user's own inbox), 'submit_to_maintainers', or 'thread_reply'.",
            "inputSchema": {
                "type": "object",
                "required": ["submission_id", "kind"],
                "properties": {
                    "submission_id": {"type": "string"},
                    "kind": {"type": "string", "enum": ["test_to_myself", "submit_to_maintainers", "thread_reply"]},
                    "note": {"type": "string", "description": "Short note shown to the human in the dialog."}
                }
            },
            "annotations": {"readOnlyHint": false, "destructiveHint": false, "openWorldHint": false}
        }
    ])
}

pub struct McpServer {
    backend: Option<Arc<dyn Backend>>,
}

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(|x| x.as_str()).map(str::to_string)
}

fn mode(v: &Value) -> Result<Option<Mode>, String> {
    match v.get("mode").and_then(|x| x.as_str()) {
        None => Ok(None),
        Some("patch") => Ok(Some(Mode::Patch)),
        Some("rfc") => Ok(Some(Mode::Rfc)),
        Some(o) => Err(format!("mode must be 'patch' or 'rfc', not '{o}'")),
    }
}

fn req_id(v: &Value) -> Result<String, String> {
    s(v, "submission_id")
        .filter(|x| !x.is_empty())
        .ok_or_else(|| "submission_id is required".to_string())
}

impl McpServer {
    pub fn new(backend: Arc<dyn Backend>) -> Self {
        Self {
            backend: Some(backend),
        }
    }
    /// A server with no app behind it (the stdio bridge when PatchDrop isn't running).
    pub fn offline() -> Self {
        Self { backend: None }
    }

    /// Handle one JSON-RPC message. Returns None for notifications.
    pub fn handle(&self, msg: &Value) -> Option<Value> {
        let id = msg.get("id").cloned();
        let method = msg.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let id = id?; // notifications (initialized, cancelled...) need no answer
        let result = match method {
            "initialize" => {
                let asked = msg["params"]["protocolVersion"]
                    .as_str()
                    .unwrap_or(PROTOCOL_VERSIONS[0]);
                let v = if PROTOCOL_VERSIONS.contains(&asked) {
                    asked
                } else {
                    PROTOCOL_VERSIONS[0]
                };
                Ok(json!({
                    "protocolVersion": v,
                    "capabilities": {"tools": {"listChanged": false}},
                    "serverInfo": {"name": SERVER_NAME, "title": "PatchDrop", "version": env!("CARGO_PKG_VERSION")},
                    "instructions": INSTRUCTIONS
                }))
            }
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({"tools": tools()})),
            "tools/call" => {
                let name = msg["params"]["name"].as_str().unwrap_or("");
                let args = msg["params"].get("arguments").cloned().unwrap_or(json!({}));
                Ok(self.call(name, &args))
            }
            "resources/list" => Ok(json!({"resources": []})),
            "prompts/list" => Ok(json!({"prompts": []})),
            _ => Err((-32601, format!("Method not found: {method}"))),
        };
        Some(match result {
            Ok(r) => json!({"jsonrpc": "2.0", "id": id, "result": r}),
            Err((code, m)) => {
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": m}})
            }
        })
    }

    fn call(&self, name: &str, args: &Value) -> Value {
        let out = match &self.backend {
            None if tools().as_array().unwrap().iter().any(|t| t["name"] == name) => {
                Err("PatchDrop is not running. Ask the user to open the PatchDrop app, then try again.".to_string())
            }
            None => Err(format!("Unknown tool '{name}'")),
            Some(b) => self.dispatch(b.as_ref(), name, args),
        };
        match out {
            Ok(v) => json!({
                "content": [{"type": "text", "text": serde_json::to_string_pretty(&v).unwrap_or_default()}],
                "structuredContent": v,
                "isError": false
            }),
            Err(e) => json!({"content": [{"type": "text", "text": e}], "isError": true}),
        }
    }

    fn dispatch(&self, b: &dyn Backend, name: &str, a: &Value) -> Result<Value, String> {
        let e = |x: patchdrop_core::workspace::CoreError| x.to_string();
        match name {
            "stage_patch" => {
                let paths: Vec<PathBuf> = a.get("paths").and_then(|p| p.as_array()).map(|v| v.iter().filter_map(|x| x.as_str()).map(PathBuf::from).collect()).unwrap_or_default();
                let branch = s(a, "branch");
                if paths.is_empty() && branch.is_none() {
                    return Err("Give 'paths' (patch files or folders) or 'branch'.".into());
                }
                for p in &paths {
                    if !p.is_absolute() {
                        return Err(format!("'{}' must be an absolute path", p.display()));
                    }
                }
                let req = StageRequest {
                    paths,
                    kernel_tree: s(a, "kernel_tree").map(PathBuf::from),
                    branch,
                    base: s(a, "base"),
                    mode: mode(a)?.unwrap_or_default(),
                };
                let sub = b.stage_patch(req, "mcp").map_err(e)?;
                let pf = b.get_preflight_status(&sub.id).map_err(e)?;
                Ok(json!({"submission_id": sub.id, "title": sub.title, "patches": sub.patches.len(), "preflight": pf,
                          "next": "Review the preflight results with the user. Use set_submission_metadata for the cover letter and testing notes."}))
            }
            "set_submission_metadata" => {
                let id = req_id(a)?;
                let meta = Metadata {
                    mode: mode(a)?,
                    cover_subject: s(a, "cover_subject"),
                    cover_body: s(a, "cover_body"),
                    testing: s(a, "testing_summary"),
                    changelog: s(a, "changelog"),
                    subject_extra: s(a, "subject_prefix")
                        .map(|v| v.split_whitespace().map(String::from).collect()),
                };
                let sub = b.set_submission_metadata(&id, meta, "mcp").map_err(e)?;
                Ok(json!({"submission_id": sub.id, "mode": sub.mode, "subject_prefix": sub.subject_extra.join(" "), "cover": sub.cover, "testing_summary": sub.testing, "updated": true}))
            }
            "get_preflight_status" => Ok(serde_json::to_value(b.get_preflight_status(&req_id(a)?).map_err(e)?).unwrap()),
            "list_submissions" => Ok(json!({"submissions": b.list_submissions()})),
            "get_rfc_discussion" => {
                let d = b.get_rfc_discussion(&req_id(a)?, a.get("refresh").and_then(|x| x.as_bool()).unwrap_or(false)).map_err(e)?;
                Ok(serde_json::to_value(d).unwrap())
            }
            "draft_thread_reply" => {
                let id = req_id(a)?;
                let body = s(a, "body").ok_or("body is required")?;
                let d = b.draft_thread_reply(&id, s(a, "in_reply_to").as_deref(), &body, "mcp").map_err(e)?;
                Ok(json!({"draft": d, "status": "drafted", "next": "The draft is in PatchDrop's reply box. The human reviews it and decides whether to send."}))
            }
            "list_mail" => b.list_mail(a.get("unread_only").and_then(|x| x.as_bool()).unwrap_or(false)).map_err(e),
            "read_mail_thread" => b.read_mail_thread(&s(a, "thread_id").ok_or("thread_id is required")?).map_err(e),
            "draft_mail_reply" => {
                let msgid = s(a, "msgid").ok_or("msgid is required")?;
                let body = s(a, "body").ok_or("body is required")?;
                let d = b.draft_mail_reply(&msgid, &body, "mcp").map_err(e)?;
                Ok(json!({"draft": d, "status": "drafted", "sent": false, "next": "The draft waits in PatchDrop's inbox. Only the human can send it, by clicking Send there."}))
            }
            "request_user_send_approval" => {
                let id = req_id(a)?;
                let kind = match a.get("kind").and_then(|k| k.as_str()) {
                    Some("test_to_myself") => SendKind::TestToMyself,
                    Some("submit_to_maintainers") => SendKind::SubmitToMaintainers,
                    Some("thread_reply") => SendKind::ThreadReply,
                    _ => return Err("kind must be test_to_myself, submit_to_maintainers or thread_reply".into()),
                };
                let r = b.request_user_send_approval(&id, kind, &s(a, "note").unwrap_or_default(), "mcp").map_err(e)?;
                Ok(json!({
                    "status": "awaiting_human",
                    "request_id": r.id,
                    "sent": false,
                    "message": "The confirmation dialog is open in PatchDrop. Nothing has been sent; only the human can send by clicking Send there."
                }))
            }
            other => Err(format!("Unknown tool '{other}'. PatchDrop's MCP server cannot send mail; ask the user to click Send in the app.")),
        }
    }
}

pub mod bridge;
pub mod http;
pub mod stdio;
