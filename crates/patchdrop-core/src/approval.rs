//! The human-in-the-loop send gate.
//!
//! Anything (UI button or MCP tool) may *request* a send. Only the desktop
//! app's confirmation modal can *confirm* one, and confirmation is the only way
//! to obtain a [`HumanApproval`], which every send function requires by value.
//!
//! `HumanApproval` has private fields, so it can only be built inside this
//! module, and `ApprovalGate::confirm` only exists when the crate is compiled
//! with the `send` feature. `patchdrop-mcp` depends on this crate *without*
//! that feature, so MCP code cannot even name the function that sends; CI
//! builds it standalone to prove that.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendKind {
    /// `b4 send --reflect`: delivered only to the user's own address.
    TestToMyself,
    /// `b4 send`: to the maintainers and lists.
    SubmitToMaintainers,
    /// A reply in a review thread.
    ThreadReply,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub id: String,
    pub submission_id: String,
    pub kind: SendKind,
    /// Who asked: "ui" or "mcp".
    pub origin: String,
    pub created: i64,
    /// Optional note from the requester shown in the modal.
    pub note: String,
}

/// Proof that a human clicked "Send" in the app for one specific request.
/// Deliberately not `Clone`, not `Serialize`, and not constructible outside this module.
#[derive(Debug)]
pub struct HumanApproval {
    request: ApprovalRequest,
    _seal: (),
}

impl HumanApproval {
    pub fn request(&self) -> &ApprovalRequest {
        &self.request
    }
}

/// Requests older than this can no longer be confirmed.
pub const APPROVAL_TTL_SECS: i64 = 30 * 60;

#[derive(Default)]
pub struct ApprovalGate {
    pending: Mutex<HashMap<String, ApprovalRequest>>,
}

impl ApprovalGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue a request for the human. Never sends anything.
    pub fn request(
        &self,
        submission_id: &str,
        kind: SendKind,
        origin: &str,
        note: &str,
    ) -> ApprovalRequest {
        let req = ApprovalRequest {
            id: format!("appr-{}", crate::util::random_id(12)),
            submission_id: submission_id.to_string(),
            kind,
            origin: origin.to_string(),
            created: crate::util::now(),
            note: note.chars().take(2000).collect(),
        };
        let mut g = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        // One open request per submission+kind: a new one replaces the old.
        g.retain(|_, r| !(r.submission_id == req.submission_id && r.kind == req.kind));
        g.insert(req.id.clone(), req.clone());
        req
    }

    pub fn get(&self, id: &str) -> Option<ApprovalRequest> {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(id)
            .cloned()
    }

    pub fn pending(&self) -> Vec<ApprovalRequest> {
        let mut v: Vec<_> = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        v.sort_by_key(|r| r.created);
        v
    }

    pub fn cancel(&self, id: &str) -> bool {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id)
            .is_some()
    }

    /// Called ONLY by the desktop app when the human clicks the modal's Send button.
    /// One-shot: the request is consumed.
    #[cfg(feature = "send")]
    pub fn confirm(&self, id: &str) -> Result<HumanApproval, String> {
        let req = self
            .pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(id)
            .ok_or_else(|| "This send request has already been used or cancelled.".to_string())?;
        if crate::util::now() - req.created > APPROVAL_TTL_SECS {
            return Err(
                "This send request expired. Review the series again and click Send.".into(),
            );
        }
        Ok(HumanApproval {
            request: req,
            _seal: (),
        })
    }
}

#[cfg(all(test, feature = "send"))]
mod tests {
    use super::*;

    #[test]
    fn confirm_is_one_shot() {
        let g = ApprovalGate::new();
        let r = g.request("s1", SendKind::TestToMyself, "mcp", "");
        assert!(g.confirm(&r.id).is_ok());
        assert!(g.confirm(&r.id).is_err(), "an approval can't be reused");
        assert!(g.confirm("appr-forged").is_err());
    }

    #[test]
    fn newer_request_replaces_older() {
        let g = ApprovalGate::new();
        let a = g.request("s1", SendKind::SubmitToMaintainers, "mcp", "");
        let b = g.request("s1", SendKind::SubmitToMaintainers, "ui", "");
        assert!(g.get(&a.id).is_none());
        assert!(g.get(&b.id).is_some());
    }
}
