//! The application core shared by the desktop UI and the MCP server.
//!
//! [`Backend`] is the surface the MCP server is given. It has no method that can
//! send mail; the strongest thing it can do is `request_send_approval`, which
//! opens the confirmation modal in the app and returns immediately.

use crate::approval::{ApprovalGate, ApprovalRequest, SendKind};
use crate::config::Identity;
use crate::lore::{merge_status, status_from_patchwork, LoreClient, PatchworkClient};
use crate::maintainers::{Field, Recipient};
use crate::model::*;
use crate::patch::Mode;
use crate::reply::{self, ReplyDraft};
use crate::thread::{build_view, HarvestedTrailer, Message, Status, ThreadView};
use crate::util::now;
use crate::workspace::{CoreError, Rendered, Result, StageRequest, Workspace};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// Events the UI listens to (Tauri events in the app, a log in tests).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UiEvent {
    /// Bring a submission to the front (after an MCP stage/metadata call).
    Focus {
        submission_id: String,
        view: String,
    },
    Changed {
        submission_id: String,
    },
    ReplyDrafted {
        submission_id: String,
        msgid: String,
    },
    /// An assistant drafted a reply in the mail inbox.
    MailDrafted {
        draft_id: String,
        thread_id: String,
    },
    /// Open the native send confirmation modal.
    ApprovalRequested {
        request: ApprovalRequest,
    },
}

pub trait UiSink: Send + Sync {
    fn emit(&self, e: UiEvent);
}

/// Records events; used by tests and the headless MCP bridge.
#[derive(Default)]
pub struct EventLog(pub Mutex<Vec<UiEvent>>);
impl UiSink for EventLog {
    fn emit(&self, e: UiEvent) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(e);
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Metadata {
    pub mode: Option<Mode>,
    pub cover_subject: Option<String>,
    pub cover_body: Option<String>,
    pub testing: Option<String>,
    pub changelog: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightReport {
    pub submission_id: String,
    pub title: String,
    pub mode: Mode,
    pub version: u32,
    pub ready_to_send: bool,
    pub summary: String,
    pub blockers: Vec<String>,
    pub tips: Vec<String>,
    pub autofixes: Vec<String>,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub patches: Vec<String>,
    /// Sign-off state per patch and whether the human certified the DCO for
    /// this version. Read-only: only the human can certify, in the app.
    pub dco: Option<crate::dco::DcoStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Discussion {
    pub submission_id: String,
    pub synced_at: i64,
    pub thread: Option<ThreadView>,
    pub pending_trailers: Vec<crate::thread::HarvestedTrailer>,
    pub note: Option<String>,
}

/// Read and draft access to the built-in mail client, provided by the app.
/// Deliberately read/draft only: there is no way to send through it.
pub trait MailReader: Send + Sync {
    /// Kernel-mail threads (JSON array, newest first).
    fn list_threads(&self, unread_only: bool) -> std::result::Result<serde_json::Value, String>;
    /// One thread with its messages.
    fn read_thread(&self, id: &str) -> std::result::Result<serde_json::Value, String>;
    /// Create a reply draft (quoted, threaded, From = the user's chosen address)
    /// with `body` under the quote. It waits in the app for the human.
    fn draft_reply(
        &self,
        msgid: &str,
        body: &str,
    ) -> std::result::Result<serde_json::Value, String>;
}

const NO_MAIL: &str = "No mail account is linked in PatchDrop yet (Mail accounts). lore.kernel.org threads for submissions are available through get_rfc_discussion.";

/// Everything an AI assistant may do. Note what is missing: sending.
pub trait Backend: Send + Sync {
    fn stage_patch(&self, req: StageRequest, actor: &str) -> Result<Submission>;
    fn set_submission_metadata(&self, id: &str, meta: Metadata, actor: &str) -> Result<Submission>;
    fn get_preflight_status(&self, id: &str) -> Result<PreflightReport>;
    fn list_submissions(&self) -> Vec<SubmissionSummary>;
    fn get_rfc_discussion(&self, id: &str, refresh: bool) -> Result<Discussion>;
    fn draft_thread_reply(
        &self,
        id: &str,
        msgid: Option<&str>,
        body: &str,
        actor: &str,
    ) -> Result<ReplyDraft>;
    fn request_user_send_approval(
        &self,
        id: &str,
        kind: SendKind,
        note: &str,
        actor: &str,
    ) -> Result<ApprovalRequest>;
    fn default_kernel_tree(&self) -> Option<PathBuf>;
    /// Kernel mail in the built-in inbox (read only).
    fn list_mail(&self, _unread_only: bool) -> Result<serde_json::Value> {
        Err(CoreError::Invalid(NO_MAIL.into()))
    }
    /// One mail thread (read only).
    fn read_mail_thread(&self, _id: &str) -> Result<serde_json::Value> {
        Err(CoreError::Invalid(NO_MAIL.into()))
    }
    /// Draft a reply to a mail message for the human to review.
    fn draft_mail_reply(
        &self,
        _msgid: &str,
        _body: &str,
        _actor: &str,
    ) -> Result<serde_json::Value> {
        Err(CoreError::Invalid(NO_MAIL.into()))
    }
}

pub struct HubState {
    pub ws: Workspace,
    pub store: Store,
    pub threads: HashMap<String, Vec<Message>>,
    pub kernel_tree: Option<PathBuf>,
}

pub struct Hub {
    /// The app's mail client, once it is set up (read/draft only).
    pub mail: Mutex<Option<Arc<dyn MailReader>>>,
    pub state: Mutex<HubState>,
    pub gate: ApprovalGate,
    pub ui: Arc<dyn UiSink>,
    pub lore: LoreClient,
    pub patchwork: Vec<PatchworkClient>,
}

fn not_found(id: &str) -> CoreError {
    CoreError::Invalid(format!(
        "No submission with id '{id}'. Use list_submissions to see them."
    ))
}

/// Whether the series already has a collected tag on every patch a reroll
/// adds it to: all of them for a tag on the cover letter, otherwise the patch
/// with the title it was given on.
fn carries(patches: &[PatchSummary], tag: &HarvestedTrailer) -> bool {
    let to: Vec<&PatchSummary> = patches
        .iter()
        .filter(|p| tag.patch_index.is_none() || p.title == tag.patch_title)
        .collect();
    !to.is_empty()
        && to.iter().all(|p| {
            crate::patch::trailer_block(&p.message)
                .iter()
                .filter_map(|l| crate::patch::parse_trailer(l))
                .any(|t| {
                    t.key.eq_ignore_ascii_case(&tag.trailer.key) && t.value == tag.trailer.value
                })
        })
}

impl Hub {
    pub fn new(ws: Workspace, ui: Arc<dyn UiSink>) -> Result<Self> {
        let store = Store::open(&ws.paths.store())?;
        Ok(Self {
            mail: Mutex::new(None),
            state: Mutex::new(HubState {
                ws,
                store,
                threads: HashMap::new(),
                kernel_tree: None,
            }),
            gate: ApprovalGate::new(),
            ui,
            lore: LoreClient::default(),
            patchwork: vec![
                PatchworkClient::kernel_org(),
                PatchworkClient::freedesktop(),
            ],
        })
    }

    pub fn lock(&self) -> std::sync::MutexGuard<'_, HubState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn get(&self, id: &str) -> Result<Submission> {
        self.lock()
            .store
            .get(id)
            .cloned()
            .ok_or_else(|| not_found(id))
    }

    pub fn save(&self, s: Submission) -> Result<()> {
        let id = s.id.clone();
        self.lock().store.upsert(s)?;
        self.ui.emit(UiEvent::Changed { submission_id: id });
        Ok(())
    }

    pub fn set_identity(&self, id: Identity) {
        self.lock().ws.identity = id;
    }

    /// Run a closure with the workspace and a mutable submission, then persist it.
    pub fn with_sub<T>(
        &self,
        id: &str,
        f: impl FnOnce(&Workspace, &mut Submission) -> Result<T>,
    ) -> Result<T> {
        let mut st = self.lock();
        let mut sub = st.store.get(id).cloned().ok_or_else(|| not_found(id))?;
        let r = f(&st.ws, &mut sub)?;
        sub.updated = now();
        st.store.upsert(sub)?;
        drop(st);
        self.ui.emit(UiEvent::Changed {
            submission_id: id.to_string(),
        });
        Ok(r)
    }

    pub fn set_recipient(
        &self,
        id: &str,
        email: &str,
        removed: Option<bool>,
        field: Option<Field>,
    ) -> Result<Submission> {
        self.with_sub(id, |_, s| {
            let r = s
                .recipients
                .iter_mut()
                .find(|r| r.email.eq_ignore_ascii_case(email))
                .ok_or_else(|| CoreError::Invalid(format!("{email} is not a recipient")))?;
            if let Some(x) = removed {
                r.removed = x;
            }
            if let Some(f) = field {
                r.field = f;
            }
            Ok(s.clone())
        })
    }

    pub fn add_recipient(&self, id: &str, r: Recipient) -> Result<Submission> {
        self.with_sub(id, |_, s| {
            if !s
                .recipients
                .iter()
                .any(|x| x.email.eq_ignore_ascii_case(&r.email))
            {
                s.recipients.push(r);
            }
            Ok(s.clone())
        })
    }

    pub fn rerun_preflight(&self, id: &str) -> Result<Submission> {
        self.with_sub(id, |ws, s| {
            ws.preflight(s)?;
            Ok(s.clone())
        })
    }

    pub fn render(&self, id: &str) -> Result<Vec<Rendered>> {
        let st = self.lock();
        let sub = st.store.get(id).cloned().ok_or_else(|| not_found(id))?;
        st.ws.render(&sub)
    }

    pub fn reroll(
        &self,
        id: &str,
        paths: Vec<PathBuf>,
        branch: Option<String>,
        changelog: &str,
    ) -> Result<Submission> {
        self.with_sub(id, |ws, s| {
            ws.reroll(s, &paths, branch.as_deref(), changelog)?;
            ws.preflight(s)?;
            Ok(s.clone())
        })
    }

    pub fn discard(&self, id: &str) -> Result<()> {
        let mut st = self.lock();
        if let Some(s) = st.store.get(id).cloned() {
            st.ws.discard(&s)?;
        }
        st.store.remove(id)?;
        Ok(())
    }

    /// Track a submission that was sent before (by Message-ID), e.g. from another machine.
    pub fn import_sent(&self, msgid: &str) -> Result<Submission> {
        let msgid = crate::lore::msgid_from_link(msgid);
        if msgid.is_empty() || !msgid.contains('@') {
            return Err(CoreError::Invalid(
                "Paste a lore.kernel.org link to the message (or its Message-ID).".into(),
            ));
        }
        let msgs = self.lore.fetch_thread(&msgid)?;
        let root = msgs
            .iter()
            .find(|m| m.msgid == msgid)
            .or(msgs.first())
            .cloned()
            .ok_or_else(|| CoreError::Invalid("Empty thread".into()))?;
        let (prefix, title) = crate::patch::parse_subject(&root.subject);
        let view = build_view(&msgs, &root.from_email);
        let sub = Submission {
            id: format!(
                "{}-{}",
                crate::util::slug(&view.subject),
                crate::util::random_id(5)
            ),
            title,
            mode: prefix.mode,
            version: prefix.version,
            status: view.status,
            created: root.timestamp,
            updated: now(),
            source: Source::Files { paths: vec![] },
            kernel_tree: PathBuf::new(),
            worktree: PathBuf::new(),
            branch: String::new(),
            base: String::new(),
            patches: vec![],
            cover: Default::default(),
            testing: String::new(),
            recipients: vec![],
            preflight: None,
            versions: vec![SentVersion {
                version: prefix.version,
                msgid: Some(msgid.clone()),
                sent_at: Some(root.timestamp),
                reflected_at: None,
                tip: None,
                base: None,
            }],
            pending_trailers: view.trailers.clone(),
            ci: view.ci.clone(),
            patchwork: None,
            unread: 0,
            human_replies: view.human_replies as u32,
            known_msgids: msgs.iter().map(|m| m.msgid.clone()).collect(),
            last_sync: now(),
            reply_draft: None,
            changelog: String::new(),
            range_diff: None,
            last_actor: "ui".into(),
            dco_certifications: vec![],
        };
        self.lock().threads.insert(sub.id.clone(), msgs);
        self.save(sub.clone())?;
        Ok(sub)
    }

    /// Pull the lore thread(s) and Patchwork state for a submission.
    pub fn sync(&self, id: &str) -> Result<Submission> {
        let sub = self.get(id)?;
        let ids = sub.all_msgids();
        if ids.is_empty() {
            return Ok(sub);
        }
        let mut all: Vec<Message> = Vec::new();
        let mut failure = None;
        for m in &ids {
            match self.lore.fetch_thread(m) {
                Ok(msgs) => {
                    for x in msgs {
                        if !all.iter().any(|y| y.msgid == x.msgid) {
                            all.push(x);
                        }
                    }
                }
                Err(e) => failure = Some(e),
            }
        }
        if all.is_empty() {
            // Every fetch failed, so this call learned nothing about the
            // thread: report that instead of replacing what was known (the
            // status, CI results and replies) with those of an empty thread.
            return Err(
                failure.map_or_else(|| CoreError::Invalid("Empty thread".into()), CoreError::Net)
            );
        }
        all.sort_by_key(|m| m.timestamp);
        let me = self.lock().ws.identity.email.clone();
        let view = build_view(&all, &me);
        let mut pw = None;
        if let Some(m) = sub.current_msgid() {
            for c in &self.patchwork {
                if let Ok(Some(s)) = c.lookup(m) {
                    pw = Some(s);
                    break;
                }
            }
        }
        self.lock().threads.insert(id.to_string(), all);
        self.with_sub(id, |_, s| {
            let current = s.version;
            // A version made since the last send (a reroll) isn't on the list
            // yet, and the thread is the older version's: it stays a draft.
            let unsent = !s
                .versions
                .iter()
                .any(|v| v.version == current && v.msgid.is_some());
            s.status = if unsent {
                Status::Draft
            } else {
                merge_status(
                    view.status,
                    pw.as_ref().and_then(|p| status_from_patchwork(&p.state)),
                )
            };
            s.ci = view.ci.clone();
            if let Some(p) = &pw {
                let st = match p.check.as_str() {
                    "success" => Some(crate::thread::CiState::Pass),
                    "warning" => Some(crate::thread::CiState::Warn),
                    "fail" => Some(crate::thread::CiState::Fail),
                    _ => None,
                };
                if let Some(state) = st {
                    s.ci.push(crate::thread::CiResult {
                        bot: "Patchwork checks".into(),
                        state,
                        summary: format!("Patchwork CI: {}", p.check),
                        msgid: String::new(),
                    });
                }
            }
            s.patchwork = pw.clone();
            // Only tags given on the latest sent version are pending for the next one.
            let latest_sent = s
                .versions
                .iter()
                .filter(|v| v.msgid.is_some())
                .map(|v| v.version)
                .max()
                .unwrap_or(current);
            for t in view
                .trailers
                .iter()
                .filter(|t| t.version == latest_sent || t.version == 0)
            {
                if !s
                    .pending_trailers
                    .iter()
                    .any(|p| p.trailer == t.trailer && p.patch_index == t.patch_index)
                {
                    s.pending_trailers.push(t.clone());
                }
            }
            if unsent {
                // The reroll already put these in the new version.
                s.pending_trailers.retain(|t| !carries(&s.patches, t));
            }
            s.human_replies = view.human_replies as u32;
            // Checked before by a version that didn't keep the Message-IDs:
            // nothing to compare with yet, so this check only notes them.
            let upgraded = s.known_msgids.is_empty() && s.last_sync > 0;
            for e in &view.entries {
                if s.known_msgids.contains(&e.msgid) {
                    continue;
                }
                s.known_msgids.push(e.msgid.clone());
                // Not the sender's own mail, nor a patch: the kernel.org relay
                // sends theirs from an address of its own.
                if !upgraded && !e.is_author && e.patch_index.is_none() {
                    s.unread += 1;
                }
            }
            s.last_sync = now();
            Ok(s.clone())
        })
    }

    pub fn thread_messages(&self, id: &str) -> Vec<Message> {
        self.lock().threads.get(id).cloned().unwrap_or_default()
    }

    pub fn mark_read(&self, id: &str) -> Result<()> {
        self.with_sub(id, |_, s| {
            s.unread = 0;
            Ok(())
        })
    }
}

impl Backend for Hub {
    fn default_kernel_tree(&self) -> Option<PathBuf> {
        self.lock().kernel_tree.clone()
    }

    fn list_mail(&self, unread_only: bool) -> Result<serde_json::Value> {
        let m = self.mail.lock().unwrap_or_else(|e| e.into_inner()).clone();
        m.ok_or_else(|| CoreError::Invalid(NO_MAIL.into()))?
            .list_threads(unread_only)
            .map_err(CoreError::Invalid)
    }

    fn read_mail_thread(&self, id: &str) -> Result<serde_json::Value> {
        let m = self.mail.lock().unwrap_or_else(|e| e.into_inner()).clone();
        m.ok_or_else(|| CoreError::Invalid(NO_MAIL.into()))?
            .read_thread(id)
            .map_err(CoreError::Invalid)
    }

    fn draft_mail_reply(&self, msgid: &str, body: &str, actor: &str) -> Result<serde_json::Value> {
        if actor != "ui" && crate::dco::has_signoff_line(body) {
            return Err(CoreError::Invalid(crate::dco::signoff_refusal("reply")));
        }
        let m = self.mail.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let d = m
            .ok_or_else(|| CoreError::Invalid(NO_MAIL.into()))?
            .draft_reply(msgid, body)
            .map_err(CoreError::Invalid)?;
        self.ui.emit(UiEvent::MailDrafted {
            draft_id: d
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .into(),
            thread_id: msgid.into(),
        });
        Ok(d)
    }

    fn stage_patch(&self, mut req: StageRequest, actor: &str) -> Result<Submission> {
        if req.kernel_tree.is_none() {
            req.kernel_tree = self.default_kernel_tree();
        }
        let sub = {
            let st = self.lock();
            let mut sub = st.ws.stage(&req)?;
            sub.last_actor = actor.to_string();
            // Preflight failures are reported, not fatal.
            if let Err(e) = st.ws.preflight(&mut sub) {
                let pf = sub.preflight.get_or_insert_with(Default::default);
                pf.blockers.push(format!("Checks could not run: {e}"));
            }
            sub
        };
        self.save(sub.clone())?;
        self.ui.emit(UiEvent::Focus {
            submission_id: sub.id.clone(),
            view: "compose".into(),
        });
        Ok(sub)
    }

    fn set_submission_metadata(&self, id: &str, meta: Metadata, actor: &str) -> Result<Submission> {
        if actor != "ui" {
            // Sign-offs are the human's own certification; text from an assistant can't carry one.
            for (field, v) in [
                ("cover letter title", &meta.cover_subject),
                ("cover letter", &meta.cover_body),
                ("testing summary", &meta.testing),
                ("changelog", &meta.changelog),
            ] {
                if v.as_deref().is_some_and(crate::dco::has_signoff_line) {
                    return Err(CoreError::Invalid(crate::dco::signoff_refusal(field)));
                }
            }
        }
        let s = self.with_sub(id, |ws, s| {
            if let Some(m) = meta.mode {
                s.mode = m;
            }
            if let Some(v) = meta.cover_subject {
                if s.patches.len() > 1 && !v.trim().is_empty() {
                    s.title = v.trim().to_string();
                }
                s.cover.subject = v;
            }
            if let Some(v) = meta.cover_body {
                s.cover.body = v;
            }
            if let Some(v) = meta.testing {
                s.testing = v;
            }
            if let Some(v) = meta.changelog {
                s.changelog = v;
            }
            s.last_actor = actor.to_string();
            if !s.worktree.as_os_str().is_empty() {
                ws.write_cover(s)?;
                // Cover-letter related blockers may have cleared.
                if s.preflight.is_some() {
                    let _ = ws.preflight(s);
                }
            }
            Ok(s.clone())
        })?;
        self.ui.emit(UiEvent::Focus {
            submission_id: id.to_string(),
            view: "compose".into(),
        });
        Ok(s)
    }

    fn get_preflight_status(&self, id: &str) -> Result<PreflightReport> {
        let s = self.get(id)?;
        let pf = s.preflight.clone().unwrap_or_default();
        let fmt = |f: Field| -> Vec<String> {
            s.active_recipients()
                .filter(|r| r.field == f)
                .map(|r| format!("{} ({})", crate::maintainers::format_address(r), r.reason))
                .collect()
        };
        Ok(PreflightReport {
            submission_id: s.id.clone(),
            title: s.title.clone(),
            mode: s.mode,
            version: s.version,
            ready_to_send: pf.ok,
            summary: pf.summary.clone(),
            blockers: pf.blockers.clone(),
            tips: pf
                .issues
                .iter()
                .map(|i| {
                    let loc = match (&i.file, i.line) {
                        (Some(f), Some(l)) => format!(" ({f}:{l})"),
                        _ => String::new(),
                    };
                    format!("{}{}: {}", i.title, loc, i.tip)
                })
                .collect(),
            autofixes: pf.autofixes.clone(),
            to: fmt(Field::To),
            cc: fmt(Field::Cc),
            patches: s
                .patches
                .iter()
                .map(|p| {
                    format!(
                        "{}. {} (+{} -{})",
                        p.index, p.title, p.insertions, p.deletions
                    )
                })
                .collect(),
            dco: pf.dco.clone(),
        })
    }

    fn list_submissions(&self) -> Vec<SubmissionSummary> {
        self.lock()
            .store
            .all()
            .iter()
            .map(SubmissionSummary::from)
            .collect()
    }

    fn get_rfc_discussion(&self, id: &str, refresh: bool) -> Result<Discussion> {
        let s = if refresh {
            self.sync(id)?
        } else {
            self.get(id)?
        };
        let msgs = self.thread_messages(id);
        let me = self.lock().ws.identity.email.clone();
        let note = if s.current_msgid().is_none() {
            Some("Not sent to the list yet, so there is no discussion. Send it (the user clicks Send in PatchDrop) and check back.".into())
        } else if msgs.is_empty() {
            Some("The discussion hasn't been downloaded yet; call again with refresh=true.".into())
        } else {
            None
        };
        Ok(Discussion {
            submission_id: id.to_string(),
            synced_at: s.last_sync,
            thread: (!msgs.is_empty()).then(|| build_view(&msgs, &me)),
            pending_trailers: s.pending_trailers.clone(),
            note,
        })
    }

    fn draft_thread_reply(
        &self,
        id: &str,
        msgid: Option<&str>,
        body: &str,
        actor: &str,
    ) -> Result<ReplyDraft> {
        if actor != "ui" && crate::dco::has_signoff_line(body) {
            return Err(CoreError::Invalid(crate::dco::signoff_refusal("reply")));
        }
        let msgs = self.thread_messages(id);
        if msgs.is_empty() {
            return Err(CoreError::Invalid("No discussion loaded for this submission; call get_rfc_discussion with refresh=true first.".into()));
        }
        let me = self.lock().ws.identity.email.clone();
        let parent = match msgid {
            Some(m) => msgs
                .iter()
                .find(|x| x.msgid == m.trim_matches(['<', '>']))
                .ok_or_else(|| CoreError::Invalid(format!("Message {m} is not in this thread")))?,
            // Default: the newest message that isn't ours.
            None => msgs
                .iter()
                .rev()
                .find(|m| !m.from_email.eq_ignore_ascii_case(&me))
                .unwrap_or(msgs.last().unwrap()),
        };
        let mut d = reply::draft_for(parent, &me);
        if body.contains("\n>") || body.starts_with('>') {
            // The caller wrote an interleaved reply with its own quotes.
            d.body = format!(
                "On {}, {} wrote:\n{}",
                parent.date,
                if parent.from_name.is_empty() {
                    &parent.from_email
                } else {
                    &parent.from_name
                },
                body.trim_end()
            );
        } else if !body.trim().is_empty() {
            d.body.push_str(body.trim_end());
        }
        d.body = reply::wrap(&d.body, reply::WRAP);
        let msgid = d.in_reply_to.clone();
        let d2 = d.clone();
        self.with_sub(id, move |_, s| {
            s.reply_draft = Some(d2);
            s.last_actor = actor.to_string();
            Ok(())
        })?;
        self.ui.emit(UiEvent::ReplyDrafted {
            submission_id: id.to_string(),
            msgid,
        });
        Ok(d)
    }

    fn request_user_send_approval(
        &self,
        id: &str,
        kind: SendKind,
        note: &str,
        actor: &str,
    ) -> Result<ApprovalRequest> {
        let s = self.get(id)?;
        if kind == SendKind::ThreadReply && s.reply_draft.is_none() {
            return Err(CoreError::Invalid(
                "There is no reply draft to send; use draft_thread_reply first.".into(),
            ));
        }
        let req = self.gate.request(id, kind, actor, note);
        self.ui.emit(UiEvent::ApprovalRequested {
            request: req.clone(),
        });
        Ok(req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patch::Trailer;

    fn patch(title: &str, message: &str) -> PatchSummary {
        PatchSummary {
            index: 1,
            title: title.into(),
            subsystem: None,
            files: vec![],
            insertions: 0,
            deletions: 0,
            author: String::new(),
            signed_off_by: vec![],
            diff: String::new(),
            message: message.into(),
        }
    }

    fn tag(patch_index: Option<u32>, patch_title: &str) -> HarvestedTrailer {
        HarvestedTrailer {
            trailer: Trailer {
                key: "Reviewed-by".into(),
                value: "R <r@x>".into(),
            },
            given_by: "R".into(),
            msgid: "r-1@x".into(),
            patch_index,
            patch_title: patch_title.into(),
            version: 1,
        }
    }

    #[test]
    fn carries_looks_where_a_reroll_puts_the_tag() {
        let with = "Fix.\n\nreviewed-by: R <r@x>\nSigned-off-by: A <a@x>";
        let without = "Fix.\n\nSigned-off-by: A <a@x>";
        let half = [patch("a: one", with), patch("a: two", without)];
        let both = [patch("a: one", with), patch("a: two", with)];
        // Given on the cover letter: every patch must have it.
        assert!(!carries(&half, &tag(None, "a: the series")));
        assert!(carries(&both, &tag(None, "a: the series")));
        // Given on a patch: the patch with that title.
        assert!(carries(&half, &tag(Some(1), "a: one")));
        assert!(!carries(&half, &tag(Some(2), "a: two")));
        // Retitled since, so a reroll can't place it: not carried.
        assert!(!carries(&both, &tag(Some(1), "a: old title")));
    }
}
