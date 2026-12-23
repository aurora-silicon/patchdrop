//! Submission records and their on-disk store.

use crate::checkpatch::Issue;
use crate::lore::PatchworkState;
use crate::maintainers::Recipient;
use crate::patch::Mode;
use crate::reply::ReplyDraft;
use crate::thread::{CiResult, HarvestedTrailer, Status};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Source {
    Files { paths: Vec<PathBuf> },
    Branch { repo: PathBuf, branch: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchSummary {
    pub index: u32,
    pub title: String,
    pub subsystem: Option<String>,
    pub files: Vec<String>,
    pub insertions: u32,
    pub deletions: u32,
    pub author: String,
    pub signed_off_by: Vec<String>,
    pub diff: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CoverLetter {
    pub subject: String,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Preflight {
    /// Nothing blocks sending.
    pub ok: bool,
    pub summary: String,
    pub issues: Vec<Issue>,
    /// Blocking problems in plain English (missing sign-off, no recipients...).
    pub blockers: Vec<String>,
    /// Fixes PatchDrop applied automatically.
    pub autofixes: Vec<String>,
    pub ran_at: i64,
    /// Sign-off (DCO) state of each patch and whether the human certified it.
    #[serde(default)]
    pub dco: Option<crate::dco::DcoStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentVersion {
    pub version: u32,
    /// Message-ID of the cover letter (or the single patch).
    pub msgid: Option<String>,
    pub sent_at: Option<i64>,
    pub reflected_at: Option<i64>,
    /// Commit range of this version in the worktree (for range-diff).
    pub tip: Option<String>,
    pub base: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Submission {
    pub id: String,
    pub title: String,
    pub mode: Mode,
    pub version: u32,
    /// Extra subject keywords, such as the target tree in `[PATCH net 1/2]`.
    /// Sent with every version alongside PATCH/RFC (see `patch::subject_keywords`).
    #[serde(default)]
    pub subject_extra: Vec<String>,
    pub status: Status,
    pub created: i64,
    pub updated: i64,
    pub source: Source,
    pub kernel_tree: PathBuf,
    pub worktree: PathBuf,
    pub branch: String,
    pub base: String,
    pub patches: Vec<PatchSummary>,
    pub cover: CoverLetter,
    #[serde(default)]
    pub testing: String,
    pub recipients: Vec<Recipient>,
    pub preflight: Option<Preflight>,
    pub versions: Vec<SentVersion>,
    /// Approval tags collected from reviews, not yet folded into a new version.
    #[serde(default)]
    pub pending_trailers: Vec<HarvestedTrailer>,
    #[serde(default)]
    pub ci: Vec<CiResult>,
    #[serde(default)]
    pub patchwork: Option<PatchworkState>,
    #[serde(default)]
    pub unread: u32,
    #[serde(default)]
    pub human_replies: u32,
    #[serde(default)]
    pub last_sync: i64,
    #[serde(default)]
    pub reply_draft: Option<ReplyDraft>,
    /// "Changes in vN" text for rerolls.
    #[serde(default)]
    pub changelog: String,
    #[serde(default)]
    pub range_diff: Option<String>,
    /// Which tool last touched it: "ui" or "mcp" (shown so the human knows what an AI did).
    #[serde(default)]
    pub last_actor: String,
    /// The human's DCO certifications, one per version. Only the app's
    /// Sign-off button adds to this (see `Hub::certify_dco`).
    #[serde(default)]
    pub dco_certifications: Vec<crate::dco::DcoCertification>,
}

impl Submission {
    pub fn sent_version(&self, v: u32) -> Option<&SentVersion> {
        self.versions.iter().find(|s| s.version == v)
    }
    pub fn current_msgid(&self) -> Option<&str> {
        self.versions.iter().rev().find_map(|v| v.msgid.as_deref())
    }
    pub fn all_msgids(&self) -> Vec<String> {
        self.versions
            .iter()
            .filter_map(|v| v.msgid.clone())
            .collect()
    }
    pub fn active_recipients(&self) -> impl Iterator<Item = &Recipient> {
        self.recipients.iter().filter(|r| !r.removed)
    }
}

/// Compact record for lists (MCP `list_submissions`, dashboard).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionSummary {
    pub id: String,
    pub title: String,
    pub mode: Mode,
    pub version: u32,
    pub status: Status,
    pub patches: usize,
    pub ci: Vec<CiResult>,
    pub unread: u32,
    pub human_replies: u32,
    pub pending_trailers: usize,
    pub lore_url: Option<String>,
    pub updated: i64,
}

impl From<&Submission> for SubmissionSummary {
    fn from(s: &Submission) -> Self {
        Self {
            id: s.id.clone(),
            title: s.title.clone(),
            mode: s.mode,
            version: s.version,
            status: s.status,
            patches: s.patches.len(),
            ci: s.ci.clone(),
            unread: s.unread,
            human_replies: s.human_replies,
            pending_trailers: s.pending_trailers.len(),
            lore_url: s
                .current_msgid()
                .map(|m| format!("https://lore.kernel.org/r/{m}")),
            updated: s.updated,
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StoreFile {
    version: u32,
    submissions: Vec<Submission>,
}

/// JSON file store, written atomically.
pub struct Store {
    path: PathBuf,
    items: Vec<Submission>,
}

impl Store {
    pub fn open(path: &Path) -> std::io::Result<Self> {
        let items = match std::fs::read(path) {
            Ok(b) => serde_json::from_slice::<StoreFile>(&b)
                .map(|f| f.submissions)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        Ok(Self {
            path: path.to_path_buf(),
            items,
        })
    }
    pub fn all(&self) -> &[Submission] {
        &self.items
    }
    pub fn get(&self, id: &str) -> Option<&Submission> {
        self.items.iter().find(|s| s.id == id)
    }
    pub fn upsert(&mut self, s: Submission) -> std::io::Result<()> {
        match self.items.iter_mut().find(|x| x.id == s.id) {
            Some(x) => *x = s,
            None => self.items.insert(0, s),
        }
        self.save()
    }
    pub fn remove(&mut self, id: &str) -> std::io::Result<Option<Submission>> {
        let pos = self.items.iter().position(|s| s.id == id);
        let r = pos.map(|p| self.items.remove(p));
        self.save()?;
        Ok(r)
    }
    fn save(&self) -> std::io::Result<()> {
        if let Some(d) = self.path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let data = serde_json::to_vec_pretty(&StoreFile {
            version: 1,
            submissions: self.items.clone(),
        })
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        crate::config::write_private(&tmp, &data)?;
        std::fs::rename(&tmp, &self.path)
    }
}
