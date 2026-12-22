//! Staging, preflight and rerolls on top of git + b4.
//!
//! Every submission gets its own git worktree of the user's kernel tree on a
//! `patchdrop/<slug>` branch, so the user's checkout, branches and stashes are
//! never touched. b4 manages that branch with the `branch-description` cover
//! strategy, which lets PatchDrop write the cover letter without an editor.

use crate::b4::B4;
use crate::checkpatch;
use crate::config::{
    git_env, render_gitconfig, write_private, GitConfigInputs, Identity, Transport,
};
use crate::maintainers::{self, Field, Recipient, RecipientKind};
use crate::model::*;
use crate::patch::{self, autofix_whitespace, parse_series, Mode, Patch, SubjectPrefix, Trailer};
use crate::run::{git, Cmd, RunError};
use crate::thread::Status;
use crate::util::{now, random_id, slug};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error(transparent)]
    Run(#[from] RunError),
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Net(#[from] crate::lore::NetError),
}

pub type Result<T> = std::result::Result<T, CoreError>;

fn invalid<T>(s: impl Into<String>) -> Result<T> {
    Err(CoreError::Invalid(s.into()))
}

/// On-disk layout of the app data directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Paths {
    pub data: PathBuf,
}

impl Paths {
    pub fn new(data: impl Into<PathBuf>) -> Self {
        Self { data: data.into() }
    }
    pub fn worktrees(&self) -> PathBuf {
        self.data.join("worktrees")
    }
    /// Short-lived files (rendered mail, secrets for one command).
    pub fn run(&self) -> PathBuf {
        self.data.join("run")
    }
    pub fn cache(&self) -> PathBuf {
        self.data.join("cache")
    }
    pub fn venv(&self) -> PathBuf {
        self.data.join("engine")
    }
    pub fn gitconfig(&self) -> PathBuf {
        self.data.join("gitconfig")
    }
    pub fn store(&self) -> PathBuf {
        self.data.join("submissions.json")
    }
    pub fn settings(&self) -> PathBuf {
        self.data.join("settings.json")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StageRequest {
    /// `.patch` files, mbox files or folders of them.
    #[serde(default)]
    pub paths: Vec<PathBuf>,
    /// Kernel source tree the patches apply to (also where get_maintainer/checkpatch live).
    pub kernel_tree: Option<PathBuf>,
    /// Stage a local branch of `kernel_tree` instead of files.
    #[serde(default)]
    pub branch: Option<String>,
    /// Fork point; auto-detected when omitted.
    #[serde(default)]
    pub base: Option<String>,
    #[serde(default)]
    pub mode: Mode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rendered {
    pub subject: String,
    pub from: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub raw: String,
}

pub struct Workspace {
    pub paths: Paths,
    pub identity: Identity,
    pub b4: Option<B4>,
    /// Whether a patatt signing key is present for the current identity (`None` when unmanaged, e.g. CLI/tests).
    pub has_signing_key: Option<bool>,
}

/// Read inputs into patch texts; returns (texts, cover letter text, autofix notes).
pub fn read_inputs(paths: &[PathBuf]) -> Result<(Vec<String>, Option<String>, Vec<String>)> {
    let mut files: Vec<PathBuf> = Vec::new();
    for p in paths {
        if p.is_dir() {
            let mut v: Vec<PathBuf> = std::fs::read_dir(p)?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|f| {
                    matches!(
                        f.extension().and_then(|e| e.to_str()),
                        Some("patch" | "diff" | "mbox" | "eml")
                    )
                })
                .collect();
            v.sort();
            files.extend(v);
        } else if p.is_file() {
            files.push(p.clone());
        } else {
            return invalid(format!("{} does not exist", p.display()));
        }
    }
    if files.is_empty() {
        return invalid("No .patch files found. Drop one or more files made with 'git format-patch', or pick a branch.");
    }
    let mut texts = Vec::new();
    let mut cover = None;
    let mut fixes = Vec::new();
    for f in &files {
        let raw = std::fs::read(f)?;
        let text = String::from_utf8_lossy(&raw).to_string();
        for msg in patch::split_mbox(&text) {
            let (fixed, notes) = autofix_whitespace(&msg);
            for n in notes {
                if !fixes.contains(&n) {
                    fixes.push(n);
                }
            }
            let is_cover = patch::parse_patch(&fixed)
                .map(|p| {
                    p.prefix.index == Some(0)
                        || (p.diff.is_empty() && p.subject.contains("*** SUBJECT HERE ***"))
                })
                .unwrap_or(false);
            if is_cover {
                cover = Some(fixed);
            } else if patch::parse_patch(&fixed).is_some_and(|p| !p.diff.is_empty()) {
                texts.push(fixed);
            } else {
                return invalid(format!(
                    "{} doesn't look like a patch made with 'git format-patch'.",
                    f.display()
                ));
            }
        }
    }
    Ok((texts, cover, fixes))
}

fn summarize(p: &Patch, index: u32) -> PatchSummary {
    PatchSummary {
        index,
        title: p.title.clone(),
        subsystem: p.subsystem(),
        files: p.files.clone(),
        insertions: p.insertions,
        deletions: p.deletions,
        author: p.from.clone(),
        signed_off_by: p.signed_off_by(),
        diff: p.diff.clone(),
        message: p.message.clone(),
    }
}

pub fn email_of(addr: &str) -> String {
    match (addr.rfind('<'), addr.rfind('>')) {
        (Some(a), Some(b)) if b > a => addr[a + 1..b].trim().to_ascii_lowercase(),
        _ => addr.trim().to_ascii_lowercase(),
    }
}

impl Workspace {
    pub fn new(paths: Paths, identity: Identity) -> Self {
        Self {
            paths,
            identity,
            b4: None,
            has_signing_key: None,
        }
    }

    /// Environment for git/b4 with the private (secret-free) gitconfig.
    pub fn env(&self, same_thread: bool) -> Result<BTreeMap<String, String>> {
        std::fs::create_dir_all(&self.paths.data)?;
        let cfg = render_gitconfig(&GitConfigInputs {
            identity: &self.identity,
            smtp_password: None,
            signing_key_path: None,
            same_thread,
        });
        write_private(&self.paths.gitconfig(), cfg.as_bytes())?;
        Ok(git_env(&self.paths.gitconfig(), &self.paths.cache()))
    }

    fn b4(&self) -> Result<&B4> {
        self.b4.as_ref().ok_or_else(|| {
            CoreError::Invalid("The patch engine (b4) is still being set up.".into())
        })
    }

    fn check_tree(tree: &Path) -> Result<()> {
        if !tree.join("scripts").join("get_maintainer.pl").is_file()
            || !tree.join("MAINTAINERS").is_file()
        {
            return invalid(format!(
                "{} doesn't look like a Linux kernel source folder (no MAINTAINERS file). Choose the folder you cloned the kernel into.",
                tree.display()
            ));
        }
        Ok(())
    }

    fn resolve_base(
        &self,
        tree: &Path,
        branch: &str,
        env: &BTreeMap<String, String>,
    ) -> Result<String> {
        for cand in [
            format!("{branch}@{{upstream}}"),
            "origin/HEAD".into(),
            "origin/master".into(),
            "origin/main".into(),
        ] {
            let o = git(tree)
                .envs(env)
                .args(["merge-base", branch, &cand])
                .run()?;
            if o.ok() {
                return Ok(o.stdout.trim().to_string());
            }
        }
        invalid(format!(
            "Couldn't tell where '{branch}' starts. Choose the branch or commit it was based on."
        ))
    }

    /// Stage patches or a branch as a new submission.
    pub fn stage(&self, req: &StageRequest) -> Result<Submission> {
        let tree = req.kernel_tree.clone().ok_or_else(|| {
            CoreError::Invalid(
                "Choose your kernel source folder first (Settings → Kernel tree).".into(),
            )
        })?;
        Self::check_tree(&tree)?;
        let env = self.env(false)?;
        let (texts, cover_text, autofixes, source, base) = match &req.branch {
            Some(branch) => {
                let base = match &req.base {
                    Some(b) => b.clone(),
                    None => self.resolve_base(&tree, branch, &env)?,
                };
                let o = git(&tree)
                    .envs(&env)
                    .args([
                        "format-patch",
                        "--stdout",
                        "--no-signature",
                        &format!("{base}..{branch}"),
                    ])
                    .check("Reading the branch")?;
                if o.stdout.trim().is_empty() {
                    return invalid(format!("'{branch}' has no commits on top of its base."));
                }
                let texts = patch::split_mbox(&o.stdout);
                (
                    texts,
                    None,
                    vec![],
                    Source::Branch {
                        repo: tree.clone(),
                        branch: branch.clone(),
                    },
                    base,
                )
            }
            None => {
                let (texts, cover, fixes) = read_inputs(&req.paths)?;
                let parsed = parse_series(&texts);
                let base = match &req.base {
                    Some(b) => b.clone(),
                    None => {
                        let from_cover = cover
                            .as_deref()
                            .and_then(patch::parse_patch)
                            .and_then(|c| c.base_commit);
                        let from_patch = parsed
                            .iter()
                            .find_map(|p| p.base_commit.clone())
                            .or(from_cover)
                            .filter(|b| {
                                git(&tree)
                                    .envs(&env)
                                    .args(["cat-file", "-e", &format!("{b}^{{commit}}")])
                                    .run()
                                    .is_ok_and(|o| o.ok())
                            });
                        match from_patch {
                            Some(b) => b,
                            None => git(&tree)
                                .envs(&env)
                                .args(["rev-parse", "HEAD"])
                                .check("Reading the kernel tree")?
                                .stdout
                                .trim()
                                .to_string(),
                        }
                    }
                };
                (
                    texts,
                    cover,
                    fixes,
                    Source::Files {
                        paths: req.paths.clone(),
                    },
                    base,
                )
            }
        };
        let parsed = parse_series(&texts);
        let first = parsed
            .first()
            .ok_or_else(|| CoreError::Invalid("No patches found.".into()))?;
        let id = format!("{}-{}", slug(&first.title), random_id(5));
        let branch = format!("patchdrop/{id}");
        let wt = self.paths.worktrees().join(&id);
        std::fs::create_dir_all(self.paths.worktrees())?;
        let touched: Vec<String> = parsed.iter().flat_map(|p| p.files.clone()).collect();
        self.create_sparse_worktree(&tree, &wt, &branch, &base, &touched, &env)?;
        let mut sub = Submission {
            id: id.clone(),
            title: first.title.clone(),
            mode: req.mode,
            version: first.prefix.version.max(1),
            prefix_extra: first.prefix.extra.clone(),
            status: Status::Draft,
            created: now(),
            updated: now(),
            source,
            kernel_tree: tree.clone(),
            worktree: wt.clone(),
            branch: branch.clone(),
            base: base.clone(),
            patches: vec![],
            cover: CoverLetter::default(),
            testing: String::new(),
            recipients: vec![],
            preflight: Some(Preflight {
                autofixes,
                ..Default::default()
            }),
            versions: vec![],
            pending_trailers: vec![],
            ci: vec![],
            patchwork: None,
            unread: 0,
            human_replies: 0,
            last_sync: 0,
            reply_draft: None,
            changelog: String::new(),
            range_diff: None,
            last_actor: "ui".into(),
            dco_certifications: vec![],
        };
        if let Err(e) = self.apply_texts(&sub, &texts, &[]) {
            let _ = self.discard(&sub);
            return Err(e);
        }
        if let Some(c) = cover_text.and_then(|c| patch::parse_patch(&c)) {
            if !c.title.contains("*** SUBJECT HERE ***") {
                sub.cover.subject = c.title;
            }
            if !c.message.contains("*** BLURB HERE ***") {
                sub.cover.body = clean_cover_body(&c.message);
            }
        }
        if sub.cover.subject.is_empty() && parsed.len() > 1 {
            sub.cover.subject = match first.subsystem() {
                Some(s) => format!("{s}: "),
                None => String::new(),
            };
        }
        if parsed.len() > 1
            && !sub.cover.subject.trim().is_empty()
            && !sub.cover.subject.trim().ends_with(':')
        {
            sub.title = sub.cover.subject.clone();
        }
        self.enroll(&sub)?;
        self.refresh_patches(&mut sub)?;
        self.write_cover(&sub)?;
        Ok(sub)
    }

    /// A private worktree with only what PatchDrop needs checked out: the kernel's
    /// scripts, MAINTAINERS and the directories the patches touch. A full kernel
    /// checkout is ~1.5 GB; this is usually a few MB and takes a second.
    fn create_sparse_worktree(
        &self,
        tree: &Path,
        wt: &Path,
        branch: &str,
        base: &str,
        touched: &[String],
        env: &BTreeMap<String, String>,
    ) -> Result<()> {
        git(tree)
            .envs(env)
            .args([
                "worktree",
                "add",
                "--quiet",
                "--no-checkout",
                "-b",
                branch,
                &wt.display().to_string(),
                base,
            ])
            .check("Preparing a private copy of your kernel tree")?;
        let sparse = git(wt)
            .envs(env)
            .args(["sparse-checkout", "set", "--cone"])
            .args(sparse_dirs(touched))
            .run()?;
        let co = git(wt)
            .envs(env)
            .args(["checkout", "--quiet", branch])
            .run()?;
        if !sparse.ok() || !co.ok() {
            // Old git or odd setup: fall back to a full checkout.
            let _ = git(wt).envs(env).args(["sparse-checkout", "disable"]).run();
            git(wt)
                .envs(env)
                .args(["checkout", "--quiet", branch])
                .check("Checking out your kernel tree")?;
        }
        // get_maintainer.pl/checkpatch.pl check these exist to recognise a kernel tree.
        for d in [
            "arch",
            "include",
            "drivers",
            "fs",
            "init",
            "ipc",
            "kernel",
            "lib",
            "Documentation",
        ] {
            let _ = std::fs::create_dir_all(wt.join(d));
        }
        Ok(())
    }

    fn widen_sparse(
        &self,
        wt: &Path,
        touched: &[String],
        env: &BTreeMap<String, String>,
    ) -> Result<()> {
        let on = git(wt)
            .envs(env)
            .args(["config", "--bool", "core.sparseCheckout"])
            .run()?;
        if on.stdout.trim() == "true" {
            git(wt)
                .envs(env)
                .args(["sparse-checkout", "add"])
                .args(sparse_dirs(touched))
                .check("Adding files to the private copy")?;
        }
        Ok(())
    }

    /// `git am` the given texts onto the submission's base, adding trailers.
    fn apply_texts(
        &self,
        sub: &Submission,
        texts: &[String],
        add: &[(Option<u32>, Option<String>, Trailer)],
    ) -> Result<()> {
        let env = self.env(false)?;
        let parsed = parse_series(texts);
        let mut mbox = String::new();
        for (i, p) in parsed.iter().enumerate() {
            let idx = i as u32 + 1;
            let extra: Vec<Trailer> = add
                .iter()
                .filter(|(pi, title, _)| match (pi, title) {
                    (None, _) => true,
                    (Some(_), Some(t)) => *t == p.title,
                    (Some(n), None) => *n == idx,
                })
                .map(|(_, _, t)| t.clone())
                .collect();
            let mut pre = SubjectPrefix {
                version: 1,
                ..Default::default()
            };
            pre.extra = p.prefix.extra.clone();
            mbox.push_str(&p.render(&pre, &extra));
        }
        let o = git(&sub.worktree)
            .envs(&env)
            .args(["am", "--3way", "--keep-cr", "--quiet"])
            .stdin(mbox)
            .run()?;
        if !o.ok() {
            let _ = git(&sub.worktree).envs(&env).args(["am", "--abort"]).run();
            return invalid(format!(
                "These patches don't apply cleanly to your kernel tree at {}. Pick the branch or commit they were made against.\n\n{}",
                &sub.base[..sub.base.len().min(12)],
                o.combined().lines().filter(|l| l.contains("error") || l.contains("failed") || l.contains("conflict")).take(4).collect::<Vec<_>>().join("\n")
            ));
        }
        Ok(())
    }

    fn enroll(&self, sub: &Submission) -> Result<()> {
        let env = self.env(false)?;
        // Enroll against a branch name: with a bare commit b4 scans every branch
        // (`git branch --contains --all`), which is slow on big repos and fails
        // when several branches contain the base.
        let base_branch = format!("{}-base", sub.branch);
        git(&sub.worktree)
            .envs(&env)
            .args(["branch", "--force", &base_branch, &sub.base])
            .check("Marking the base")?;
        self.b4()?
            .cmd(&sub.worktree, &env)
            .args(["prep", "-e", &base_branch])
            .check("Setting up the series")?;
        if sub.version > 1 {
            self.b4()?
                .cmd(&sub.worktree, &env)
                .args(["prep", "--force-revision", &sub.version.to_string()])
                .check("Setting the version")?;
        }
        Ok(())
    }

    /// Re-read the commits on the submission branch.
    pub fn refresh_patches(&self, sub: &mut Submission) -> Result<()> {
        let env = self.env(false)?;
        let o = git(&sub.worktree)
            .envs(&env)
            .args([
                "format-patch",
                "--stdout",
                "--no-signature",
                &format!("{}..HEAD", sub.base),
            ])
            .check("Reading the series")?;
        let parsed = parse_series(&patch::split_mbox(&o.stdout));
        sub.patches = parsed
            .iter()
            .enumerate()
            .map(|(i, p)| summarize(p, i as u32 + 1))
            .collect();
        let cover = sub.cover.subject.trim();
        if sub.patches.len() > 1 && !cover.is_empty() && !cover.ends_with(':') {
            sub.title = cover.to_string();
        } else if let Some(p) = sub.patches.first() {
            if sub.patches.len() == 1 || sub.title.is_empty() {
                sub.title = p.title.clone();
            }
        }
        sub.updated = now();
        Ok(())
    }

    /// The cover letter text b4 stores (subject line, body, To/Cc trailers).
    pub fn cover_text(sub: &Submission) -> String {
        let subject =
            if sub.cover.subject.trim().is_empty() || sub.cover.subject.trim().ends_with(':') {
                sub.patches
                    .first()
                    .map(|p| p.title.clone())
                    .unwrap_or_default()
            } else {
                sub.cover.subject.trim().to_string()
            };
        let mut body = crate::reply::wrap(sub.cover.body.trim(), 75);
        if !sub.changelog.trim().is_empty() {
            if !body.is_empty() {
                body.push_str("\n\n");
            }
            body.push_str(sub.changelog.trim());
        }
        if !sub.testing.trim().is_empty() {
            if !body.is_empty() {
                body.push_str("\n\n");
            }
            body.push_str("Testing:\n");
            body.push_str(&crate::reply::wrap(sub.testing.trim(), 75));
        }
        let mut s = format!("{subject}\n\n{body}\n\n");
        for r in sub.active_recipients() {
            let k = match r.field {
                Field::To => "To",
                Field::Cc => "Cc",
            };
            s.push_str(&format!("{k}: {}\n", maintainers::format_address(r)));
        }
        s
    }

    /// Push cover letter, recipients and subject prefix into b4's branch state.
    pub fn write_cover(&self, sub: &Submission) -> Result<()> {
        let env = self.env(false)?;
        git(&sub.worktree)
            .envs(&env)
            .args([
                "config",
                &format!("branch.{}.description", sub.branch),
                &Self::cover_text(sub),
            ])
            .check("Saving the cover letter")?;
        // "RFC PATCH" (with PATCH listed) makes b4 emit the conventional [RFC PATCH]
        // instead of [PATCH RFC].
        let prefixes: &[&str] = if sub.mode == Mode::Rfc {
            &["RFC", "PATCH"]
        } else {
            &[""]
        };
        self.b4()?
            .cmd(&sub.worktree, &env)
            .args(["prep", "--set-prefixes"])
            .args(prefixes.iter().copied())
            .check("Setting PATCH/RFC mode")?;
        // Written with "=", which takes one word to a call: as an argument of its
        // own, a word like "-next" would be an option to b4.
        for word in &sub.prefix_extra {
            self.b4()?
                .cmd(&sub.worktree, &env)
                .args(["prep", &format!("--add-prefixes={word}")])
                .check("Setting the subject prefix")?;
        }
        Ok(())
    }

    /// b4's tracking data for the branch.
    pub fn tracking(&self, sub: &Submission) -> Result<serde_json::Value> {
        let env = self.env(false)?;
        let o = git(&sub.worktree)
            .envs(&env)
            .args(["config", &format!("branch.{}.b4-tracking", sub.branch)])
            .check("Reading series state")?;
        serde_json::from_str(o.stdout.trim())
            .map_err(|e| CoreError::Invalid(format!("bad b4 tracking data: {e}")))
    }

    /// Run checkpatch + get_maintainer and decide whether the series can be sent.
    pub fn preflight(&self, sub: &mut Submission) -> Result<()> {
        let env = self.env(false)?;
        let dir = self.paths.run().join(format!("pf-{}", random_id(6)));
        std::fs::create_dir_all(&dir)?;
        let _guard = RemoveDir(dir.clone());
        git(&sub.worktree)
            .envs(&env)
            .args([
                "format-patch",
                "--quiet",
                "-o",
                &dir.display().to_string(),
                &format!("{}..HEAD", sub.base),
            ])
            .check("Exporting patches for checks")?;
        let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        files.sort();
        let mut issues = Vec::new();
        for f in &files {
            let o = Cmd::new("perl")
                .cwd(&sub.worktree)
                .envs(&env)
                .args([
                    "scripts/checkpatch.pl",
                    "--show-types",
                    "--no-color",
                    "--no-summary",
                ])
                .arg(f.display().to_string())
                .run()?;
            let mut found = checkpatch::parse(&o.stdout);
            let idx = files.iter().position(|x| x == f).unwrap_or(0) as u32 + 1;
            for i in &mut found {
                if sub.patches.len() > 1 {
                    i.title = format!("Patch {idx}: {}", i.title);
                }
            }
            issues.extend(found);
        }
        let mut gm = Cmd::new("perl")
            .cwd(&sub.worktree)
            .envs(&env)
            .arg("scripts/get_maintainer.pl");
        gm = gm.args(maintainers::GET_MAINTAINER_ARGS.iter().copied());
        for f in &files {
            gm = gm.arg(f.display().to_string());
        }
        let found = maintainers::parse(&gm.check("Finding maintainers")?.stdout);
        sub.recipients = merge_recipients(&sub.recipients, found);

        let mut blockers = Vec::new();
        let me = self.identity.email.to_ascii_lowercase();
        if me.is_empty() {
            blockers.push("Connect your email first so PatchDrop knows who is sending.".into());
        } else if self.identity.name.trim().is_empty() {
            blockers
                .push("Add your real name (Settings → Email); it goes in your sign-off.".into());
        }
        match &self.identity.transport {
            Transport::WebRelay {
                verified: false, ..
            } => {
                blockers.push("Finish verifying the kernel.org web relay in Settings, or send patches through a linked mail account.".into());
            }
            Transport::WebRelay { verified: true, .. } if self.has_signing_key == Some(false) => {
                blockers.push("The kernel.org web relay requires patatt patch signing, but no signing key was found in your keychain. Re-verify the web relay in Settings, or send patches through a linked mail account.".into());
            }
            _ => {}
        }
        let dco = self.dco_status(sub)?;
        if !me.is_empty() {
            // A sent or certified earlier version means this is a reroll.
            let before = sub
                .dco_certifications
                .iter()
                .any(|c| c.version < sub.version)
                || sub
                    .versions
                    .iter()
                    .any(|v| v.version < sub.version && v.sent_at.is_some());
            blockers.extend(crate::dco::blockers(&dco, before));
            for (idx, note) in crate::dco::notes(&dco) {
                issues.push(checkpatch::Issue {
                    severity: checkpatch::Severity::Check,
                    kind: "DCO_SIGNOFF_ORDER".into(),
                    raw: note.clone(),
                    file: None,
                    line: None,
                    snippet: None,
                    title: format!("Patch {idx}: sign-off order"),
                    tip: note,
                    autofixable: false,
                });
            }
        }
        if sub.active_recipients().count() == 0 {
            blockers.push("No recipients: add at least one maintainer or list.".into());
        }
        if sub.patches.len() > 1
            && (sub.cover.subject.trim().is_empty()
                || sub.cover.subject.trim().ends_with(':')
                || sub.cover.body.trim().is_empty())
        {
            blockers.push("A series of several patches needs a cover letter: give it a title and a short explanation.".into());
        }
        // checkpatch flags the sign-off chain problems the DCO check already explains; don't double-report.
        if !me.is_empty() {
            issues.retain(|i| {
                !matches!(
                    i.kind.as_str(),
                    "MISSING_SIGN_OFF" | "NO_AUTHOR_SIGN_OFF" | "FROM_SIGN_OFF_MISMATCH"
                )
            });
        }
        let autofixes = sub
            .preflight
            .as_ref()
            .map(|p| p.autofixes.clone())
            .unwrap_or_default();
        let summary = if blockers.is_empty() {
            checkpatch::summary(&issues)
        } else {
            format!(
                "{} thing{} to sort out before sending.",
                blockers.len(),
                if blockers.len() == 1 { "" } else { "s" }
            )
        };
        sub.preflight = Some(Preflight {
            ok: blockers.is_empty(),
            summary,
            issues,
            blockers,
            autofixes,
            ran_at: now(),
            dco: Some(dco),
        });
        sub.updated = now();
        Ok(())
    }

    /// The commit at the tip of the submission branch.
    pub fn head(&self, sub: &Submission) -> Result<String> {
        if sub.worktree.as_os_str().is_empty() {
            return Ok(String::new());
        }
        let env = self.env(false)?;
        Ok(git(&sub.worktree)
            .envs(&env)
            .args(["rev-parse", "HEAD"])
            .check("Reading the series")?
            .stdout
            .trim()
            .to_string())
    }

    /// Sign-off state for the current sender identity.
    pub fn dco_status(&self, sub: &Submission) -> Result<crate::dco::DcoStatus> {
        let head = self.head(sub)?;
        Ok(crate::dco::status(
            sub,
            &head,
            &self.identity.name,
            &self.identity.email,
        ))
    }

    /// Append `Signed-off-by: name <email>` to the end of every patch that lacks
    /// it (author's sign-off first, sender last, nothing reordered or doubled).
    /// Returns the 1-based indexes of the patches that got it. The patch author
    /// is kept as is. Only reachable through `Hub::certify_dco`, i.e. after the
    /// human certified the DCO in the app.
    #[cfg(feature = "send")]
    pub(crate) fn append_signoffs(
        &self,
        sub: &mut Submission,
        name: &str,
        email: &str,
    ) -> Result<Vec<u32>> {
        let env = self.env(false)?;
        let old_tip = self.head(sub)?;
        let o = git(&sub.worktree)
            .envs(&env)
            .args([
                "format-patch",
                "--stdout",
                "--no-signature",
                &format!("{}..HEAD", sub.base),
            ])
            .check("Reading the series")?;
        let me = email.trim().to_ascii_lowercase();
        let value = format!("{} <{}>", name.trim(), email.trim());
        let mut added = Vec::new();
        let mut texts = Vec::new();
        for (i, p) in parse_series(&patch::split_mbox(&o.stdout))
            .into_iter()
            .enumerate()
        {
            let mut p = p;
            if !p.signed_off_by().iter().any(|s| email_of(s) == me) {
                p.message = patch::append_signoff(&p.message, &value);
                added.push(i as u32 + 1);
            }
            let pre = SubjectPrefix {
                version: 1,
                extra: p.prefix.extra.clone(),
                ..Default::default()
            };
            texts.push(p.render(&pre, &[]));
        }
        if added.is_empty() {
            return Ok(added);
        }
        git(&sub.worktree)
            .envs(&env)
            .args(["reset", "--quiet", "--hard", &sub.base])
            .check("Adding your sign-off")?;
        if let Err(e) = self.apply_texts(sub, &texts, &[]) {
            let _ = git(&sub.worktree)
                .envs(&env)
                .args(["reset", "--quiet", "--hard", &old_tip])
                .run();
            return Err(e);
        }
        self.refresh_patches(sub)?;
        Ok(added)
    }

    /// Produce the exact messages b4 would send (nothing leaves the machine).
    pub fn render(&self, sub: &Submission) -> Result<Vec<Rendered>> {
        let env = self.env(sub.version > 1)?;
        let dir = self.paths.run().join(format!("render-{}", random_id(6)));
        let _guard = RemoveDir(dir.clone());
        self.write_cover(sub)?;
        let mut cmd = self.b4()?.cmd(&sub.worktree, &env).args([
            "send",
            "--no-sign",
            "-o",
            &dir.display().to_string(),
        ]);
        if sub.patches.len() == 1 && !sub.cover.body.trim().is_empty() && sub.mode == Mode::Rfc {
            cmd = cmd.arg("--force-cover-letter");
        }
        cmd.check("Preparing the emails")?;
        let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        files.sort();
        let mut out = Vec::new();
        for f in files {
            let raw = std::fs::read_to_string(&f)?;
            let Ok(m) = mailparse::parse_mail(raw.as_bytes()) else {
                continue;
            };
            use mailparse::MailHeaderMap;
            let list = |h: &str| -> Vec<String> {
                m.headers
                    .get_all_values(h)
                    .iter()
                    .flat_map(|v| {
                        v.split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect::<Vec<_>>()
                    })
                    .collect()
            };
            out.push(Rendered {
                subject: m.headers.get_first_value("Subject").unwrap_or_default(),
                from: m.headers.get_first_value("From").unwrap_or_default(),
                to: list("To"),
                cc: list("Cc"),
                raw,
            });
        }
        if out.is_empty() {
            return invalid("b4 produced no messages.");
        }
        Ok(out)
    }

    /// Replace the series with a new version: bump `vN`, fold in harvested
    /// approval tags, and compute the range-diff against the previous version.
    pub fn reroll(
        &self,
        sub: &mut Submission,
        paths: &[PathBuf],
        branch: Option<&str>,
        changelog: &str,
    ) -> Result<()> {
        let env = self.env(false)?;
        let old_tip = git(&sub.worktree)
            .envs(&env)
            .args(["rev-parse", "HEAD"])
            .check("Reading the series")?
            .stdout
            .trim()
            .to_string();
        let old_base = sub.base.clone();
        let old_version = sub.version;
        // Remember the old version for range-diff.
        git(&sub.worktree)
            .envs(&env)
            .args([
                "update-ref",
                &format!("refs/patchdrop/{}/v{}", sub.id, old_version),
                &old_tip,
            ])
            .check("Saving the previous version")?;
        match sub.versions.iter_mut().find(|v| v.version == old_version) {
            Some(v) => {
                v.tip = Some(old_tip.clone());
                v.base = Some(old_base.clone());
            }
            None => sub.versions.push(SentVersion {
                version: old_version,
                msgid: None,
                sent_at: None,
                reflected_at: None,
                tip: Some(old_tip.clone()),
                base: Some(old_base.clone()),
            }),
        }
        let texts: Vec<String> = match branch {
            Some(b) => {
                let repo = match &sub.source {
                    Source::Branch { repo, .. } => repo.clone(),
                    Source::Files { .. } => sub.kernel_tree.clone(),
                };
                let base = self
                    .resolve_base(&repo, b, &env)
                    .unwrap_or(sub.base.clone());
                sub.base = base.clone();
                let o = git(&repo)
                    .envs(&env)
                    .args([
                        "format-patch",
                        "--stdout",
                        "--no-signature",
                        &format!("{base}..{b}"),
                    ])
                    .check("Reading the updated branch")?;
                patch::split_mbox(&o.stdout)
            }
            None if !paths.is_empty() => read_inputs(paths)?.0,
            None => {
                // No new code: re-send the current commits with the collected tags.
                let o = git(&sub.worktree)
                    .envs(&env)
                    .args([
                        "format-patch",
                        "--stdout",
                        "--no-signature",
                        &format!("{}..HEAD", sub.base),
                    ])
                    .check("Reading the series")?;
                patch::split_mbox(&o.stdout)
            }
        };
        let add: Vec<(Option<u32>, Option<String>, Trailer)> = sub
            .pending_trailers
            .iter()
            .map(|h| {
                (
                    h.patch_index,
                    h.patch_index.map(|_| h.patch_title.clone()),
                    h.trailer.clone(),
                )
            })
            .collect();
        git(&sub.worktree)
            .envs(&env)
            .args([
                "branch",
                "--force",
                &format!("{}-base", sub.branch),
                &sub.base,
            ])
            .check("Marking the base")?;
        git(&sub.worktree)
            .envs(&env)
            .args(["reset", "--quiet", "--hard", &sub.base])
            .check("Preparing the new version")?;
        let parsed = parse_series(&texts);
        let touched: Vec<String> = parsed.iter().flat_map(|p| p.files.clone()).collect();
        self.widen_sparse(&sub.worktree, &touched, &env)?;
        if let Err(e) = self.apply_texts(sub, &texts, &add) {
            let _ = git(&sub.worktree)
                .envs(&env)
                .args(["reset", "--quiet", "--hard", &old_tip])
                .run();
            sub.base = old_base;
            return Err(e);
        }
        sub.version = old_version + 1;
        match parsed.first() {
            // Revised files can name another tree.
            Some(p) if !p.prefix.extra.is_empty() => sub.prefix_extra = p.prefix.extra.clone(),
            // RESEND is only for a version sent again unchanged.
            _ => sub
                .prefix_extra
                .retain(|w| !w.eq_ignore_ascii_case("RESEND")),
        }
        let prev_msgid = sub.sent_version(old_version).and_then(|v| v.msgid.clone());
        let tracked = self.tracking(sub).ok();
        let b4_knows_prev = tracked
            .as_ref()
            .and_then(|t| t["series"]["history"].get(format!("v{old_version}")))
            .is_some();
        let b4_rev = tracked
            .as_ref()
            .and_then(|t| t["series"]["revision"].as_u64())
            .unwrap_or(1) as u32;
        if !b4_knows_prev && prev_msgid.is_some() {
            // Sent outside b4 (or imported): record it so v2 threads onto it.
            self.b4()?
                .cmd(&sub.worktree, &env)
                .args(["prep", "--manual-reroll", prev_msgid.as_deref().unwrap()])
                .check("Linking to the previous version")?;
        } else if b4_rev != sub.version {
            self.b4()?
                .cmd(&sub.worktree, &env)
                .args(["prep", "--force-revision", &sub.version.to_string()])
                .check("Setting the version")?;
        }
        let rd = git(&sub.worktree)
            .envs(&env)
            .args([
                "range-diff",
                "--no-color",
                &format!("{old_base}..{old_tip}"),
                &format!("{}..HEAD", sub.base),
            ])
            .run()?;
        sub.range_diff = rd.ok().then(|| rd.stdout.clone());
        let tags = sub.pending_trailers.len();
        let mut log = format!("Changes in v{}:\n", sub.version);
        for l in changelog.lines().filter(|l| !l.trim().is_empty()) {
            let l = l.trim().trim_start_matches(['-', '*', ' ']);
            log.push_str(&format!("- {l}\n"));
        }
        if tags > 0 {
            log.push_str(&format!(
                "- Collected {tags} review tag{}\n",
                if tags == 1 { "" } else { "s" }
            ));
        }
        if let Some(m) = &prev_msgid {
            log.push_str(&format!(
                "- Link to v{old_version}: https://lore.kernel.org/r/{m}\n"
            ));
        }
        sub.changelog = log;
        sub.pending_trailers.clear();
        sub.status = Status::Draft;
        self.refresh_patches(sub)?;
        self.write_cover(sub)?;
        Ok(())
    }

    /// Remove the worktree and branch of a submission.
    pub fn discard(&self, sub: &Submission) -> Result<()> {
        let env = self.env(false)?;
        let _ = git(&sub.kernel_tree)
            .envs(&env)
            .args([
                "worktree",
                "remove",
                "--force",
                &sub.worktree.display().to_string(),
            ])
            .run();
        let _ = git(&sub.kernel_tree)
            .envs(&env)
            .args(["branch", "-D", &sub.branch, &format!("{}-base", sub.branch)])
            .run();
        let _ = git(&sub.kernel_tree)
            .envs(&env)
            .args([
                "config",
                "--remove-section",
                &format!("branch.{}", sub.branch),
            ])
            .run();
        let _ = git(&sub.kernel_tree)
            .envs(&env)
            .args(["worktree", "prune"])
            .run();
        Ok(())
    }
}

/// Strip what `git format-patch --cover-letter` appends (shortlog, diffstat,
/// base-commit, signature); b4 regenerates those when sending.
pub fn clean_cover_body(body: &str) -> String {
    let shortlog = regex::Regex::new(r"^\S.*\(\d+\):$").expect("shortlog");
    let mut out = Vec::new();
    for l in body.lines() {
        if shortlog.is_match(l) || l.starts_with("base-commit:") || l == "-- " || l == "---" {
            break;
        }
        out.push(l);
    }
    out.join("\n").trim().to_string()
}

/// Directories to check out for a set of touched files (plus what the scripts need).
pub fn sparse_dirs(touched: &[String]) -> Vec<String> {
    let mut dirs: Vec<String> = vec!["scripts".into(), "Documentation/process".into()];
    for f in touched {
        if let Some((d, _)) = f.rsplit_once('/') {
            if !dirs.iter().any(|x| x == d) {
                dirs.push(d.to_string());
            }
        }
    }
    dirs
}

/// Keep user decisions (removed pills, manual additions) across preflight reruns.
pub fn merge_recipients(old: &[Recipient], found: Vec<Recipient>) -> Vec<Recipient> {
    let mut out: Vec<Recipient> = found
        .into_iter()
        .map(|mut r| {
            if let Some(o) = old.iter().find(|o| o.email.eq_ignore_ascii_case(&r.email)) {
                r.removed = o.removed;
                r.field = o.field;
            }
            r
        })
        .collect();
    for o in old {
        if o.reason == "Added by you" && !out.iter().any(|r| r.email.eq_ignore_ascii_case(&o.email))
        {
            out.push(o.clone());
        }
    }
    out
}

pub fn manual_recipient(addr: &str, field: Field) -> Option<Recipient> {
    let addr = addr.trim();
    if !addr.contains('@') {
        return None;
    }
    let email = email_of(addr);
    let name = match addr.find('<') {
        Some(i) => addr[..i].trim().trim_matches('"').to_string(),
        None => String::new(),
    };
    let kind = if email.contains("@vger.") || email.contains("@lists.") {
        RecipientKind::List
    } else {
        RecipientKind::Person
    };
    Some(Recipient {
        name,
        email,
        kind,
        field,
        reason: "Added by you".into(),
        removed: false,
    })
}

struct RemoveDir(PathBuf);
impl Drop for RemoveDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod cover_tests {
    #[test]
    fn cleans_format_patch_cover() {
        let b = "Explain it.\n\nMore.\n\nRyan Murray (2):\n  a: b\n  c: d\n\n x.c | 2 +-\n\nbase-commit: abc\n-- \n2.54.0";
        assert_eq!(super::clean_cover_body(b), "Explain it.\n\nMore.");
    }
}
