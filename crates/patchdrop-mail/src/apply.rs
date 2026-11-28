//! "Apply to my tree": run `b4 shazam` for a thread into a NEW branch,
//! inside a throwaway worktree, so the user's checked-out branch and working
//! tree are never touched, even when the series doesn't apply.

use crate::error::{MailError, Result};
use patchdrop_core::b4::B4;
use patchdrop_core::run::git;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// What to apply where.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyRequest {
    /// The user's git repository (any worktree of it).
    pub repo: PathBuf,
    /// Any Message-ID in the thread (b4 finds the series).
    pub msgid: String,
    /// New branch name; default `review/<msgid-slug>`.
    pub branch: Option<String>,
    /// Commit to start from; default the repository's HEAD.
    pub base: Option<String>,
    /// The thread as an mbox (from the cache) so it works offline. Without
    /// it, b4 downloads the thread from `lore_base`.
    pub mbox: Option<Vec<u8>>,
    /// public-inbox base for online use (default lore.kernel.org).
    pub lore_base: Option<String>,
    /// Extra environment for git and b4.
    pub env: BTreeMap<String, String>,
}

/// The result of a successful apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyOutcome {
    /// The new branch.
    pub branch: String,
    /// Commit it starts from.
    pub base: String,
    /// Subjects of the applied commits, oldest first.
    pub commits: Vec<String>,
    /// b4's output (redacted), for "Show details".
    pub log: String,
}

fn branch_for(msgid: &str) -> String {
    let local = msgid
        .trim_matches(['<', '>'])
        .split('@')
        .next()
        .unwrap_or("");
    let s = patchdrop_core::util::slug(local);
    format!("review/{}", if s.is_empty() { "series".into() } else { s })
}

fn git_out(repo: &Path, env: &BTreeMap<String, String>, args: &[&str]) -> Result<String> {
    let o = git(repo)
        .envs(env)
        .args(args.iter().copied())
        .run()
        .map_err(|e| MailError::Apply(format!("Git couldn't be run: {e}")))?;
    if !o.ok() {
        return Err(MailError::Apply(o.combined().trim().to_string()));
    }
    Ok(o.stdout.trim().to_string())
}

fn tail(s: &str, n: usize) -> String {
    let v: Vec<&str> = s.lines().filter(|l| !l.trim().is_empty()).collect();
    v[v.len().saturating_sub(n)..].join("\n")
}

/// Apply the series in the thread of `req.msgid` to a new branch.
pub fn apply_to_tree(b4: &B4, req: &ApplyRequest) -> Result<ApplyOutcome> {
    let env = &req.env;
    let common = git_out(
        &req.repo,
        env,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )
    .map_err(|_| {
        MailError::Apply(format!(
            "{} isn't a git repository. Pick your kernel tree.",
            req.repo.display()
        ))
    })?;
    let base_ref = req.base.clone().unwrap_or_else(|| "HEAD".into());
    let base = git_out(
        &req.repo,
        env,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{base_ref}^{{commit}}"),
        ],
    )
    .map_err(|_| {
        MailError::Apply(format!(
            "The starting point {base_ref} doesn't exist in this repository."
        ))
    })?;
    let branch = req.branch.clone().unwrap_or_else(|| branch_for(&req.msgid));
    if git_out(&req.repo, env, &["check-ref-format", "--branch", &branch]).is_err() {
        return Err(MailError::Apply(format!(
            "\"{branch}\" can't be used as a branch name."
        )));
    }
    if git_out(
        &req.repo,
        env,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("refs/heads/{branch}"),
        ],
    )
    .is_ok()
    {
        return Err(MailError::Apply(format!(
            "A branch named {branch} already exists. Pick another name or delete the old one."
        )));
    }

    let scratch = PathBuf::from(&common).join("patchdrop-apply");
    std::fs::create_dir_all(&scratch)
        .map_err(|e| MailError::Apply(format!("Couldn't prepare a work area: {e}")))?;
    let id = patchdrop_core::util::random_id(10);
    let wt = scratch.join(&id);
    let wt_s = wt.display().to_string();
    git_out(
        &req.repo,
        env,
        &["worktree", "add", "--quiet", "-b", &branch, &wt_s, &base],
    )
    .map_err(|e| MailError::Apply(format!("Couldn't create the branch {branch}: {e}")))?;

    let cleanup = |delete_branch: bool| {
        let _ = git(&wt).envs(env).args(["am", "--abort"]).run();
        let _ = git(&req.repo)
            .envs(env)
            .args(["worktree", "remove", "--force", &wt_s])
            .run();
        let _ = std::fs::remove_dir_all(&wt);
        let _ = git(&req.repo).envs(env).args(["worktree", "prune"]).run();
        if delete_branch {
            let _ = git(&req.repo)
                .envs(env)
                .args(["branch", "-D", &branch])
                .run();
        }
    };

    let mbox_path = scratch.join(format!("{id}.mbox"));
    let mut args: Vec<String> = vec!["-n".into(), "--no-stdin".into()];
    if let Some(mbox) = &req.mbox {
        if let Err(e) = write_private(&mbox_path, mbox) {
            cleanup(true);
            return Err(e);
        }
        args.push("--offline-mode".into());
    } else {
        let base = req
            .lore_base
            .clone()
            .unwrap_or_else(|| "https://lore.kernel.org".into());
        let base = base.trim_end_matches('/');
        args.extend([
            "-c".into(),
            format!("b4.midmask={base}/all/%s"),
            "-c".into(),
            format!("b4.linkmask={base}/r/%s"),
        ]);
    }
    args.push("shazam".into());
    if req.mbox.is_some() {
        args.extend(["-m".into(), mbox_path.display().to_string()]);
    }
    args.push(req.msgid.trim_matches(['<', '>']).to_string());

    let out = b4.cmd(&wt, env).args(args).run();
    let _ = std::fs::remove_file(&mbox_path);
    let out = match out {
        Ok(o) => o,
        Err(e) => {
            cleanup(true);
            return Err(MailError::Apply(format!(
                "The patch engine (b4) couldn't be started: {e}"
            )));
        }
    };
    let log = out.combined();
    let commits: Vec<String> = git_out(
        &wt,
        env,
        &["log", "--reverse", "--format=%s", &format!("{base}..HEAD")],
    )
    .map(|s| s.lines().map(str::to_string).collect())
    .unwrap_or_default();
    if !out.ok() || commits.is_empty() {
        cleanup(true);
        let l = log.to_ascii_lowercase();
        let short = &base[..base.len().min(12)];
        let msg = if l.contains("patch failed")
            || l.contains("does not apply")
            || l.contains("conflict")
            || l.contains("could not apply")
        {
            format!(
                "The series doesn't apply cleanly on top of {short}. Nothing in your tree was changed. It was probably written against a different tree: ask the author which branch it's based on, or try the subsystem's -next branch."
            )
        } else if l.contains("no patches")
            || l.contains("nothing to do")
            || l.contains("no messages")
            || out.ok()
        {
            "That thread doesn't contain a patch series PatchDrop could apply. Nothing in your tree was changed.".into()
        } else if l.contains("unable to") && l.contains("lore") || l.contains("connection") {
            "The thread couldn't be downloaded from lore. Check your internet connection and try again. Nothing in your tree was changed.".into()
        } else {
            format!(
                "Applying the series failed. Nothing in your tree was changed.\n{}",
                tail(&log, 8)
            )
        };
        return Err(MailError::Apply(msg));
    }
    cleanup(false);
    Ok(ApplyOutcome {
        branch,
        base,
        commits,
        log,
    })
}

fn write_private(p: &Path, data: &[u8]) -> Result<()> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o
        .open(p)
        .map_err(|e| MailError::Apply(format!("Couldn't write the thread for b4: {e}")))?;
    std::io::Write::write_all(&mut f, data)
        .map_err(|e| MailError::Apply(format!("Couldn't write the thread for b4: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_branch_names() {
        assert_eq!(
            branch_for("<20261128-foo-v2-1-abc@kernel.example>"),
            "review/20261128-foo-v2-1-abc"
        );
    }
}
