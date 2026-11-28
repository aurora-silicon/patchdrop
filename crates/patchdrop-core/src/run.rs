//! Child-process runner with secret redaction. Every external tool PatchDrop
//! drives (git, perl scripts, b4) goes through here.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

#[derive(Debug, Clone, Default)]
pub struct Cmd {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub env: BTreeMap<String, String>,
    pub stdin: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct Output {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    pub fn ok(&self) -> bool {
        self.code == 0
    }
    pub fn combined(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error("{program} is not installed or could not be started: {err}")]
    Spawn { program: String, err: String },
    #[error("{what} failed: {detail}")]
    Failed { what: String, detail: String },
}

static SECRETS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Register a value that must never appear in logs or error messages.
pub fn register_secret(s: &str) {
    if s.len() >= 4 {
        let mut g = SECRETS.lock().unwrap_or_else(|e| e.into_inner());
        if !g.iter().any(|x| x == s) {
            g.push(s.to_string());
        }
    }
}

/// Replace every registered secret with `********`.
pub fn redact(s: &str) -> String {
    let g = SECRETS.lock().unwrap_or_else(|e| e.into_inner());
    let mut out = s.to_string();
    for sec in g.iter() {
        out = out.replace(sec.as_str(), "********");
    }
    out
}

impl Cmd {
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            ..Default::default()
        }
    }
    pub fn arg(mut self, a: impl Into<String>) -> Self {
        self.args.push(a.into());
        self
    }
    pub fn args<I, S>(mut self, a: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(a.into_iter().map(Into::into));
        self
    }
    pub fn cwd(mut self, p: impl AsRef<Path>) -> Self {
        self.cwd = Some(p.as_ref().to_path_buf());
        self
    }
    pub fn env(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.env.insert(k.into(), v.into());
        self
    }
    pub fn envs(mut self, e: &BTreeMap<String, String>) -> Self {
        self.env
            .extend(e.iter().map(|(k, v)| (k.clone(), v.clone())));
        self
    }
    pub fn stdin(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.stdin = Some(data.into());
        self
    }

    /// Human-readable, redacted rendering for the activity log.
    pub fn display(&self) -> String {
        let name = self
            .program
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        redact(&format!("{name} {}", self.args.join(" ")))
    }

    pub fn run(&self) -> Result<Output, RunError> {
        let mut c = Command::new(&self.program);
        c.args(&self.args)
            .envs(&self.env)
            .stdin(if self.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // Never let a tool pop up an editor or a pager and hang the app.
        c.env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_PAGER", "cat")
            .env("PAGER", "cat");
        if !self.env.contains_key("GIT_EDITOR") {
            c.env("GIT_EDITOR", "true");
        }
        if let Some(d) = &self.cwd {
            c.current_dir(d);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        let mut child = c.spawn().map_err(|e| RunError::Spawn {
            program: self.program.display().to_string(),
            err: e.to_string(),
        })?;
        if let Some(data) = &self.stdin {
            if let Some(mut si) = child.stdin.take() {
                let _ = si.write_all(data);
            }
        }
        let out = child.wait_with_output().map_err(|e| RunError::Spawn {
            program: self.program.display().to_string(),
            err: e.to_string(),
        })?;
        Ok(Output {
            code: out.status.code().unwrap_or(-1),
            stdout: redact(&String::from_utf8_lossy(&out.stdout)),
            stderr: redact(&String::from_utf8_lossy(&out.stderr)),
        })
    }

    /// Run and turn a non-zero exit into an error carrying the tool's message.
    pub fn check(&self, what: &str) -> Result<Output, RunError> {
        let o = self.run()?;
        if o.ok() {
            Ok(o)
        } else {
            let detail = o.stderr.trim();
            let detail = if detail.is_empty() {
                o.stdout.trim()
            } else {
                detail
            };
            Err(RunError::Failed {
                what: what.to_string(),
                detail: last_lines(detail, 12),
            })
        }
    }
}

fn last_lines(s: &str, n: usize) -> String {
    let v: Vec<&str> = s.lines().collect();
    v[v.len().saturating_sub(n)..].join("\n")
}

pub fn git(cwd: &Path) -> Cmd {
    Cmd::new("git").cwd(cwd)
}

/// Locate a program on PATH (cross-platform `which`).
pub fn which(name: &str) -> Option<PathBuf> {
    let exts: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or(".EXE;.CMD;.BAT".into())
            .split(';')
            .map(|s| s.to_ascii_lowercase())
            .collect()
    } else {
        vec![String::new()]
    };
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        for e in &exts {
            let p = dir.join(format!("{name}{e}"));
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn redacts() {
        register_secret("hunter2-app-password");
        assert_eq!(redact("pass=hunter2-app-password ok"), "pass=******** ok");
        let o = Cmd::new("sh")
            .arg("-c")
            .arg("echo hunter2-app-password")
            .run();
        if let Ok(o) = o {
            assert!(!o.stdout.contains("hunter2"));
        }
    }
}
