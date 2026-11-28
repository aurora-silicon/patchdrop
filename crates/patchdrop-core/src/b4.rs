//! The managed Python environment that runs b4.
//!
//! On first use PatchDrop creates a private virtualenv in its data directory and
//! installs a pinned b4 into it. Nothing is installed system-wide.

use crate::run::{which, Cmd, Output, RunError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const B4_VERSION: &str = "0.16.0";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct B4 {
    /// Path of the b4 entry point.
    pub exe: PathBuf,
    pub python: PathBuf,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EngineStatus {
    pub python: Option<String>,
    pub b4: Option<String>,
    pub git: Option<String>,
    pub perl: Option<String>,
    pub ready: bool,
    pub problems: Vec<String>,
}

fn venv_bin(venv: &Path, name: &str) -> PathBuf {
    if cfg!(windows) {
        venv.join("Scripts").join(format!("{name}.exe"))
    } else {
        venv.join("bin").join(name)
    }
}

fn find_python() -> Option<PathBuf> {
    ["python3", "python"].iter().find_map(|n| which(n))
}

fn version_of(cmd: Cmd) -> Option<String> {
    cmd.run()
        .ok()
        .filter(|o| o.ok())
        .map(|o| o.combined().lines().next().unwrap_or("").trim().to_string())
}

impl B4 {
    /// Use an existing managed env, or (`install = true`) create it.
    pub fn ensure(venv: &Path, install: bool) -> Result<B4, RunError> {
        // An explicit override (developers, CI, distro packages).
        if let Ok(p) = std::env::var("PATCHDROP_B4") {
            let exe = PathBuf::from(p);
            let version = version_of(Cmd::new(&exe).arg("--version")).unwrap_or_default();
            return Ok(B4 {
                exe,
                python: find_python().unwrap_or_default(),
                version,
            });
        }
        let exe = venv_bin(venv, "b4");
        let python = venv_bin(venv, "python");
        if exe.is_file() {
            let version = version_of(Cmd::new(&exe).arg("--version")).unwrap_or_default();
            if version == B4_VERSION || !install {
                return Ok(B4 {
                    exe,
                    python,
                    version,
                });
            }
        }
        if !install {
            return Err(RunError::Failed {
                what: "Finding the patch engine".into(),
                detail: "b4 is not installed yet".into(),
            });
        }
        let sys_py = find_python().ok_or_else(|| RunError::Spawn {
            program: "python3".into(),
            err:
                "Python 3 is required to run b4. Install it from python.org and restart PatchDrop."
                    .into(),
        })?;
        Cmd::new(&sys_py)
            .args(["-m", "venv", &venv.display().to_string()])
            .check("Creating the patch engine environment")?;
        Cmd::new(&python)
            .args([
                "-m",
                "pip",
                "install",
                "--disable-pip-version-check",
                "--quiet",
                &format!("b4=={B4_VERSION}"),
            ])
            .check("Installing b4")?;
        let version = version_of(Cmd::new(&exe).arg("--version")).unwrap_or_default();
        Ok(B4 {
            exe,
            python,
            version,
        })
    }

    pub fn status(venv: &Path) -> EngineStatus {
        let python = find_python().and_then(|p| version_of(Cmd::new(p).arg("--version")));
        let b4 = B4::ensure(venv, false).ok().map(|b| b.version);
        let git = version_of(Cmd::new("git").arg("--version"));
        let perl = which("perl").map(|_| "perl".to_string());
        let mut problems = Vec::new();
        if git.is_none() {
            problems.push("Git is not installed.".into());
        }
        if python.is_none() && b4.is_none() {
            problems.push("Python 3 is not installed (needed for b4).".into());
        }
        if perl.is_none() {
            problems.push("Perl is not installed (needed for the kernel's checkpatch and get_maintainer scripts).".into());
        }
        let ready = git.is_some() && b4.is_some() && perl.is_some();
        EngineStatus {
            python,
            b4,
            git,
            perl,
            ready,
            problems,
        }
    }

    pub fn cmd(&self, cwd: &Path, env: &BTreeMap<String, String>) -> Cmd {
        Cmd::new(&self.exe)
            .cwd(cwd)
            .envs(env)
            .env("PYTHONIOENCODING", "utf-8")
            .env("B4_NO_COLOR", "1")
    }

    pub fn run(
        &self,
        cwd: &Path,
        env: &BTreeMap<String, String>,
        args: &[&str],
    ) -> Result<Output, RunError> {
        self.cmd(cwd, env).args(args.iter().copied()).run()
    }
}
