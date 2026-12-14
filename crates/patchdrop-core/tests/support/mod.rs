//! Test fixtures: a stub kernel tree, a mock SMTP server and a mock lore/Patchwork server.
#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone)]
pub struct Delivered {
    pub from: String,
    pub rcpt: Vec<String>,
    pub data: String,
}

/// Minimal SMTP server: records every envelope it is given.
pub struct MockSmtp {
    pub port: u16,
    pub mail: Arc<Mutex<Vec<Delivered>>>,
    pub connections: Arc<Mutex<u32>>,
}

impl MockSmtp {
    pub fn start() -> Self {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let mail = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(Mutex::new(0));
        let (m, c) = (mail.clone(), connections.clone());
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                *c.lock().unwrap() += 1;
                let m = m.clone();
                std::thread::spawn(move || {
                    let _ = serve_smtp(s, m);
                });
            }
        });
        Self {
            port,
            mail,
            connections,
        }
    }
    pub fn delivered(&self) -> Vec<Delivered> {
        self.mail.lock().unwrap().clone()
    }
}

fn serve_smtp(s: TcpStream, mail: Arc<Mutex<Vec<Delivered>>>) -> std::io::Result<()> {
    let mut w = s.try_clone()?;
    let mut r = BufReader::new(s);
    w.write_all(b"220 mock ESMTP\r\n")?;
    let (mut from, mut rcpt) = (String::new(), Vec::new());
    loop {
        let mut line = String::new();
        if r.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let up = line.to_ascii_uppercase();
        if up.starts_with("EHLO") || up.starts_with("HELO") {
            w.write_all(b"250-mock\r\n250-8BITMIME\r\n250 SMTPUTF8\r\n")?;
        } else if up.starts_with("MAIL FROM:") {
            from = line[10..]
                .trim()
                .trim_matches(['<', '>'])
                .split('>')
                .next()
                .unwrap_or("")
                .to_string();
            rcpt.clear();
            w.write_all(b"250 ok\r\n")?;
        } else if up.starts_with("RCPT TO:") {
            rcpt.push(line[8..].trim().trim_matches(['<', '>']).to_string());
            w.write_all(b"250 ok\r\n")?;
        } else if up.starts_with("DATA") {
            w.write_all(b"354 go\r\n")?;
            let mut data = String::new();
            loop {
                let mut l = String::new();
                if r.read_line(&mut l)? == 0 {
                    return Ok(());
                }
                if l == ".\r\n" || l == ".\n" {
                    break;
                }
                data.push_str(
                    l.strip_prefix('.')
                        .filter(|_| l.starts_with(".."))
                        .unwrap_or(&l),
                );
            }
            mail.lock().unwrap().push(Delivered {
                from: from.clone(),
                rcpt: rcpt.clone(),
                data: data.replace("\r\n", "\n"),
            });
            w.write_all(b"250 queued\r\n")?;
        } else if up.starts_with("QUIT") {
            w.write_all(b"221 bye\r\n")?;
            return Ok(());
        } else {
            w.write_all(b"250 ok\r\n")?;
        }
    }
}

/// Mock lore + Patchwork: path -> body. `/all/<msgid>/t.mbox.gz` and `/api/patches/`.
pub struct MockHttp {
    pub port: u16,
    pub routes: Arc<Mutex<HashMap<String, String>>>,
    pub hits: Arc<Mutex<Vec<String>>>,
}

impl MockHttp {
    pub fn start() -> Self {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let routes: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));
        let hits = Arc::new(Mutex::new(Vec::new()));
        let (rt, h) = (routes.clone(), hits.clone());
        std::thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                h.lock().unwrap().push(path.clone());
                let key = path.split('?').next().unwrap().to_string();
                let body = rt
                    .lock()
                    .unwrap()
                    .get(&key)
                    .cloned()
                    .or_else(|| key.starts_with("/api/patches").then(|| "[]".to_string()));
                let resp = match body {
                    Some(b) => format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        b.len(),
                        b
                    ),
                    None => {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .into()
                    }
                };
                let _ = s.write_all(resp.as_bytes());
            }
        });
        Self { port, routes, hits }
    }
    pub fn base(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
    pub fn set(&self, path: &str, body: &str) {
        self.routes
            .lock()
            .unwrap()
            .insert(path.to_string(), body.to_string());
    }
}

fn sh(dir: &Path, args: &[&str]) {
    let o = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Fixture")
        .env("GIT_AUTHOR_EMAIL", "fixture@example.org")
        .env("GIT_COMMITTER_NAME", "Fixture")
        .env("GIT_COMMITTER_EMAIL", "fixture@example.org")
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "git {:?}: {}",
        args,
        String::from_utf8_lossy(&o.stderr)
    );
}

pub const GET_MAINTAINER_STUB: &str = r#"#!/usr/bin/env perl
# Test stub with the output format of the real get_maintainer.pl.
print "Alex Maintainer <alex\@example.org> (maintainer:FOO DRIVER)\n";
print "Rita Reviewer <rita\@example.org> (reviewer:FOO DRIVER)\n";
print "foo-devel\@lists.example.org (open list:FOO DRIVER)\n";
"#;

/// The same format for a MAINTAINERS section whose name has parentheses of
/// its own, like the kernel's "X86 ARCHITECTURE (32-BIT AND 64-BIT)".
pub const GET_MAINTAINER_PARENS_STUB: &str = r#"#!/usr/bin/env perl
print "Tina Maintainer <tina\@example.org> (maintainer:X86 ARCHITECTURE (32-BIT AND 64-BIT))\n";
print "x86\@example.org (maintainer:X86 ARCHITECTURE (32-BIT AND 64-BIT))\n";
print "\"H. Reviewer\" <hr\@example.org> (reviewer:X86 ARCHITECTURE (32-BIT AND 64-BIT))\n";
print "x86-devel\@lists.example.org (open list:X86 ARCHITECTURE (32-BIT AND 64-BIT))\n";
"#;

pub const CHECKPATCH_STUB: &str = r#"#!/usr/bin/env perl
# Test stub with the output format of the real checkpatch.pl.
my $f = $ARGV[-1];
open(my $fh, '<', $f) or die;
my $n = 0;
while (<$fh>) { $n++; if (/^\+.*XXX/) { print "WARNING:TODO_COMMENT: avoid leaving XXX in code\n#$n: FILE: drivers/foo/foo.c:$n:\n$_\n"; } }
exit 0;
"#;

/// A tiny git repo that looks like a kernel tree to PatchDrop.
pub fn kernel_tree(root: &Path) -> PathBuf {
    kernel_tree_with(root, GET_MAINTAINER_STUB)
}

/// The same tree with its own get_maintainer.pl stub.
pub fn kernel_tree_with(root: &Path, get_maintainer: &str) -> PathBuf {
    let t = root.join("linux");
    std::fs::create_dir_all(t.join("scripts")).unwrap();
    std::fs::create_dir_all(t.join("drivers/foo")).unwrap();
    std::fs::write(
        t.join("MAINTAINERS"),
        "FOO DRIVER\nM:\tAlex Maintainer <alex@example.org>\nF:\tdrivers/foo/\n",
    )
    .unwrap();
    std::fs::write(t.join("Kconfig"), "# fixture\n").unwrap();
    std::fs::write(t.join("scripts/get_maintainer.pl"), get_maintainer).unwrap();
    std::fs::write(t.join("scripts/checkpatch.pl"), CHECKPATCH_STUB).unwrap();
    std::fs::write(
        t.join("drivers/foo/foo.c"),
        "int foo(void)\n{\n\treturn 0;\n}\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for s in ["scripts/get_maintainer.pl", "scripts/checkpatch.pl"] {
            std::fs::set_permissions(t.join(s), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    sh(&t, &["init", "-q", "-b", "master"]);
    sh(&t, &["add", "."]);
    sh(&t, &["commit", "-q", "-m", "fixture: initial"]);
    t
}

/// A format-patch file against `kernel_tree`, with trailing whitespace to be auto-fixed.
pub fn patch_file(dir: &Path, name: &str, signer: &str) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(
        &p,
        format!(
            "From 0000000000000000000000000000000000000000 Mon Sep 17 00:00:00 2001\n\
From: {signer}\n\
Date: Fri, 28 Nov 2026 10:00:00 +0000\n\
Subject: [PATCH] foo: return an error when the device is absent\n\
\n\
foo() reported success even without a device. Return -ENODEV.\n\
\n\
Signed-off-by: {signer}\n\
---\n \
drivers/foo/foo.c | 2 +-\n 1 file changed, 1 insertion(+), 1 deletion(-)\n\
\n\
diff --git a/drivers/foo/foo.c b/drivers/foo/foo.c\n\
index 1111111..2222222 100644\n\
--- a/drivers/foo/foo.c\n\
+++ b/drivers/foo/foo.c\n\
@@ -1,4 +1,4 @@\n \
int foo(void)\n \
{{\n\
-\treturn 0;\n\
+\treturn -ENODEV;   \n \
}}\n\
-- \n\
2.47.0\n\n"
        ),
    )
    .unwrap();
    p
}

/// Find b4: PATCHDROP_B4, PATH, or the lane's store venv.
pub fn find_b4() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("PATCHDROP_B4") {
        return Some(PathBuf::from(p));
    }
    patchdrop_core::run::which("b4")
}
