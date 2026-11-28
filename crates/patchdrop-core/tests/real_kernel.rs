//! Smoke test against a REAL kernel tree and real patches (ignored by default).
//!
//!   PATCHDROP_KERNEL_TREE=/path/to/linux PATCHDROP_PATCHES=/path/to/series \
//!   PATCHDROP_NAME="Jane Doe" PATCHDROP_EMAIL=jane@example.org \
//!   cargo test -p patchdrop-core --features send --test real_kernel -- --ignored --nocapture
//!
//! Stages the series, runs the kernel's own checkpatch.pl and get_maintainer.pl,
//! renders the exact mail b4 would send, and sends the "test to myself"
//! (reflect) copy to a LOCAL mock mail server only. Nothing leaves the machine.

#![cfg(feature = "send")]

mod support;

use patchdrop_core::approval::SendKind;
use patchdrop_core::b4::B4;
use patchdrop_core::config::{Identity, SmtpEncryption, Transport};
use patchdrop_core::hub::{Backend, EventLog, Hub};
use patchdrop_core::send::SendSecrets;
use patchdrop_core::workspace::{Paths, StageRequest, Workspace};
use std::path::PathBuf;
use std::sync::Arc;
use support::*;

#[test]
#[ignore]
fn stage_real_series_up_to_reflect() {
    let tree =
        PathBuf::from(std::env::var("PATCHDROP_KERNEL_TREE").expect("PATCHDROP_KERNEL_TREE"));
    let patches = PathBuf::from(std::env::var("PATCHDROP_PATCHES").expect("PATCHDROP_PATCHES"));
    let name = std::env::var("PATCHDROP_NAME").unwrap_or("Example Dev".into());
    let email = std::env::var("PATCHDROP_EMAIL").unwrap_or("dev@example.org".into());
    let data = std::env::var("PATCHDROP_DATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| tempfile::tempdir().unwrap().keep());
    let smtp = MockSmtp::start();
    let id = Identity {
        name,
        email: email.clone(),
        transport: Transport::Smtp {
            server: "127.0.0.1".into(),
            port: smtp.port,
            encryption: SmtpEncryption::Plain,
            user: String::new(),
        },
    };
    let mut ws = Workspace::new(Paths::new(&data), id);
    ws.b4 = Some(B4 {
        exe: find_b4().expect("b4"),
        python: Default::default(),
        version: String::new(),
    });
    let hub = Hub::new(ws, Arc::new(EventLog::default())).unwrap();
    hub.lock().kernel_tree = Some(tree);

    let t0 = std::time::Instant::now();
    let sub = hub
        .stage_patch(
            StageRequest {
                paths: vec![patches],
                ..Default::default()
            },
            "ui",
        )
        .expect("stage");
    let staged_in = t0.elapsed();
    let pf = hub.get_preflight_status(&sub.id).unwrap();
    println!(
        "STAGED {} in {:.1}s: {} patches, worktree {}",
        sub.id,
        staged_in.as_secs_f32(),
        sub.patches.len(),
        sub.worktree.display()
    );
    println!("PREFLIGHT {}", serde_json::to_string_pretty(&pf).unwrap());
    let rendered = hub.render(&sub.id).expect("render");
    for m in &rendered {
        println!(
            "MAIL {}\n  To: {}\n  Cc: {}",
            m.subject,
            m.to.join(", "),
            m.cc.join(", ")
        );
    }
    let req = hub
        .request_user_send_approval(&sub.id, SendKind::TestToMyself, "", "ui")
        .unwrap();
    let out = hub
        .confirm_send(&req.id, &SendSecrets::default())
        .expect("reflect to local mock");
    let d = smtp.delivered();
    println!(
        "REFLECT {} messages, envelope recipients: {:?}",
        d.len(),
        d.iter().map(|m| m.rcpt.clone()).collect::<Vec<_>>()
    );
    assert!(
        d.iter().all(|m| m.rcpt == vec![email.clone()]),
        "reflect must reach only the sender"
    );
    assert_eq!(out.kind, SendKind::TestToMyself);
    let du = std::process::Command::new("du")
        .args(["-sh", &sub.worktree.display().to_string()])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    println!("WORKTREE SIZE {}", du.trim());
    if let Ok(dir) = std::env::var("PATCHDROP_RECEIPT_DIR") {
        let dir = PathBuf::from(dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (i, m) in d.iter().enumerate() {
            std::fs::write(dir.join(format!("reflect-{i:02}.eml")), &m.data).unwrap();
        }
        std::fs::write(
            dir.join("preflight.json"),
            serde_json::to_string_pretty(&pf).unwrap(),
        )
        .unwrap();
    }
    if std::env::var_os("PATCHDROP_KEEP").is_none() {
        hub.discard(&sub.id).unwrap();
    }
}
