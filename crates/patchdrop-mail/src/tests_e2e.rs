//! End to end against an iCloud-like mock: sync -> classify -> thread and
//! dedup with lore -> mark read synced back -> reply to a review comment ->
//! netiquette clean -> (send feature) send as the custom-domain alias with
//! the primary login -> apply the series to a tree with b4.

use crate::apply::{apply_to_tree, ApplyRequest};
use crate::cache::Cache;
use crate::compose::{final_body, render, reply_to, Identity};
use crate::config::{Credential, Security};
use crate::imap::{find_role, ImapClient, SpecialUse};
use crate::inbox::{ingest_lore, thread_mbox, Category, Inbox, Me};
use crate::lore::{LoreInbox, LoreQuery};
use crate::netiquette::check;
use crate::sync::{push_flags, sync_folder, SyncOptions};
use crate::testkit::{message, MockAccount, MockImap, MockLore};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

const PRIMARY: &str = "dev.primary@icloud.com";
const APP_PW: &str = "abcd-efgh-ijkl-mnop";
const ALIAS: &str = "dev@kernel-hacker.example";
const SUB: &str = "20261120-foo-v1-1-aaa@kernel-hacker.example";
const RITA: &str = "rita-review-1@example.org";
const NOW: i64 = 1795867200; // Sat, 28 Nov 2026 12:00:00 +0000
const LIST: &str = "linux-foo@vger.kernel.org";

fn patch_mail() -> Vec<u8> {
    format!(
        "From: Dev Hacker <{ALIAS}>\r\n\
To: Alex Maintainer <alex@example.org>\r\n\
Cc: {LIST}, Rita Reviewer <rita@example.org>\r\n\
Subject: [PATCH] foo: return an error when the device is absent\r\n\
Date: Fri, 20 Nov 2026 10:00:00 +0000\r\n\
Message-ID: <{SUB}>\r\n\
List-Id: <linux-foo.vger.kernel.org>\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
foo() reported success even without a device. Return -ENODEV.\r\n\
\r\n\
Signed-off-by: Dev Hacker <{ALIAS}>\r\n\
---\r\n \
drivers/foo/foo.c | 2 +-\r\n \
1 file changed, 1 insertion(+), 1 deletion(-)\r\n\
\r\n\
diff --git a/drivers/foo/foo.c b/drivers/foo/foo.c\r\n\
--- a/drivers/foo/foo.c\r\n\
+++ b/drivers/foo/foo.c\r\n\
@@ -1,4 +1,4 @@\r\n \
int foo(void)\r\n \
{{\r\n\
-\treturn 0;\r\n\
+\treturn -ENODEV;\r\n \
}}\r\n\
-- \r\n\
2.47.0\r\n"
    )
    .into_bytes()
}

fn rita_mail() -> Vec<u8> {
    let mut m = message(
        RITA,
        "Rita Reviewer <rita@example.org>",
        &format!("Dev Hacker <{ALIAS}>"),
        &format!("{LIST}, Alex Maintainer <alex@example.org>"),
        "Re: [PATCH] foo: return an error when the device is absent",
        "Wed, 25 Nov 2026 09:00:00 +0000",
        &[SUB],
        "On Fri, 20 Nov 2026, Dev Hacker wrote:\n\
> foo() reported success even without a device. Return -ENODEV.\n\
\n\
Why -ENODEV and not -ENXIO? The other callers in drivers/foo use -ENXIO.\n\
\n\
> diff --git a/drivers/foo/foo.c b/drivers/foo/foo.c\n\
> --- a/drivers/foo/foo.c\n\
> +++ b/drivers/foo/foo.c\n\
> @@ -1,4 +1,4 @@\n\
>  int foo(void)\n\
>  {\n\
> -\treturn 0;\n\
> +\treturn -ENODEV;\n\
>  }\n\
\n\
Otherwise looks fine.\n\
\n\
-- \n\
Rita\n\
Reviewer, Example Corp\n",
    );
    m.splice(
        0..0,
        b"List-Id: <linux-foo.vger.kernel.org>\r\n".iter().copied(),
    );
    m
}

fn lkp_mail() -> Vec<u8> {
    message(
        "202611260001.lkp@intel.com",
        "kernel test robot <lkp@intel.com>",
        &format!("Dev Hacker <{ALIAS}>"),
        LIST,
        "Re: [PATCH] foo: return an error when the device is absent",
        "Thu, 26 Nov 2026 03:00:00 +0000",
        &[SUB],
        "Hi Dev,\n\nkernel test robot noticed the following build warnings.\n",
    )
}

fn review_request() -> Vec<u8> {
    message(
        "20261127-bar-v2-1-bbb@other.example",
        "Other Dev <other@other.example>",
        &format!("Dev Hacker <{ALIAS}>"),
        LIST,
        "[PATCH v2] foo: add bar support",
        "Fri, 27 Nov 2026 08:00:00 +0000",
        &[],
        "Adds bar.\n\nSigned-off-by: Other Dev <other@other.example>\n",
    )
}

fn cc_thread() -> Vec<u8> {
    message(
        "rfc-reply-3@vendor.example",
        "Vendor Person <v@vendor.example>",
        LIST,
        PRIMARY,
        "Re: [RFC] foo: rework power management",
        "Fri, 27 Nov 2026 09:00:00 +0000",
        &["rfc-cover@vendor.example"],
        "What does everyone think?\n",
    )
}

fn spam() -> Vec<u8> {
    message(
        "order-77@shop.example",
        "Shop <noreply-orders@shop.example>",
        PRIMARY,
        "",
        "Your order has shipped",
        "Fri, 27 Nov 2026 11:00:00 +0000",
        &[],
        "Thanks for your order.\n",
    )
}

fn old_mail() -> Vec<u8> {
    message(
        "ancient@example.org",
        "x@example.org",
        PRIMARY,
        LIST,
        "[PATCH] very old",
        "Tue, 01 Sep 2026 10:00:00 +0000",
        &[],
        "old\n",
    )
}

fn me() -> Me {
    Me {
        addresses: vec![PRIMARY.into(), ALIAS.into()],
        submissions: [SUB.to_string()].into_iter().collect(),
    }
}

fn git_env(home: &Path) -> BTreeMap<String, String> {
    let mut e = BTreeMap::new();
    for (k, v) in [
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_AUTHOR_NAME", "Fixture"),
        ("GIT_AUTHOR_EMAIL", "fixture@example.org"),
        ("GIT_COMMITTER_NAME", "Fixture"),
        ("GIT_COMMITTER_EMAIL", "fixture@example.org"),
    ] {
        e.insert(k.to_string(), v.to_string());
    }
    for (k, d) in [
        ("XDG_CACHE_HOME", "cache"),
        ("XDG_CONFIG_HOME", "config"),
        ("XDG_DATA_HOME", "data"),
    ] {
        let p = home.join(d);
        std::fs::create_dir_all(&p).unwrap();
        e.insert(k.to_string(), p.display().to_string());
    }
    e
}

fn sh(dir: &Path, env: &BTreeMap<String, String>, args: &[&str]) -> String {
    let o = Command::new("git")
        .current_dir(dir)
        .args(args)
        .envs(env)
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

fn kernel_tree(root: &Path, env: &BTreeMap<String, String>) -> PathBuf {
    let t = root.join("linux");
    std::fs::create_dir_all(t.join("drivers/foo")).unwrap();
    std::fs::write(
        t.join("drivers/foo/foo.c"),
        "int foo(void)\n{\n\treturn 0;\n}\n",
    )
    .unwrap();
    sh(&t, env, &["init", "-q", "-b", "master"]);
    sh(&t, env, &["add", "."]);
    sh(&t, env, &["commit", "-q", "-m", "fixture: initial"]);
    t
}

fn find_b4() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("PATCHDROP_B4") {
        return Some(PathBuf::from(p));
    }
    patchdrop_core::run::which("b4")
}

#[test]
fn icloud_inbox_reply_and_apply() {
    let tmp = tempfile::tempdir().unwrap();
    let imap = MockImap::start(
        Security::ImplicitTls,
        MockAccount::icloud(PRIMARY, APP_PW, &[ALIAS]),
    );
    for m in [
        rita_mail(),
        review_request(),
        cc_thread(),
        spam(),
        old_mail(),
    ] {
        imap.add("INBOX", &m, &[]);
    }
    imap.add("Sent Messages", &patch_mail(), &["\\Seen"]);
    let lore = MockLore::start();
    for m in [patch_mail(), rita_mail(), lkp_mail()] {
        lore.add(&m);
    }

    // --- Sync the iCloud mailbox.
    let cred = Credential::Password(APP_PW.into());
    let mut c = ImapClient::connect(&imap.config(PRIMARY), &cred).unwrap();
    let folders = c.list().unwrap();
    let sent = find_role(&folders, SpecialUse::Sent).unwrap().name.clone();
    assert_eq!(sent, "Sent Messages");
    let cache = Cache::open(&tmp.path().join("appdata"), &[42u8; 32]).unwrap();
    let opts = SyncOptions::default();
    let r = sync_folder(&mut c, &cache, "icloud", "INBOX", &opts, NOW).unwrap();
    assert_eq!(
        r.fetched, 4,
        "30-day window leaves the September mail out: {r:?}"
    );
    let r = sync_folder(&mut c, &cache, "icloud", &sent, &opts, NOW).unwrap();
    assert_eq!(r.fetched, 1);
    // Nothing new: incremental sync fetches nothing.
    let r = sync_folder(&mut c, &cache, "icloud", "INBOX", &opts, NOW).unwrap();
    assert_eq!((r.fetched, r.flags_updated), (0, 0));
    // Fetching used BODY.PEEK, so nothing was marked read on the server.
    assert!(imap.flags("INBOX", RITA).unwrap().is_empty());

    // --- lore virtual inbox: same review + a bot reply only lore has.
    let q = LoreQuery {
        addresses: me().addresses,
        since: Some(NOW - 30 * 86400),
        whole_threads: true,
        ..Default::default()
    };
    let hits = LoreInbox::new(&lore.base()).search(&q).unwrap();
    assert_eq!(hits.len(), 3);
    assert!(lore.queries.lock().unwrap()[0].contains("a:dev@kernel-hacker.example"));
    assert_eq!(
        ingest_lore(&cache, &hits).unwrap(),
        1,
        "only the bot mail is new"
    );

    // --- Classify and thread.
    let inbox = Inbox::from_cache(&cache, &me()).unwrap();
    assert_eq!(inbox.messages.len(), 6, "deduplicated by Message-ID");
    let rita = &inbox.messages[RITA];
    assert!(rita.sources.imap && rita.sources.lore);
    assert_eq!(rita.category, Category::ReplyToMySubmission);
    assert_eq!(
        inbox.messages["202611260001.lkp@intel.com"].category,
        Category::Bot
    );
    assert_eq!(
        inbox.messages["20261127-bar-v2-1-bbb@other.example"].category,
        Category::ReviewRequest
    );
    assert_eq!(
        inbox.messages["rfc-reply-3@vendor.example"].category,
        Category::CcThread
    );
    assert_eq!(
        inbox.messages["order-77@shop.example"].category,
        Category::Other
    );
    let t = inbox.thread_of(RITA).unwrap();
    assert_eq!(t.root, SUB);
    assert_eq!(t.nodes.len(), 3, "patch + review + bot in one thread");
    assert_eq!(t.category, Category::ReplyToMySubmission);
    assert_eq!(t.unread, 2, "my own patch doesn't count as unread");
    let rfc = inbox.thread_of("rfc-reply-3@vendor.example").unwrap();
    // A lone reply whose parent we never got stands on its own (JWZ prune);
    // its In-Reply-To still tells the app what to fetch from lore.
    assert_eq!(rfc.root, "rfc-reply-3@vendor.example");
    assert_eq!(
        inbox.messages[&rfc.root].message.in_reply_to.as_deref(),
        Some("rfc-cover@vendor.example")
    );
    assert_eq!(inbox.visible().count(), 3, "shop mail hidden by default");
    assert!(inbox.threads.iter().any(|t| t.hidden));

    // --- Read state: local toggle, synced back, idempotent.
    assert!(cache.set_seen(RITA, true).unwrap());
    assert_eq!(push_flags(&mut c, &cache, "icloud").unwrap(), 1);
    assert_eq!(imap.flags("INBOX", RITA).unwrap(), vec!["\\Seen"]);
    assert_eq!(push_flags(&mut c, &cache, "icloud").unwrap(), 0);
    assert!(cache.set_seen(RITA, true).unwrap());
    assert_eq!(push_flags(&mut c, &cache, "icloud").unwrap(), 1);
    assert_eq!(
        imap.flags("INBOX", RITA).unwrap(),
        vec!["\\Seen"],
        "no duplicate flags"
    );
    // A change made on another device comes back on the next sync.
    {
        let mut st = imap.store.lock().unwrap();
        let f = st.folders.iter_mut().find(|f| f.name == "INBOX").unwrap();
        f.msgs
            .iter_mut()
            .find(|m| String::from_utf8_lossy(&m.raw).contains("bar-v2"))
            .unwrap()
            .flags = vec!["\\Seen".into()];
    }
    let r = sync_folder(&mut c, &cache, "icloud", "INBOX", &opts, NOW).unwrap();
    assert_eq!(r.flags_updated, 1);
    let inbox = Inbox::from_cache(&cache, &me()).unwrap();
    assert_eq!(inbox.thread_of(RITA).unwrap().unread, 1);
    assert!(inbox.messages["20261127-bar-v2-1-bbb@other.example"].seen);

    // --- Reply to the review comment, interleaved.
    let me_ident = Identity {
        name: "Dev Hacker".into(),
        email: ALIAS.into(),
    };
    let mut d = reply_to(&rita.message, &me_ident, &me(), 72);
    assert_eq!(d.to, vec!["Rita Reviewer <rita@example.org>"]);
    assert_eq!(d.cc, vec![LIST, "Alex Maintainer <alex@example.org>"]);
    assert_eq!(d.references, vec![SUB, RITA]);
    let answer = "The probe path in drivers/foo/core.c checks for -ENODEV specifically and falls back to the legacy interface, so -ENXIO would skip that fallback. I'll say so in the commit message for v2.";
    d.body = d.body.replacen(
        "> Why -ENODEV and not -ENXIO? The other callers in drivers/foo use -ENXIO.\n",
        &format!("> Why -ENODEV and not -ENXIO? The other callers in drivers/foo use -ENXIO.\n\n{answer}\n"),
        1,
    );
    let findings = check(&d);
    assert!(findings.is_empty(), "{findings:?}");
    let body = final_body(&d);
    assert!(
        !body.contains("Otherwise looks fine"),
        "unanswered tail trimmed"
    );
    assert!(
        !body.contains("Reviewer, Example Corp"),
        "parent signature dropped"
    );
    assert!(body.starts_with("On Wed, 25 Nov 2026 09:00:00 +0000, Rita Reviewer wrote:\n"));
    let out = render(&d, NOW).unwrap();
    assert!(out.message_id.ends_with("@kernel-hacker.example"));

    #[cfg(feature = "send")]
    send_part(&imap, &cred, &d, &out);

    // --- Apply to my tree, offline from the cached thread.
    let Some(b4) = find_b4() else {
        eprintln!("SKIP apply-to-tree: b4 not found (set PATCHDROP_B4)");
        return;
    };
    let env = git_env(tmp.path());
    let tree = kernel_tree(tmp.path(), &env);
    let head_before = sh(&tree, &env, &["rev-parse", "HEAD"]);
    let inbox = Inbox::from_cache(&cache, &me()).unwrap();
    let mbox = thread_mbox(&cache, &inbox, RITA).unwrap().unwrap();
    let b4 = patchdrop_core::b4::B4 {
        exe: b4,
        python: Default::default(),
        version: String::new(),
    };
    let req = ApplyRequest {
        repo: tree.clone(),
        msgid: RITA.into(),
        branch: Some("review/foo-enodev".into()),
        mbox: Some(mbox.clone()),
        env: env.clone(),
        ..Default::default()
    };
    let res = apply_to_tree(&b4, &req).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        res.commits,
        vec!["foo: return an error when the device is absent"]
    );
    assert_eq!(
        sh(&tree, &env, &["rev-parse", "--abbrev-ref", "HEAD"]),
        "master",
        "current branch untouched"
    );
    assert_eq!(sh(&tree, &env, &["rev-parse", "HEAD"]), head_before);
    assert_eq!(sh(&tree, &env, &["status", "--porcelain"]), "");
    let file = sh(
        &tree,
        &env,
        &["show", "review/foo-enodev:drivers/foo/foo.c"],
    );
    assert!(file.contains("return -ENODEV;"));
    assert_eq!(
        sh(&tree, &env, &["worktree", "list", "--porcelain"])
            .matches("worktree ")
            .count(),
        1,
        "scratch worktree removed"
    );
    // Same branch again: refused, nothing changes.
    let e = apply_to_tree(&b4, &req).unwrap_err();
    assert!(e.to_string().contains("already exists"));

    // A tree where the patch can't apply: plain-English refusal, no branch left behind.
    std::fs::write(
        tree.join("drivers/foo/foo.c"),
        "int foo(void)\n{\n\treturn 1;\n}\n",
    )
    .unwrap();
    sh(&tree, &env, &["commit", "-q", "-am", "fixture: diverge"]);
    let head = sh(&tree, &env, &["rev-parse", "HEAD"]);
    let e = apply_to_tree(
        &b4,
        &ApplyRequest {
            branch: Some("review/conflict".into()),
            ..req.clone()
        },
    )
    .unwrap_err();
    assert!(e.to_string().contains("doesn't apply cleanly"), "{e}");
    assert!(e.to_string().contains("Nothing in your tree was changed"));
    assert_eq!(sh(&tree, &env, &["rev-parse", "HEAD"]), head);
    assert_eq!(sh(&tree, &env, &["status", "--porcelain"]), "");
    assert_eq!(
        sh(&tree, &env, &["branch", "--list", "review/conflict"]),
        ""
    );
}

#[cfg(feature = "send")]
fn send_part(
    imap: &MockImap,
    cred: &Credential,
    d: &crate::compose::Draft,
    out: &crate::compose::Outgoing,
) {
    use crate::send::{send_reply, SentCopy, SentCopyResult};
    use crate::testkit::MockSmtp;
    use mailparse::MailHeaderMap;
    use patchdrop_core::approval::{ApprovalGate, SendKind};

    let smtp = MockSmtp::start(
        Security::StartTls,
        MockAccount::icloud(PRIMARY, APP_PW, &[ALIAS]),
    );
    let gate = ApprovalGate::new();
    // The human clicked Send in the app's dialog.
    let req = gate.request(&d.id, SendKind::ThreadReply, "ui", "");
    let approval = gate.confirm(&req.id).unwrap();
    let imap_cfg = imap.config(PRIMARY);
    let receipt = send_reply(
        &smtp.config(PRIMARY),
        cred,
        out,
        approval,
        Some(SentCopy {
            imap: &imap_cfg,
            credential: cred,
            folder: None,
        }),
    )
    .unwrap();
    assert_eq!(receipt.from, ALIAS);
    assert_eq!(
        receipt.sent_copy,
        SentCopyResult::Saved {
            folder: "Sent Messages".into()
        }
    );
    let got = smtp.delivered();
    assert_eq!(got.len(), 1);
    let g = &got[0];
    assert_eq!(g.login, PRIMARY, "authenticated as the primary address");
    assert_eq!(g.mail_from, ALIAS, "envelope sender is the alias");
    let mut rc = g.rcpt.clone();
    rc.sort();
    assert_eq!(rc, vec!["alex@example.org", LIST, "rita@example.org"]);
    let parsed = mailparse::parse_mail(&g.data).unwrap();
    let h = &parsed.headers;
    assert_eq!(
        h.get_first_value("From").unwrap(),
        format!("Dev Hacker <{ALIAS}>")
    );
    assert_eq!(
        h.get_first_value("In-Reply-To").unwrap(),
        format!("<{RITA}>")
    );
    assert_eq!(
        h.get_first_value("References")
            .unwrap()
            .split_whitespace()
            .collect::<Vec<_>>(),
        vec![format!("<{SUB}>"), format!("<{RITA}>")]
    );
    assert_eq!(parsed.ctype.mimetype, "text/plain");
    assert!(parsed.subparts.is_empty());
    let ct = h.get_first_value("Content-Type").unwrap();
    assert!(!ct.contains("flowed"), "{ct}");
    let body = parsed.get_body().unwrap();
    for l in body.lines() {
        assert!(l.chars().count() <= 75, "{l}");
    }
    assert!(body.contains("> Why -ENODEV and not -ENXIO?"));
    assert!(crate::netiquette::check_raw(&g.data).is_empty());
    // The copy in Sent Messages is the same message, marked read; a second
    // attempt doesn't duplicate it.
    let sent = imap.messages("Sent Messages");
    assert_eq!(sent.len(), 2);
    assert!(String::from_utf8_lossy(&sent[1]).contains(&out.message_id));
    let req = gate.request(&d.id, SendKind::ThreadReply, "ui", "");
    let r2 = send_reply(
        &smtp.config(PRIMARY),
        cred,
        out,
        gate.confirm(&req.id).unwrap(),
        Some(SentCopy {
            imap: &imap_cfg,
            credential: cred,
            folder: None,
        }),
    )
    .unwrap();
    assert!(matches!(r2.sent_copy, SentCopyResult::AlreadyThere { .. }));
    assert_eq!(imap.messages("Sent Messages").len(), 2);
}
