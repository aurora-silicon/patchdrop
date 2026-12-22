//! Checking for replies against a mock lore/Patchwork (no git, no b4).

mod support;

use patchdrop_core::config::{Identity, Transport};
use patchdrop_core::hub::{EventLog, Hub};
use patchdrop_core::lore::{encode_msgid, LoreClient, PatchworkClient};
use patchdrop_core::thread::Status;
use patchdrop_core::workspace::{Paths, Workspace};
use std::path::Path;
use std::sync::Arc;
use support::MockHttp;

const COVER: &str = "cover@example.org";
/// Where lore has its thread.
const THREAD: &str = "/all/cover@example.org/t.mbox.gz";

fn hub(http: &MockHttp) -> (Hub, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    (start(http, dir.path()), dir)
}

/// The app started with a data folder: a new one, or the one it had last time.
fn start(http: &MockHttp, dir: &Path) -> Hub {
    let identity = Identity {
        name: "Example Dev".into(),
        email: "dev@example.org".into(),
        transport: Transport::None,
    };
    let ws = Workspace::new(Paths::new(dir.join("data")), identity);
    let mut h = Hub::new(ws, Arc::new(EventLog::default())).unwrap();
    h.lore = LoreClient { base: http.base() };
    h.patchwork = vec![PatchworkClient { base: http.base() }];
    h
}

/// The series on the list, a CI warning from a bot and a reviewer's tag.
fn thread() -> String {
    format!(
        "From mboxrd@z Thu Jan  1 00:00:00 1970\n\
         From: Example Dev <dev@example.org>\n\
         Subject: [PATCH] foo: return an error when the device is absent\n\
         Date: Fri, 28 Nov 2026 10:00:00 +0000\n\
         Message-ID: <{COVER}>\n\n\
         foo() reported success even without a device.\n\n\
         Signed-off-by: Example Dev <dev@example.org>\n\
         ---\n\
         drivers/foo/foo.c | 2 +-\n\
         1 file changed, 1 insertion(+), 1 deletion(-)\n\n\
         diff --git a/drivers/foo/foo.c b/drivers/foo/foo.c\n\
         --- a/drivers/foo/foo.c\n\
         +++ b/drivers/foo/foo.c\n\
         @@ -3 +3 @@\n\
         -\treturn 0;\n\
         +\treturn -ENODEV;\n\n\
         -- \n\
         2.47.0\n\n\
         From mboxrd@z Thu Jan  1 00:00:00 1970\n\
         From: Rob Robot <lkp@intel.com>\n\
         Subject: Re: [PATCH] foo: return an error when the device is absent\n\
         Date: Sat, 28 Nov 2026 11:00:00 +0000\n\
         Message-ID: <lkp-1@intel.com>\n\
         In-Reply-To: <{COVER}>\n\
         References: <{COVER}>\n\n\
         Build complete, with a warning:\n\
         drivers/foo/foo.c:12:1: warning: unused variable 'x'\n\n\
         From mboxrd@z Thu Jan  1 00:00:00 1970\n\
         From: Alex Maintainer <alex@example.org>\n\
         Subject: Re: [PATCH] foo: return an error when the device is absent\n\
         Date: Sat, 28 Nov 2026 12:00:00 +0000\n\
         Message-ID: <alex-r1@example.org>\n\
         In-Reply-To: <{COVER}>\n\
         References: <{COVER}>\n\n\
         Makes sense.\n\n\
         Reviewed-by: Alex Maintainer <alex@example.org>\n"
    )
}

/// A CI result and a review were collected, then lore couldn't be reached (the
/// machine is offline, or the thread is gone): checking for replies reports
/// that and leaves the submission as it was, instead of replacing its status,
/// CI results and reply count with those of an empty thread.
#[test]
fn unreachable_lore_leaves_the_submission_as_it_was() {
    let http = MockHttp::start();
    let (mut hub, _data) = hub(&http);
    let path = format!("/all/{}/t.mbox.gz", encode_msgid(COVER));
    http.set(&path, &thread());
    let id = hub.import_sent(COVER).expect("import").id;
    let s = hub.sync(&id).expect("sync");
    assert_eq!(s.status, Status::Acked);
    assert_eq!((s.human_replies, s.ci.len()), (1, 1));
    assert_eq!(hub.thread_messages(&id).len(), 3);

    // Every fetch now fails: nothing is known about the thread from this call.
    hub.lore.base = format!("http://127.0.0.1:{}/down", http.port);
    let r = hub.sync(&id);
    let after = hub.get(&id).unwrap();
    assert_eq!(after.status, Status::Acked, "the status is kept");
    assert_eq!(
        (after.human_replies, after.ci.len()),
        (1, 1),
        "the replies and CI results are kept"
    );
    assert_eq!(hub.thread_messages(&id).len(), 3, "the thread is kept");
    let e = r.expect_err("the failed check is reported");
    assert!(e.to_string().contains("could not reach"), "{e}");
}

const ME: &str = "Example Dev <dev@example.org>";
const RITA: &str = "Rita Reviewer <rita@example.org>";
const RE: &str = "Re: [PATCH] foo: return an error when the device is absent";

/// More mail in the thread: From, Subject and Message-ID of each.
fn mails(list: &[(&str, &str, &str)]) -> String {
    list.iter()
        .map(|(from, subject, msgid)| {
            format!(
                "From mboxrd@z Thu Jan  1 00:00:00 1970\n\
                 From: {from}\n\
                 Subject: {subject}\n\
                 Date: Sun, 29 Nov 2026 10:00:00 +0000\n\
                 Message-ID: <{msgid}>\n\
                 In-Reply-To: <{COVER}>\n\
                 References: <{COVER}>\n\n\
                 Some text.\n\n"
            )
        })
        .collect()
}

/// The series is tracked, with the thread as above.
fn tracked(http: &MockHttp) -> (Hub, tempfile::TempDir, String) {
    let (hub, data) = hub(http);
    http.set(THREAD, &thread());
    let id = hub.import_sent(COVER).expect("import").id;
    (hub, data, id)
}

/// Check for replies. How many are new now?
fn check(hub: &Hub, id: &str) -> u32 {
    hub.sync(id).expect("sync").unread
}

/// Replies that came while the app was closed are new at the next check, once.
/// The sender's own answer to one isn't.
#[test]
fn replies_that_came_while_the_app_was_closed_are_new() {
    let http = MockHttp::start();
    let (hub, data, id) = tracked(&http);
    assert_eq!(check(&hub, &id), 0);
    drop(hub);

    let more = mails(&[
        (RITA, RE, "rita-1@example.org"),
        (ME, RE, "me-1@example.org"),
        (RITA, RE, "rita-2@example.org"),
    ]);
    http.set(THREAD, &(thread() + &more));
    let hub = start(&http, data.path());
    assert_eq!(check(&hub, &id), 2);
    assert_eq!(check(&hub, &id), 2, "counted once");
    hub.mark_read(&id).unwrap();
    drop(hub);
    let hub = start(&http, data.path());
    assert_eq!(check(&hub, &id), 0, "read stays read");
}

/// The sender's own mail isn't new to them: neither an answer from their
/// address nor v2, which the kernel.org relay sends from an address of its
/// own. A test bot's report on v2 is.
#[test]
fn the_senders_own_mail_is_not_new() {
    let http = MockHttp::start();
    let (hub, _data, id) = tracked(&http);
    let relay = "Example Dev via B4 Relay <devnull+dev.example.org@kernel.org>";
    let mut mbox = thread();
    mbox += &mails(&[
        (ME, RE, "me-1@example.org"),
        (relay, "[PATCH v2 0/2] foo: two fixes", "v2-0@example.org"),
        (relay, "[PATCH v2 1/2] foo: one", "v2-1@example.org"),
        (relay, "[PATCH v2 2/2] foo: two", "v2-2@example.org"),
    ]);
    http.set(THREAD, &mbox);
    assert_eq!(check(&hub, &id), 0);

    let robot = "kernel test robot <lkp@intel.com>";
    mbox += &mails(&[(robot, "Re: [PATCH v2 1/2] foo: one", "lkp-2@intel.com")]);
    http.set(THREAD, &mbox);
    assert_eq!(check(&hub, &id), 1);
}

/// While v1's thread can't be loaded, a reply to v2 is new all the same; when
/// it is back, the replies in it aren't new again.
#[test]
fn a_thread_that_is_back_is_not_new_again() {
    let http = MockHttp::start();
    let (hub, _data, id) = tracked(&http);
    hub.with_sub(&id, |_, s| {
        let mut v2 = s.versions[0].clone();
        (v2.version, v2.msgid) = (2, Some("v2@example.org".into()));
        s.versions.push(v2);
        Ok(())
    })
    .unwrap();

    http.routes.lock().unwrap().remove(THREAD);
    let reply = mails(&[(RITA, "Re: [PATCH v2] foo: one", "rita-1@example.org")]);
    http.set("/all/v2@example.org/t.mbox.gz", &reply);
    assert_eq!(check(&hub, &id), 1);
    http.set(THREAD, &thread());
    assert_eq!(check(&hub, &id), 1);
}

/// A version that didn't keep the Message-IDs stored the submission: the first
/// check only notes what is there, instead of calling the whole thread new.
#[test]
fn an_older_store_does_not_make_the_whole_thread_new() {
    let http = MockHttp::start();
    let (hub, data, id) = tracked(&http);
    drop(hub);
    let store = Paths::new(data.path().join("data")).store();
    let json = std::fs::read(&store).unwrap();
    let mut json: serde_json::Value = serde_json::from_slice(&json).unwrap();
    let sub = json["submissions"][0].as_object_mut().unwrap();
    sub.remove("known_msgids").expect("in the store");
    std::fs::write(&store, json.to_string()).unwrap();

    let hub = start(&http, data.path());
    assert_eq!(check(&hub, &id), 0);
    let more = mails(&[(RITA, RE, "rita-1@example.org")]);
    http.set(THREAD, &(thread() + &more));
    assert_eq!(check(&hub, &id), 1);
}
