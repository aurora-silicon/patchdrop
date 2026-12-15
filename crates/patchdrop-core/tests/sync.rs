//! Checking for replies against a mock lore/Patchwork (no git, no b4).

mod support;

use patchdrop_core::config::{Identity, Transport};
use patchdrop_core::hub::{EventLog, Hub};
use patchdrop_core::lore::{encode_msgid, LoreClient, PatchworkClient};
use patchdrop_core::thread::Status;
use patchdrop_core::workspace::{Paths, Workspace};
use std::sync::Arc;
use support::MockHttp;

const COVER: &str = "cover@example.org";

fn hub(http: &MockHttp) -> (Hub, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let identity = Identity {
        name: "Example Dev".into(),
        email: "dev@example.org".into(),
        transport: Transport::None,
    };
    let ws = Workspace::new(Paths::new(dir.path().join("data")), identity);
    let mut h = Hub::new(ws, Arc::new(EventLog::default())).unwrap();
    h.lore = LoreClient { base: http.base() };
    h.patchwork = vec![PatchworkClient { base: http.base() }];
    (h, dir)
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
