//! Local mock iCloud IMAP/SMTP and lore.kernel.org servers for demos and
//! manual testing of the mail client. Nothing here talks to the network.
//!
//!   cargo run -p patchdrop-mail --features testkit --example mock_icloud -- <out-dir>
//!
//! Prints a JSON line with the ports and certificate fingerprints, then
//! keeps running. Mail "sent" to the mock SMTP server is written to
//! `<out-dir>/delivered-N.eml` (with the envelope in `delivered-N.json`).

use patchdrop_mail::testkit::{message, MockAccount, MockImap, MockLore, MockSmtp};
use patchdrop_mail::Security;
use std::time::Duration;

const PRIMARY: &str = "demo.dev@icloud.com";
const PASSWORD: &str = "demo-abcd-efgh-ijkl";
const ALIAS: &str = "demo@aurorasilicon.org";

fn main() {
    let out =
        std::path::PathBuf::from(std::env::args().nth(1).unwrap_or_else(|| "mock-out".into()));
    std::fs::create_dir_all(&out).expect("out dir");
    let account = MockAccount::icloud(PRIMARY, PASSWORD, &[ALIAS]);
    let imap = MockImap::start(Security::ImplicitTls, account.clone());
    let smtp = MockSmtp::start(Security::StartTls, account);
    let lore = MockLore::start();

    let me = format!("Demo Developer <{ALIAS}>");
    let series = "20261128-egpu-v1-0-4@aurorasilicon.org";
    let p1 = "20261128-egpu-v1-1-4@aurorasilicon.org";
    let p2 = "20261128-egpu-v1-2-4@aurorasilicon.org";
    let review = message(
        "review-vce-1@reviewer.example",
        "Riley Reviewer <riley@reviewer.example>",
        &me,
        "amd-gfx@lists.freedesktop.org, dri-devel@lists.freedesktop.org",
        "Re: [PATCH v1 1/4] drm/radeon: use I/O accessors for the VCE firmware",
        "Sat, 28 Nov 2026 08:12:00 +0000",
        &[series, p1],
        "On Fri, 27 Nov 2026, Demo Developer wrote:\n> The VCE firmware lives in VRAM behind a BAR; memcpy() into it uses\n> instructions that an arm64 PCIe root port can't take, so the first\n> encode session faults.\n>\n> Use memcpy_toio() for the copy.\n\nMakes sense. Did you check the resume path too? radeon_vce_resume()\ndoes the same copy.\n\nWith that answered:\nReviewed-by: Riley Reviewer <riley@reviewer.example>\n",
    );
    let lkp = message(
        "lkp-gfx7-1@robot.example",
        "kernel test robot <lkp@intel.com>",
        &me,
        "oe-kbuild-all@lists.linux.dev",
        "Re: [PATCH v1 2/4] drm/amdgpu: clear the GFX7 HPD EOP buffer with I/O",
        "Sat, 28 Nov 2026 06:40:00 +0000",
        &[series, p2],
        "Hi Demo,\n\nkernel test robot noticed the following build warnings:\n\n[auto build test WARNING on drm-misc/drm-misc-next]\n\n>> drivers/gpu/drm/amd/amdgpu/gfx_v7_0.c:2852:15: warning: unused variable 'i'\n",
    );
    let cirrus = message(
        "cs42l84-jack-2@contrib.example",
        "Casey Contributor <casey@contrib.example>",
        &format!("{me}, Mark Maintainer <mark@maintainer.example>"),
        "linux-sound@vger.kernel.org, patches@opensource.cirrus.com",
        "[PATCH 2/3] ASoC: cs42l84: report the jack type again on resume",
        "Sat, 28 Nov 2026 03:05:00 +0000",
        &[],
        "The jack type is lost across system suspend; run detection again on\nresume so userspace sees headphones vs. headset correctly.\n\nSigned-off-by: Casey Contributor <casey@contrib.example>\n---\n sound/soc/codecs/cs42l84.c | 6 ++++++\n 1 file changed, 6 insertions(+)\n\ndiff --git a/sound/soc/codecs/cs42l84.c b/sound/soc/codecs/cs42l84.c\n",
    );
    let lore_only = message(
        "vfct-v7-review@lists.example",
        "Taylor Tester <taylor@tester.example>",
        "amd-gfx@lists.freedesktop.org",
        &me,
        "Re: [PATCH v7] drm/amdgpu: read the VFCT table on Thunderbolt eGPUs",
        "Fri, 27 Nov 2026 22:30:00 +0000",
        &["vfct-v7@lists.example"],
        "Tested on an R9 390X over Thunderbolt 5 on arm64: the table is found\nand the display lights up.\n\nTested-by: Taylor Tester <taylor@tester.example>\n",
    );
    // The series as sent earlier (iCloud files it in "Sent Messages").
    let sent = |id: &str, subj: &str, refs: &[&str], body: &str| {
        message(
            id,
            &me,
            "Alex Maintainer <alex@maintainer.example>",
            "amd-gfx@lists.freedesktop.org, dri-devel@lists.freedesktop.org",
            subj,
            "Fri, 27 Nov 2026 21:00:00 +0000",
            refs,
            body,
        )
    };
    let cover = sent(series, "[PATCH v1 0/4] drm/radeon and amdgpu: fix CPU accesses to VRAM on arm64", &[], "On arm64 hosts, CPU writes into VRAM through a PCIe BAR must use I/O\naccessors; these four places used plain memory operations.\n");
    let patch1 = sent(p1, "[PATCH v1 1/4] drm/radeon: use I/O accessors for the VCE firmware", &[series], "Use memcpy_toio() for the VCE firmware copy.\n---\n drivers/gpu/drm/radeon/radeon_vce.c | 2 +-\n");
    let patch2 = sent(
        p2,
        "[PATCH v1 2/4] drm/amdgpu: clear the GFX7 HPD EOP buffer with I/O",
        &[series],
        "Clear the buffer with memset_io().\n---\n drivers/gpu/drm/amd/amdgpu/gfx_v7_0.c | 2 +-\n",
    );
    for m in [&cover, &patch1, &patch2] {
        imap.add("Sent Messages", m, &["\\Seen"]);
        lore.add(m);
    }
    for m in [&review, &lkp, &cirrus] {
        imap.add("INBOX", m, &[]);
    }
    for m in [&review, &lkp, &lore_only] {
        lore.add(m);
    }
    println!(
        "{}",
        serde_json::json!({
            "login": PRIMARY, "app_password": PASSWORD, "alias": ALIAS,
            "imap_port": imap.port, "imap_sha256": imap.cert.sha256,
            "smtp_port": smtp.port, "smtp_sha256": smtp.cert.sha256,
            "lore": lore.base(),
        })
    );
    let mut written = 0;
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let d = smtp.delivered();
        for (i, m) in d.iter().enumerate().skip(written) {
            let _ = std::fs::write(out.join(format!("delivered-{i}.eml")), &m.data);
            let _ = std::fs::write(
                out.join(format!("delivered-{i}.json")),
                serde_json::json!({"login": m.login, "mail_from": m.mail_from, "rcpt": m.rcpt})
                    .to_string(),
            );
        }
        written = d.len();
    }
}
