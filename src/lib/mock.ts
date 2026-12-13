// Fixture backend for the browser build (UI development and Playwright).
// It imitates the Rust commands closely enough to drive every screen. It never
// talks to the network.

import type {
  AppState,
  ApprovalRequest,
  DcoStatus,
  Discussion,
  Entry,
  Recipient,
  ReplyDraft,
  SendKind,
  SendPreview,
  Submission,
  UiEvent,
} from "./types";
import { wrap75 } from "./utils";
import { DCO_VERSION } from "./dco";

const now = () => Math.floor(Date.now() / 1000);
const H = 3600;

type Listener = (e: UiEvent) => void;
const listeners = new Set<Listener>();
export const mockEvents = {
  subscribe(cb: Listener) {
    listeners.add(cb);
    return () => listeners.delete(cb);
  },
  emit(e: UiEvent) {
    listeners.forEach((l) => l(e));
  },
};

const DIFF = `diff --git a/drivers/gpu/drm/radeon/radeon_vce.c b/drivers/gpu/drm/radeon/radeon_vce.c
index 0123456..89abcde 100644
--- a/drivers/gpu/drm/radeon/radeon_vce.c
+++ b/drivers/gpu/drm/radeon/radeon_vce.c
@@ -120,7 +120,9 @@ int radeon_vce_init(struct radeon_device *rdev)
 	if (r)
 		return r;

-	r = radeon_vce_start(rdev);
+	r = radeon_vce_load_fw(rdev);
+	if (!r)
+		r = radeon_vce_start(rdev);
 	if (r)
 		return r;
 	return 0;
`;

const recips = (): Recipient[] => [
  { name: "Alex Deucher", email: "alexander.deucher@amd.com", kind: "person", field: "to", reason: "Maintains RADEON and AMDGPU DRM DRIVERS", removed: false },
  { name: "Christian König", email: "christian.koenig@amd.com", kind: "person", field: "to", reason: "Maintains RADEON and AMDGPU DRM DRIVERS", removed: false },
  { name: "David Airlie", email: "airlied@gmail.com", kind: "person", field: "to", reason: "Maintainer of DRM DRIVERS", removed: false },
  { name: "Simona Vetter", email: "simona@ffwll.ch", kind: "person", field: "to", reason: "Maintainer of DRM DRIVERS", removed: false },
  { name: "", email: "amd-gfx@lists.freedesktop.org", kind: "list", field: "cc", reason: "Mailing list for RADEON and AMDGPU DRM DRIVERS", removed: false },
  { name: "", email: "dri-devel@lists.freedesktop.org", kind: "list", field: "cc", reason: "Mailing list for DRM DRIVERS", removed: false },
  { name: "", email: "linux-kernel@vger.kernel.org", kind: "list", field: "cc", reason: "Open list", removed: false },
];

function base(id: string, title: string): Submission {
  return {
    id,
    title,
    mode: "patch",
    version: 1,
    status: "draft",
    created: now() - 2 * H,
    updated: now() - H,
    patches: [
      {
        index: 1,
        title,
        subsystem: "drm/radeon",
        files: ["drivers/gpu/drm/radeon/radeon_vce.c"],
        insertions: 3,
        deletions: 1,
        author: "Example Dev <dev@example.org>",
        signed_off_by: ["Example Dev <dev@example.org>"],
        diff: DIFF,
        message: "The VCE block was started before its firmware was loaded, so the first\nring test failed on a cold boot. Load the firmware first.\n\nSigned-off-by: Example Dev <dev@example.org>",
      },
    ],
    cover: { subject: "", body: "" },
    testing: "",
    recipients: recips(),
    preflight: {
      ok: true,
      summary: "1 suggestion (optional).",
      issues: [
        {
          severity: "warning",
          kind: "COMMIT_LOG_LONG_LINE",
          raw: "Prefer a maximum 75 chars per line",
          file: null,
          line: 8,
          snippet: null,
          title: "Your description has long lines",
          tip: "Wrap the commit description at 75 characters per line so it reads well in email.",
          autofixable: false,
        },
      ],
      blockers: [],
      autofixes: ["Removed trailing spaces from 2 added lines."],
      ran_at: now() - H,
    },
    versions: [],
    pending_trailers: [],
    ci: [],
    patchwork: null,
    unread: 0,
    human_replies: 0,
    last_sync: 0,
    reply_draft: null,
    changelog: "",
    range_diff: null,
    last_actor: "ui",
    dco_certifications: [],
  };
}

const emailOf = (a: string) => (a.match(/<([^>]+)>/)?.[1] ?? a).trim().toLowerCase();
const isDcoBlocker = (b: string) => b.includes("sign-off") || b.startsWith("DCO not certified") || b.includes("who hasn't signed off");

/** Mirrors dco::status + dco::blockers in the core: sign-off state for the current From identity. */
function refreshDco(s: Submission) {
  if (s.status !== "draft" || !s.preflight) return;
  const { name, email } = db.state.identity;
  const me = email.trim().toLowerCase();
  const line = `Signed-off-by: ${name} <${email}>`;
  const patches = s.patches.map((p) => {
    const sobs = p.signed_off_by.map(emailOf);
    const author = emailOf(p.author);
    const sender_signed = !!me && sobs.includes(me);
    const author_differs = !!author && author !== me;
    const author_signed = !author || sobs.includes(author);
    return {
      index: p.index,
      title: p.title,
      author: p.author,
      signoffs: [...p.signed_off_by],
      sender_signed,
      author_signed,
      author_differs,
      sender_last: !sobs.length || sobs[sobs.length - 1] === me,
      state: (author_differs && !author_signed ? "author_unsigned" : sender_signed ? "signed" : "missing") as DcoStatus["patches"][number]["state"],
    };
  });
  const cert = (s.dco_certifications ?? []).find((c) => c.version === s.version && c.email.toLowerCase() === me && c.dco_version === DCO_VERSION) ?? null;
  const certified = !!cert && patches.every((p) => p.state === "signed");
  const blockers = s.preflight.blockers.filter((b) => !isDcoBlocker(b));
  if (me) {
    for (const p of patches) {
      if (p.state === "author_unsigned")
        blockers.push(`Patch ${p.index} ("${p.title}") was written by ${p.author}, who hasn't signed off. Their Signed-off-by has to come first, and only they can add it: ask them for it.`);
      if (p.state === "missing")
        blockers.push(`Patch ${p.index} ("${p.title}") doesn't have your sign-off yet. Certify the Developer Certificate of Origin in the Sign-off step and PatchDrop adds '${line}'.`);
    }
    if (!certified) {
      const fresh = (s.dco_certifications ?? []).some((c) => c.version < s.version) || s.versions.some((v) => v.version < s.version && v.sent_at);
      blockers.push(
        `DCO not certified yet for v${s.version}${fresh ? ": every new version needs a fresh sign-off" : ""}. Read the Developer Certificate of Origin in the Sign-off step, tick the box and click Certify.`,
      );
    }
  }
  s.preflight.dco = { dco_version: DCO_VERSION, signer: `${name} <${email}>`, signoff_line: line, version: s.version, certified, certification: certified ? cert : null, patches };
  s.preflight.blockers = blockers;
  s.preflight.ok = blockers.length === 0;
  s.preflight.summary = blockers.length ? `${blockers.length} thing${blockers.length === 1 ? "" : "s"} to sort out before sending.` : "1 suggestion (optional).";
}

function seed(): Submission[] {
  const draft = base("drm-radeon-fix-vce-init-ab12c", "drm/radeon: load VCE firmware before starting the ring");
  const review: Submission = {
    ...base("drm-amdgpu-gfx7-egpu-rfc-k3j9d", "drm/amdgpu: gfx7: avoid DC ZVA on uncached BAR mappings"),
    mode: "rfc",
    status: "acked",
    versions: [{ version: 1, msgid: "20261127153000.4021-1-dev@example.org", sent_at: now() - 26 * H, reflected_at: now() - 27 * H }],
    pending_trailers: [
      {
        trailer: { key: "Reviewed-by", value: "Rita Reviewer <rita@example.org>" },
        given_by: "Rita Reviewer",
        msgid: "rita-2@example.org",
        patch_index: 1,
        patch_title: "drm/amdgpu: gfx7: avoid DC ZVA on uncached BAR mappings",
        version: 1,
      },
      {
        trailer: { key: "Acked-by", value: "Alex Maintainer <alex@example.org>" },
        given_by: "Alex Maintainer",
        msgid: "alex-1@example.org",
        patch_index: null,
        patch_title: "",
        version: 1,
      },
    ],
    ci: [{ bot: "Kernel Test Robot", state: "pass", summary: "Build & boot checks passed", msgid: "lkp-1@intel.com" }],
    unread: 2,
    human_replies: 3,
    last_sync: now() - 600,
  };
  review.patches[0].title = review.title;
  review.patches[0].subsystem = "drm/amdgpu";
  const applied: Submission = {
    ...base("asoc-cs42l84-jack-detect-p0x1q", "ASoC: cs42l84: fix headset detection after resume"),
    status: "applied",
    version: 2,
    versions: [
      { version: 1, msgid: "20261120-cs42l84-v1@example.org", sent_at: now() - 8 * 24 * H },
      { version: 2, msgid: "20261124-cs42l84-v2@example.org", sent_at: now() - 4 * 24 * H },
    ],
    ci: [
      { bot: "Kernel Test Robot", state: "pass", summary: "Build & boot checks passed", msgid: "x" },
      { bot: "Patchwork checks", state: "pass", summary: "Patchwork CI: success", msgid: "" },
    ],
    human_replies: 4,
    last_sync: now() - 3 * H,
  };
  return [draft, review, applied];
}

const THREAD: Entry[] = [
  {
    msgid: "20261127153000.4021-1-dev@example.org",
    author: "Example Dev",
    email: "dev@example.org",
    date: "Fri, 27 Nov 2026 15:30:00 +0000",
    timestamp: now() - 26 * H,
    subject: "[RFC PATCH] drm/amdgpu: gfx7: avoid DC ZVA on uncached BAR mappings",
    patch_index: 1,
    version: 1,
    is_bot: false,
    is_author: true,
    blocks: [{ type: "text", text: "On arm64 hosts, memset() of a write-combined VRAM BAR mapping is lowered to\nDC ZVA, which raises an SError through the PCIe bridge. Use memset_io() for\nthe IB clears instead.\n\nThis is an RFC because the same pattern exists in radeon and I'd like\nfeedback on whether a shared helper is preferred." }],
    signals: [],
    trailers: [],
  },
  {
    msgid: "lkp-1@intel.com",
    parent: "20261127153000.4021-1-dev@example.org",
    author: "kernel test robot",
    email: "lkp@intel.com",
    date: "Fri, 27 Nov 2026 19:02:00 +0000",
    timestamp: now() - 22 * H,
    subject: "Re: [RFC PATCH] drm/amdgpu: gfx7: avoid DC ZVA on uncached BAR mappings",
    version: 0,
    is_bot: true,
    is_author: false,
    blocks: [{ type: "text", text: "BUILD SUCCESS: 212 configs built, boot tests passed." }],
    signals: [],
    trailers: [],
  },
  {
    msgid: "rita-1@example.org",
    parent: "20261127153000.4021-1-dev@example.org",
    author: "Rita Reviewer",
    email: "rita@example.org",
    date: "Sat, 28 Nov 2026 09:12:00 +0000",
    timestamp: now() - 8 * H,
    subject: "Re: [RFC PATCH] drm/amdgpu: gfx7: avoid DC ZVA on uncached BAR mappings",
    version: 0,
    is_bot: false,
    is_author: false,
    blocks: [
      { type: "text", text: "Thanks, this matches what we see on other arm64 boxes." },
      {
        type: "inline_comment",
        file: "drivers/gpu/drm/amd/amdgpu/gfx_v7_0.c",
        hunk: "@@ -2210,7 +2210,7 @@ static int gfx_v7_0_ring_test_ib(struct amdgpu_ring *ring, long timeout)",
        context: "-\tmemset(ib.ptr, 0, 256 * 4);\n+\tmemset_io(ib.ptr, 0, 256 * 4);",
        comment: "ib.ptr isn't __iomem, so sparse will complain here. Have you considered\nadding an amdgpu_bo_clear_io() helper instead?",
      },
    ],
    signals: [
      { kind: "alternative", text: "Have you considered adding an amdgpu_bo_clear_io() helper instead?" },
    ],
    trailers: [],
  },
  {
    msgid: "alex-1@example.org",
    parent: "rita-1@example.org",
    author: "Alex Maintainer",
    email: "alex@example.org",
    date: "Sat, 28 Nov 2026 11:40:00 +0000",
    timestamp: now() - 5 * H,
    subject: "Re: [RFC PATCH] drm/amdgpu: gfx7: avoid DC ZVA on uncached BAR mappings",
    version: 0,
    is_bot: false,
    is_author: false,
    blocks: [
      { type: "quote", text: "Have you considered adding an amdgpu_bo_clear_io() helper instead?", depth: 1 },
      { type: "text", text: "Agreed, a helper is nicer. With that change for v2:\n\nAcked-by: Alex Maintainer <alex@example.org>" },
    ],
    signals: [{ kind: "approval", text: "Acked-by: Alex Maintainer <alex@example.org>" }],
    trailers: [{ key: "Acked-by", value: "Alex Maintainer <alex@example.org>" }],
  },
  {
    msgid: "rita-2@example.org",
    parent: "alex-1@example.org",
    author: "Rita Reviewer",
    email: "rita@example.org",
    date: "Sat, 28 Nov 2026 13:05:00 +0000",
    timestamp: now() - 3 * H,
    subject: "Re: [RFC PATCH] drm/amdgpu: gfx7: avoid DC ZVA on uncached BAR mappings",
    version: 0,
    is_bot: false,
    is_author: false,
    blocks: [{ type: "text", text: "Tested on a Thunderbolt R9 390X here.\n\nReviewed-by: Rita Reviewer <rita@example.org>" }],
    signals: [{ kind: "approval", text: "Reviewed-by: Rita Reviewer <rita@example.org>" }],
    trailers: [{ key: "Reviewed-by", value: "Rita Reviewer <rita@example.org>" }],
  },
];

const db = {
  state: {
    identity: { name: "", email: "", transport: { kind: "none" } },
    kernel_tree: null,
    engine: { python: "Python 3.14.6", b4: "0.16.0", git: "git version 2.52.0", perl: "perl", ready: true, problems: [] },
    mcp: {
      url: "http://127.0.0.1:47615/mcp",
      stdio_command: "/usr/bin/patchdrop-mcp",
      claude_code: "claude mcp add patchdrop -- /usr/bin/patchdrop-mcp",
      claude_desktop: '{\n  "mcpServers": {\n    "patchdrop": { "command": "/usr/bin/patchdrop-mcp" }\n  }\n}',
    },
    version: "0.1.0",
    patatt_signing: false,
  } as AppState,
  subs: seed(),
  approvals: new Map<string, ApprovalRequest>(),
  relayPending: false,
};

// Playwright and the demo can start from an onboarded state.
if (typeof window !== "undefined") {
  const p = new URLSearchParams(window.location.search);
  if (p.get("onboarded") === "1") {
    db.state.identity = { name: "Example Dev", email: "dev@example.org", transport: { kind: "web_relay", endpoint: "https://lkml.kernel.org/_b4_submit", verified: true } };
    db.state.kernel_tree = "/home/dev/src/linux";
    db.state.patatt_signing = true; // the kernel.org relay always signs
  }
  (window as unknown as { __patchdropMock: unknown }).__patchdropMock = {
    db,
    simulateMcpApproval(id: string, kind: SendKind) {
      const r = request(id, kind, "mcp", "Ready for your review.");
      mockEvents.emit({ type: "approval_requested", request: r });
      return r.id;
    },
    sent: [] as { kind: SendKind; id: string }[],
  };
}

function get(id: string): Submission {
  const s = db.subs.find((x) => x.id === id);
  if (!s) throw `No submission with id '${id}'`;
  return s;
}

function request(id: string, kind: SendKind, origin: string, note = ""): ApprovalRequest {
  for (const [k, v] of db.approvals) if (v.submission_id === id && v.kind === kind) db.approvals.delete(k);
  const r: ApprovalRequest = { id: `appr-${Math.random().toString(36).slice(2, 10)}`, submission_id: id, kind, origin, created: now(), note };
  db.approvals.set(r.id, r);
  return r;
}

function preview(r: ApprovalRequest): SendPreview {
  const s = get(r.submission_id);
  const to = s.recipients.filter((x) => !x.removed && x.field === "to").map((x) => (x.name ? `${x.name} <${x.email}>` : x.email));
  const cc = s.recipients.filter((x) => !x.removed && x.field === "cc").map((x) => (x.name ? `${x.name} <${x.email}>` : x.email));
  const pfx = `[${s.mode === "rfc" ? "RFC " : ""}PATCH${s.version > 1 ? ` v${s.version}` : ""}${s.patches.length > 1 ? ` 0/${s.patches.length}` : ""}]`;
  const rendered = [
    ...(s.patches.length > 1 ? [{ subject: `${pfx} ${s.cover.subject}`, from: "Example Dev <dev@example.org>", to, cc, raw: s.cover.body }] : []),
    ...s.patches.map((p) => ({
      subject: `[${s.mode === "rfc" ? "RFC " : ""}PATCH${s.version > 1 ? ` v${s.version}` : ""}${s.patches.length > 1 ? ` ${p.index}/${s.patches.length}` : ""}] ${p.title}`,
      from: "Example Dev <dev@example.org>",
      to,
      cc,
      raw: `From: Example Dev <dev@example.org>\nSubject: ${p.title}\n\n${p.message}\n---\n${p.diff}`,
    })),
  ];
  const warnings = (s.preflight?.issues ?? []).filter((i) => i.severity === "error").map((i) => i.title);
  const blockers = r.kind === "submit_to_maintainers" ? (s.preflight?.blockers ?? []) : [];
  return { request: r, submission: s, rendered: r.kind === "thread_reply" ? [] : rendered, reply: r.kind === "thread_reply" ? s.reply_draft : null, warnings, blockers };
}

export function adoptMockSmtp(
  acct: { name: string; email: string; server: string; port: number; encryption: "tls" | "ssl" | "plain"; user: string },
  force: boolean,
) {
  const t = db.state.identity.transport;
  if (!force && t.kind === "web_relay" && t.verified) return;
  if (!force && t.kind === "smtp" && t.user.toLowerCase() !== acct.user.toLowerCase()) return;
  db.state.identity = {
    name: acct.name || db.state.identity.name,
    email: acct.email,
    transport: { kind: "smtp", server: acct.server, port: acct.port, encryption: acct.encryption, user: acct.user },
  };
}

export async function mockPick(directory: boolean): Promise<string[]> {
  return directory ? ["/home/dev/src/linux"] : ["/home/dev/patches/0001-drm-radeon-load-VCE-firmware-before-starting-the-ring.patch"];
}

export async function mockInvoke<T>(cmd: string, a: Record<string, unknown>): Promise<T> {
  await new Promise((r) => setTimeout(r, 120));
  db.subs.forEach(refreshDco);
  const id = a.id as string;
  const out = ((): unknown => {
    switch (cmd) {
      case "app_state":
      case "install_engine":
        return db.state;
      case "set_kernel_tree":
        db.state.kernel_tree = a.path as string;
        return db.state;
      case "list_branches":
        return ["egpu-radeon-vce", "egpu-amdgpu-gfx7", "cs42l84-resume", "master"];
      case "start_web_relay":
        db.state.identity = { name: a.name as string, email: a.email as string, transport: { kind: "web_relay", endpoint: "https://lkml.kernel.org/_b4_submit", verified: false } };
        db.state.patatt_signing = true;
        db.relayPending = true;
        return db.state;
      case "verify_web_relay":
        if (!(a.code as string).trim()) throw "Paste the code from the email.";
        db.state.identity.transport = { kind: "web_relay", endpoint: "https://lkml.kernel.org/_b4_submit", verified: true };
        return db.state;
      case "save_smtp": {
        const s = a.setup as { name: string; email: string; password: string; server?: string };
        if (!s.password) throw "Enter the app password.";
        db.state.identity = { name: s.name, email: s.email, transport: { kind: "smtp", server: s.server || "smtp.example.org", port: 587, encryption: "tls", user: s.email } };
        return db.state;
      }
      case "forget_account":
        db.state.identity = { name: "", email: "", transport: { kind: "none" } };
        db.state.patatt_signing = false;
        return db.state;
      case "set_patatt_signing":
        db.state.patatt_signing = db.state.identity.transport.kind === "web_relay" ? true : (a.enabled as boolean);
        return db.state;
      case "stage": {
        const req = a.req as { mode: "patch" | "rfc"; branch?: string };
        const s = base(`drm-radeon-new-${Math.random().toString(36).slice(2, 7)}`, "drm/radeon: load VCE firmware before starting the ring");
        s.mode = req.mode ?? "patch";
        if (req.branch) {
          // Someone else's patch on a branch: their authorship and sign-off only.
          const ann = "Ann Author <ann@example.org>";
          s.patches[0].author = ann;
          s.patches[0].signed_off_by = [ann];
          s.patches[0].message = s.patches[0].message.replace(/Signed-off-by: .*$/m, `Signed-off-by: ${ann}`);
        }
        s.created = s.updated = now();
        db.subs.unshift(s);
        return s;
      }
      case "list_submissions":
      case "sync_all":
        return db.subs;
      case "get_submission":
      case "sync":
      case "rerun_preflight":
        return get(id);
      case "set_metadata": {
        const s = get(id);
        const m = a.meta as Record<string, string>;
        if (m.mode) s.mode = m.mode as "patch" | "rfc";
        if (m.cover_subject !== undefined) s.cover.subject = m.cover_subject;
        if (m.cover_body !== undefined) s.cover.body = m.cover_body;
        if (m.testing !== undefined) s.testing = m.testing;
        if (m.changelog !== undefined) s.changelog = m.changelog;
        return s;
      }
      case "set_recipient": {
        const s = get(id);
        const r = s.recipients.find((x) => x.email === a.email);
        if (r && a.removed !== null) r.removed = a.removed as boolean;
        if (r && a.field) r.field = a.field as "to" | "cc";
        return s;
      }
      case "add_recipient": {
        const s = get(id);
        const addr = (a.address as string).trim();
        if (!addr.includes("@")) throw "That doesn't look like an email address.";
        s.recipients.push({ name: "", email: addr, kind: addr.includes("lists") ? "list" : "person", field: a.field as "to" | "cc", reason: "Added by you", removed: false });
        return s;
      }
      case "certify_dco": {
        // The Sign-off step's button, after the human's tick. The only place the mock adds a Signed-off-by.
        const s = get(id);
        const req = a.req as { version: number; dco_version: string; certified: boolean };
        if (req.certified !== true) throw "Tick the box to certify the Developer Certificate of Origin first.";
        if (req.dco_version !== DCO_VERSION) throw `PatchDrop asks you to certify DCO ${DCO_VERSION}; reload the Sign-off step.`;
        if (req.version !== s.version) throw `This series is now v${s.version}. Review it and certify the DCO again.`;
        const { name, email } = db.state.identity;
        if (!name.trim() || !email.includes("@")) throw "Add your real name and email under Settings first; they go in your sign-off.";
        refreshDco(s);
        if (s.preflight?.dco?.patches.some((p) => p.state === "author_unsigned")) throw "Not certified: a patch's author hasn't signed off. Their Signed-off-by has to come first; ask them for it.";
        const me = email.toLowerCase();
        const added: number[] = [];
        s.patches.forEach((p) => {
          if (p.signed_off_by.some((x) => emailOf(x) === me)) return;
          p.signed_off_by.push(`${name} <${email}>`);
          p.message = `${p.message.trimEnd()}\nSigned-off-by: ${name} <${email}>`;
          added.push(p.index);
        });
        s.dco_certifications = [
          ...(s.dco_certifications ?? []).filter((c) => c.version !== s.version),
          { name, email, dco_version: DCO_VERSION, certified_at: now(), version: s.version, tip: `mock-v${s.version}`, added_to: added },
        ];
        s.last_actor = "ui";
        return s;
      }
      case "discard":
        db.subs = db.subs.filter((s) => s.id !== id);
        return null;
      case "export_series": {
        const s = get(id);
        const b = s.preflight?.blockers ?? [];
        if (b.length) throw new Error(`Fix these first (the same checks as Submit): ${b.join(" ")}`);
        const dir = `~/.local/share/org.aurorasilicon.patchdrop/outbox/${s.id}-v${s.version}`;
        return { dir, mbox: `${dir}/series.mbox`, files: s.patches.length + 1, command: `git send-email --no-thread --confirm=always '${dir}'/*.eml` };
      }
      case "prepare_send":
        return preview(request(id, a.kind as SendKind, "ui"));
      case "preview_request": {
        const r = db.approvals.get(a.requestId as string);
        if (!r) throw "This send request has already been used or cancelled.";
        return preview(r);
      }
      case "pending_approvals":
        return [...db.approvals.values()].filter((r) => r.origin === "mcp").map(preview);
      case "confirm_send": {
        const r = db.approvals.get(a.requestId as string);
        if (!r) throw "This send request has already been used or cancelled.";
        db.approvals.delete(r.id);
        const s = get(r.submission_id);
        if (r.kind === "submit_to_maintainers") {
          // Like the core: refused while checks (including the human's DCO certification) are open.
          refreshDco(s);
          if (s.preflight?.blockers.length) throw `Not sent: sort out the checks first.\n- ${s.preflight.blockers.join("\n- ")}`;
        }
        (window as unknown as { __patchdropMock: { sent: unknown[] } }).__patchdropMock.sent.push({ kind: r.kind, id: s.id });
        if (r.kind === "test_to_myself") {
          const v = s.versions.find((x) => x.version === s.version);
          if (v) v.reflected_at = now();
          else s.versions.push({ version: s.version, reflected_at: now() });
          return { kind: r.kind, recipients_delivered: [db.state.identity.email], log: "" };
        }
        if (r.kind === "thread_reply") {
          s.reply_draft = null;
          return { kind: r.kind, recipients_delivered: ["rita@example.org"], log: "" };
        }
        s.status = "sent";
        const msgid = `${now()}.mock@example.org`;
        const v = s.versions.find((x) => x.version === s.version);
        if (v) Object.assign(v, { msgid, sent_at: now() });
        else s.versions.push({ version: s.version, msgid, sent_at: now() });
        return { kind: r.kind, recipients_delivered: s.recipients.filter((x) => !x.removed).map((x) => x.email), msgid, log: "" };
      }
      case "cancel_approval":
        db.approvals.delete(a.requestId as string);
        return null;
      case "import_sent": {
        const s = { ...base(`tracked-${Math.random().toString(36).slice(2, 7)}`, "ASoC: cs35l56: tracked from lore"), status: "under_review" as const };
        s.versions = [{ version: 1, msgid: a.msgid as string, sent_at: now() - 24 * H }];
        db.subs.unshift(s);
        return s;
      }
      case "discussion": {
        const s = get(id);
        if (!s.versions.some((v) => v.msgid)) return { submission_id: id, synced_at: 0, thread: null, pending_trailers: [], note: "Not sent to the list yet." } satisfies Discussion;
        return {
          submission_id: id,
          synced_at: now() - 600,
          thread: { root: THREAD[0].msgid, subject: s.title, entries: THREAD, trailers: s.pending_trailers, ci: s.ci, status: s.status, human_replies: 3 },
          pending_trailers: s.pending_trailers,
        } satisfies Discussion;
      }
      case "mark_read":
        get(id).unread = 0;
        return null;
      case "draft_reply": {
        const parent = THREAD.find((e) => e.msgid === a.msgid) ?? THREAD[THREAD.length - 1];
        const quoted = parent.blocks
          .map((b) => (b.type === "text" ? b.text : b.type === "inline_comment" ? `${b.context}\n\n${b.comment}` : ""))
          .filter(Boolean)
          .join("\n\n")
          .split("\n")
          .map((l) => (l ? `> ${l}` : ">"))
          .join("\n");
        const d: ReplyDraft = {
          in_reply_to: parent.msgid,
          references: [THREAD[0].msgid, parent.msgid],
          subject: parent.subject.startsWith("Re:") ? parent.subject : `Re: ${parent.subject}`,
          to: [`${parent.author} <${parent.email}>`],
          cc: ["amd-gfx@lists.freedesktop.org", "dri-devel@lists.freedesktop.org"],
          body: wrap75(`On ${parent.date}, ${parent.author} wrote:\n${quoted}\n\n${a.body ?? ""}`),
        };
        get(id).reply_draft = d;
        return d;
      }
      case "save_reply": {
        const s = get(id);
        s.reply_draft = a.draft as ReplyDraft;
        return s;
      }
      case "reroll": {
        const s = get(id);
        const n = s.pending_trailers.length;
        s.version += 1;
        s.patches.forEach((p) => {
          const tags = s.pending_trailers.filter((t) => t.patch_index == null || t.patch_index === p.index).map((t) => `${t.trailer.key}: ${t.trailer.value}`);
          p.message = p.message.replace(/(Signed-off-by:)/, `${tags.join("\n")}${tags.length ? "\n" : ""}$1`);
        });
        const prev = s.versions.find((v) => v.version === s.version - 1)?.msgid;
        s.changelog = `Changes in v${s.version}:\n${((a.req as { changelog: string }).changelog || "")
          .split("\n")
          .filter(Boolean)
          .map((l) => `- ${l.replace(/^[-*]\s*/, "")}`)
          .join("\n")}${n ? `\n- Collected ${n} review tag${n === 1 ? "" : "s"}` : ""}${prev ? `\n- Link to v${s.version - 1}: https://lore.kernel.org/r/${prev}` : ""}`;
        s.range_diff = "1:  1a2b3c4 ! 1:  5d6e7f8 drm/amdgpu: gfx7: avoid DC ZVA on uncached BAR mappings\n    @@ Commit message\n    +    Acked-by: Alex Maintainer <alex@example.org>\n    +    Reviewed-by: Rita Reviewer <rita@example.org>\n     ## drivers/gpu/drm/amd/amdgpu/gfx_v7_0.c ##\n    -+\tmemset_io(ib.ptr, 0, 256 * 4);\n    ++\tamdgpu_bo_clear_io(&ib, 256 * 4);";
        s.pending_trailers = [];
        s.status = "draft";
        return s;
      }
      default:
        throw `mock: unknown command ${cmd}`;
    }
  })();
  db.subs.forEach(refreshDco);
  return structuredClone(out) as T;
}
