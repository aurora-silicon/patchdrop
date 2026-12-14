// Fixture backend for the mail client in the browser build (UI development,
// Vitest, Playwright). It imitates the Rust commands; it never touches the
// network and "sending" only records the message in `mailMockSent`.

import type {
  AccountSetup,
  Candidate,
  Deliverability,
  Discovery,
  InboxFilter,
  InboxState,
  InboxThread,
  MailAccount,
  MailDraft,
  MailMessage,
  MailSendPreview,
  MailThread,
  NetiquetteFinding,
  ProbeReport,
  ProviderInfo,
} from "./mailTypes";
import { checkReply, quoteForReply } from "./mailText";
import { adoptMockSmtp } from "./mock";

const now = () => Math.floor(Date.now() / 1000);
const H = 3600;

export const mailMockSent: { from: string; to: string[]; cc: string[]; raw: string }[] = [];

const ICLOUD: ProviderInfo = {
  id: "icloud",
  name: "iCloud Mail",
  hint: "iCloud signs in with your Apple Account's primary iCloud address and an app-specific password, even when you send from a custom domain or alias.",
  app_password_url: "https://account.apple.com/account/manage",
  auth: ["app_password"],
  oauth_available: false,
  oauth_unavailable_reason: "iCloud has no sign-in for mail apps other than app-specific passwords.",
  login_differs: true,
};
const GOOGLE: ProviderInfo = {
  id: "google",
  name: "Gmail / Google Workspace",
  hint: "Sign in with Google, or use an app password if your account has 2-Step Verification.",
  app_password_url: "https://myaccount.google.com/apppasswords",
  auth: ["oauth2", "app_password"],
  oauth_available: false,
  oauth_unavailable_reason: "This build has no Google sign-in registered yet. An app password works today.",
  login_differs: false,
};
const PROTON: ProviderInfo = {
  id: "proton",
  name: "Proton Mail (via Proton Mail Bridge)",
  hint: "Start Proton Mail Bridge on this computer and copy the Bridge password it shows you (not your Proton password).",
  app_password_url: null,
  auth: ["bridge"],
  oauth_available: false,
  login_differs: false,
};

const icloudCandidate: Candidate = {
  source: "mx",
  confidence: "high",
  imap: { host: "imap.mail.me.com", port: 993, security: "implicit_tls" },
  smtp: { host: "smtp.mail.me.com", port: 587, security: "start_tls" },
  auth: ["app_password"],
  note: "Your domain's mail is handled by iCloud (MX mx01.mail.icloud.com).",
};

function discover(email: string): Discovery {
  const domain = email.split("@")[1]?.toLowerCase() ?? "";
  if (["icloud.com", "me.com", "mac.com"].includes(domain))
    return { email, provider: { ...ICLOUD, login_differs: false }, candidates: [{ ...icloudCandidate, source: "known", note: null }], steps: ["Known provider: iCloud Mail."] };
  if (domain.endsWith(".example") || domain === "patchdrop.dev")
    return {
      email,
      provider: ICLOUD,
      candidates: [icloudCandidate],
      steps: ["Not a known provider.", "No autoconfig published for " + domain + ".", "MX records point to iCloud: this is an iCloud+ custom email domain."],
    };
  if (["gmail.com", "googlemail.com"].includes(domain))
    return {
      email,
      provider: GOOGLE,
      candidates: [{ source: "known", confidence: "high", imap: { host: "imap.gmail.com", port: 993, security: "implicit_tls" }, smtp: { host: "smtp.gmail.com", port: 465, security: "implicit_tls" }, auth: ["oauth2", "app_password"] }],
      steps: ["Known provider: Gmail."],
    };
  if (["proton.me", "protonmail.com", "pm.me"].includes(domain))
    return {
      email,
      provider: PROTON,
      candidates: [{ source: "known", confidence: "high", imap: { host: "127.0.0.1", port: 1143, security: "start_tls" }, smtp: { host: "127.0.0.1", port: 1025, security: "start_tls" }, auth: ["bridge"], note: "Proton Mail Bridge runs on this computer." }],
      steps: ["Known provider: Proton Mail. Mail apps connect through Proton Mail Bridge."],
    };
  if (domain === "selfhosted.test")
    return {
      email,
      provider: null,
      candidates: [{ source: "srv", confidence: "medium", imap: { host: "mail.selfhosted.test", port: 993, security: "implicit_tls" }, smtp: { host: "mail.selfhosted.test", port: 587, security: "start_tls" }, auth: ["password"], note: "Found through DNS service records (_imaps._tcp, _submission._tcp)." }],
      steps: ["Not a known provider.", "No autoconfig published.", "DNS service records found."],
    };
  return { email, provider: null, candidates: [], steps: ["Not a known provider.", "No autoconfig, Autodiscover or DNS service records found.", "Enter the server details your provider gives you."] };
}

function deliverability(email: string): Deliverability {
  const domain = email.split("@")[1]?.toLowerCase() ?? "";
  if (domain.endsWith(".example") || domain === "patchdrop.dev")
    return {
      domain,
      verdict: "warn",
      checks: [
        { name: "MX", verdict: "good", message: "Mail for this domain goes to iCloud." },
        { name: "SPF", verdict: "good", message: "iCloud is allowed to send for this domain (include:icloud.com)." },
        { name: "DKIM", verdict: "good", message: "iCloud signs your mail for this domain (selector sig1)." },
        { name: "DMARC", verdict: "warn", message: "Your domain asks receivers to quarantine mail that fails checks (p=quarantine)." },
      ],
      lists: [
        "vger.kernel.org lists pass your message on unchanged, so the signature still checks out and lore.kernel.org archives it as you sent it.",
        "Some Mailman lists (e.g. lists.infradead.org, lists.freedesktop.org) may rewrite your From to \"Name via list\" because of the DMARC policy. Your patch's author is kept by the in-body From line.",
      ],
    };
  return {
    domain,
    verdict: "good",
    checks: [
      { name: "MX", verdict: "good", message: "Mail for this domain has a home." },
      { name: "SPF", verdict: "good", message: "Your provider is allowed to send for this domain." },
      { name: "DKIM", verdict: "good", message: "Your mail is signed." },
      { name: "DMARC", verdict: "good", message: "Policy p=none: lists deliver your mail as is." },
    ],
    lists: ["Kernel lists and lore.kernel.org will take your mail as it is."],
  };
}

function probe(setup: AccountSetup, secret: string): ProbeReport[] {
  const imapCert = setup.imap.host.includes("selfhosted") && !setup.imap.trusted_cert_sha256;
  const bad = secret === "wrong";
  const icloud = setup.provider === "icloud";
  const icloudNonMailLogin =
    icloud &&
    setup.login.includes("@") &&
    !["icloud.com", "me.com", "mac.com"].includes(setup.login.split("@").pop()?.toLowerCase() ?? "");
  const authFail = icloud
    ? icloudNonMailLogin
      ? "Your sign-in was refused. iCloud Mail signs in with your @icloud.com address (Settings > Apple Account > iCloud > iCloud Mail on a Mac/iPhone shows it) and an app-specific password, not your Apple ID email."
      : "iCloud refused the password. iCloud needs an app-specific password (not your Apple Account password), and you sign in with your primary iCloud address."
    : "The server refused the password. Check it, or create a new app password.";
  const acceptedLogin = icloud && secret === "bare-only" && setup.login.includes("@") ? setup.login.split("@")[0] : setup.login;
  const imap: ProbeReport = {
    service: "imap",
    ok: !imapCert && !bad,
    accepted_login: !imapCert && !bad ? acceptedLogin : null,
    steps: [
      { step: "dns", ok: true, message: `Found ${setup.imap.host}.` },
      { step: "tcp", ok: true, message: `Reached port ${setup.imap.port}.` },
      imapCert
        ? { step: "tls", ok: false, message: "This server uses a certificate your computer doesn't know (self-signed). Trust it only if it's your own server.", detail: "certificate signed by unknown authority" }
        : { step: "tls", ok: true, message: "Secure connection (TLS) set up." },
      ...(imapCert ? [] : [bad ? { step: "auth" as const, ok: false, message: authFail, detail: "NO [AUTHENTICATIONFAILED] (password redacted)" } : { step: "auth" as const, ok: true, message: `Signed in as ${acceptedLogin}.` }]),
    ],
    untrusted_cert: imapCert ? { sha256: "5E:3B:91:0C:AA:47:12:9F:8D:21:6E:B0:C3:77:41:2A:9C:5D:E8:10:F4:3B:66:02:7A:D9:1E:88:C2:4F:93:B5", subject: "CN=mail.selfhosted.test", issuer: "CN=mail.selfhosted.test" } : null,
  };
  const from = setup.identities[0]?.email ?? setup.email;
  const fromOwned = !from.startsWith("notmine");
  const smtp: ProbeReport = {
    service: "smtp",
    ok: !bad && fromOwned,
    accepted_login: !bad ? acceptedLogin : null,
    steps: [
      { step: "dns", ok: true, message: `Found ${setup.smtp.host}.` },
      { step: "tcp", ok: true, message: `Reached port ${setup.smtp.port}.` },
      { step: "tls", ok: true, message: setup.smtp.security === "start_tls" ? "Upgraded to a secure connection (STARTTLS)." : "Secure connection (TLS) set up." },
      bad ? { step: "auth", ok: false, message: authFail } : { step: "auth", ok: true, message: `Signed in as ${acceptedLogin}.` },
      ...(bad
        ? []
        : [
            fromOwned
              ? { step: "send_as" as const, ok: true, message: `The server will send as ${from}. (Checked without sending anything.)` }
              : {
                  step: "send_as" as const,
                  ok: false,
                  message: icloud
                    ? `iCloud didn't accept ${from} as a sender. Add it in iCloud Mail settings under Custom Email Domain or Email Aliases, or pick another From.`
                    : `The server won't send as ${from}. Ask your provider to allow it as an alias, or pick another From.`,
                  detail: "550 5.7.0 sender address not owned by user",
                },
          ]),
    ],
  };
  return [imap, smtp];
}

const ME = { name: "Pat Developer", email: "pat@patchdrop.example" };

function msg(p: Partial<MailMessage> & Pick<MailMessage, "msgid" | "from_name" | "from_email" | "subject" | "body" | "date">): MailMessage {
  return { to: [ME.email], cc: [], unread: false, sources: ["imap"], in_reply_to: null, is_patch: false, ...p };
}

function fixtures() {
  const t = now();
  const threads: Record<string, MailThread> = {
    "vce-v1@patchdrop.example": {
      id: "vce-v1@patchdrop.example",
      subject: "[PATCH 1/2] drm/radeon: load VCE firmware before starting the block",
      category: "reply_to_me",
      lore_url: "https://lore.kernel.org/all/vce-v1@patchdrop.example/",
      messages: [
        msg({ msgid: "vce-v1@patchdrop.example", from_name: ME.name, from_email: ME.email, to: ["alexander.deucher@amd.com"], cc: ["amd-gfx@lists.freedesktop.org"], subject: "[PATCH 1/2] drm/radeon: load VCE firmware before starting the block", date: t - 30 * H, is_patch: true, sources: ["imap", "lore"], body: "radeon_vce_init() starts VCE before its firmware is loaded, so the first\nencode session on a cold boot times out.\n\nLoad the firmware first.\n\n---\n drivers/gpu/drm/radeon/radeon_vce.c | 4 +++-\n" }),
        msg({ msgid: "rev-1@amd.com", from_name: "Rita Reviewer", from_email: "rita@amd.example", cc: ["amd-gfx@lists.freedesktop.org"], subject: "Re: [PATCH 1/2] drm/radeon: load VCE firmware before starting the block", date: t - 3 * H, unread: true, sources: ["imap", "lore"], in_reply_to: "vce-v1@patchdrop.example", body: "On Thu, Nov 27, 2026, Pat Developer wrote:\n> radeon_vce_init() starts VCE before its firmware is loaded, so the first\n> encode session on a cold boot times out.\n\nGood catch. Does this also happen after resume? If so the resume path\nneeds the same ordering.\n\nWith that answered:\nReviewed-by: Rita Reviewer <rita@amd.example>\n" }),
      ],
    },
    "cs42l84-2@cirrus.example": {
      id: "cs42l84-2@cirrus.example",
      subject: "[PATCH 2/3] ASoC: cs42l84: report jack type on resume",
      category: "review_request",
      lore_url: "https://lore.kernel.org/all/cs42l84-2@cirrus.example/",
      messages: [
        msg({ msgid: "cs42l84-2@cirrus.example", from_name: "Casey Codec", from_email: "casey@cirrus.example", to: [ME.email, "broonie@kernel.org"], cc: ["linux-sound@vger.kernel.org", "patches@opensource.cirrus.com"], subject: "[PATCH 2/3] ASoC: cs42l84: report jack type on resume", date: t - 9 * H, unread: true, is_patch: true, body: "The jack type is lost across suspend; re-run detection on resume.\n\nSigned-off-by: Casey Codec <casey@cirrus.example>\n---\n sound/soc/codecs/cs42l84.c | 6 ++++++\n" }),
      ],
    },
    "lkp-1@intel.example": {
      id: "lkp-1@intel.example",
      subject: "Re: [PATCH 2/2] drm/amdgpu: fix gfx7 ring test on eGPU",
      category: "bot",
      messages: [
        msg({ msgid: "lkp-1@intel.example", from_name: "kernel test robot", from_email: "lkp@intel.com", subject: "Re: [PATCH 2/2] drm/amdgpu: fix gfx7 ring test on eGPU", date: t - 5 * H, unread: true, sources: ["imap", "lore"], in_reply_to: "gfx7-v1@patchdrop.example", body: "Hi Pat,\n\nkernel test robot noticed the following build warnings:\n\n[auto build test WARNING on drm-misc/drm-misc-next]\n\n>> drivers/gpu/drm/amd/amdgpu/gfx_v7_0.c:2041:6: warning: unused variable 'tmp'\n" }),
      ],
    },
    "vfct-v7@lore.example": {
      id: "vfct-v7@lore.example",
      subject: "[PATCH v7] drm/amdgpu: read the VFCT table on Thunderbolt eGPUs",
      category: "cc_thread",
      lore_url: "https://lore.kernel.org/amd-gfx/vfct-v7@lore.example/",
      messages: [
        msg({ msgid: "vfct-v7@lore.example", from_name: "Taylor Contributor", from_email: "taylor@contrib.example", to: ["amd-gfx@lists.freedesktop.org"], cc: [ME.email], subject: "[PATCH v7] drm/amdgpu: read the VFCT table on Thunderbolt eGPUs", date: t - 26 * H, sources: ["lore"], is_patch: true, body: "v7: drop the PCI quirk, read the table from the option ROM.\n" }),
      ],
    },
  };
  return threads;
}

let THREADS = fixtures();
let ACCOUNTS: MailAccount[] = [];
let DRAFTS: MailDraft[] = [];
const REQUESTS = new Map<string, MailSendPreview>();
let seq = 1;

export function resetMailMock() {
  THREADS = fixtures();
  ACCOUNTS = [];
  DRAFTS = [];
  REQUESTS.clear();
  mailMockSent.length = 0;
}

function summary(t: MailThread): InboxThread {
  const last = t.messages[t.messages.length - 1];
  return {
    id: t.id,
    subject: t.subject,
    participants: [...new Set(t.messages.map((m) => m.from_name))],
    last_date: last.date,
    unread: t.messages.filter((m) => m.unread).length,
    count: t.messages.length,
    category: t.category,
    sources: [...new Set(t.messages.flatMap((m) => m.sources))],
    submission_id: t.category === "reply_to_me" ? "sub-vce" : null,
    has_patches: t.messages.some((m) => m.is_patch),
    snippet: last.body.split("\n").find((l) => l.trim() && !l.startsWith(">") && !/wrote:$/.test(l)) ?? "",
  };
}

function findMsg(msgid: string): { t: MailThread; m: MailMessage } {
  for (const t of Object.values(THREADS)) {
    const m = t.messages.find((x) => x.msgid === msgid);
    if (m) return { t, m };
  }
  throw new Error("That message isn't in your inbox any more.");
}

function render(d: MailDraft): string {
  const h = [
    `From: ${d.from}`,
    `To: ${d.to.join(", ")}`,
    d.cc.length ? `Cc: ${d.cc.join(", ")}` : null,
    `Subject: ${d.subject}`,
    d.in_reply_to ? `In-Reply-To: <${d.in_reply_to}>` : null,
    d.references.length ? `References: ${d.references.map((r) => `<${r}>`).join(" ")}` : null,
    "Content-Type: text/plain; charset=utf-8",
  ].filter(Boolean);
  return `${h.join("\n")}\n\n${d.body}`;
}

export async function mailMockInvoke<T>(cmd: string, args: Record<string, unknown>): Promise<T> {
  await new Promise((r) => setTimeout(r, 40));
  const a = args as Record<string, any>;
  const out = ((): unknown => {
    switch (cmd) {
      case "mail_accounts":
        return ACCOUNTS;
      case "mail_discover":
        return discover(a.email);
      case "mail_deliverability":
        return deliverability(a.email);
      case "mail_probe":
        return probe(a.setup, a.secret);
      case "mail_trust_cert": {
        const s: AccountSetup = structuredClone(a.setup);
        s[a.service as "imap" | "smtp"].trusted_cert_sha256 = a.sha256;
        return s;
      }
      case "mail_oauth_start":
        throw new Error("This build has no sign-in registered for that provider yet. Use an app password instead.");
      case "mail_save_account": {
        const s: AccountSetup = a.setup;
        const acct: MailAccount = {
          id: `acct-${seq++}`,
          login: s.login,
          display_name: s.name,
          provider: s.provider,
          imap: s.imap,
          smtp: s.smtp,
          auth: s.auth,
          identities: s.identities,
          default_from: s.identities[0]?.email ?? s.email,
          last_sync: now(),
        };
        ACCOUNTS = [...ACCOUNTS.filter((x) => x.login !== acct.login), acct];
        if (acct.auth !== "oauth2") {
          adoptMockSmtp(
            {
              name: acct.display_name,
              email: acct.default_from,
              server: acct.smtp.host,
              port: acct.smtp.port,
              encryption: acct.smtp.security === "implicit_tls" ? "ssl" : acct.smtp.security === "start_tls" ? "tls" : "plain",
              user: acct.login,
            },
            false,
          );
        }
        return acct;
      }
      case "mail_use_for_patches": {
        const acct = ACCOUNTS.find((x) => x.id === a.id);
        if (!acct) throw new Error("No such account.");
        if (acct.auth === "oauth2") throw new Error("Sending patches with b4 needs an app password (OAuth sign-in isn't supported for patch sending yet).");
        adoptMockSmtp(
          {
            name: acct.display_name,
            email: acct.default_from,
            server: acct.smtp.host,
            port: acct.smtp.port,
            encryption: acct.smtp.security === "implicit_tls" ? "ssl" : acct.smtp.security === "start_tls" ? "tls" : "plain",
            user: acct.login,
          },
          true,
        );
        return undefined;
      }
      case "mail_remove_account":
        ACCOUNTS = ACCOUNTS.filter((x) => x.id !== a.id);
        return undefined;
      case "mail_set_default_from": {
        const acct = ACCOUNTS.find((x) => x.id === a.id);
        if (!acct) throw new Error("No such account.");
        acct.default_from = a.email;
        return acct;
      }
      case "mail_inbox":
      case "mail_sync": {
        const f: InboxFilter = a.filter ?? {};
        let ts = Object.values(THREADS).map(summary);
        if (f.include_lore === false) ts = ts.filter((t) => t.sources.includes("imap"));
        if (f.category && f.category !== "all") ts = ts.filter((t) => t.category === f.category);
        if (f.unread_only) ts = ts.filter((t) => t.unread > 0);
        ts.sort((x, y) => y.last_date - x.last_date);
        return { threads: ts, synced_at: now(), problems: [] } satisfies InboxState;
      }
      case "mail_thread": {
        const t = THREADS[a.id];
        if (!t) throw new Error("That thread isn't in your inbox any more.");
        return t;
      }
      case "mail_set_read":
        for (const id of a.msgids as string[]) findMsg(id).m.unread = !a.read;
        return undefined;
      case "mail_draft_reply": {
        const { t, m } = findMsg(a.msgid);
        const from = a.from ?? ACCOUNTS[0]?.default_from ?? ME.email;
        const mine = new Set([from, ...ACCOUNTS.flatMap((x) => x.identities.map((i) => i.email))]);
        const to = [m.from_email].filter((x) => !mine.has(x));
        const cc = [...new Set([...m.to, ...m.cc])].filter((x) => !mine.has(x) && !to.includes(x));
        const refs = [...new Set([...t.messages.slice(0, t.messages.indexOf(m)).map((x) => x.msgid), m.msgid])];
        const d: MailDraft = {
          id: `draft-${seq++}`,
          account_id: ACCOUNTS[0]?.id ?? "",
          from: `${ACCOUNTS[0]?.display_name ?? ME.name} <${from}>`,
          to: to.length ? to : [m.from_email],
          cc,
          subject: m.subject.startsWith("Re:") ? m.subject : `Re: ${m.subject}`,
          in_reply_to: m.msgid,
          references: refs,
          body: quoteForReply(m.from_name, m.date, m.body),
          origin: "ui",
        };
        DRAFTS.push(d);
        return d;
      }
      case "mail_drafts":
        return DRAFTS;
      case "mail_save_draft": {
        DRAFTS = [...DRAFTS.filter((x) => x.id !== a.draft.id), a.draft];
        return a.draft;
      }
      case "mail_discard_draft":
        DRAFTS = DRAFTS.filter((x) => x.id !== a.id);
        return undefined;
      case "mail_check":
        return checkReply(a.draft);
      case "mail_request_send": {
        const d: MailDraft = a.draft;
        const findings: NetiquetteFinding[] = checkReply(d);
        const p: MailSendPreview = { request_id: `mreq-${seq++}`, draft: d, raw: render(d), findings };
        REQUESTS.set(p.request_id, p);
        return p;
      }
      case "mail_confirm_send": {
        const p = REQUESTS.get(a.requestId);
        if (!p) throw new Error("This send request expired. Open the reply again.");
        if (p.findings.some((f) => f.severity === "block")) throw new Error("Fix the problems listed first.");
        REQUESTS.delete(a.requestId);
        mailMockSent.push({ from: p.draft.from, to: p.draft.to, cc: p.draft.cc, raw: p.raw });
        DRAFTS = DRAFTS.filter((x) => x.id !== p.draft.id);
        return { delivered: [...p.draft.to, ...p.draft.cc] };
      }
      case "mail_cancel_send":
        REQUESTS.delete(a.requestId);
        return undefined;
      case "mail_apply_to_tree": {
        const { m } = findMsg(a.msgid);
        if (!m.is_patch) throw new Error("There's no patch in this message to apply.");
        return { branch: "b4/cs42l84-jack-resume", applied: 3, message: "Applied 3 patches to a new branch b4/cs42l84-jack-resume. Your current branch wasn't touched." };
      }
      case "mail_fallback_command":
        return { mbox_path: "~/PatchDrop/outbox/reply.mbox", command: "git send-email --to=... ~/PatchDrop/outbox/reply.mbox" };
      default:
        throw new Error(`mail mock: unknown command ${cmd}`);
    }
  })();
  return out as T;
}

// Exposed for Playwright: lets a test check what the mock "sent".
if (typeof window !== "undefined") (window as unknown as { __mailMockSent: typeof mailMockSent }).__mailMockSent = mailMockSent;
