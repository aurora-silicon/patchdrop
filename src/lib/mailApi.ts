// Bridge to the mail module (src-tauri/src/mail). In a plain browser it uses
// the fixture backend in mailMock.ts. Note what is missing: there is no call
// that sends mail in one step. `requestSend` only builds a preview; mail
// leaves the computer through `confirmSend`, which only the confirmation
// dialog calls after a human click.

import type {
  AccountSetup,
  ApplyResult,
  Deliverability,
  Discovery,
  InboxFilter,
  InboxState,
  MailAccount,
  MailDraft,
  MailSendPreview,
  MailThread,
  NetiquetteFinding,
  ProbeReport,
} from "./mailTypes";
import { inTauri } from "./api";

async function call<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
  if (inTauri) {
    const { invoke } = await import("@tauri-apps/api/core");
    return invoke<T>(cmd, args);
  }
  const { mailMockInvoke } = await import("./mailMock");
  return mailMockInvoke<T>(cmd, args);
}

export const mailApi = {
  accounts: () => call<MailAccount[]>("mail_accounts"),
  discover: (email: string) => call<Discovery>("mail_discover", { email }),
  deliverability: (email: string) => call<Deliverability>("mail_deliverability", { email }),
  probe: (setup: AccountSetup, secret: string) => call<ProbeReport[]>("mail_probe", { setup, secret }),
  trustCert: (setup: AccountSetup, service: "imap" | "smtp", sha256: string) =>
    call<AccountSetup>("mail_trust_cert", { setup, service, sha256 }),
  oauthStart: (email: string, provider: string) => call<AccountSetup>("mail_oauth_start", { email, provider }),
  saveAccount: (setup: AccountSetup, secret: string) => call<MailAccount>("mail_save_account", { setup, secret }),
  removeAccount: (id: string) => call<void>("mail_remove_account", { id }),
  setDefaultFrom: (id: string, email: string) => call<MailAccount>("mail_set_default_from", { id, email }),
  useForPatches: (id: string) => call<void>("mail_use_for_patches", { id }),

  inbox: (filter: InboxFilter) => call<InboxState>("mail_inbox", { filter }),
  sync: () => call<InboxState>("mail_sync", {}),
  thread: (id: string) => call<MailThread>("mail_thread", { id }),
  setRead: (msgids: string[], read: boolean) => call<void>("mail_set_read", { msgids, read }),

  draftReply: (msgid: string, from?: string) => call<MailDraft>("mail_draft_reply", { msgid, from: from ?? null }),
  drafts: () => call<MailDraft[]>("mail_drafts"),
  saveDraft: (draft: MailDraft) => call<MailDraft>("mail_save_draft", { draft }),
  discardDraft: (id: string) => call<void>("mail_discard_draft", { id }),
  check: (draft: MailDraft) => call<NetiquetteFinding[]>("mail_check", { draft }),
  /** Builds the preview for the confirmation dialog. Sends nothing. */
  requestSend: (draft: MailDraft) => call<MailSendPreview>("mail_request_send", { draft }),
  /** Only the confirmation dialog calls this, after the human clicks Send. */
  confirmSend: (requestId: string) => call<{ delivered: string[] }>("mail_confirm_send", { requestId }),
  cancelSend: (requestId: string) => call<void>("mail_cancel_send", { requestId }),

  applyToTree: (msgid: string) => call<ApplyResult>("mail_apply_to_tree", { msgid }),
  /** The mbox and the git send-email / b4 command for people with no working mail. */
  fallbackCommand: (draftId: string) => call<{ mbox_path: string; command: string }>("mail_fallback_command", { draftId }),
};
