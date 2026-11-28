// Typed bridge to the Rust core. Inside the desktop app this goes through Tauri
// commands; in a plain browser (UI development, Playwright) it uses the fixture
// backend in mock.ts so every screen can be exercised without git or mail.

import type {
  AppState,
  Discussion,
  Mode,
  Recipient,
  ReplyDraft,
  SendKind,
  SendOutcome,
  SendPreview,
  SmtpSetup,
  Submission,
  UiEvent,
} from "./types";

export const inTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

async function call<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
  if (inTauri) {
    const { invoke } = await import("@tauri-apps/api/core");
    return invoke<T>(cmd, args);
  }
  const { mockInvoke } = await import("./mock");
  return mockInvoke<T>(cmd, args);
}

export const api = {
  appState: () => call<AppState>("app_state"),
  installEngine: () => call<AppState>("install_engine"),
  setKernelTree: (path: string) => call<AppState>("set_kernel_tree", { path }),
  listBranches: () => call<string[]>("list_branches"),

  startWebRelay: (name: string, email: string) => call<AppState>("start_web_relay", { name, email }),
  verifyWebRelay: (code: string) => call<AppState>("verify_web_relay", { code }),
  saveSmtp: (setup: SmtpSetup) => call<AppState>("save_smtp", { setup }),
  forgetAccount: () => call<AppState>("forget_account"),
  setPatattSigning: (enabled: boolean) => call<AppState>("set_patatt_signing", { enabled }),

  stage: (req: { paths?: string[]; branch?: string; mode: Mode }) => call<Submission>("stage", { req }),
  list: () => call<Submission[]>("list_submissions"),
  get: (id: string) => call<Submission>("get_submission", { id }),
  setMetadata: (id: string, meta: { mode?: Mode; cover_subject?: string; cover_body?: string; testing?: string; changelog?: string }) =>
    call<Submission>("set_metadata", { id, meta }),
  setRecipient: (id: string, email: string, patch: { removed?: boolean; field?: Recipient["field"] }) =>
    call<Submission>("set_recipient", { id, email, removed: patch.removed ?? null, field: patch.field ?? null }),
  addRecipient: (id: string, address: string, field: Recipient["field"]) => call<Submission>("add_recipient", { id, address, field }),
  rerunChecks: (id: string) => call<Submission>("rerun_preflight", { id }),
  /** The Sign-off (DCO) step's button. Only called after the human ticked the certification box. */
  certifyDco: (id: string, req: { version: number; dco_version: string; certified: true }) => call<Submission>("certify_dco", { id, req }),
  discard: (id: string) => call<void>("discard", { id }),
  /** Write the series for git send-email (same checks as Submit). Sends nothing. */
  exportSeries: (id: string) => call<{ dir: string; mbox: string; files: number; command: string }>("export_series", { id }),

  prepareSend: (id: string, kind: SendKind) => call<SendPreview>("prepare_send", { id, kind }),
  previewRequest: (requestId: string) => call<SendPreview>("preview_request", { requestId }),
  pendingApprovals: () => call<SendPreview[]>("pending_approvals"),
  confirmSend: (requestId: string) => call<SendOutcome>("confirm_send", { requestId }),
  cancelApproval: (requestId: string) => call<void>("cancel_approval", { requestId }),

  sync: (id: string) => call<Submission>("sync", { id }),
  syncAll: () => call<Submission[]>("sync_all"),
  track: (msgid: string) => call<Submission>("import_sent", { msgid }),
  discussion: (id: string, refresh = false) => call<Discussion>("discussion", { id, refresh }),
  markRead: (id: string) => call<void>("mark_read", { id }),
  draftReply: (id: string, msgid: string | null, body: string) => call<ReplyDraft>("draft_reply", { id, msgid, body }),
  saveReply: (id: string, draft: ReplyDraft) => call<Submission>("save_reply", { id, draft }),
  reroll: (id: string, req: { paths?: string[]; branch?: string; changelog: string }) => call<Submission>("reroll", { id, req }),
};

export async function onUiEvent(cb: (e: UiEvent) => void): Promise<() => void> {
  if (inTauri) {
    const { listen } = await import("@tauri-apps/api/event");
    return listen<UiEvent>("patchdrop://event", (e) => cb(e.payload));
  }
  const { mockEvents } = await import("./mock");
  return mockEvents.subscribe(cb);
}

/** Native file/folder picker; returns absolute paths. */
export async function pickPaths(opts: { directory?: boolean; multiple?: boolean; title?: string }): Promise<string[]> {
  if (!inTauri) {
    const { mockPick } = await import("./mock");
    return mockPick(opts.directory ?? false);
  }
  const { open } = await import("@tauri-apps/plugin-dialog");
  const r = await open({
    directory: opts.directory ?? false,
    multiple: opts.multiple ?? !opts.directory,
    title: opts.title,
    filters: opts.directory ? undefined : [{ name: "Patches", extensions: ["patch", "diff", "mbox", "eml"] }],
  });
  if (!r) return [];
  return Array.isArray(r) ? r : [r];
}

/** Files dragged onto the window (Tauri gives real paths). */
export async function onFileDrop(cb: (paths: string[]) => void, hover: (over: boolean) => void): Promise<() => void> {
  if (!inTauri) return () => {};
  const { getCurrentWebview } = await import("@tauri-apps/api/webview");
  return getCurrentWebview().onDragDropEvent((e) => {
    if (e.payload.type === "over" || e.payload.type === "enter") hover(true);
    else if (e.payload.type === "leave") hover(false);
    else if (e.payload.type === "drop") {
      hover(false);
      cb(e.payload.paths);
    }
  });
}

export function errorText(e: unknown): string {
  if (typeof e === "string") return e;
  if (e && typeof e === "object" && "message" in e) return String((e as { message: unknown }).message);
  return JSON.stringify(e);
}
