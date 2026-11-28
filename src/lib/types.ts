// Mirrors the serde types in crates/patchdrop-core.

export type Mode = "patch" | "rfc";
export type Status =
  | "draft"
  | "sent"
  | "under_review"
  | "changes_requested"
  | "acked"
  | "applied"
  | "superseded"
  | "rejected";
export type Severity = "check" | "warning" | "error";
export type CiState = "pass" | "warn" | "fail";
export type SendKind = "test_to_myself" | "submit_to_maintainers" | "thread_reply";

export interface Issue {
  severity: Severity;
  kind: string;
  raw: string;
  file?: string | null;
  line?: number | null;
  snippet?: string | null;
  title: string;
  tip: string;
  autofixable: boolean;
}

export interface Recipient {
  name: string;
  email: string;
  kind: "person" | "list";
  field: "to" | "cc";
  reason: string;
  removed: boolean;
}

export interface PatchSummary {
  index: number;
  title: string;
  subsystem?: string | null;
  files: string[];
  insertions: number;
  deletions: number;
  author: string;
  signed_off_by: string[];
  diff: string;
  message: string;
}

export interface Preflight {
  ok: boolean;
  summary: string;
  issues: Issue[];
  blockers: string[];
  autofixes: string[];
  ran_at: number;
  dco?: DcoStatus | null;
}

/** What the human certified (crates/patchdrop-core/src/dco.rs). */
export interface DcoCertification {
  name: string;
  email: string;
  dco_version: string;
  certified_at: number;
  version: number;
  tip: string;
  added_to: number[];
}

export type PatchDcoState = "signed" | "missing" | "author_unsigned";

export interface PatchDco {
  index: number;
  title: string;
  author: string;
  signoffs: string[];
  sender_signed: boolean;
  author_signed: boolean;
  author_differs: boolean;
  sender_last: boolean;
  state: PatchDcoState;
}

export interface DcoStatus {
  dco_version: string;
  signer: string;
  signoff_line: string;
  version: number;
  certified: boolean;
  certification?: DcoCertification | null;
  patches: PatchDco[];
}

export interface SentVersion {
  version: number;
  msgid?: string | null;
  sent_at?: number | null;
  reflected_at?: number | null;
}

export interface Trailer {
  key: string;
  value: string;
}

export interface HarvestedTrailer {
  trailer: Trailer;
  given_by: string;
  msgid: string;
  patch_index?: number | null;
  patch_title: string;
  version: number;
}

export interface CiResult {
  bot: string;
  state: CiState;
  summary: string;
  msgid: string;
}

export interface ReplyDraft {
  in_reply_to: string;
  references: string[];
  subject: string;
  to: string[];
  cc: string[];
  body: string;
}

export interface Submission {
  id: string;
  title: string;
  mode: Mode;
  version: number;
  status: Status;
  created: number;
  updated: number;
  patches: PatchSummary[];
  cover: { subject: string; body: string };
  testing: string;
  recipients: Recipient[];
  preflight?: Preflight | null;
  versions: SentVersion[];
  pending_trailers: HarvestedTrailer[];
  ci: CiResult[];
  patchwork?: { instance: string; state: string; check: string; web_url: string } | null;
  unread: number;
  human_replies: number;
  last_sync: number;
  reply_draft?: ReplyDraft | null;
  changelog: string;
  range_diff?: string | null;
  last_actor: string;
  dco_certifications?: DcoCertification[];
}

export type Block =
  | { type: "text"; text: string }
  | { type: "quote"; text: string; depth: number }
  | { type: "inline_comment"; file?: string | null; hunk?: string | null; context: string; comment: string };

export type SignalKind = "question" | "alternative" | "change_request" | "objection" | "approval" | "applied";

export interface Entry {
  msgid: string;
  parent?: string | null;
  author: string;
  email: string;
  date: string;
  timestamp: number;
  subject: string;
  patch_index?: number | null;
  version: number;
  is_bot: boolean;
  is_author: boolean;
  blocks: Block[];
  signals: { kind: SignalKind; text: string }[];
  trailers: Trailer[];
}

export interface ThreadView {
  root: string;
  subject: string;
  entries: Entry[];
  trailers: HarvestedTrailer[];
  ci: CiResult[];
  status: Status;
  human_replies: number;
}

export interface Discussion {
  submission_id: string;
  synced_at: number;
  thread?: ThreadView | null;
  pending_trailers: HarvestedTrailer[];
  note?: string | null;
}

export interface Rendered {
  subject: string;
  from: string;
  to: string[];
  cc: string[];
  raw: string;
}

export interface ApprovalRequest {
  id: string;
  submission_id: string;
  kind: SendKind;
  origin: "ui" | "mcp" | string;
  created: number;
  note: string;
}

export interface SendPreview {
  request: ApprovalRequest;
  submission: Submission;
  rendered: Rendered[];
  reply?: ReplyDraft | null;
  warnings: string[];
  blockers?: string[];
}

export interface SendOutcome {
  kind: SendKind;
  recipients_delivered: string[];
  msgid?: string | null;
  log: string;
}

export type Transport =
  | { kind: "none" }
  | { kind: "web_relay"; endpoint: string; verified: boolean }
  | { kind: "smtp"; server: string; port: number; encryption: "tls" | "ssl" | "plain"; user: string };

export interface Identity {
  name: string;
  email: string;
  transport: Transport;
}

export interface EngineStatus {
  python?: string | null;
  b4?: string | null;
  git?: string | null;
  perl?: string | null;
  ready: boolean;
  problems: string[];
}

export interface AppState {
  identity: Identity;
  kernel_tree?: string | null;
  /** patatt signing is on (always with the kernel.org relay; opt-in otherwise). */
  patatt_signing: boolean;
  engine: EngineStatus;
  mcp: { url?: string | null; stdio_command: string; claude_code: string; claude_desktop: string };
  version: string;
}

export type UiEvent =
  | { type: "focus"; submission_id: string; view: string }
  | { type: "changed"; submission_id: string }
  | { type: "reply_drafted"; submission_id: string; msgid: string }
  | { type: "mail_drafted"; draft_id: string; thread_id: string }
  | { type: "approval_requested"; request: ApprovalRequest };

export interface SmtpSetup {
  name: string;
  email: string;
  password: string;
  server?: string;
  port?: number;
  encryption?: "tls" | "ssl" | "plain";
  user?: string;
}
