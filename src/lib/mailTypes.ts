// Types for the kernel-focused mail client and account linking. They mirror the
// Rust structs in crates/patchdrop-connect and crates/patchdrop-mail (serde
// snake_case), as exposed by src-tauri/src/mail.

export type Security = "implicit_tls" | "start_tls" | "plain";

export interface Endpoint {
  host: string;
  port: number;
  security: Security;
  /** SHA-256 of a certificate the user explicitly trusted (self-signed servers, Proton Bridge). */
  trusted_cert_sha256?: string | null;
}

export type AuthKind = "app_password" | "password" | "oauth2" | "bridge" | "jmap";

export type SendAsKind = "primary" | "alias" | "custom_domain" | "plus_address" | "catch_all";

export interface SendAs {
  name: string;
  email: string;
  kind: SendAsKind;
}

export interface MailAccount {
  id: string;
  /** The address or username used to sign in (for iCloud: the primary iCloud address). */
  login: string;
  display_name: string;
  provider: string;
  imap: Endpoint;
  smtp: Endpoint;
  auth: AuthKind;
  identities: SendAs[];
  /** Which identity new mail and sign-offs use by default. */
  default_from: string;
  last_sync?: number | null;
  problem?: string | null;
}

export interface ProviderInfo {
  id: string;
  name: string;
  /** One line telling the user how to sign in. */
  hint: string;
  app_password_url?: string | null;
  auth: AuthKind[];
  oauth_available: boolean;
  oauth_unavailable_reason?: string | null;
  /** The login is a different address than the From (iCloud custom domains, aliases). */
  login_differs: boolean;
}

export interface Candidate {
  source: "known" | "ispdb" | "autoconfig" | "autodiscover" | "srv" | "mx" | "manual";
  confidence: "high" | "medium" | "low";
  imap: Endpoint;
  smtp: Endpoint;
  auth: AuthKind[];
  note?: string | null;
  /** Suggested sign-in name; null means ask (e.g. the primary iCloud address). */
  login?: string | null;
}

export interface Discovery {
  email: string;
  provider?: ProviderInfo | null;
  candidates: Candidate[];
  /** Plain-English summary of what was looked up. */
  steps: string[];
  needs_graph?: boolean;
}

export type ProbeStepName = "dns" | "tcp" | "tls" | "greeting" | "start_tls" | "auth" | "send_as" | "close";

export interface ProbeStep {
  step: ProbeStepName;
  ok: boolean;
  message: string;
  /** Redacted technical detail for "Show details". */
  detail?: string | null;
}

export interface UntrustedCert {
  sha256: string;
  /** Colon-separated form to compare with what the server shows. */
  display?: string;
  subject: string;
  issuer: string;
}

export interface ProbeReport {
  service: "imap" | "smtp";
  ok: boolean;
  steps: ProbeStep[];
  untrusted_cert?: UntrustedCert | null;
  accepted_login?: string | null;
}

export type Verdict = "good" | "warn" | "bad";

export interface DeliverabilityCheck {
  name: "MX" | "SPF" | "DKIM" | "DMARC";
  verdict: Verdict;
  message: string;
}

export interface Deliverability {
  domain: string;
  verdict: Verdict;
  checks: DeliverabilityCheck[];
  /** What kernel lists and lore will do with mail from this domain. */
  lists: string[];
  summary?: string;
}

export interface AccountSetup {
  email: string;
  name: string;
  login: string;
  imap: Endpoint;
  smtp: Endpoint;
  auth: AuthKind;
  provider: string;
  identities: SendAs[];
}

export type MailCategory = "reply_to_me" | "review_request" | "cc_thread" | "bot" | "other";

export type MailSource = "imap" | "lore";

export interface InboxThread {
  id: string;
  subject: string;
  participants: string[];
  last_date: number;
  unread: number;
  count: number;
  category: MailCategory;
  sources: MailSource[];
  /** The PatchDrop submission this thread belongs to, if any. */
  submission_id?: string | null;
  has_patches: boolean;
  snippet: string;
}

export interface MailMessage {
  msgid: string;
  from_name: string;
  from_email: string;
  to: string[];
  cc: string[];
  date: number;
  subject: string;
  body: string;
  unread: boolean;
  sources: MailSource[];
  in_reply_to?: string | null;
  is_patch: boolean;
}

export interface MailThread {
  id: string;
  subject: string;
  category: MailCategory;
  messages: MailMessage[];
  lore_url?: string | null;
}

export interface MailDraft {
  id: string;
  account_id: string;
  from: string;
  to: string[];
  cc: string[];
  subject: string;
  in_reply_to?: string | null;
  references: string[];
  body: string;
  /** "mcp" when an AI assistant drafted it. Drafts can never be sent by an assistant. */
  origin: "ui" | "mcp";
}

export interface NetiquetteFinding {
  severity: "block" | "warn" | "tip";
  title: string;
  detail: string;
}

export interface MailSendPreview {
  request_id: string;
  draft: MailDraft;
  raw: string;
  findings: NetiquetteFinding[];
}

export interface ApplyResult {
  branch: string;
  applied: number;
  message: string;
}

export interface InboxFilter {
  category?: MailCategory | "all";
  unread_only?: boolean;
  include_lore?: boolean;
}

export interface InboxState {
  threads: InboxThread[];
  synced_at?: number | null;
  /** Plain-English problems from the last sync (one per account), if any. */
  problems: string[];
}
