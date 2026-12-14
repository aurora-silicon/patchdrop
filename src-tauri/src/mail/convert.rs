//! Shapes the UI sees (src/lib/mailTypes.ts) and conversions from the crates.

use super::{Stored, StoredDraft, LORE};
use crate::CmdResult;
use patchdrop_connect as connect;
use patchdrop_mail as mail;
use patchdrop_mail::inbox::{Category, Inbox, Thread};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSetup {
    pub email: String,
    pub name: String,
    pub login: String,
    pub imap: connect::Endpoint,
    pub smtp: connect::Endpoint,
    pub auth: String,
    pub provider: String,
    pub identities: Vec<connect::SendAs>,
}

#[derive(Serialize)]
pub struct UiAccount {
    id: String,
    login: String,
    display_name: String,
    provider: String,
    imap: connect::Endpoint,
    smtp: connect::Endpoint,
    auth: String,
    identities: Vec<connect::SendAs>,
    default_from: String,
    last_sync: Option<i64>,
    problem: Option<String>,
}

pub fn auth_kind(a: &connect::AuthMethod) -> String {
    match a {
        connect::AuthMethod::AppPassword => "app_password",
        connect::AuthMethod::Password => "password",
        connect::AuthMethod::OAuth2 { .. } => "oauth2",
        connect::AuthMethod::Bridge => "bridge",
        connect::AuthMethod::Jmap { .. } => "jmap",
    }
    .into()
}

pub fn oauth_provider(id: &str) -> Option<connect::OAuthProvider> {
    match id {
        "gmail" | "google-workspace" | "google" => Some(connect::OAuthProvider::Google),
        "outlook" | "microsoft365" | "microsoft" => Some(connect::OAuthProvider::Microsoft),
        "yahoo" | "aol" => Some(connect::OAuthProvider::Yahoo),
        _ => None,
    }
}

pub fn auth_method(s: &AccountSetup) -> CmdResult<connect::AuthMethod> {
    Ok(match s.auth.as_str() {
        "app_password" => connect::AuthMethod::AppPassword,
        "password" => connect::AuthMethod::Password,
        "bridge" => connect::AuthMethod::Bridge,
        "oauth2" => connect::AuthMethod::OAuth2 {
            provider: oauth_provider(&s.provider)
                .ok_or("This provider has no browser sign-in. Use an app password instead.")?,
        },
        _ => {
            return Err(
                "PatchDrop reads this account over IMAP: choose an app password or password."
                    .into(),
            )
        }
    })
}

pub fn ui_account(s: &Stored) -> UiAccount {
    let a = &s.account;
    UiAccount {
        id: a.id.clone(),
        login: a.login.clone(),
        display_name: a.display_name.clone(),
        provider: a.provider.clone().unwrap_or_else(|| "custom".into()),
        imap: a
            .imap
            .clone()
            .unwrap_or_else(|| connect::Endpoint::new("", 0, connect::Security::ImplicitTls)),
        smtp: a.smtp.clone(),
        auth: auth_kind(&a.auth),
        identities: a.identities.clone(),
        default_from: s.default_from.clone(),
        last_sync: s.last_sync,
        problem: s.problem.clone(),
    }
}

pub fn imap_config(e: &connect::Endpoint, login: &str) -> mail::ImapConfig {
    mail::ImapConfig {
        host: e.host.clone(),
        port: e.port,
        security: security(e.security),
        login: login.into(),
        trusted_cert_sha256: e.trusted_cert_sha256.clone(),
    }
}

pub fn smtp_config(e: &connect::Endpoint, login: &str) -> mail::SmtpConfig {
    mail::SmtpConfig {
        host: e.host.clone(),
        port: e.port,
        security: security(e.security),
        login: login.into(),
        trusted_cert_sha256: e.trusted_cert_sha256.clone(),
    }
}

fn security(s: connect::Security) -> mail::Security {
    match s {
        connect::Security::ImplicitTls => mail::Security::ImplicitTls,
        connect::Security::StartTls => mail::Security::StartTls,
        connect::Security::Plain => mail::Security::PlainLoopbackOnly,
    }
}

// ------------------------------------------------------------- discovery

#[derive(Serialize)]
pub struct UiProvider {
    id: String,
    name: String,
    hint: String,
    app_password_url: Option<String>,
    auth: Vec<String>,
    oauth_available: bool,
    oauth_unavailable_reason: Option<String>,
    login_differs: bool,
}

#[derive(Serialize)]
pub struct UiCandidate {
    source: &'static str,
    confidence: &'static str,
    imap: connect::Endpoint,
    smtp: connect::Endpoint,
    auth: Vec<String>,
    note: Option<String>,
    login: Option<String>,
}

#[derive(Serialize)]
pub struct UiDiscovery {
    email: String,
    provider: Option<UiProvider>,
    candidates: Vec<UiCandidate>,
    steps: Vec<String>,
    needs_graph: bool,
}

fn source(s: connect::Source) -> &'static str {
    use connect::Source::*;
    match s {
        KnownDomain => "known",
        Mx => "mx",
        Ispdb => "ispdb",
        Autoconfig | WellKnownAutoconfig => "autoconfig",
        AutodiscoverPox | AutodiscoverV1 => "autodiscover",
        Srv => "srv",
        Guess => "manual",
    }
}

pub fn ui_discovery(d: &connect::Discovery) -> UiDiscovery {
    let first = d.candidates.first();
    let provider = first.filter(|c| c.provider.is_some()).map(|c| {
        let oauth = c
            .auth_methods
            .iter()
            .find(|a| matches!(a.method, connect::AuthMethod::OAuth2 { .. }));
        UiProvider {
            id: c.provider.clone().unwrap_or_default(),
            name: c.provider_name.clone(),
            hint: c.login_hint.clone(),
            app_password_url: c.app_password_url.clone(),
            auth: c
                .auth_methods
                .iter()
                .map(|a| auth_kind(&a.method))
                .collect(),
            oauth_available: oauth.is_some_and(|o| o.available),
            oauth_unavailable_reason: oauth.and_then(|o| o.reason.clone()),
            login_differs: c
                .login
                .as_deref()
                .is_none_or(|l| !l.eq_ignore_ascii_case(&d.email)),
        }
    });
    let blank = |port| connect::Endpoint::new("", port, connect::Security::ImplicitTls);
    UiDiscovery {
        email: d.email.clone(),
        candidates: d
            .candidates
            .iter()
            // A pure guess is only a starting point for manual entry.
            .filter(|c| c.source != connect::Source::Guess || d.candidates.len() == 1)
            .map(|c| UiCandidate {
                source: source(c.source),
                confidence: match c.confidence {
                    connect::Confidence::High => "high",
                    connect::Confidence::Medium => "medium",
                    connect::Confidence::Low => "low",
                },
                imap: c.imap.clone().unwrap_or_else(|| blank(993)),
                smtp: c.smtp.clone().unwrap_or_else(|| blank(587)),
                auth: c
                    .auth_methods
                    .iter()
                    .filter(|a| a.available)
                    .map(|a| auth_kind(&a.method))
                    .collect(),
                note: Some(c.notes.join(" ")).filter(|n| !n.is_empty()),
                login: c.login.clone(),
            })
            .collect(),
        steps: d.log.iter().map(|l| l.outcome.clone()).collect(),
        needs_graph: d.needs_graph,
        provider,
    }
}

// ------------------------------------------------------------- probes

#[derive(Serialize)]
pub struct UiStep {
    step: String,
    ok: bool,
    message: String,
    detail: Option<String>,
}

#[derive(Serialize)]
pub struct UiCert {
    sha256: String,
    display: String,
    subject: String,
    issuer: String,
}

#[derive(Serialize)]
pub struct UiProbe {
    service: &'static str,
    ok: bool,
    steps: Vec<UiStep>,
    untrusted_cert: Option<UiCert>,
    #[serde(skip_serializing_if = "Option::is_none")]
    accepted_login: Option<String>,
}

fn step_name(s: connect::probe::Step) -> String {
    serde_json::to_value(s)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

pub fn ui_probe(service: &'static str, r: &connect::ProbeReport) -> UiProbe {
    let mut steps: Vec<UiStep> = r
        .steps
        .iter()
        .map(|s| UiStep {
            step: step_name(s.step),
            ok: s.ok,
            message: s.message.clone(),
            detail: None,
        })
        .collect();
    let mut untrusted_cert = None;
    if let Some(f) = &r.failure {
        // The failure carries the human explanation; make sure it is the step the user sees.
        if let Some(s) = steps.iter_mut().rev().find(|s| !s.ok) {
            s.message = f.message.clone();
            s.detail = Some(f.detail.clone()).filter(|d| !d.is_empty());
        } else {
            steps.push(UiStep {
                step: step_name(f.step),
                ok: false,
                message: f.message.clone(),
                detail: Some(f.detail.clone()).filter(|d| !d.is_empty()),
            });
        }
        if matches!(
            f.kind,
            connect::probe::FailureKind::CertUntrusted | connect::probe::FailureKind::CertChanged
        ) {
            untrusted_cert = f.certificate.as_ref().map(|c| UiCert {
                sha256: c.sha256.clone(),
                display: c.sha256_display.clone(),
                subject: c.subject.clone(),
                issuer: c.issuer.clone(),
            });
        }
    }
    UiProbe {
        service,
        ok: r.ok(),
        steps,
        untrusted_cert,
        accepted_login: r.accepted_login.clone(),
    }
}

// ------------------------------------------------------------- deliverability

#[derive(Serialize)]
pub struct UiCheck {
    name: &'static str,
    verdict: &'static str,
    message: String,
}

#[derive(Serialize)]
pub struct UiDeliverability {
    domain: String,
    verdict: &'static str,
    checks: Vec<UiCheck>,
    lists: Vec<String>,
    summary: String,
}

fn verdict(l: connect::deliverability::Level) -> &'static str {
    use connect::deliverability::Level::*;
    match l {
        Good | Info => "good",
        Warning => "warn",
        Problem => "bad",
    }
}

pub fn ui_deliverability(r: &connect::DeliverabilityReport) -> UiDeliverability {
    use connect::deliverability::Check::*;
    UiDeliverability {
        domain: r.domain.clone(),
        verdict: verdict(r.overall),
        checks: r
            .findings
            .iter()
            .filter_map(|f| {
                let name = match f.check {
                    Mx => "MX",
                    Spf => "SPF",
                    Dkim => "DKIM",
                    Dmarc => "DMARC",
                    Dns => "DNS",
                    Lists => return None,
                };
                Some(UiCheck {
                    name,
                    verdict: verdict(f.level),
                    message: f.message.clone(),
                })
            })
            .collect(),
        lists: r
            .lists
            .iter()
            .map(|l| format!("{}: {}", l.lists, l.message))
            .collect(),
        summary: r.summary.clone(),
    }
}

// ------------------------------------------------------------- inbox

pub fn category_name(c: Category) -> &'static str {
    match c {
        Category::ReplyToMySubmission => "reply_to_me",
        Category::ReviewRequest => "review_request",
        Category::CcThread => "cc_thread",
        Category::Bot => "bot",
        Category::Other => "other",
    }
}

#[derive(Serialize)]
pub struct UiThread {
    pub id: String,
    subject: String,
    participants: Vec<String>,
    pub last_date: i64,
    unread: usize,
    count: usize,
    category: &'static str,
    pub sources: Vec<String>,
    submission_id: Option<String>,
    has_patches: bool,
    snippet: String,
}

fn is_patch(m: &patchdrop_core::thread::Message) -> bool {
    let s = m.subject.to_ascii_uppercase();
    (s.contains("PATCH") && !s.trim_start().starts_with("RE:"))
        && (m.body.contains("\ndiff --git ") || m.body.contains("\n---\n"))
}

fn sources(m: &mail::inbox::InboxMessage) -> Vec<String> {
    let mut v = vec![];
    if m.sources.imap {
        v.push("imap".into());
    }
    if m.sources.lore {
        v.push("lore".into());
    }
    v
}

fn snippet(body: &str) -> String {
    body.lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('>') && !mail::compose::is_attribution(l))
        .unwrap_or("")
        .chars()
        .take(140)
        .collect()
}

pub fn ui_thread(inbox: &Inbox, t: &Thread) -> UiThread {
    let msgs: Vec<&mail::inbox::InboxMessage> = t
        .nodes
        .iter()
        .filter_map(|n| inbox.messages.get(&n.msgid))
        .collect();
    let mut participants: Vec<String> = vec![];
    for m in &msgs {
        let n = if m.message.from_name.is_empty() {
            m.message.from_email.clone()
        } else {
            m.message.from_name.clone()
        };
        if !participants.contains(&n) {
            participants.push(n);
        }
    }
    let mut src: Vec<String> = msgs.iter().flat_map(|m| sources(m)).collect();
    src.sort();
    src.dedup();
    let last = msgs.iter().max_by_key(|m| m.message.timestamp);
    UiThread {
        id: t.root.clone(),
        subject: t.subject.clone(),
        participants,
        last_date: t.latest,
        unread: t.unread,
        count: msgs.len(),
        category: category_name(t.category),
        sources: src,
        submission_id: None,
        has_patches: msgs.iter().any(|m| is_patch(&m.message)),
        snippet: last.map(|m| snippet(&m.message.body)).unwrap_or_default(),
    }
}

#[derive(Serialize)]
pub struct UiMessage {
    msgid: String,
    from_name: String,
    from_email: String,
    to: Vec<String>,
    cc: Vec<String>,
    date: i64,
    subject: String,
    body: String,
    unread: bool,
    sources: Vec<String>,
    in_reply_to: Option<String>,
    is_patch: bool,
}

#[derive(Serialize)]
pub struct UiMailThread {
    id: String,
    subject: String,
    category: &'static str,
    messages: Vec<UiMessage>,
    lore_url: Option<String>,
}

pub fn ui_mail_thread(inbox: &Inbox, id: &str) -> CmdResult<UiMailThread> {
    let t = inbox
        .threads
        .iter()
        .find(|t| t.root == id)
        .or_else(|| inbox.thread_of(id))
        .ok_or("That thread isn't in your inbox any more.")?;
    let mut messages: Vec<UiMessage> = t
        .nodes
        .iter()
        .filter_map(|n| inbox.messages.get(&n.msgid))
        .map(|m| UiMessage {
            msgid: m.message.msgid.clone(),
            from_name: m.message.from_name.clone(),
            from_email: m.message.from_email.clone(),
            to: m.message.to.clone(),
            cc: m.message.cc.clone(),
            date: m.message.timestamp,
            subject: m.message.subject.clone(),
            body: m.message.body.clone(),
            unread: !m.seen,
            sources: sources(m),
            in_reply_to: m.message.in_reply_to.clone(),
            is_patch: is_patch(&m.message),
        })
        .collect();
    messages.sort_by_key(|m| m.date);
    let on_lore = messages
        .iter()
        .any(|m| m.sources.iter().any(|s| s == "lore"));
    Ok(UiMailThread {
        id: t.root.clone(),
        subject: t.subject.clone(),
        category: category_name(t.category),
        lore_url: on_lore.then(|| {
            format!(
                "{LORE}/all/{}/",
                patchdrop_core::lore::encode_msgid(&t.root)
            )
        }),
        messages,
    })
}

#[derive(Serialize)]
pub struct UiInbox {
    pub threads: Vec<UiThread>,
    pub synced_at: Option<i64>,
    pub problems: Vec<String>,
}

// ------------------------------------------------------------- drafts

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiDraft {
    pub id: String,
    pub account_id: String,
    pub from: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub subject: String,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub body: String,
    pub origin: String,
}

pub fn ui_draft(s: &StoredDraft) -> UiDraft {
    let d = &s.draft;
    UiDraft {
        id: d.id.clone(),
        account_id: s.account_id.clone(),
        from: d.from.header(),
        to: d.to.clone(),
        cc: d.cc.clone(),
        subject: d.subject.clone(),
        in_reply_to: d.in_reply_to.clone(),
        references: d.references.clone(),
        body: d.body.clone(),
        origin: s.origin.clone(),
    }
}

#[derive(Serialize)]
pub struct UiFinding {
    severity: &'static str,
    title: String,
    detail: String,
}

pub fn ui_finding(f: &mail::netiquette::Finding) -> UiFinding {
    use mail::netiquette::Severity::*;
    let m = f.message.trim();
    let (title, detail) = match m.find(". ") {
        Some(i) => (m[..i].to_string(), m[i + 2..].to_string()),
        None => (m.trim_end_matches('.').to_string(), String::new()),
    };
    UiFinding {
        severity: match f.severity {
            Block => "block",
            Warn => "warn",
            Tip => "tip",
        },
        title,
        detail,
    }
}

#[derive(Serialize)]
pub struct UiSendPreview {
    pub request_id: String,
    pub draft: UiDraft,
    pub raw: String,
    pub findings: Vec<UiFinding>,
}
