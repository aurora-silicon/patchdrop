//! The only code in this crate that makes mail leave the machine. Compiled
//! only with the `send` feature, and [`send_reply`] consumes a
//! [`HumanApproval`], which only the app's confirmation dialog can mint
//! (`ApprovalGate::confirm`, itself behind patchdrop-core's `send` feature).

use crate::compose::Outgoing;
use crate::config::{Credential, ImapConfig, SmtpConfig};
use crate::error::{MailError, Result};
use crate::imap::{find_role, ImapClient, SpecialUse};
use crate::inbox::email_of;
use crate::netiquette::{check_raw, Severity};
use crate::smtp::Session;
use mailparse::MailHeaderMap;
use patchdrop_core::approval::{HumanApproval, SendKind};
use serde::{Deserialize, Serialize};

/// Save a copy in the Sent folder over IMAP after sending, for providers
/// that don't do it themselves (most besides Gmail and Outlook).
#[derive(Debug, Clone, Copy)]
pub struct SentCopy<'a> {
    /// IMAP server of the same account.
    pub imap: &'a ImapConfig,
    /// IMAP credential.
    pub credential: &'a Credential,
    /// Folder name; default the server's `\Sent` folder (iCloud: "Sent Messages").
    pub folder: Option<&'a str>,
}

/// What happened to the Sent copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SentCopyResult {
    /// Not requested (the provider keeps its own copy).
    NotRequested,
    /// Appended to this folder.
    Saved {
        /// Folder name.
        folder: String,
    },
    /// The provider had already filed it there; nothing appended.
    AlreadyThere {
        /// Folder name.
        folder: String,
    },
    /// The mail went out but the copy couldn't be saved.
    Failed {
        /// Plain-English reason.
        reason: String,
    },
}

/// Proof of a successful send.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendReceipt {
    /// Message-ID of the sent mail (no brackets).
    pub message_id: String,
    /// The send-as address used for MAIL FROM and the From header.
    pub from: String,
    /// Recipients the server accepted.
    pub accepted: Vec<String>,
    /// Sent-folder copy.
    pub sent_copy: SentCopyResult,
}

/// Providers known to file SMTP-submitted mail in Sent on their own.
pub fn provider_saves_sent(smtp_host: &str) -> bool {
    let h = smtp_host.to_ascii_lowercase();
    h.ends_with("gmail.com")
        || h.ends_with("googlemail.com")
        || h.ends_with("office365.com")
        || h.ends_with("outlook.com")
}

/// Send a rendered reply. `approval` must be a ThreadReply approval for this
/// draft (`out.draft_id`); it is consumed, so it can't be reused.
///
/// Logs in as `smtp.login`, but MAIL FROM and the From header are the
/// draft's send-as identity (iCloud+ aliases and custom domains). Blocking
/// netiquette findings refuse the send.
pub fn send_reply(
    smtp: &SmtpConfig,
    credential: &Credential,
    out: &Outgoing,
    approval: HumanApproval,
    sent_copy: Option<SentCopy<'_>>,
) -> Result<SendReceipt> {
    credential.register();
    let req = approval.request();
    if req.kind != SendKind::ThreadReply {
        return Err(MailError::Send("This approval is not for a reply.".into()));
    }
    if req.submission_id != out.draft_id {
        return Err(MailError::Send(
            "This approval belongs to a different message. Review it again and click Send.".into(),
        ));
    }
    let blocking: Vec<String> = check_raw(&out.raw)
        .into_iter()
        .filter(|f| f.severity == Severity::Block)
        .map(|f| f.message)
        .collect();
    if !blocking.is_empty() {
        return Err(MailError::Send(format!(
            "Not sent:\n- {}",
            blocking.join("\n- ")
        )));
    }
    let header_from = mailparse::parse_headers(&out.raw)
        .ok()
        .and_then(|(h, _)| h.get_first_value("From"))
        .map(|f| email_of(&f))
        .unwrap_or_default();
    if header_from != email_of(&out.envelope_from) {
        return Err(MailError::Send(
            "The From address and the sending address differ; PatchDrop won't send that.".into(),
        ));
    }
    let helo = out
        .envelope_from
        .split_once('@')
        .map(|(_, d)| d.to_string())
        .unwrap_or_else(|| "localhost".into());
    let accepted = (|| {
        let mut s = Session::open(smtp, credential, &helo)?;
        let a = s.deliver(smtp, &out.envelope_from, &out.recipients, &out.raw)?;
        s.quit();
        Ok::<_, MailError>(a)
    })()
    .map_err(MailError::redacted)?;
    drop(approval);

    let sent_copy = match sent_copy {
        None => SentCopyResult::NotRequested,
        Some(sc) => match save_copy(sc, out) {
            Ok(r) => r,
            Err(e) => SentCopyResult::Failed {
                reason: format!(
                    "Your mail was sent, but a copy couldn't be saved in Sent: {}",
                    e.redacted()
                ),
            },
        },
    };
    Ok(SendReceipt {
        message_id: out.message_id.clone(),
        from: out.envelope_from.clone(),
        accepted,
        sent_copy,
    })
}

fn save_copy(sc: SentCopy<'_>, out: &Outgoing) -> Result<SentCopyResult> {
    let mut c = ImapClient::connect(sc.imap, sc.credential)?;
    let folder = match sc.folder {
        Some(f) => f.to_string(),
        None => {
            let folders = c.list()?;
            find_role(&folders, SpecialUse::Sent)
                .map(|f| f.name.clone())
                .ok_or_else(|| MailError::Send("there's no Sent folder on the server".into()))?
        }
    };
    c.select(&folder)?;
    // The provider may have filed it already (or a retry already appended).
    if !c.uid_search_message_id(&out.message_id)?.is_empty() {
        let _ = c.logout();
        return Ok(SentCopyResult::AlreadyThere { folder });
    }
    c.append(&folder, &["\\Seen"], &out.raw)?;
    let _ = c.logout();
    Ok(SentCopyResult::Saved { folder })
}
