//! The only code that can make mail leave the machine. Compiled only with the
//! `send` feature, and every entry point consumes a [`HumanApproval`].

use crate::approval::{HumanApproval, SendKind};
use crate::config::{git_env, render_gitconfig, EphemeralFile, GitConfigInputs, SmtpEncryption, Transport};
use crate::model::Submission;
use crate::reply::ReplyDraft;
use crate::thread::Status;
use crate::util::now;
use crate::workspace::{CoreError, Result, Workspace};
use serde::{Deserialize, Serialize};

/// Secrets fetched from the OS keychain right before a send.
#[derive(Default)]
pub struct SendSecrets {
    pub smtp_password: Option<String>,
    /// Base64 ed25519 seed for patatt (web relay).
    pub signing_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendOutcome {
    pub kind: SendKind,
    pub recipients_delivered: Vec<String>,
    pub msgid: Option<String>,
    pub log: String,
}

fn ephemeral_env(ws: &Workspace, sub_same_thread: bool, secrets: &SendSecrets) -> Result<(std::collections::BTreeMap<String, String>, Vec<EphemeralFile>)> {
    let run = ws.paths.run();
    let mut files = Vec::new();
    let key = match &secrets.signing_key {
        Some(k) => {
            crate::run::register_secret(k);
            let f = EphemeralFile::create(&run, "patatt-key", k)?;
            let p = f.path.clone();
            files.push(f);
            Some(p)
        }
        None => None,
    };
    let cfg = render_gitconfig(&GitConfigInputs {
        identity: &ws.identity,
        smtp_password: secrets.smtp_password.as_deref(),
        signing_key_path: key.as_deref(),
        same_thread: sub_same_thread,
    });
    let cfgf = EphemeralFile::create(&run, "gitconfig", &cfg)?;
    let env = git_env(&cfgf.path, &ws.paths.cache());
    files.push(cfgf);
    Ok((env, files))
}

/// Send a staged series: `--reflect` for a test, or for real to the maintainers.
pub fn send_series(ws: &Workspace, sub: &mut Submission, approval: HumanApproval, secrets: &SendSecrets) -> Result<SendOutcome> {
    let req = approval.request();
    if req.submission_id != sub.id {
        return Err(CoreError::Invalid("This approval belongs to a different submission.".into()));
    }
    if !ws.identity.ready() {
        return Err(CoreError::Invalid("Connect your email before sending.".into()));
    }
    let kind = req.kind;
    let b4 = ws.b4.as_ref().ok_or_else(|| CoreError::Invalid("The patch engine is not ready.".into()))?;
    ws.write_cover(sub)?;
    let (env, _files) = ephemeral_env(ws, sub.version > 1, secrets)?;
    let mut args: Vec<String> = vec!["send".into()];
    match kind {
        SendKind::TestToMyself => args.push("--reflect".into()),
        SendKind::SubmitToMaintainers => {}
        SendKind::ThreadReply => return Err(CoreError::Invalid("Use send_reply for replies.".into())),
    }
    if matches!(ws.identity.transport, Transport::WebRelay { .. }) {
        args.push("--use-web-endpoint".into());
    } else if secrets.signing_key.is_none() {
        args.push("--no-sign".into());
    }
    // b4 asks for a final Enter; the human already confirmed in the app.
    let o = b4.cmd(&sub.worktree, &env).args(args).stdin("\n\n").run()?;
    let log = o.combined();
    if !o.ok() {
        return Err(CoreError::Invalid(format!("Sending failed:\n{}", log.lines().rev().take(15).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n"))));
    }
    let mut msgid = None;
    match kind {
        SendKind::TestToMyself => {
            let v = sub.version;
            match sub.versions.iter_mut().find(|x| x.version == v) {
                Some(x) => x.reflected_at = Some(now()),
                None => sub.versions.push(crate::model::SentVersion { version: v, msgid: None, sent_at: None, reflected_at: Some(now()), tip: None, base: None }),
            }
        }
        SendKind::SubmitToMaintainers => {
            let t = ws.tracking(sub)?;
            msgid = t["series"]["history"][format!("v{}", sub.version)]
                .as_array()
                .and_then(|a| a.last())
                .and_then(|m| m.as_str())
                .map(str::to_string);
            let v = sub.version;
            let base = sub.base.clone();
            match sub.versions.iter_mut().find(|x| x.version == v) {
                Some(x) => {
                    x.sent_at = Some(now());
                    x.msgid = msgid.clone();
                    x.base = Some(base);
                }
                None => sub.versions.push(crate::model::SentVersion { version: v, msgid: msgid.clone(), sent_at: Some(now()), reflected_at: None, tip: None, base: Some(base) }),
            }
            sub.status = Status::Sent;
        }
        SendKind::ThreadReply => unreachable!(),
    }
    sub.updated = now();
    let delivered = match kind {
        SendKind::TestToMyself => vec![ws.identity.email.clone()],
        _ => sub.active_recipients().map(|r| r.email.clone()).collect(),
    };
    Ok(SendOutcome { kind, recipients_delivered: delivered, msgid, log })
}

/// Send a thread reply over the user's SMTP connection.
pub fn send_reply(ws: &Workspace, draft: &ReplyDraft, approval: HumanApproval, secrets: &SendSecrets) -> Result<SendOutcome> {
    if approval.request().kind != SendKind::ThreadReply {
        return Err(CoreError::Invalid("This approval is not for a reply.".into()));
    }
    let Transport::Smtp { server, port, encryption, user } = &ws.identity.transport else {
        return Err(CoreError::Invalid(
            "Replies are sent through your own mail account. Add one under Settings → Email (the kernel.org relay only carries patches).".into(),
        ));
    };
    let msgid = format!("{}.{}@patchdrop", now(), crate::util::random_id(10));
    let raw = crate::reply::render(draft, &ws.identity.address(), &msgid, &crate::util::rfc2822_now());
    let mut rcpts: Vec<String> = draft.to.iter().chain(draft.cc.iter()).map(|a| crate::workspace::email_of(a)).collect();
    rcpts.dedup();
    smtp_send(server, *port, *encryption, user, secrets.smtp_password.as_deref().unwrap_or(""), &ws.identity.email, &rcpts, raw.as_bytes())?;
    Ok(SendOutcome { kind: SendKind::ThreadReply, recipients_delivered: rcpts, msgid: Some(msgid), log: String::new() })
}

fn smtp_send(server: &str, port: u16, enc: SmtpEncryption, user: &str, pass: &str, from: &str, rcpts: &[String], data: &[u8]) -> Result<()> {
    use lettre::address::Envelope;
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::{Address, SmtpTransport, Transport as _};
    let parse = |a: &str| a.parse::<Address>().map_err(|e| CoreError::Invalid(format!("Bad address {a}: {e}")));
    let env = Envelope::new(Some(parse(from)?), rcpts.iter().map(|r| parse(r)).collect::<Result<Vec<_>>>()?)
        .map_err(|e| CoreError::Invalid(e.to_string()))?;
    let builder = match enc {
        SmtpEncryption::Ssl => SmtpTransport::relay(server),
        SmtpEncryption::Tls => SmtpTransport::starttls_relay(server),
        SmtpEncryption::Plain if crate::config::is_loopback(server) => Ok(SmtpTransport::builder_dangerous(server)),
        SmtpEncryption::Plain => return Err(CoreError::Invalid("Unencrypted mail is only allowed to a server on this computer.".into())),
    }
    .map_err(|e| CoreError::Invalid(format!("Mail server {server}: {e}")))?;
    let mut builder = builder.port(port);
    if !pass.is_empty() {
        crate::run::register_secret(pass);
        builder = builder.credentials(Credentials::new(user.to_string(), pass.to_string()));
    }
    builder
        .build()
        .send_raw(&env, data)
        .map_err(|e| CoreError::Invalid(crate::run::redact(&format!("Sending the reply failed: {e}"))))?;
    Ok(())
}

impl crate::hub::Hub {
    /// The modal's Send button. Consumes the approval request and sends.
    pub fn confirm_send(&self, request_id: &str, secrets: &SendSecrets) -> Result<SendOutcome> {
        let approval = self.gate.confirm(request_id).map_err(CoreError::Invalid)?;
        let id = approval.request().submission_id.clone();
        match approval.request().kind {
            SendKind::ThreadReply => {
                let sub = self.get(&id)?;
                let draft = sub.reply_draft.clone().ok_or_else(|| CoreError::Invalid("The reply draft is gone.".into()))?;
                let out = {
                    let st = self.lock();
                    send_reply(&st.ws, &draft, approval, secrets)?
                };
                self.with_sub(&id, |_, s| {
                    s.reply_draft = None;
                    Ok(())
                })?;
                Ok(out)
            }
            _ => self.with_sub(&id, |ws, s| send_series(ws, s, approval, secrets)),
        }
    }
}
