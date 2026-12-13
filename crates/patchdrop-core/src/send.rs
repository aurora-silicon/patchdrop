//! The only code that can make mail leave the machine. Compiled only with the
//! `send` feature, and every entry point consumes a [`HumanApproval`].

use crate::approval::{HumanApproval, SendKind};
use crate::config::{
    git_env, render_gitconfig, EphemeralFile, GitConfigInputs, SmtpEncryption, Transport,
};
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

fn ephemeral_env(
    ws: &Workspace,
    sub_same_thread: bool,
    secrets: &SendSecrets,
) -> Result<(
    std::collections::BTreeMap<String, String>,
    Vec<EphemeralFile>,
)> {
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

/// Verify that the configured transport has the signing key it needs before
/// invoking `b4 send`.
pub fn validate_send_signing(transport: &Transport, signing_key: Option<&str>) -> Result<()> {
    if matches!(transport, Transport::WebRelay { .. })
        && signing_key.map(str::trim).unwrap_or("").is_empty()
    {
        return Err(CoreError::Invalid(
            "Can't send through the kernel.org web relay without a patatt signing key. Re-verify the web relay in Settings (which creates a signing key), or send patches through a linked mail account.".into(),
        ));
    }
    Ok(())
}

/// Turn a `b4 send` failure log into a plain-English error message.
pub fn format_b4_send_error(log: &str) -> String {
    let lower = log.to_ascii_lowercase();
    if lower.contains("signing is turned off")
        || (lower.contains("web endpoint") && lower.contains("signing"))
    {
        return "Can't send through the kernel.org web relay because patch signing (patatt) isn't turned on. Re-verify the web relay in Settings, or send patches through a linked mail account.".into();
    }
    format!(
        "Sending failed:\n{}",
        log.lines()
            .rev()
            .take(15)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n")
    )
}

/// Send a staged series: `--reflect` for a test, or for real to the maintainers.
pub fn send_series(
    ws: &Workspace,
    sub: &mut Submission,
    approval: HumanApproval,
    secrets: &SendSecrets,
) -> Result<SendOutcome> {
    let req = approval.request();
    if req.submission_id != sub.id {
        return Err(CoreError::Invalid(
            "This approval belongs to a different submission.".into(),
        ));
    }
    if !ws.identity.ready() {
        return Err(CoreError::Invalid(
            "Connect your email before sending.".into(),
        ));
    }
    let kind = req.kind;
    if kind == SendKind::SubmitToMaintainers {
        if let Some(pf) = sub.preflight.as_ref().filter(|p| !p.blockers.is_empty()) {
            return Err(CoreError::Invalid(format!(
                "Not sent: sort out the checks first.\n- {}",
                pf.blockers.join("\n- ")
            )));
        }
        // Checked again from the commits themselves, not the stored preflight.
        let dco = ws.dco_status(sub)?;
        if !dco.certified {
            return Err(CoreError::Invalid(format!(
                "Not sent: certify the Developer Certificate of Origin for v{} first (the Sign-off step).",
                sub.version
            )));
        }
    }
    validate_send_signing(&ws.identity.transport, secrets.signing_key.as_deref())?;
    let b4 = ws
        .b4
        .as_ref()
        .ok_or_else(|| CoreError::Invalid("The patch engine is not ready.".into()))?;
    ws.write_cover(sub)?;
    let (env, _files) = ephemeral_env(ws, sub.version > 1, secrets)?;
    let mut args: Vec<String> = vec!["send".into()];
    match kind {
        SendKind::TestToMyself => args.push("--reflect".into()),
        SendKind::SubmitToMaintainers => {}
        SendKind::ThreadReply => {
            return Err(CoreError::Invalid("Use send_reply for replies.".into()))
        }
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
        return Err(CoreError::Invalid(format_b4_send_error(&log)));
    }
    let mut msgid = None;
    match kind {
        SendKind::TestToMyself => {
            let v = sub.version;
            match sub.versions.iter_mut().find(|x| x.version == v) {
                Some(x) => x.reflected_at = Some(now()),
                None => sub.versions.push(crate::model::SentVersion {
                    version: v,
                    msgid: None,
                    sent_at: None,
                    reflected_at: Some(now()),
                    tip: None,
                    base: None,
                }),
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
                None => sub.versions.push(crate::model::SentVersion {
                    version: v,
                    msgid: msgid.clone(),
                    sent_at: Some(now()),
                    reflected_at: None,
                    tip: None,
                    base: Some(base),
                }),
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
    Ok(SendOutcome {
        kind,
        recipients_delivered: delivered,
        msgid,
        log,
    })
}

/// Send a thread reply over the user's SMTP connection.
pub fn send_reply(
    ws: &Workspace,
    draft: &ReplyDraft,
    approval: HumanApproval,
    secrets: &SendSecrets,
) -> Result<SendOutcome> {
    if approval.request().kind != SendKind::ThreadReply {
        return Err(CoreError::Invalid(
            "This approval is not for a reply.".into(),
        ));
    }
    let Transport::Smtp {
        server,
        port,
        encryption,
        user,
    } = &ws.identity.transport
    else {
        return Err(CoreError::Invalid(
            "Replies are sent through your own mail account. Add one under Settings → Email (the kernel.org relay only carries patches).".into(),
        ));
    };
    let msgid = format!("{}.{}@patchdrop", now(), crate::util::random_id(10));
    let raw = crate::reply::render(
        draft,
        &ws.identity.address(),
        &msgid,
        &crate::util::rfc2822_now(),
    );
    let mut rcpts: Vec<String> = draft
        .to
        .iter()
        .chain(draft.cc.iter())
        .map(|a| crate::workspace::email_of(a))
        .collect();
    rcpts.dedup();
    smtp_send(
        server,
        *port,
        *encryption,
        user,
        secrets.smtp_password.as_deref().unwrap_or(""),
        &ws.identity.email,
        &rcpts,
        raw.as_bytes(),
    )?;
    Ok(SendOutcome {
        kind: SendKind::ThreadReply,
        recipients_delivered: rcpts,
        msgid: Some(msgid),
        log: String::new(),
    })
}

#[allow(clippy::too_many_arguments)]
fn smtp_send(
    server: &str,
    port: u16,
    enc: SmtpEncryption,
    user: &str,
    pass: &str,
    from: &str,
    rcpts: &[String],
    data: &[u8],
) -> Result<()> {
    use lettre::address::Envelope;
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::{Address, SmtpTransport, Transport as _};
    let parse = |a: &str| {
        a.parse::<Address>()
            .map_err(|e| CoreError::Invalid(format!("Bad address {a}: {e}")))
    };
    let env = Envelope::new(
        Some(parse(from)?),
        rcpts.iter().map(|r| parse(r)).collect::<Result<Vec<_>>>()?,
    )
    .map_err(|e| CoreError::Invalid(e.to_string()))?;
    let builder = match enc {
        SmtpEncryption::Ssl => SmtpTransport::relay(server),
        SmtpEncryption::Tls => SmtpTransport::starttls_relay(server),
        SmtpEncryption::Plain if crate::config::is_loopback(server) => {
            Ok(SmtpTransport::builder_dangerous(server))
        }
        SmtpEncryption::Plain => {
            return Err(CoreError::Invalid(
                "Unencrypted mail is only allowed to a server on this computer.".into(),
            ))
        }
    }
    .map_err(|e| CoreError::Invalid(format!("Mail server {server}: {e}")))?;
    let mut builder = builder.port(port);
    if !pass.is_empty() {
        crate::run::register_secret(pass);
        builder = builder.credentials(Credentials::new(user.to_string(), pass.to_string()));
    }
    builder.build().send_raw(&env, data).map_err(|e| {
        CoreError::Invalid(crate::run::redact(&format!(
            "Sending the reply failed: {e}"
        )))
    })?;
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
                let draft = sub
                    .reply_draft
                    .clone()
                    .ok_or_else(|| CoreError::Invalid("The reply draft is gone.".into()))?;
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

/// Generate a new ed25519 signing key (base64 seed, the format patatt reads).
pub fn new_signing_key() -> String {
    use rand::RngCore;
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    base64(&seed)
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                s.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

fn b4_web(
    ws: &Workspace,
    cwd: &std::path::Path,
    args: &[&str],
    secrets: &SendSecrets,
) -> Result<String> {
    let b4 = ws
        .b4
        .as_ref()
        .ok_or_else(|| CoreError::Invalid("The patch engine is not ready yet.".into()))?;
    let (env, _files) = ephemeral_env(ws, false, secrets)?;
    let o = b4
        .cmd(cwd, &env)
        .arg("send")
        .args(args.iter().copied())
        .stdin("\n")
        .run()?;
    let log = o.combined();
    if !o.ok() || log.contains("CRITICAL") {
        let msg = log
            .lines()
            .filter(|l| l.contains("CRITICAL") || l.contains("rror") || l.contains("response"))
            .collect::<Vec<_>>()
            .join("\n");
        return Err(CoreError::Invalid(format!(
            "kernel.org didn't accept the request:\n{}",
            if msg.is_empty() { log } else { msg }
        )));
    }
    Ok(log)
}

/// kernel.org web relay, step 1: email a one-time code to the user. (User clicked "Verify".)
pub fn web_auth_new(
    ws: &Workspace,
    cwd: &std::path::Path,
    secrets: &SendSecrets,
) -> Result<String> {
    b4_web(ws, cwd, &["--web-auth-new"], secrets)
}

/// kernel.org web relay, step 2: confirm the code. (User pasted it and clicked "Confirm".)
pub fn web_auth_verify(
    ws: &Workspace,
    cwd: &std::path::Path,
    code: &str,
    secrets: &SendSecrets,
) -> Result<String> {
    let code = code.trim();
    if code.is_empty() || code.contains(char::is_whitespace) || code.starts_with('-') {
        return Err(CoreError::Invalid(
            "Paste the code exactly as it appears in the email.".into(),
        ));
    }
    b4_web(ws, cwd, &["--web-auth-verify", code], secrets)
}

/// Log in to the mail server without sending anything.
pub fn smtp_test(
    server: &str,
    port: u16,
    enc: SmtpEncryption,
    user: &str,
    pass: &str,
) -> Result<()> {
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::SmtpTransport;
    let b = match enc {
        SmtpEncryption::Ssl => SmtpTransport::relay(server),
        SmtpEncryption::Tls => SmtpTransport::starttls_relay(server),
        SmtpEncryption::Plain if crate::config::is_loopback(server) => {
            Ok(SmtpTransport::builder_dangerous(server))
        }
        SmtpEncryption::Plain => {
            return Err(CoreError::Invalid(
                "Unencrypted mail is only allowed to a server on this computer.".into(),
            ))
        }
    }
    .map_err(|e| CoreError::Invalid(format!("Mail server {server}: {e}")))?;
    let mut b = b
        .port(port)
        .timeout(Some(std::time::Duration::from_secs(20)));
    if !pass.is_empty() {
        crate::run::register_secret(pass);
        b = b.credentials(Credentials::new(user.into(), pass.into()));
    }
    match b.build().test_connection() {
        Ok(true) => Ok(()),
        Ok(false) => Err(CoreError::Invalid(format!(
            "Couldn't connect to {server}:{port}."
        ))),
        Err(e) => Err(CoreError::Invalid(crate::run::redact(&format!(
            "{server} refused the login: {e}. Check the app password."
        )))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{SmtpEncryption, DEFAULT_WEB_ENDPOINT};

    #[test]
    fn base64_matches_reference() {
        assert_eq!(super::base64(b"hello"), "aGVsbG8=");
        assert_eq!(super::base64(&[0u8; 32]).len(), 44);
        assert_eq!(super::new_signing_key().len(), 44);
    }

    #[test]
    fn web_relay_requires_signing_key_and_formats_b4_error() {
        let relay = Transport::WebRelay {
            endpoint: DEFAULT_WEB_ENDPOINT.into(),
            verified: true,
        };
        let err = validate_send_signing(&relay, None).unwrap_err().to_string();
        assert!(err.contains("patatt signing key"), "{err}");
        assert!(err.contains("linked mail account"), "{err}");
        assert!(validate_send_signing(&relay, Some("seed")).is_ok());

        let smtp = Transport::Smtp {
            server: "smtp.example.org".into(),
            port: 587,
            encryption: SmtpEncryption::Tls,
            user: "a@example.org".into(),
        };
        assert!(validate_send_signing(&smtp, None).is_ok());

        let msg = format_b4_send_error(
            "CRITICAL: Web endpoint will be used for sending, but signing is turned off. Please re-enable signing or use SMTP",
        );
        assert!(!msg.contains("CRITICAL:"), "{msg}");
        assert!(msg.contains("patatt"), "{msg}");
        assert!(msg.contains("linked mail account"), "{msg}");
    }
}
