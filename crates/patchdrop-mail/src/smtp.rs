//! A minimal SMTP submission client (RFC 6409) over the shared TLS
//! transport. Compiled only with the `send` feature; the only public way in
//! is [`crate::send::send_reply`], which needs a human approval.

use crate::config::{Credential, Security, SmtpConfig};
use crate::error::{MailError, Result};
use crate::imap::is_icloud;
use crate::net::{self, Conn};
use base64::Engine as _;
use std::io::{BufRead, BufReader, Read, Write};

fn b64(s: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(s)
}

/// Where in the session a reply came from (for plain-English errors).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    Connect,
    Auth,
    MailFrom,
    Data,
}

pub(crate) struct Session {
    r: BufReader<Conn>,
    ext: Vec<String>,
}

fn proto(detail: impl Into<String>) -> MailError {
    MailError::Send(detail.into())
}

impl Session {
    fn reply(&mut self) -> Result<(u16, String)> {
        let mut text = Vec::new();
        loop {
            let mut line = String::new();
            let n = self.r.by_ref().take(64 << 10).read_line(&mut line)?;
            if n == 0 {
                return Err(MailError::Io(
                    "the mail server closed the connection".into(),
                ));
            }
            let line = line.trim_end();
            if line.len() < 3 {
                return Err(proto(
                    "The mail server sent something PatchDrop couldn't understand.",
                ));
            }
            let code: u16 = line[..3].parse().map_err(|_| {
                proto("The mail server sent something PatchDrop couldn't understand (wrong port?).")
            })?;
            text.push(line.get(4..).unwrap_or("").to_string());
            if line.as_bytes().get(3) != Some(&b'-') {
                return Ok((code, text.join("\n")));
            }
        }
    }

    fn send(&mut self, line: &str) -> Result<(u16, String)> {
        let w = self.r.get_mut();
        w.write_all(line.as_bytes())?;
        w.write_all(b"\r\n")?;
        w.flush()?;
        self.reply()
    }

    fn ehlo(&mut self, name: &str) -> Result<()> {
        let (code, text) = self.send(&format!("EHLO {name}"))?;
        if code != 250 {
            return Err(proto(format!(
                "The mail server didn't accept the greeting ({code} {text})."
            )));
        }
        self.ext = text
            .lines()
            .skip(1)
            .map(|l| l.trim().to_ascii_uppercase())
            .collect();
        Ok(())
    }

    fn has(&self, ext: &str) -> bool {
        self.ext
            .iter()
            .any(|e| e == ext || e.starts_with(&format!("{ext} ")))
    }

    fn auth_mechs(&self) -> Vec<String> {
        self.ext
            .iter()
            .filter_map(|e| e.strip_prefix("AUTH ").or_else(|| e.strip_prefix("AUTH=")))
            .flat_map(|m| m.split_whitespace().map(str::to_string).collect::<Vec<_>>())
            .collect()
    }

    /// Connect, greet, secure and log in.
    pub(crate) fn open(cfg: &SmtpConfig, cred: &Credential, helo: &str) -> Result<Session> {
        let pin = cfg.trusted_cert_sha256.as_deref();
        let conn = net::connect(&cfg.host, cfg.port, cfg.security, pin)?;
        let mut s = Session {
            r: BufReader::new(conn),
            ext: Vec::new(),
        };
        let (code, text) = s.reply()?;
        if code != 220 {
            return Err(explain(Stage::Connect, code, &text, cfg, ""));
        }
        s.ehlo(helo)?;
        if cfg.security == Security::StartTls {
            if !s.has("STARTTLS") {
                return Err(MailError::Config(format!(
                    "{} doesn't offer STARTTLS on port {}, so PatchDrop won't send your password over it. Try implicit TLS (usually port 465).",
                    cfg.host, cfg.port
                )));
            }
            let (code, text) = s.send("STARTTLS")?;
            if code != 220 {
                return Err(MailError::Tls {
                    host: cfg.host.clone(),
                    detail: format!("the server refused STARTTLS ({code} {text})"),
                });
            }
            if !s.r.buffer().is_empty() {
                return Err(MailError::Tls {
                    host: cfg.host.clone(),
                    detail: "the server sent data before encryption started; stopped for safety"
                        .into(),
                });
            }
            let Conn::Plain(tcp) = s.r.into_inner() else {
                unreachable!("STARTTLS on a TLS connection")
            };
            s = Session {
                r: BufReader::new(net::upgrade(tcp, &cfg.host, pin)?),
                ext: Vec::new(),
            };
            s.ehlo(helo)?;
        }
        s.login(cfg, cred)?;
        Ok(s)
    }

    fn login(&mut self, cfg: &SmtpConfig, cred: &Credential) -> Result<()> {
        if cred.secret().is_empty() {
            return Ok(());
        }
        let mechs = self.auth_mechs();
        let (code, text) = match cred {
            Credential::Password(pw) => {
                if mechs.iter().any(|m| m == "PLAIN") {
                    let ir = format!("\0{}\0{}", cfg.login, pw);
                    self.send(&format!("AUTH PLAIN {}", b64(ir.as_bytes())))?
                } else if mechs.iter().any(|m| m == "LOGIN") {
                    let (c, t) = self.send("AUTH LOGIN")?;
                    if c != 334 {
                        (c, t)
                    } else {
                        let (c, t) = self.send(&b64(cfg.login.as_bytes()))?;
                        if c != 334 {
                            (c, t)
                        } else {
                            self.send(&b64(pw.as_bytes()))?
                        }
                    }
                } else {
                    return Err(MailError::Auth(format!(
                        "{} doesn't offer a password login PatchDrop supports.",
                        cfg.host
                    )));
                }
            }
            Credential::XOAuth2 { user, token } => {
                if !mechs.iter().any(|m| m == "XOAUTH2") {
                    return Err(MailError::Auth(format!(
                        "{} doesn't accept sign-in tokens (XOAUTH2); use an app password instead.",
                        cfg.host
                    )));
                }
                let ir = format!("user={user}\x01auth=Bearer {token}\x01\x01");
                let (c, t) = self.send(&format!("AUTH XOAUTH2 {}", b64(ir.as_bytes())))?;
                if c == 334 {
                    // Error challenge: an empty line gets the final status.
                    self.send("")?
                } else {
                    (c, t)
                }
            }
        };
        if code != 235 {
            return Err(explain(Stage::Auth, code, &text, cfg, ""));
        }
        Ok(())
    }

    /// One transaction. All recipients must be accepted, or nothing is sent.
    pub(crate) fn deliver(
        &mut self,
        cfg: &SmtpConfig,
        from: &str,
        rcpts: &[String],
        data: &[u8],
    ) -> Result<Vec<String>> {
        let body8 = !data.is_ascii() && self.has("8BITMIME");
        let (code, text) = self.send(&format!(
            "MAIL FROM:<{from}>{}",
            if body8 { " BODY=8BITMIME" } else { "" }
        ))?;
        if code != 250 {
            return Err(explain(Stage::MailFrom, code, &text, cfg, from));
        }
        let mut refused = Vec::new();
        let mut accepted = Vec::new();
        for r in rcpts {
            let (code, text) = self.send(&format!("RCPT TO:<{r}>"))?;
            if code == 250 || code == 251 {
                accepted.push(r.clone());
            } else {
                refused.push(format!("{r} ({})", first_line(&text)));
            }
        }
        if !refused.is_empty() {
            let _ = self.send("RSET");
            return Err(MailError::Send(format!(
                "The mail server refused {}: {}. Nothing was sent; fix or remove {} and try again.",
                if refused.len() == 1 {
                    "a recipient"
                } else {
                    "some recipients"
                },
                refused.join(", "),
                if refused.len() == 1 { "it" } else { "them" }
            )));
        }
        let (code, text) = self.send("DATA")?;
        if code != 354 {
            return Err(explain(Stage::Data, code, &text, cfg, from));
        }
        let mut buf = Vec::with_capacity(data.len() + 1024);
        for line in data.split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.starts_with(b".") {
                buf.push(b'.');
            }
            buf.extend_from_slice(line);
            buf.extend_from_slice(b"\r\n");
        }
        // `split` yields a trailing empty piece for a final newline; drop its CRLF.
        if data.ends_with(b"\n") {
            buf.truncate(buf.len() - 2);
        }
        buf.extend_from_slice(b".\r\n");
        {
            let w = self.r.get_mut();
            w.write_all(&buf)?;
            w.flush()?;
        }
        let (code, text) = self.reply()?;
        if code != 250 {
            return Err(explain(Stage::Data, code, &text, cfg, from));
        }
        Ok(accepted)
    }

    pub(crate) fn quit(mut self) {
        let _ = self.send("QUIT");
    }
}

fn first_line(s: &str) -> String {
    s.lines().next().unwrap_or("").trim().to_string()
}

fn looks_like_sender_refusal(code: u16, text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    (code == 550 || code == 553 || code == 554 || code == 555)
        && (t.contains("5.7.0")
            || t.contains("5.7.1")
            || t.contains("sender")
            || t.contains("from address")
            || t.contains("not owned")
            || t.contains("not one of your")
            || t.contains("send as")
            || t.contains("5.1.7")
            || t.contains("5.1.8"))
}

/// Turn an SMTP rejection into plain English.
pub(crate) fn explain(
    stage: Stage,
    code: u16,
    text: &str,
    cfg: &SmtpConfig,
    from: &str,
) -> MailError {
    let said = first_line(text);
    let icloud = is_icloud(&cfg.host, &cfg.login);
    if (400..500).contains(&code) {
        return MailError::Send(format!(
            "The mail server is busy or limiting sends right now ({code}: {said}). Nothing was sent; try again in a few minutes."
        ));
    }
    match stage {
        Stage::Connect => MailError::Send(format!(
            "{} isn't accepting mail right now ({code}: {said}).",
            cfg.host
        )),
        Stage::Auth if icloud => {
            let is_icloud_addr = cfg
                .login
                .rsplit_once('@')
                .map(|(_, d)| {
                    matches!(
                        d.to_ascii_lowercase().as_str(),
                        "icloud.com" | "me.com" | "mac.com"
                    )
                })
                .unwrap_or(true);
            if !is_icloud_addr {
                MailError::Auth("iCloud didn't accept the sign-in. iCloud Mail signs in with your @icloud.com address (Settings > Apple Account > iCloud > iCloud Mail on a Mac/iPhone shows it) and an app-specific password from account.apple.com > Sign-In and Security > App-Specific Passwords, not your Apple ID email.".to_string())
            } else {
                MailError::Auth(format!(
                    "iCloud didn't accept the login for {}. Log in with your primary iCloud address (not an alias or custom-domain address) and an app-specific password from account.apple.com > Sign-In and Security > App-Specific Passwords.",
                    cfg.login
                ))
            }
        }
        Stage::Auth => MailError::Auth(format!(
            "The mail server didn't accept the login for {}. Check the password; many providers need an app password instead of your normal one. (Server said: {said})",
            cfg.login
        )),
        Stage::MailFrom | Stage::Data if icloud && looks_like_sender_refusal(code, text) => {
            MailError::Send(format!(
                "iCloud didn't accept {from} as a sender. Add it in iCloud Mail settings > Custom Email Domain / Email Aliases, or pick another From."
            ))
        }
        Stage::MailFrom | Stage::Data if looks_like_sender_refusal(code, text) => {
            MailError::Send(format!(
                "{} didn't accept {from} as the sender. The account you log in with ({}) may not be allowed to send as that address: add it as an alias or send-as address with your mail provider, or pick another From. (Server said: {said})",
                cfg.host, cfg.login
            ))
        }
        Stage::Data if code == 552 => MailError::Send(format!(
            "The message is too big for {} ({said}).",
            cfg.host
        )),
        _ => MailError::Send(format!(
            "The mail server refused the message ({code}: {said}). Nothing was sent."
        )),
    }
}
