//! iCloud-like mock SMTP submission server: login only as the primary
//! address with the app password; MAIL FROM and the header From must be one
//! of the account's own addresses (custom-domain alias accepted), anything
//! else gets `550 5.7.0`.

use super::{MockAccount, SConn, TestCert};
use crate::config::{Security, SmtpConfig};
use base64::Engine as _;
use std::io::{self, BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

/// A message the server accepted.
#[derive(Debug, Clone)]
pub struct Delivered {
    /// Envelope sender.
    pub mail_from: String,
    /// Envelope recipients.
    pub rcpt: Vec<String>,
    /// Message as received (dot-stuffing undone, CRLF kept).
    pub data: Vec<u8>,
    /// The login used.
    pub login: String,
}

/// A running mock SMTP server.
pub struct MockSmtp {
    pub port: u16,
    pub security: Security,
    pub cert: Arc<TestCert>,
    pub delivered: Arc<Mutex<Vec<Delivered>>>,
    /// Commands seen (AUTH payloads replaced by `***`).
    pub log: Arc<Mutex<Vec<String>>>,
}

impl MockSmtp {
    /// Start a server for `account`.
    pub fn start(security: Security, account: MockAccount) -> MockSmtp {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = l.local_addr().expect("addr").port();
        let cert = Arc::new(TestCert::new());
        let delivered = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::new(Mutex::new(Vec::new()));
        let (c, d, lg) = (cert.clone(), delivered.clone(), log.clone());
        std::thread::spawn(move || {
            for sock in l.incoming().flatten() {
                let (c, d, lg, a) = (c.clone(), d.clone(), lg.clone(), account.clone());
                std::thread::spawn(move || {
                    let _ = serve(sock, security, &c, &d, &lg, &a);
                });
            }
        });
        MockSmtp {
            port,
            security,
            cert,
            delivered,
            log,
        }
    }

    /// Client settings, pinned to this server's certificate.
    pub fn config(&self, login: &str) -> SmtpConfig {
        SmtpConfig {
            host: "127.0.0.1".into(),
            port: self.port,
            security: self.security,
            login: login.into(),
            trusted_cert_sha256: (self.security != Security::PlainLoopbackOnly)
                .then(|| self.cert.sha256.clone()),
        }
    }

    /// Everything delivered so far.
    pub fn delivered(&self) -> Vec<Delivered> {
        self.delivered.lock().unwrap().clone()
    }
}

fn addr(arg: &str) -> String {
    let a = arg.trim();
    let a = a.split_once('<').map(|x| x.1).unwrap_or(a);
    a.split('>').next().unwrap_or("").trim().to_string()
}

fn serve(
    sock: TcpStream,
    security: Security,
    cert: &TestCert,
    delivered: &Mutex<Vec<Delivered>>,
    log: &Mutex<Vec<String>>,
    acct: &MockAccount,
) -> io::Result<()> {
    let mut tls = security == Security::ImplicitTls;
    let conn = if tls {
        SConn::tls(sock, cert)?
    } else {
        SConn::Plain(sock)
    };
    let mut r = BufReader::new(conn);
    let send = |r: &mut BufReader<SConn>, s: &str| -> io::Result<()> {
        r.get_mut().write_all(s.as_bytes())?;
        r.get_mut().flush()
    };
    send(&mut r, "220 mock smtp.mail.me.com ESMTP ready\r\n")?;
    let mut login: Option<String> = None;
    let mut from: Option<String> = None;
    let mut rcpt: Vec<String> = Vec::new();
    loop {
        let mut line = String::new();
        if r.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let line = line.trim_end().to_string();
        let up = line.to_ascii_uppercase();
        log.lock().unwrap().push(if up.starts_with("AUTH") {
            format!(
                "{} ***",
                line.split_whitespace()
                    .take(2)
                    .collect::<Vec<_>>()
                    .join(" ")
            )
        } else {
            line.clone()
        });
        let check = |user: &str, pass: &str| acct.check_login(user, pass);
        if up.starts_with("EHLO") || up.starts_with("HELO") {
            let mut e = vec![
                "250-mock".to_string(),
                "250-8BITMIME".into(),
                "250-SIZE 20971520".into(),
            ];
            if security == Security::StartTls && !tls {
                e.push("250-STARTTLS".into());
            } else {
                e.push(format!(
                    "250-AUTH PLAIN LOGIN{}",
                    if acct.oauth_token.is_some() {
                        " XOAUTH2"
                    } else {
                        ""
                    }
                ));
            }
            e.push("250 SMTPUTF8".into());
            send(&mut r, &(e.join("\r\n") + "\r\n"))?;
        } else if up == "STARTTLS" {
            if security != Security::StartTls || tls {
                send(&mut r, "502 5.5.1 Not available\r\n")?;
                continue;
            }
            send(&mut r, "220 2.0.0 Ready to start TLS\r\n")?;
            let SConn::Plain(sock) =
                std::mem::replace(&mut r, BufReader::new(SConn::Gone)).into_inner()
            else {
                return Ok(());
            };
            r = BufReader::new(SConn::tls(sock, cert)?);
            tls = true;
        } else if up.starts_with("AUTH") {
            if security == Security::StartTls && !tls {
                send(&mut r, "530 5.7.0 Must issue a STARTTLS command first\r\n")?;
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            let mech = parts
                .get(1)
                .map(|s| s.to_ascii_uppercase())
                .unwrap_or_default();
            let dec = |s: &str| {
                base64::engine::general_purpose::STANDARD
                    .decode(s.trim())
                    .unwrap_or_default()
            };
            let user = match mech.as_str() {
                "PLAIN" => {
                    let d = dec(parts.get(2).copied().unwrap_or(""));
                    let p: Vec<&[u8]> = d.split(|&b| b == 0).collect();
                    (p.len() == 3)
                        .then(|| {
                            (
                                String::from_utf8_lossy(p[1]).to_string(),
                                String::from_utf8_lossy(p[2]).to_string(),
                            )
                        })
                        .filter(|(u, pw)| check(u, pw))
                        .map(|(u, _)| u)
                }
                "LOGIN" => {
                    send(&mut r, "334 VXNlcm5hbWU6\r\n")?;
                    let mut u = String::new();
                    r.read_line(&mut u)?;
                    send(&mut r, "334 UGFzc3dvcmQ6\r\n")?;
                    let mut pw = String::new();
                    r.read_line(&mut pw)?;
                    let (u, pw) = (
                        String::from_utf8_lossy(&dec(&u)).to_string(),
                        String::from_utf8_lossy(&dec(&pw)).to_string(),
                    );
                    check(&u, &pw).then_some(u)
                }
                "XOAUTH2" => {
                    let d = dec(parts.get(2).copied().unwrap_or(""));
                    if acct.check_xoauth2(&d) {
                        Some(acct.primary.clone())
                    } else {
                        send(&mut r, "334 eyJzdGF0dXMiOiI0MDEifQ==\r\n")?;
                        let mut x = String::new();
                        r.read_line(&mut x)?;
                        None
                    }
                }
                _ => None,
            };
            match user {
                Some(u) => {
                    login = Some(u);
                    send(&mut r, "235 2.7.0 Authentication successful\r\n")?;
                }
                None => send(&mut r, "535 5.7.8 Authentication credentials invalid\r\n")?,
            }
        } else if up.starts_with("MAIL FROM:") {
            if login.is_none() {
                send(&mut r, "530 5.7.0 Authentication required\r\n")?;
                continue;
            }
            let a = addr(&line[10..]);
            if acct.may_send_as(&a) {
                from = Some(a);
                rcpt.clear();
                send(&mut r, "250 2.1.0 Sender OK\r\n")?;
            } else {
                send(
                    &mut r,
                    "550 5.7.0 From address is not one of your addresses\r\n",
                )?;
            }
        } else if up.starts_with("RCPT TO:") {
            if from.is_none() {
                send(&mut r, "503 5.5.1 Need MAIL first\r\n")?;
                continue;
            }
            rcpt.push(addr(&line[8..]));
            send(&mut r, "250 2.1.5 Recipient OK\r\n")?;
        } else if up == "DATA" {
            if from.is_none() || rcpt.is_empty() {
                send(&mut r, "503 5.5.1 Need RCPT first\r\n")?;
                continue;
            }
            send(&mut r, "354 End data with <CR><LF>.<CR><LF>\r\n")?;
            let mut data = Vec::new();
            loop {
                let mut l = Vec::new();
                if r.read_until(b'\n', &mut l)? == 0 {
                    return Ok(());
                }
                if l == b".\r\n" || l == b".\n" {
                    break;
                }
                if l.starts_with(b"..") {
                    l.remove(0);
                }
                data.extend_from_slice(&l);
            }
            use mailparse::MailHeaderMap;
            let hfrom = mailparse::parse_headers(&data)
                .ok()
                .and_then(|(h, _)| h.get_first_value("From"))
                .map(|f| crate::inbox::email_of(&f))
                .unwrap_or_default();
            if !acct.may_send_as(&hfrom) {
                send(
                    &mut r,
                    "550 5.7.0 From address is not one of your addresses\r\n",
                )?;
                continue;
            }
            delivered.lock().unwrap().push(Delivered {
                mail_from: from.take().unwrap_or_default(),
                rcpt: std::mem::take(&mut rcpt),
                data,
                login: login.clone().unwrap_or_default(),
            });
            send(&mut r, "250 2.0.0 OK queued\r\n")?;
        } else if up == "RSET" {
            from = None;
            rcpt.clear();
            send(&mut r, "250 2.0.0 OK\r\n")?;
        } else if up == "QUIT" {
            send(&mut r, "221 2.0.0 Bye\r\n")?;
            return Ok(());
        } else if up == "NOOP" {
            send(&mut r, "250 2.0.0 OK\r\n")?;
        } else {
            send(&mut r, "502 5.5.2 Command not recognized\r\n")?;
        }
    }
}
