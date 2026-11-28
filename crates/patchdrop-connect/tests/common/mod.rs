//! In-process mock IMAP and SMTP servers (plain, STARTTLS, implicit TLS)
//! with rcgen certificates. Everything listens on 127.0.0.1 only.

#![allow(dead_code)]

use base64::Engine;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

pub const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// A certificate + key for the mock server, and the CA to trust (if any).
pub struct Pki {
    pub chain: Vec<CertificateDer<'static>>,
    pub key_der: Vec<u8>,
    /// DER of the CA that signed the leaf (None for self-signed).
    pub ca_der: Option<Vec<u8>>,
    pub leaf_der: Vec<u8>,
}

impl Pki {
    /// A leaf for `names`, signed by a fresh CA.
    pub fn ca_signed(names: &[&str]) -> Self {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "PatchDrop Test CA");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params =
            rcgen::CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, names[0]);
        let leaf = params.signed_by(&key, &issuer).unwrap();
        Self {
            chain: vec![leaf.der().clone()],
            key_der: key.serialize_der(),
            ca_der: Some(ca_cert.der().to_vec()),
            leaf_der: leaf.der().to_vec(),
        }
    }

    /// A self-signed leaf (like Proton Bridge or a home server).
    pub fn self_signed(names: &[&str], cn: &str) -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params =
            rcgen::CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        let cert = params.self_signed(&key).unwrap();
        Self {
            chain: vec![cert.der().clone()],
            key_der: key.serialize_der(),
            ca_der: None,
            leaf_der: cert.der().to_vec(),
        }
    }

    fn server_config(&self) -> Arc<rustls::ServerConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    self.chain.clone(),
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone())),
                )
                .unwrap(),
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Plain,
    StartTls,
    ImplicitTls,
}

/// Server behaviour.
#[derive(Clone)]
pub struct MockConfig {
    pub mode: Mode,
    /// (login, password) pairs that may sign in.
    pub users: Vec<(String, String)>,
    /// (login, token) pairs for XOAUTH2.
    pub tokens: Vec<(String, String)>,
    /// SASL mechanisms to advertise.
    pub mechs: Vec<&'static str>,
    /// Addresses each login may send as (SMTP).
    pub send_as: Vec<(String, String)>,
    /// Whether STARTTLS is advertised in STARTTLS mode.
    pub offer_starttls: bool,
    /// IMAP SASL-IR support.
    pub sasl_ir: bool,
}

impl MockConfig {
    pub fn new(mode: Mode) -> Self {
        Self {
            mode,
            users: vec![],
            tokens: vec![],
            mechs: vec!["PLAIN", "LOGIN"],
            send_as: vec![],
            offer_starttls: true,
            sasl_ir: true,
        }
    }
    pub fn user(mut self, login: &str, pw: &str) -> Self {
        self.users.push((login.into(), pw.into()));
        self
    }
    pub fn token(mut self, login: &str, tok: &str) -> Self {
        self.tokens.push((login.into(), tok.into()));
        self
    }
    pub fn mechs(mut self, m: &[&'static str]) -> Self {
        self.mechs = m.to_vec();
        self
    }
    pub fn may_send_as(mut self, login: &str, from: &str) -> Self {
        self.send_as.push((login.into(), from.into()));
        self
    }
}

enum S {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ServerConnection, TcpStream>>),
    Gone,
}

struct Peer {
    s: S,
    buf: Vec<u8>,
    tls: Option<Arc<rustls::ServerConfig>>,
}

impl Peer {
    fn line(&mut self) -> Option<String> {
        loop {
            if let Some(p) = self.buf.windows(2).position(|w| w == b"\r\n") {
                let l: Vec<u8> = self.buf.drain(..p + 2).take(p).collect();
                return Some(String::from_utf8_lossy(&l).into_owned());
            }
            let mut t = [0u8; 4096];
            let n = match &mut self.s {
                S::Plain(s) => s.read(&mut t).ok()?,
                S::Tls(s) => s.read(&mut t).ok()?,
                S::Gone => return None,
            };
            if n == 0 {
                return None;
            }
            self.buf.extend_from_slice(&t[..n]);
        }
    }
    fn send(&mut self, l: &str) {
        let d = format!("{l}\r\n");
        let _ = match &mut self.s {
            S::Plain(s) => s.write_all(d.as_bytes()),
            S::Tls(s) => s.write_all(d.as_bytes()).and_then(|_| s.flush()),
            S::Gone => Ok(()),
        };
    }
    fn upgrade(&mut self) -> bool {
        let S::Plain(tcp) = std::mem::replace(&mut self.s, S::Gone) else {
            return false;
        };
        let conn = rustls::ServerConnection::new(self.tls.clone().unwrap()).unwrap();
        let mut so = rustls::StreamOwned::new(conn, tcp);
        while so.conn.is_handshaking() {
            if so.conn.complete_io(&mut so.sock).is_err() {
                return false;
            }
        }
        self.s = S::Tls(Box::new(so));
        true
    }
    fn is_tls(&self) -> bool {
        matches!(self.s, S::Tls(_))
    }
}

/// A running mock server.
pub struct Mock {
    pub port: u16,
    /// Every command line received, AUTH payloads included (test-side only).
    pub commands: Arc<Mutex<Vec<String>>>,
    handle: Option<JoinHandle<()>>,
}

impl Mock {
    pub fn commands(&self) -> Vec<String> {
        self.commands.lock().unwrap().clone()
    }
}

fn start(
    cfg: MockConfig,
    pki: Option<&Pki>,
    conns: usize,
    f: fn(&mut Peer, &MockConfig, &Mutex<Vec<String>>),
) -> Mock {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let tls = pki.map(|p| p.server_config());
    let commands = Arc::new(Mutex::new(Vec::new()));
    let cmds = commands.clone();
    let handle = std::thread::spawn(move || {
        for _ in 0..conns {
            let Ok((s, _)) = l.accept() else { return };
            s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            let mut p = Peer {
                s: S::Plain(s),
                buf: vec![],
                tls: tls.clone(),
            };
            if cfg.mode == Mode::ImplicitTls && !p.upgrade() {
                continue;
            }
            f(&mut p, &cfg, &cmds);
        }
    });
    Mock {
        port,
        commands,
        handle: Some(handle),
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        // Threads end on their own once the client disconnects.
        let _ = self.handle.take();
    }
}

fn check_plain(cfg: &MockConfig, blob: &str) -> Option<String> {
    let raw = B64.decode(blob.trim()).ok()?;
    let parts: Vec<&[u8]> = raw.split(|b| *b == 0).collect();
    if parts.len() != 3 {
        return None;
    }
    let (u, p) = (
        String::from_utf8_lossy(parts[1]).into_owned(),
        String::from_utf8_lossy(parts[2]).into_owned(),
    );
    cfg.users
        .iter()
        .any(|(a, b)| *a == u && *b == p)
        .then_some(u)
}

fn check_xoauth2(cfg: &MockConfig, blob: &str) -> Option<String> {
    let raw = String::from_utf8(B64.decode(blob.trim()).ok()?).ok()?;
    let mut user = None;
    let mut tok = None;
    for kv in raw.split('\x01') {
        if let Some(u) = kv.strip_prefix("user=") {
            user = Some(u.to_string());
        }
        if let Some(t) = kv.strip_prefix("auth=Bearer ") {
            tok = Some(t.to_string());
        }
    }
    let (u, t) = (user?, tok?);
    cfg.tokens
        .iter()
        .any(|(a, b)| *a == u && *b == t)
        .then_some(u)
}

fn unquote(s: &str) -> String {
    let s = s.trim();
    let s = s
        .strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .unwrap_or(s);
    s.replace("\\\"", "\"").replace("\\\\", "\\")
}

const XOAUTH2_ERR: &str = "eyJzdGF0dXMiOiI0MDAiLCJzY2hlbWVzIjoiQmVhcmVyIiwic2NvcGUiOiJodHRwczovL21haWwuZ29vZ2xlLmNvbS8ifQ==";

fn imap_session(p: &mut Peer, cfg: &MockConfig, cmds: &Mutex<Vec<String>>) {
    p.send("* OK Mock IMAP ready");
    loop {
        let Some(l) = p.line() else { return };
        cmds.lock().unwrap().push(l.clone());
        let mut it = l.splitn(3, ' ');
        let tag = it.next().unwrap_or("*").to_string();
        let cmd = it.next().unwrap_or("").to_ascii_uppercase();
        let rest = it.next().unwrap_or("").to_string();
        match cmd.as_str() {
            "CAPABILITY" => {
                let mut caps = vec!["IMAP4rev1".to_string()];
                if cfg.sasl_ir {
                    caps.push("SASL-IR".into());
                }
                if cfg.mode == Mode::StartTls && !p.is_tls() && cfg.offer_starttls {
                    caps.push("STARTTLS".into());
                }
                for m in &cfg.mechs {
                    caps.push(format!("AUTH={m}"));
                }
                if !cfg.mechs.contains(&"LOGIN") {
                    caps.push("LOGINDISABLED".into());
                }
                p.send(&format!("* CAPABILITY {}", caps.join(" ")));
                p.send(&format!("{tag} OK done"));
            }
            "STARTTLS" => {
                p.send(&format!("{tag} OK Begin TLS negotiation now"));
                if !p.upgrade() {
                    return;
                }
            }
            "LOGIN" => {
                let mut parts = rest.splitn(2, "\" \"");
                let u = unquote(&format!("{}\"", parts.next().unwrap_or("")));
                let pw = unquote(&format!("\"{}", parts.next().unwrap_or("")));
                if cfg.users.iter().any(|(a, b)| *a == u && *b == pw) {
                    p.send(&format!("{tag} OK LOGIN completed"));
                } else {
                    p.send(&format!(
                        "{tag} NO [AUTHENTICATIONFAILED] Authentication failed."
                    ));
                }
            }
            "AUTHENTICATE" => {
                let mut a = rest.splitn(2, ' ');
                let mech = a.next().unwrap_or("").to_ascii_uppercase();
                let blob = match a.next() {
                    Some(b) => b.to_string(),
                    None => {
                        p.send("+ ");
                        let Some(b) = p.line() else { return };
                        cmds.lock().unwrap().push(b.clone());
                        b
                    }
                };
                let ok = match mech.as_str() {
                    "PLAIN" => check_plain(cfg, &blob).is_some(),
                    "XOAUTH2" => check_xoauth2(cfg, &blob).is_some(),
                    _ => false,
                };
                if ok {
                    p.send(&format!("{tag} OK Authenticated"));
                } else if mech == "XOAUTH2" {
                    p.send(&format!("+ {XOAUTH2_ERR}"));
                    let _ = p.line();
                    p.send(&format!(
                        "{tag} NO [AUTHENTICATIONFAILED] Invalid credentials (Failure)"
                    ));
                } else {
                    p.send(&format!(
                        "{tag} NO [AUTHENTICATIONFAILED] Authentication failed."
                    ));
                }
            }
            "LOGOUT" => {
                p.send("* BYE bye");
                p.send(&format!("{tag} OK LOGOUT completed"));
                return;
            }
            _ => p.send(&format!("{tag} BAD unknown command")),
        }
    }
}

/// Start a mock IMAP server that serves `conns` connections.
pub fn imap(cfg: MockConfig, pki: Option<&Pki>, conns: usize) -> Mock {
    start(cfg, pki, conns, imap_session)
}

fn smtp_session(p: &mut Peer, cfg: &MockConfig, cmds: &Mutex<Vec<String>>) {
    p.send("220 mock.example ESMTP ready");
    let mut authed: Option<String> = None;
    loop {
        let Some(l) = p.line() else { return };
        cmds.lock().unwrap().push(l.clone());
        let up = l.to_ascii_uppercase();
        let verb = up.split_whitespace().next().unwrap_or("").to_string();
        match verb.as_str() {
            "EHLO" => {
                let mut lines = vec!["mock.example".to_string()];
                if cfg.mode == Mode::StartTls && !p.is_tls() && cfg.offer_starttls {
                    lines.push("STARTTLS".into());
                }
                if !cfg.mechs.is_empty() {
                    lines.push(format!("AUTH {}", cfg.mechs.join(" ")));
                }
                lines.push("8BITMIME".into());
                let n = lines.len();
                for (i, x) in lines.iter().enumerate() {
                    p.send(&format!("250{}{x}", if i + 1 == n { ' ' } else { '-' }));
                }
            }
            "STARTTLS" => {
                p.send("220 2.0.0 Ready to start TLS");
                if !p.upgrade() {
                    return;
                }
            }
            "AUTH" => {
                let parts: Vec<&str> = l.split_whitespace().collect();
                let mech = parts
                    .get(1)
                    .map(|s| s.to_ascii_uppercase())
                    .unwrap_or_default();
                match mech.as_str() {
                    "PLAIN" => {
                        let blob = match parts.get(2) {
                            Some(b) => b.to_string(),
                            None => {
                                p.send("334 ");
                                p.line().unwrap_or_default()
                            }
                        };
                        authed = check_plain(cfg, &blob);
                    }
                    "LOGIN" => {
                        p.send("334 VXNlcm5hbWU6");
                        let u = p.line().unwrap_or_default();
                        cmds.lock().unwrap().push(u.clone());
                        p.send("334 UGFzc3dvcmQ6");
                        let pw = p.line().unwrap_or_default();
                        cmds.lock().unwrap().push(pw.clone());
                        let u = String::from_utf8(B64.decode(u.trim()).unwrap_or_default())
                            .unwrap_or_default();
                        let pw = String::from_utf8(B64.decode(pw.trim()).unwrap_or_default())
                            .unwrap_or_default();
                        authed = cfg
                            .users
                            .iter()
                            .any(|(a, b)| *a == u && *b == pw)
                            .then_some(u);
                    }
                    "XOAUTH2" => {
                        authed = check_xoauth2(cfg, parts.get(2).unwrap_or(&""));
                        if authed.is_none() {
                            p.send(&format!("334 {XOAUTH2_ERR}"));
                            let _ = p.line();
                            p.send("535-5.7.8 Username and Password not accepted.");
                            p.send("535 5.7.8 https://support.example/answer");
                            continue;
                        }
                    }
                    _ => {
                        p.send("504 5.5.4 Unrecognized authentication type");
                        continue;
                    }
                }
                if authed.is_some() {
                    p.send("235 2.7.0 Authentication successful");
                } else {
                    p.send("535 5.7.8 Authentication credentials invalid");
                }
            }
            "MAIL" => {
                let from = l
                    .split_once(':')
                    .map(|x| x.1)
                    .unwrap_or("")
                    .trim()
                    .trim_start_matches('<')
                    .trim_end_matches('>')
                    .to_string();
                match &authed {
                    None => p.send("530 5.7.0 Authentication required"),
                    Some(u)
                        if cfg
                            .send_as
                            .iter()
                            .any(|(a, f)| a == u && f.eq_ignore_ascii_case(&from))
                            || from.eq_ignore_ascii_case(u) =>
                    {
                        p.send("250 2.1.0 Sender OK")
                    }
                    Some(_) => p.send("550 5.7.0 From address is not one of your addresses"),
                }
            }
            "RCPT" => p.send("250 2.1.5 Recipient OK"),
            "RSET" => p.send("250 2.0.0 Reset state"),
            "NOOP" => p.send("250 OK"),
            "DATA" | "BDAT" => p.send("354 Go ahead"),
            "QUIT" => {
                p.send("221 2.0.0 Bye");
                return;
            }
            _ => p.send("500 5.5.1 Unrecognized command"),
        }
    }
}

/// Start a mock SMTP server that serves `conns` connections.
pub fn smtp(cfg: MockConfig, pki: Option<&Pki>, conns: usize) -> Mock {
    start(cfg, pki, conns, smtp_session)
}
