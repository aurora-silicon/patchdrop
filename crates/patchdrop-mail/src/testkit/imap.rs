//! iCloud-like mock IMAP server.

use super::{MockAccount, SConn, TestCert};
use crate::config::{ImapConfig, Security};
use crate::imap::proto::{decode_mutf7, trailing_literal, Parser, Unit, Value};
use base64::Engine as _;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

/// One stored message.
#[derive(Debug, Clone)]
pub struct MockMsg {
    pub uid: u32,
    pub flags: Vec<String>,
    pub raw: Vec<u8>,
    pub date: i64,
}

/// One folder.
#[derive(Debug, Clone)]
pub struct MockFolder {
    pub name: String,
    pub special: Option<&'static str>,
    pub uidvalidity: u32,
    pub uidnext: u32,
    pub msgs: Vec<MockMsg>,
}

/// The server's mailboxes.
#[derive(Debug, Clone, Default)]
pub struct MockStore {
    pub folders: Vec<MockFolder>,
}

impl MockStore {
    fn icloud() -> Self {
        let f = |name: &str, special: Option<&'static str>, v: u32| MockFolder {
            name: name.into(),
            special,
            uidvalidity: v,
            uidnext: 1,
            msgs: Vec::new(),
        };
        MockStore {
            folders: vec![
                f("INBOX", None, 1001),
                f("Sent Messages", Some("\\Sent"), 1002),
                f("Drafts", Some("\\Drafts"), 1003),
                f("Junk", Some("\\Junk"), 1004),
                f("Deleted Messages", Some("\\Trash"), 1005),
            ],
        }
    }

    fn folder(&mut self, name: &str) -> Option<&mut MockFolder> {
        self.folders
            .iter_mut()
            .find(|f| f.name == name || (name.eq_ignore_ascii_case("INBOX") && f.name == "INBOX"))
    }
}

/// A running mock IMAP server.
pub struct MockImap {
    pub port: u16,
    pub security: Security,
    pub cert: Arc<TestCert>,
    pub store: Arc<Mutex<MockStore>>,
    /// Command verbs seen (never arguments, so no secrets).
    pub log: Arc<Mutex<Vec<String>>>,
    pub account: MockAccount,
}

impl MockImap {
    /// Start an iCloud-like server (INBOX, Sent Messages, Drafts, Junk,
    /// Deleted Messages).
    pub fn start(security: Security, account: MockAccount) -> MockImap {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = l.local_addr().expect("addr").port();
        let cert = Arc::new(TestCert::new());
        let store = Arc::new(Mutex::new(MockStore::icloud()));
        let log = Arc::new(Mutex::new(Vec::new()));
        let (c, s, lg, acct) = (cert.clone(), store.clone(), log.clone(), account.clone());
        std::thread::spawn(move || {
            for sock in l.incoming().flatten() {
                let (c, s, lg, acct) = (c.clone(), s.clone(), lg.clone(), acct.clone());
                std::thread::spawn(move || {
                    let _ = serve(sock, security, &c, &s, &lg, &acct);
                });
            }
        });
        MockImap {
            port,
            security,
            cert,
            store,
            log,
            account,
        }
    }

    /// Client settings for this server, pinned to its certificate.
    pub fn config(&self, login: &str) -> ImapConfig {
        ImapConfig {
            host: "127.0.0.1".into(),
            port: self.port,
            security: self.security,
            login: login.into(),
            trusted_cert_sha256: (self.security != Security::PlainLoopbackOnly)
                .then(|| self.cert.sha256.clone()),
        }
    }

    /// Deliver a message into a folder. Returns its UID.
    pub fn add(&self, folder: &str, raw: &[u8], flags: &[&str]) -> u32 {
        let mut st = self.store.lock().unwrap();
        let f = st.folder(folder).expect("folder");
        let uid = f.uidnext;
        f.uidnext += 1;
        let date = header(raw, "Date")
            .and_then(|d| mailparse::dateparse(&d).ok())
            .unwrap_or(0);
        f.msgs.push(MockMsg {
            uid,
            flags: flags.iter().map(|s| s.to_string()).collect(),
            raw: raw.to_vec(),
            date,
        });
        uid
    }

    /// Flags of the message with this Message-ID in a folder.
    pub fn flags(&self, folder: &str, msgid: &str) -> Option<Vec<String>> {
        let mut st = self.store.lock().unwrap();
        let f = st.folder(folder)?;
        f.msgs
            .iter()
            .find(|m| header(&m.raw, "Message-ID").is_some_and(|h| h.contains(msgid)))
            .map(|m| m.flags.clone())
    }

    /// Raw messages in a folder.
    pub fn messages(&self, folder: &str) -> Vec<Vec<u8>> {
        let mut st = self.store.lock().unwrap();
        st.folder(folder)
            .map(|f| f.msgs.iter().map(|m| m.raw.clone()).collect())
            .unwrap_or_default()
    }

    /// Simulate a server-side mailbox rebuild.
    pub fn set_uidvalidity(&self, folder: &str, v: u32) {
        let mut st = self.store.lock().unwrap();
        if let Some(f) = st.folder(folder) {
            f.uidvalidity = v;
        }
    }
}

fn header(raw: &[u8], name: &str) -> Option<String> {
    use mailparse::MailHeaderMap;
    mailparse::parse_headers(raw)
        .ok()
        .and_then(|(h, _)| h.get_first_value(name))
}

fn read_command(r: &mut BufReader<SConn>) -> io::Result<Option<Unit>> {
    let mut unit = Unit::default();
    loop {
        let mut line = Vec::new();
        if r.read_until(b'\n', &mut line)? == 0 {
            return Ok(None);
        }
        while line.ends_with(b"\n") || line.ends_with(b"\r") {
            line.pop();
        }
        let lit = trailing_literal(&line);
        unit.text.extend_from_slice(&line);
        match lit {
            Some((n, plus)) => {
                if !plus {
                    r.get_mut().write_all(b"+ go ahead\r\n")?;
                    r.get_mut().flush()?;
                }
                let mut buf = vec![0u8; n];
                r.read_exact(&mut buf)?;
                unit.literals.push(buf);
            }
            None => return Ok(Some(unit)),
        }
    }
}

fn in_set(set: &str, uid: u32, max: u32) -> bool {
    set.split(',').any(|part| {
        let num = |s: &str| if s == "*" { Some(max) } else { s.parse().ok() };
        match part.split_once(':') {
            Some((a, b)) => match (num(a), num(b)) {
                (Some(a), Some(b)) => (a.min(b)..=a.max(b)).contains(&uid),
                _ => false,
            },
            None => num(part) == Some(uid),
        }
    })
}

fn since_ts(d: &str) -> Option<i64> {
    let p: Vec<&str> = d.split('-').collect();
    if p.len() != 3 {
        return None;
    }
    mailparse::dateparse(&format!("{} {} {} 00:00:00 +0000", p[0], p[1], p[2])).ok()
}

fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

struct St<'a> {
    r: BufReader<SConn>,
    tls: bool,
    authed: bool,
    selected: Option<(String, bool)>,
    security: Security,
    cert: &'a TestCert,
    store: &'a Mutex<MockStore>,
    acct: &'a MockAccount,
}

impl St<'_> {
    fn send(&mut self, s: &str) -> io::Result<()> {
        let w = self.r.get_mut();
        w.write_all(s.as_bytes())?;
        w.flush()
    }
    fn send_bytes(&mut self, b: &[u8]) -> io::Result<()> {
        let w = self.r.get_mut();
        w.write_all(b)?;
        w.flush()
    }
    fn caps(&self) -> String {
        let mut c = vec!["IMAP4rev1"];
        if self.security == Security::StartTls && !self.tls {
            c.extend(["STARTTLS", "LOGINDISABLED"]);
            return c.join(" ");
        }
        c.extend(["SPECIAL-USE", "UIDPLUS", "ID", "IDLE", "AUTH=PLAIN"]);
        if self.acct.oauth_token.is_some() {
            c.push("AUTH=XOAUTH2");
        }
        if self.acct.login_disabled {
            c.push("LOGINDISABLED");
        }
        c.join(" ")
    }
    fn read_line(&mut self) -> io::Result<String> {
        let mut l = String::new();
        self.r.read_line(&mut l)?;
        Ok(l.trim_end().to_string())
    }
}

fn serve(
    sock: TcpStream,
    security: Security,
    cert: &TestCert,
    store: &Mutex<MockStore>,
    log: &Mutex<Vec<String>>,
    acct: &MockAccount,
) -> io::Result<()> {
    let tls = security == Security::ImplicitTls;
    let conn = if tls {
        SConn::tls(sock, cert)?
    } else {
        SConn::Plain(sock)
    };
    let mut st = St {
        r: BufReader::new(conn),
        tls,
        authed: false,
        selected: None,
        security,
        cert,
        store,
        acct,
    };
    let caps = st.caps();
    st.send(&format!(
        "* OK [CAPABILITY {caps}] mock iCloud IMAP ready\r\n"
    ))?;
    while let Some(unit) = read_command(&mut st.r)? {
        let mut p = Parser::new(&unit, 0);
        let tag = p.word().unwrap_or_default();
        let mut cmd = p.word().unwrap_or_default().to_ascii_uppercase();
        let uid = cmd == "UID";
        if uid {
            cmd = p.word().unwrap_or_default().to_ascii_uppercase();
        }
        log.lock().unwrap().push(if uid {
            format!("UID {cmd}")
        } else {
            cmd.clone()
        });
        let res = handle(&mut st, &tag, &cmd, uid, &mut p);
        match res {
            Ok(true) => continue,
            Ok(false) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
                st.send(&format!("{tag} BAD {e}\r\n"))?;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn bad(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, s.to_string())
}

fn text_arg(p: &mut Parser<'_>) -> io::Result<String> {
    p.value()
        .map_err(|e| bad(&e))?
        .and_then(|v| v.text())
        .ok_or_else(|| bad("missing argument"))
}

fn handle(
    st: &mut St<'_>,
    tag: &str,
    cmd: &str,
    uid: bool,
    p: &mut Parser<'_>,
) -> io::Result<bool> {
    let needs_auth = !matches!(
        cmd,
        "CAPABILITY" | "NOOP" | "LOGOUT" | "STARTTLS" | "LOGIN" | "AUTHENTICATE"
    );
    if needs_auth && !st.authed {
        st.send(&format!("{tag} NO Not authenticated\r\n"))?;
        return Ok(true);
    }
    match cmd {
        "CAPABILITY" => {
            let c = st.caps();
            st.send(&format!(
                "* CAPABILITY {c}\r\n{tag} OK CAPABILITY completed\r\n"
            ))?;
        }
        "NOOP" => st.send(&format!("{tag} OK NOOP completed\r\n"))?,
        "LOGOUT" => {
            st.send(&format!("* BYE see you\r\n{tag} OK LOGOUT completed\r\n"))?;
            return Ok(false);
        }
        "STARTTLS" => {
            if st.security != Security::StartTls || st.tls {
                return Err(bad("STARTTLS not available"));
            }
            st.send(&format!("{tag} OK Begin TLS negotiation now\r\n"))?;
            let r = std::mem::replace(&mut st.r, BufReader::new(SConn::Gone));
            let SConn::Plain(sock) = r.into_inner() else {
                return Err(bad("already TLS"));
            };
            st.r = BufReader::new(SConn::tls(sock, st.cert)?);
            st.tls = true;
        }
        "LOGIN" => {
            let user = text_arg(p)?;
            let pass = text_arg(p)?;
            if st.security == Security::StartTls && !st.tls || st.acct.login_disabled {
                st.send(&format!("{tag} NO [PRIVACYREQUIRED] LOGIN is disabled\r\n"))?;
            } else if st.acct.check_login(&user, &pass) {
                st.authed = true;
                st.send(&format!(
                    "{tag} OK [CAPABILITY {}] LOGIN completed\r\n",
                    st.caps()
                ))?;
            } else {
                st.send(&format!(
                    "{tag} NO [AUTHENTICATIONFAILED] Authentication failed.\r\n"
                ))?;
            }
        }
        "AUTHENTICATE" => {
            let mech = p.word().unwrap_or_default().to_ascii_uppercase();
            st.send("+ \r\n")?;
            let line = st.read_line()?;
            let dec = base64::engine::general_purpose::STANDARD
                .decode(line.trim())
                .unwrap_or_default();
            let ok = match mech.as_str() {
                "PLAIN" => {
                    let parts: Vec<&[u8]> = dec.split(|&b| b == 0).collect();
                    parts.len() == 3
                        && st.acct.check_login(
                            &String::from_utf8_lossy(parts[1]),
                            &String::from_utf8_lossy(parts[2]),
                        )
                }
                "XOAUTH2" => {
                    let ok = st.acct.check_xoauth2(&dec);
                    if !ok {
                        st.send("+ eyJzdGF0dXMiOiI0MDEiLCJzY2hlbWVzIjoiQmVhcmVyIn0=\r\n")?;
                        let _ = st.read_line()?;
                    }
                    ok
                }
                _ => false,
            };
            if ok && (st.tls || st.security != Security::StartTls) {
                st.authed = true;
                st.send(&format!("{tag} OK AUTHENTICATE completed\r\n"))?;
            } else {
                st.send(&format!(
                    "{tag} NO [AUTHENTICATIONFAILED] Authentication failed.\r\n"
                ))?;
            }
        }
        "LIST" => {
            let mut out = String::new();
            for f in &st.store.lock().unwrap().folders {
                let attrs = match f.special {
                    Some(s) => format!("\\HasNoChildren {s}"),
                    None => "\\HasNoChildren".into(),
                };
                out.push_str(&format!("* LIST ({attrs}) \"/\" {}\r\n", quote(&f.name)));
            }
            out.push_str(&format!("{tag} OK LIST completed\r\n"));
            st.send(&out)?;
        }
        "SELECT" | "EXAMINE" => {
            let name = decode_mutf7(&text_arg(p)?);
            let mut g = st.store.lock().unwrap();
            let Some(f) = g.folder(&name) else {
                drop(g);
                st.send(&format!("{tag} NO [NONEXISTENT] No such mailbox\r\n"))?;
                return Ok(true);
            };
            let ro = cmd == "EXAMINE";
            let out = format!(
                "* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n* {} EXISTS\r\n* 0 RECENT\r\n* OK [UIDVALIDITY {}] UIDs valid\r\n* OK [UIDNEXT {}] Predicted next UID\r\n{tag} OK [{}] {cmd} completed\r\n",
                f.msgs.len(),
                f.uidvalidity,
                f.uidnext,
                if ro { "READ-ONLY" } else { "READ-WRITE" }
            );
            let fname = f.name.clone();
            drop(g);
            st.selected = Some((fname, ro));
            st.send(&out)?;
        }
        "SEARCH" if uid => {
            let Some((name, _)) = st.selected.clone() else {
                return Err(bad("no mailbox selected"));
            };
            let mut crit: Vec<Value> = Vec::new();
            while let Some(v) = p.value().map_err(|e| bad(&e))? {
                crit.push(v);
            }
            let mut g = st.store.lock().unwrap();
            let f = g.folder(&name).unwrap();
            let max = f.msgs.iter().map(|m| m.uid).max().unwrap_or(0);
            let hits: Vec<String> = f
                .msgs
                .iter()
                .filter(|m| {
                    let mut i = 0;
                    let mut ok = true;
                    while i < crit.len() {
                        let k = crit[i].text().unwrap_or_default().to_ascii_uppercase();
                        match k.as_str() {
                            "ALL" => i += 1,
                            "SINCE" => {
                                let d = crit.get(i + 1).and_then(|v| v.text()).unwrap_or_default();
                                ok &= since_ts(&d).is_some_and(|t| m.date >= t);
                                i += 2;
                            }
                            "UID" => {
                                let s = crit.get(i + 1).and_then(|v| v.text()).unwrap_or_default();
                                ok &= in_set(&s, m.uid, max);
                                i += 2;
                            }
                            "HEADER" => {
                                let h = crit.get(i + 1).and_then(|v| v.text()).unwrap_or_default();
                                let v = crit.get(i + 2).and_then(|v| v.text()).unwrap_or_default();
                                ok &= header(&m.raw, &h).is_some_and(|x| x.contains(&v));
                                i += 3;
                            }
                            _ => i += 1,
                        }
                    }
                    ok
                })
                .map(|m| m.uid.to_string())
                .collect();
            drop(g);
            st.send(
                &format!(
                    "* SEARCH {}\r\n{tag} OK SEARCH completed\r\n",
                    hits.join(" ")
                )
                .replace("SEARCH \r\n", "SEARCH\r\n"),
            )?;
        }
        "FETCH" if uid => {
            let Some((name, _)) = st.selected.clone() else {
                return Err(bad("no mailbox selected"));
            };
            let set = p.word().unwrap_or_default();
            let items = p.rest().to_ascii_uppercase();
            let mut out: Vec<u8> = Vec::new();
            let mut g = st.store.lock().unwrap();
            let f = g.folder(&name).unwrap();
            let max = f.msgs.iter().map(|m| m.uid).max().unwrap_or(0);
            for (i, m) in f.msgs.iter_mut().enumerate() {
                if !in_set(&set, m.uid, max) {
                    continue;
                }
                let mut parts = vec![format!("UID {}", m.uid)];
                let body = items.contains("BODY[]") || items.contains("BODY.PEEK[]");
                if items.contains("BODY[]") && !m.flags.iter().any(|x| x == "\\Seen") {
                    m.flags.push("\\Seen".into());
                }
                if items.contains("FLAGS") {
                    parts.push(format!("FLAGS ({})", m.flags.join(" ")));
                }
                if items.contains("RFC822.SIZE") {
                    parts.push(format!("RFC822.SIZE {}", m.raw.len()));
                }
                out.extend_from_slice(format!("* {} FETCH ({}", i + 1, parts.join(" ")).as_bytes());
                if body {
                    out.extend_from_slice(format!(" BODY[] {{{}}}\r\n", m.raw.len()).as_bytes());
                    out.extend_from_slice(&m.raw);
                }
                out.extend_from_slice(b")\r\n");
            }
            drop(g);
            out.extend_from_slice(format!("{tag} OK FETCH completed\r\n").as_bytes());
            st.send_bytes(&out)?;
        }
        "STORE" if uid => {
            let Some((name, ro)) = st.selected.clone() else {
                return Err(bad("no mailbox selected"));
            };
            if ro {
                st.send(&format!("{tag} NO Mailbox is read-only\r\n"))?;
                return Ok(true);
            }
            let set = p.word().unwrap_or_default();
            let op = p.word().unwrap_or_default().to_ascii_uppercase();
            let flags: Vec<String> = match p.value().map_err(|e| bad(&e))? {
                Some(Value::List(v)) => v.iter().filter_map(|x| x.text()).collect(),
                Some(v) => v.text().into_iter().collect(),
                None => Vec::new(),
            };
            let silent = op.ends_with(".SILENT");
            let mut out = String::new();
            let mut g = st.store.lock().unwrap();
            let f = g.folder(&name).unwrap();
            let max = f.msgs.iter().map(|m| m.uid).max().unwrap_or(0);
            for (i, m) in f.msgs.iter_mut().enumerate() {
                if !in_set(&set, m.uid, max) {
                    continue;
                }
                if op.starts_with('+') {
                    for fl in &flags {
                        if !m.flags.contains(fl) {
                            m.flags.push(fl.clone());
                        }
                    }
                } else if op.starts_with('-') {
                    m.flags.retain(|x| !flags.contains(x));
                } else {
                    m.flags = flags.clone();
                }
                if !silent {
                    out.push_str(&format!(
                        "* {} FETCH (UID {} FLAGS ({}))\r\n",
                        i + 1,
                        m.uid,
                        m.flags.join(" ")
                    ));
                }
            }
            drop(g);
            out.push_str(&format!("{tag} OK STORE completed\r\n"));
            st.send(&out)?;
        }
        "APPEND" => {
            let name = decode_mutf7(&text_arg(p)?);
            let mut flags = Vec::new();
            let mut data = None;
            while let Some(v) = p.value().map_err(|e| bad(&e))? {
                match v {
                    Value::List(l) => flags = l.iter().filter_map(|x| x.text()).collect(),
                    Value::Str(s) => data = Some(s),
                    _ => {}
                }
            }
            let Some(data) = data else {
                return Err(bad("APPEND without message"));
            };
            let mut g = st.store.lock().unwrap();
            let Some(f) = g.folder(&name) else {
                drop(g);
                st.send(&format!("{tag} NO [TRYCREATE] No such mailbox\r\n"))?;
                return Ok(true);
            };
            let uid = f.uidnext;
            f.uidnext += 1;
            let date = header(&data, "Date")
                .and_then(|d| mailparse::dateparse(&d).ok())
                .unwrap_or(0);
            let v = f.uidvalidity;
            f.msgs.push(MockMsg {
                uid,
                flags,
                raw: data,
                date,
            });
            drop(g);
            st.send(&format!(
                "{tag} OK [APPENDUID {v} {uid}] APPEND completed\r\n"
            ))?;
        }
        _ => return Err(bad("Unknown command")),
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sets() {
        assert!(in_set("1:3,7", 2, 9));
        assert!(in_set("5:*", 9, 9));
        assert!(in_set("12:*", 9, 9), "n:* always includes the highest UID");
        assert!(!in_set("1:3,7", 5, 9));
    }
}
