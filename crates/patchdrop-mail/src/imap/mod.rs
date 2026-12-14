//! A focused, synchronous IMAP4rev1 client: just what a kernel-mail inbox
//! needs (login, folders, incremental UID fetch, \Seen sync, APPEND).

pub mod proto;

use crate::config::{Credential, ImapConfig, Security};
use crate::error::{MailError, Result};
use crate::net::{self, Conn};
use base64::Engine as _;
use proto::{
    astring, encode_mutf7, parse_response, read_unit, FetchItem, Response, Segment, Status,
    Untagged,
};
use serde::{Deserialize, Serialize};
use std::io::{BufReader, Write};

/// RFC 6154 special-use roles (plus INBOX).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpecialUse {
    /// The inbox.
    Inbox,
    /// `\Sent` (iCloud: "Sent Messages").
    Sent,
    /// `\Drafts`
    Drafts,
    /// `\Junk`
    Junk,
    /// `\Trash` (iCloud: "Deleted Messages").
    Trash,
    /// `\Archive`
    Archive,
    /// `\All`
    All,
    /// `\Flagged`
    Flagged,
}

/// A mailbox on the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Folder {
    /// Display name (UTF-8).
    pub name: String,
    /// Name as used in commands (modified UTF-7).
    pub raw_name: String,
    /// Hierarchy delimiter.
    pub delimiter: Option<String>,
    /// Role, from SPECIAL-USE attributes or well-known names.
    pub special_use: Option<SpecialUse>,
    /// False for `\Noselect` containers.
    pub selectable: bool,
}

/// State of a selected folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Selected {
    /// Folder name.
    pub name: String,
    /// UIDVALIDITY: when it changes, all cached UIDs are void.
    pub uidvalidity: u32,
    /// UIDNEXT, if the server reported it.
    pub uidnext: Option<u32>,
    /// Number of messages.
    pub exists: u32,
    /// True after EXAMINE or a read-only SELECT.
    pub read_only: bool,
}

fn role_from_attrs(attrs: &[String]) -> Option<SpecialUse> {
    attrs.iter().find_map(|a| {
        Some(match a.to_ascii_lowercase().as_str() {
            "\\sent" => SpecialUse::Sent,
            "\\drafts" => SpecialUse::Drafts,
            "\\junk" => SpecialUse::Junk,
            "\\trash" => SpecialUse::Trash,
            "\\archive" => SpecialUse::Archive,
            "\\all" => SpecialUse::All,
            "\\flagged" => SpecialUse::Flagged,
            _ => return None,
        })
    })
}

/// Guess a role from a folder name when the server has no SPECIAL-USE.
pub fn role_from_name(name: &str) -> Option<SpecialUse> {
    let leaf = name.rsplit(['/', '.']).next().unwrap_or(name);
    Some(match leaf.to_ascii_lowercase().as_str() {
        "inbox" if name.eq_ignore_ascii_case("inbox") => SpecialUse::Inbox,
        "sent" | "sent messages" | "sent items" | "sent mail" | "gesendet" => SpecialUse::Sent,
        "drafts" | "entwürfe" => SpecialUse::Drafts,
        "junk" | "spam" | "junk e-mail" | "bulk mail" => SpecialUse::Junk,
        "trash" | "deleted messages" | "deleted items" | "bin" => SpecialUse::Trash,
        "archive" | "archives" => SpecialUse::Archive,
        _ => return None,
    })
}

/// Find the folder with a role.
pub fn find_role(folders: &[Folder], role: SpecialUse) -> Option<&Folder> {
    folders
        .iter()
        .filter(|f| f.selectable)
        .find(|f| f.special_use == Some(role))
}

/// Compress UIDs into an IMAP sequence set (`1:3,7,9:10`).
pub fn uid_set(uids: &[u32]) -> String {
    let mut v = uids.to_vec();
    v.sort_unstable();
    v.dedup();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < v.len() {
        let start = v[i];
        let mut end = start;
        while i + 1 < v.len() && v[i + 1] == end + 1 {
            i += 1;
            end = v[i];
        }
        out.push(if start == end {
            start.to_string()
        } else {
            format!("{start}:{end}")
        });
        i += 1;
    }
    out.join(",")
}

/// IMAP date (`28-Nov-2026`) for SEARCH SINCE.
pub fn imap_date(ts: i64) -> String {
    let rfc = patchdrop_core::util::rfc2822(ts); // "Sat, 28 Nov 2026 12:00:00 +0000"
    let p: Vec<&str> = rfc.split_whitespace().collect();
    format!("{}-{}-{}", p[1].trim_start_matches('0'), p[2], p[3])
}

/// iCloud by server name or by the login's domain (icloud.com, me.com, mac.com).
pub(crate) fn is_icloud(host: &str, login: &str) -> bool {
    let h = host.to_ascii_lowercase();
    let l = login.to_ascii_lowercase();
    h.ends_with("mail.me.com")
        || h.ends_with("icloud.com")
        || ["@icloud.com", "@me.com", "@mac.com"]
            .iter()
            .any(|d| l.ends_with(d))
}

/// A logged-in IMAP session.
pub struct ImapClient {
    r: BufReader<Conn>,
    tag: u32,
    caps: Vec<String>,
    host: String,
}

impl std::fmt::Debug for ImapClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImapClient")
            .field("host", &self.host)
            .field("tls", &self.r.get_ref().is_tls())
            .finish()
    }
}

impl ImapClient {
    /// Connect, secure the connection (TLS / STARTTLS / loopback plain) and log in.
    pub fn connect(cfg: &ImapConfig, cred: &Credential) -> Result<ImapClient> {
        cred.register();
        Self::connect_inner(cfg, cred).map_err(MailError::redacted)
    }

    fn connect_inner(cfg: &ImapConfig, cred: &Credential) -> Result<ImapClient> {
        let pin = cfg.trusted_cert_sha256.as_deref();
        let conn = net::connect(&cfg.host, cfg.port, cfg.security, pin)?;
        let mut c = ImapClient {
            r: BufReader::new(conn),
            tag: 0,
            caps: Vec::new(),
            host: cfg.host.clone(),
        };
        let greeting = c.read()?;
        let preauth = match greeting {
            Response::Untagged(Untagged::Status {
                status: Status::Ok,
                code,
                ..
            }) => {
                c.caps_from_code(code.as_deref());
                false
            }
            Response::Untagged(Untagged::Status {
                status: Status::PreAuth,
                ..
            }) => true,
            Response::Untagged(Untagged::Status {
                status: Status::Bye,
                text,
                ..
            }) => {
                return Err(MailError::Protocol {
                    what: "the connection".into(),
                    detail: text,
                })
            }
            _ => {
                return Err(MailError::Protocol {
                    what: "the connection".into(),
                    detail: "this doesn't look like an IMAP server (wrong port?)".into(),
                })
            }
        };
        if cfg.security == Security::StartTls {
            if c.caps.is_empty() {
                c.refresh_capabilities()?;
            }
            if !c.has_capability("STARTTLS") {
                return Err(MailError::Config(format!(
                    "{} doesn't offer STARTTLS on port {}, so PatchDrop won't send your password over it. Try implicit TLS (usually port 993).",
                    cfg.host, cfg.port
                )));
            }
            c.run(
                "starting encryption",
                vec![Segment::Text("STARTTLS".into())],
            )?;
            if !c.r.buffer().is_empty() {
                return Err(MailError::Tls {
                    host: cfg.host.clone(),
                    detail: "the server sent data before encryption started; stopped for safety"
                        .into(),
                });
            }
            let ImapClient { r, tag, host, .. } = c;
            let Conn::Plain(tcp) = r.into_inner() else {
                unreachable!("STARTTLS on a TLS connection")
            };
            let tls = net::upgrade(tcp, &cfg.host, pin)?;
            c = ImapClient {
                r: BufReader::new(tls),
                tag,
                caps: Vec::new(),
                host,
            };
        }
        if c.caps.is_empty() || cfg.security == Security::StartTls {
            c.refresh_capabilities()?;
        }
        if !preauth {
            c.login(cfg, cred)?;
            c.refresh_capabilities()?;
        }
        Ok(c)
    }

    fn caps_from_code(&mut self, code: Option<&str>) {
        if let Some(rest) = code.and_then(|c| c.strip_prefix("CAPABILITY ")) {
            self.caps = rest
                .split_whitespace()
                .map(|s| s.to_ascii_uppercase())
                .collect();
        }
    }

    /// Capabilities the server advertised (upper case).
    pub fn capabilities(&self) -> &[String] {
        &self.caps
    }

    /// True if the server has a capability (case-insensitive).
    pub fn has_capability(&self, cap: &str) -> bool {
        self.caps.iter().any(|c| c.eq_ignore_ascii_case(cap))
    }

    /// Run CAPABILITY again.
    pub fn refresh_capabilities(&mut self) -> Result<()> {
        let (u, _) = self.run(
            "listing its features",
            vec![Segment::Text("CAPABILITY".into())],
        )?;
        for x in u {
            if let Untagged::Capability(c) = x {
                self.caps = c;
            }
        }
        Ok(())
    }

    fn login(&mut self, cfg: &ImapConfig, cred: &Credential) -> Result<()> {
        let res = match cred {
            Credential::Password(pw) => {
                if self.has_capability("LOGINDISABLED") {
                    if !self.has_capability("AUTH=PLAIN") {
                        return Err(MailError::Auth(
                            "The server doesn't allow password login on this connection.".into(),
                        ));
                    }
                    let mut ir = vec![0u8];
                    ir.extend_from_slice(cfg.login.as_bytes());
                    ir.push(0);
                    ir.extend_from_slice(pw.as_bytes());
                    self.authenticate("PLAIN", &ir)
                } else {
                    self.run(
                        "the login",
                        vec![
                            Segment::Text("LOGIN ".into()),
                            astring(&cfg.login),
                            Segment::Text(" ".into()),
                            astring(pw),
                        ],
                    )
                    .map(|_| ())
                }
            }
            Credential::XOAuth2 { user, token } => {
                let ir = format!("user={user}\x01auth=Bearer {token}\x01\x01");
                self.authenticate("XOAUTH2", ir.as_bytes())
            }
        };
        res.map_err(|e| match e {
            MailError::Protocol { detail, .. } => MailError::Auth(auth_message(
                &cfg.host,
                &cfg.login,
                matches!(cred, Credential::XOAuth2 { .. }),
                &detail,
            )),
            e => e,
        })
    }

    /// SASL AUTHENTICATE with a single client message.
    fn authenticate(&mut self, mech: &str, initial: &[u8]) -> Result<()> {
        let tag = self.next_tag();
        self.write_all(format!("{tag} AUTHENTICATE {mech}\r\n").as_bytes())?;
        let mut sent = false;
        loop {
            match self.read()? {
                Response::Continue(challenge) => {
                    if !sent {
                        let b = base64::engine::general_purpose::STANDARD.encode(initial);
                        self.write_all(format!("{b}\r\n").as_bytes())?;
                        sent = true;
                    } else {
                        // An error challenge (XOAUTH2 sends JSON); answer empty to get the NO.
                        let _ = challenge;
                        self.write_all(b"\r\n")?;
                    }
                }
                Response::Tagged {
                    tag: t,
                    status,
                    text,
                    ..
                } if t == tag => {
                    return match status {
                        Status::Ok => Ok(()),
                        _ => Err(MailError::Protocol {
                            what: "the login".into(),
                            detail: text,
                        }),
                    };
                }
                _ => {}
            }
        }
    }

    fn next_tag(&mut self) -> String {
        self.tag += 1;
        format!("p{}", self.tag)
    }

    fn write_all(&mut self, b: &[u8]) -> Result<()> {
        let w = self.r.get_mut();
        w.write_all(b)?;
        w.flush()?;
        Ok(())
    }

    fn read(&mut self) -> Result<Response> {
        let unit = read_unit(&mut self.r, |_, _| Ok(()))?
            .ok_or_else(|| MailError::Io("the server closed the connection".into()))?;
        parse_response(&unit).map_err(|e| MailError::Protocol {
            what: "a response".into(),
            detail: format!("couldn't understand the server ({e})"),
        })
    }

    /// Send one command and collect its untagged responses.
    fn run(&mut self, what: &str, segs: Vec<Segment>) -> Result<(Vec<Untagged>, Option<String>)> {
        let tag = self.next_tag();
        let mut untagged = Vec::new();
        let mut buf = format!("{tag} ").into_bytes();
        for seg in segs {
            match seg {
                Segment::Text(t) => buf.extend_from_slice(t.as_bytes()),
                Segment::Literal(data) => {
                    buf.extend_from_slice(format!("{{{}}}\r\n", data.len()).as_bytes());
                    self.write_all(&buf)?;
                    buf.clear();
                    loop {
                        match self.read()? {
                            Response::Continue(_) => break,
                            Response::Untagged(u) => untagged.push(u),
                            Response::Tagged { tag: t, text, .. } if t == tag => {
                                return Err(MailError::Protocol {
                                    what: what.into(),
                                    detail: text,
                                })
                            }
                            Response::Tagged { .. } => {}
                        }
                    }
                    buf.extend_from_slice(&data);
                }
            }
        }
        buf.extend_from_slice(b"\r\n");
        self.write_all(&buf)?;
        loop {
            match self.read()? {
                Response::Untagged(Untagged::Status {
                    status: Status::Bye,
                    text,
                    ..
                }) => {
                    if what == "logging out" {
                        untagged.push(Untagged::Other(text));
                        continue;
                    }
                    return Err(MailError::Io(format!("the server hung up: {text}")));
                }
                Response::Untagged(u) => untagged.push(u),
                Response::Continue(_) => {
                    return Err(MailError::Protocol {
                        what: what.into(),
                        detail: "the server asked for more input unexpectedly".into(),
                    })
                }
                Response::Tagged {
                    tag: t,
                    status,
                    code,
                    text,
                } if t == tag => {
                    return match status {
                        Status::Ok => Ok((untagged, code)),
                        _ => Err(MailError::Protocol {
                            what: what.into(),
                            detail: if text.is_empty() {
                                code.unwrap_or_default()
                            } else {
                                text
                            },
                        }),
                    };
                }
                Response::Tagged { .. } => {}
            }
        }
    }

    /// All folders, with special-use roles (from the server, or guessed from
    /// well-known names such as iCloud's "Sent Messages").
    pub fn list(&mut self) -> Result<Vec<Folder>> {
        let cmd = if self.has_capability("SPECIAL-USE") {
            "LIST \"\" \"*\" RETURN (SPECIAL-USE)"
        } else {
            "LIST \"\" \"*\""
        };
        let (u, _) = self.run("listing folders", vec![Segment::Text(cmd.into())])?;
        let mut out: Vec<(Folder, bool)> = u
            .into_iter()
            .filter_map(|x| match x {
                Untagged::List(l) => {
                    let declared = role_from_attrs(&l.attrs);
                    let role = if l.name.eq_ignore_ascii_case("INBOX") {
                        Some(SpecialUse::Inbox)
                    } else {
                        declared.or_else(|| role_from_name(&l.name))
                    };
                    let selectable = !l.attrs.iter().any(|a| {
                        a.eq_ignore_ascii_case("\\Noselect")
                            || a.eq_ignore_ascii_case("\\NonExistent")
                    });
                    Some((
                        Folder {
                            special_use: role,
                            selectable,
                            name: l.name,
                            raw_name: l.raw_name,
                            delimiter: l.delimiter,
                        },
                        declared.is_some(),
                    ))
                }
                _ => None,
            })
            .collect();
        // One folder per role: a server-declared role beats a name guess.
        let roles: Vec<SpecialUse> = out.iter().filter_map(|(f, _)| f.special_use).collect();
        for r in roles {
            let winner = out
                .iter()
                .position(|(f, d)| f.special_use == Some(r) && *d)
                .or_else(|| out.iter().position(|(f, _)| f.special_use == Some(r)));
            for (i, (f, _)) in out.iter_mut().enumerate() {
                if f.special_use == Some(r) && Some(i) != winner {
                    f.special_use = None;
                }
            }
        }
        let out: Vec<Folder> = out.into_iter().map(|(f, _)| f).collect();
        Ok(out)
    }

    fn open(&mut self, cmd: &str, name: &str) -> Result<Selected> {
        let (u, code) = self.run(
            &format!("opening the folder {name}"),
            vec![
                Segment::Text(format!("{cmd} ")),
                astring(&encode_mutf7(name)),
            ],
        )?;
        let mut s = Selected {
            name: name.into(),
            uidvalidity: 0,
            uidnext: None,
            exists: 0,
            read_only: cmd == "EXAMINE",
        };
        for x in u {
            match x {
                Untagged::Exists(n) => s.exists = n,
                Untagged::Status { code: Some(c), .. } => {
                    let mut w = c.split_whitespace();
                    match (w.next(), w.next().and_then(|n| n.parse().ok())) {
                        (Some("UIDVALIDITY"), Some(n)) => s.uidvalidity = n,
                        (Some("UIDNEXT"), Some(n)) => s.uidnext = Some(n),
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        if code.as_deref() == Some("READ-ONLY") {
            s.read_only = true;
        }
        Ok(s)
    }

    /// SELECT (read-write).
    pub fn select(&mut self, name: &str) -> Result<Selected> {
        self.open("SELECT", name)
    }

    /// EXAMINE (read-only; nothing can change flags).
    pub fn examine(&mut self, name: &str) -> Result<Selected> {
        self.open("EXAMINE", name)
    }

    /// `UID SEARCH <criteria>` in the selected folder. `criteria` is raw IMAP
    /// search syntax built by this crate (never user text).
    pub fn uid_search(&mut self, criteria: &str) -> Result<Vec<u32>> {
        let (u, _) = self.run(
            "searching the folder",
            vec![Segment::Text(format!("UID SEARCH {criteria}"))],
        )?;
        let mut out: Vec<u32> = u
            .into_iter()
            .flat_map(|x| match x {
                Untagged::Search(v) => v,
                _ => Vec::new(),
            })
            .collect();
        out.sort_unstable();
        out.dedup();
        Ok(out)
    }

    /// Search for a message by Message-ID header.
    pub fn uid_search_message_id(&mut self, msgid: &str) -> Result<Vec<u32>> {
        let id = format!("<{}>", msgid.trim_matches(['<', '>']));
        let Segment::Text(q) = astring(&id) else {
            return Ok(Vec::new());
        };
        self.uid_search(&format!("HEADER Message-ID {q}"))
    }

    /// `UID FETCH <set> (<items>)`. Only items with a UID are returned.
    pub fn uid_fetch(&mut self, set: &str, items: &str) -> Result<Vec<FetchItem>> {
        let (u, _) = self.run(
            "fetching messages",
            vec![Segment::Text(format!("UID FETCH {set} ({items})"))],
        )?;
        Ok(u.into_iter()
            .filter_map(|x| match x {
                Untagged::Fetch(f) if f.uid.is_some() => Some(f),
                _ => None,
            })
            .collect())
    }

    /// Set or clear `\Seen` on UIDs in the selected folder. Idempotent.
    pub fn uid_store_seen(&mut self, uids: &[u32], seen: bool) -> Result<()> {
        if uids.is_empty() {
            return Ok(());
        }
        let op = if seen { "+" } else { "-" };
        self.run(
            "updating read/unread",
            vec![Segment::Text(format!(
                "UID STORE {} {op}FLAGS.SILENT (\\Seen)",
                uid_set(uids)
            ))],
        )?;
        Ok(())
    }

    /// APPEND a message to a folder with flags (e.g. `\Seen`).
    pub fn append(&mut self, folder: &str, flags: &[&str], message: &[u8]) -> Result<()> {
        let mut segs = vec![
            Segment::Text("APPEND ".into()),
            astring(&encode_mutf7(folder)),
            Segment::Text(" ".into()),
        ];
        if !flags.is_empty() {
            segs.push(Segment::Text(format!("({}) ", flags.join(" "))));
        }
        let mut data = Vec::with_capacity(message.len() + 64);
        // IMAP wants CRLF line endings.
        let mut prev = 0u8;
        for &b in message {
            if b == b'\n' && prev != b'\r' {
                data.push(b'\r');
            }
            data.push(b);
            prev = b;
        }
        segs.push(Segment::Literal(data));
        self.run(&format!("saving a copy in {folder}"), segs)?;
        Ok(())
    }

    /// NOOP (keeps the session alive, collects pending updates).
    pub fn noop(&mut self) -> Result<()> {
        self.run("a keep-alive", vec![Segment::Text("NOOP".into())])
            .map(|_| ())
    }

    /// LOGOUT and close.
    pub fn logout(mut self) -> Result<()> {
        self.run("logging out", vec![Segment::Text("LOGOUT".into())])
            .map(|_| ())
    }
}

fn auth_message(host: &str, login: &str, oauth: bool, detail: &str) -> String {
    if oauth {
        return format!(
            "The sign-in for {login} was refused or has expired. Sign in again from Settings > Email. (Server said: {detail})"
        );
    }
    if is_icloud(host, login) {
        let is_icloud_addr = login
            .rsplit_once('@')
            .map(|(_, d)| {
                matches!(
                    d.to_ascii_lowercase().as_str(),
                    "icloud.com" | "me.com" | "mac.com"
                )
            })
            .unwrap_or(true);
        if !is_icloud_addr {
            return "iCloud didn't accept the sign-in. iCloud Mail signs in with your @icloud.com address (Settings > Apple Account > iCloud > iCloud Mail on a Mac/iPhone shows it) and an app-specific password from account.apple.com > Sign-In and Security > App-Specific Passwords, not your Apple ID email.".to_string();
        }
        return format!(
            "iCloud didn't accept the login for {login}. Log in with your primary iCloud address (not an alias or custom-domain address) and an app-specific password from account.apple.com > Sign-In and Security > App-Specific Passwords."
        );
    }
    format!(
        "The mail server didn't accept the login for {login}. Check the password; many providers need an app password instead of your normal one. (Server said: {detail})"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sets_and_dates() {
        assert_eq!(uid_set(&[9, 1, 2, 3, 7, 10]), "1:3,7,9:10");
        assert_eq!(uid_set(&[5]), "5");
        assert_eq!(imap_date(1795867200), "28-Nov-2026");
        assert_eq!(imap_date(0), "1-Jan-1970");
    }

    #[test]
    fn roles() {
        assert_eq!(role_from_name("Sent Messages"), Some(SpecialUse::Sent));
        assert_eq!(role_from_name("Deleted Messages"), Some(SpecialUse::Trash));
        assert_eq!(role_from_name("[Gmail]/Sent Mail"), Some(SpecialUse::Sent));
        assert_eq!(role_from_name("INBOX"), Some(SpecialUse::Inbox));
        assert_eq!(role_from_name("linux-kernel"), None);
    }
}
