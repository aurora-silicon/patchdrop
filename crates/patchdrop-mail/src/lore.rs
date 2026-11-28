//! lore.kernel.org as a read-only "virtual inbox": public-inbox searches
//! (threads to/cc/from my addresses, touching my paths, on my lists) fetched
//! as mbox.gz, so a user with no local mail still sees everything.

use crate::error::{MailError, Result};
use patchdrop_core::thread::{parse_message, Message};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::time::Duration;

/// What to look for on lore.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoreQuery {
    /// Threads with these addresses in From, To or Cc.
    pub addresses: Vec<String>,
    /// Patches touching these paths (`drivers/gpu/drm/radeon/`).
    pub paths: Vec<String>,
    /// Messages on these lists (address or List-Id).
    pub lists: Vec<String>,
    /// Only messages since this time (unix seconds).
    pub since: Option<i64>,
    /// Expand hits to whole threads.
    pub whole_threads: bool,
}

fn ymd(ts: i64) -> String {
    let rfc = patchdrop_core::util::rfc2822(ts);
    let p: Vec<&str> = rfc.split_whitespace().collect();
    let mon = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ]
    .iter()
    .position(|m| *m == p[2])
    .unwrap_or(0)
        + 1;
    format!("{}{mon:02}{}", p[3], p[1])
}

/// Xapian terms can't contain spaces or parentheses; drop anything odd.
fn term(s: &str) -> String {
    s.trim()
        .trim_matches(['<', '>'])
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, '(' | ')' | '"'))
        .collect()
}

impl LoreQuery {
    /// The public-inbox search string, e.g.
    /// `(a:me@example.org OR dfn:drivers/foo/) AND d:20261101..`.
    pub fn to_query(&self) -> String {
        let mut any: Vec<String> = Vec::new();
        for a in &self.addresses {
            let a = term(crate::inbox::email_of(a).as_str());
            if !a.is_empty() {
                any.push(format!("a:{a}"));
            }
        }
        for p in &self.paths {
            let p = term(p);
            if !p.is_empty() {
                any.push(format!("dfn:{p}"));
            }
        }
        for l in &self.lists {
            let l = term(l).replace('@', ".");
            if !l.is_empty() {
                any.push(format!("l:{l}"));
            }
        }
        let mut q = match any.len() {
            0 => String::new(),
            1 => any.remove(0),
            _ => format!("({})", any.join(" OR ")),
        };
        if let Some(ts) = self.since {
            let d = format!("d:{}..", ymd(ts));
            q = if q.is_empty() {
                d
            } else {
                format!("{q} AND {d}")
            };
        }
        q
    }
}

/// A message from lore with its raw bytes (kept for the cache and for b4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoreMessage {
    /// Parsed headers and body.
    pub message: Message,
    /// The RFC 822 message.
    pub raw: Vec<u8>,
}

/// A public-inbox instance. The base URL is injectable for tests and
/// self-hosted mirrors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoreInbox {
    /// e.g. `https://lore.kernel.org`
    pub base: String,
    /// Inbox to search (`all` searches every list on lore).
    pub inbox: String,
}

impl Default for LoreInbox {
    fn default() -> Self {
        LoreInbox {
            base: "https://lore.kernel.org".into(),
            inbox: "all".into(),
        }
    }
}

fn form_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(60))
        .user_agent(concat!("PatchDrop/", env!("CARGO_PKG_VERSION")))
        .build()
}

fn body_of(resp: ureq::Response, url: &str) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    resp.into_reader()
        .take(128 << 20)
        .read_to_end(&mut buf)
        .map_err(|e| MailError::Lore(format!("Reading from {url} failed: {e}")))?;
    if buf.starts_with(&[0x1f, 0x8b]) {
        let mut out = Vec::new();
        flate2::read::MultiGzDecoder::new(&buf[..])
            .read_to_end(&mut out)
            .map_err(|e| MailError::Lore(format!("{url} sent a damaged archive: {e}")))?;
        return Ok(out);
    }
    Ok(buf)
}

impl LoreInbox {
    /// An instance at `base` searching all inboxes.
    pub fn new(base: &str) -> Self {
        LoreInbox {
            base: base.trim_end_matches('/').to_string(),
            inbox: "all".into(),
        }
    }

    /// URL the search is POSTed to.
    pub fn search_url(&self, q: &LoreQuery) -> String {
        let mut u = format!(
            "{}/{}/?q={}",
            self.base.trim_end_matches('/'),
            self.inbox,
            form_encode(&q.to_query())
        );
        if q.whole_threads {
            u.push_str("&t=1");
        }
        u
    }

    /// Run a search and download the results as an mbox (`x=m`).
    pub fn search(&self, q: &LoreQuery) -> Result<Vec<LoreMessage>> {
        if q.to_query().is_empty() {
            return Ok(Vec::new());
        }
        let url = self.search_url(q);
        let resp = agent()
            .post(&url)
            .set("Content-Type", "application/x-www-form-urlencoded")
            .send_string("x=m");
        let resp = match resp {
            Ok(r) => r,
            // public-inbox answers 404 when nothing matches.
            Err(ureq::Error::Status(404, _)) => return Ok(Vec::new()),
            Err(e) => return Err(net_err(&self.base, e)),
        };
        Ok(parse_raw_mbox(&body_of(resp, &url)?))
    }

    /// A whole thread by any of its Message-IDs.
    pub fn thread(&self, msgid: &str) -> Result<Vec<LoreMessage>> {
        let url = patchdrop_core::lore::LoreClient {
            base: self.base.clone(),
        }
        .thread_url(msgid);
        let resp = agent()
            .get(&url)
            .call()
            .map_err(|e| net_err(&self.base, e))?;
        Ok(parse_raw_mbox(&body_of(resp, &url)?))
    }
}

fn net_err(base: &str, e: ureq::Error) -> MailError {
    match e {
        ureq::Error::Status(code, _) => MailError::Lore(format!(
            "{base} answered with an error ({code}). Try again in a few minutes."
        )),
        ureq::Error::Transport(t) => MailError::Lore(format!(
            "Couldn't reach {base} ({t}). Check your internet connection; your local mail still works."
        )),
    }
}

/// Split an mbox (mboxo or mboxrd) into raw messages, undoing `>From ` quoting.
pub fn split_mbox(data: &[u8]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut cur: Option<Vec<u8>> = None;
    let mut prev_blank = true;
    for line in data.split_inclusive(|&b| b == b'\n') {
        if line.starts_with(b"From ") && prev_blank {
            if let Some(m) = cur.take() {
                out.push(m);
            }
            cur = Some(Vec::new());
            prev_blank = false;
            continue;
        }
        let body = line.strip_suffix(b"\n").unwrap_or(line);
        let body = body.strip_suffix(b"\r").unwrap_or(body);
        prev_blank = body.is_empty();
        let cur = cur.get_or_insert_with(Vec::new);
        let n = line.iter().take_while(|&&b| b == b'>').count();
        if n > 0 && line[n..].starts_with(b"From ") {
            cur.extend_from_slice(&line[1..]);
        } else {
            cur.extend_from_slice(line);
        }
    }
    if let Some(m) = cur {
        out.push(m);
    }
    for m in out.iter_mut() {
        // The separator's preceding blank line belongs to the mbox, not the mail.
        while m.ends_with(b"\n\n") || m.ends_with(b"\r\n\r\n") {
            m.pop();
            if m.ends_with(b"\r") {
                m.pop();
            }
        }
    }
    out.retain(|m| !m.iter().all(u8::is_ascii_whitespace));
    out
}

/// Build an mboxrd from raw messages (for b4 and "save thread").
pub fn to_mbox<'a>(raws: impl IntoIterator<Item = &'a [u8]>) -> Vec<u8> {
    let mut out = Vec::new();
    for raw in raws {
        out.extend_from_slice(b"From mboxrd@z Thu Jan  1 00:00:00 1970\n");
        for line in raw.split_inclusive(|&b| b == b'\n') {
            let n = line.iter().take_while(|&&b| b == b'>').count();
            if line[n..].starts_with(b"From ") {
                out.push(b'>');
            }
            out.extend_from_slice(line);
        }
        if !raw.ends_with(b"\n") {
            out.push(b'\n');
        }
        out.push(b'\n');
    }
    out
}

/// Parse an mbox into messages, dropping duplicates and unparsable entries.
pub fn parse_raw_mbox(data: &[u8]) -> Vec<LoreMessage> {
    let mut seen = std::collections::HashSet::new();
    split_mbox(data)
        .into_iter()
        .filter_map(|raw| {
            let message = parse_message(&raw)?;
            seen.insert(message.msgid.clone())
                .then_some(LoreMessage { message, raw })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_strings() {
        let q = LoreQuery {
            addresses: vec!["Example Dev <dev@example.org>".into()],
            paths: vec!["drivers/foo/".into()],
            lists: vec!["linux-foo@vger.kernel.org".into()],
            since: Some(1795867200),
            whole_threads: true,
        };
        assert_eq!(
            q.to_query(),
            "(a:dev@example.org OR dfn:drivers/foo/ OR l:linux-foo.vger.kernel.org) AND d:20261128.."
        );
        let l = LoreInbox::new("http://127.0.0.1:9/");
        assert_eq!(
            l.search_url(&q),
            "http://127.0.0.1:9/all/?q=%28a%3Adev%40example.org+OR+dfn%3Adrivers%2Ffoo%2F+OR+l%3Alinux-foo.vger.kernel.org%29+AND+d%3A20261128..&t=1"
        );
        assert_eq!(LoreQuery::default().to_query(), "");
    }

    #[test]
    fn mbox_roundtrip() {
        let a: &[u8] = b"Message-ID: <a@x>\nSubject: one\n\nFrom the start\n>From quoted\n";
        let b: &[u8] = b"Message-ID: <b@x>\nSubject: two\n\nbody\n";
        let m = to_mbox([a, b]);
        let back = split_mbox(&m);
        assert_eq!(back, vec![a.to_vec(), b.to_vec()]);
        let parsed = parse_raw_mbox(&m);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].message.msgid, "a@x");
    }
}
