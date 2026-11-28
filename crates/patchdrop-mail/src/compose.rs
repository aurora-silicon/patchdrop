//! Replies that are always mailing-list correct: plain text, wrapped at 72-75
//! columns (never quotes, patches, code, URLs or trailers), bottom-posted
//! with trimmed interleaved quotes, reply-all with the lists kept, and proper
//! In-Reply-To / References threading.

use crate::error::{MailError, Result};
use crate::inbox::{email_of, Me};
use patchdrop_core::thread::Message;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

/// Default wrap column.
pub const DEFAULT_WRAP: usize = 72;
/// Allowed wrap range.
pub const WRAP_RANGE: std::ops::RangeInclusive<usize> = 72..=75;

/// The send-as identity (the chosen From). For iCloud+ this is the alias or
/// custom-domain address, not the login.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    /// Display name.
    pub name: String,
    /// Address.
    pub email: String,
}

impl Identity {
    /// `Name <email>` header value, RFC 2047-encoded when needed.
    pub fn header(&self) -> String {
        format_address(&self.name, &self.email)
    }
}

/// A reply or new message being written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Draft {
    /// Draft id; a send approval is bound to it.
    pub id: String,
    /// Send-as identity.
    pub from: Identity,
    /// To recipients (`Name <addr>` or bare).
    pub to: Vec<String>,
    /// Cc recipients.
    pub cc: Vec<String>,
    /// Subject.
    pub subject: String,
    /// Parent Message-ID.
    pub in_reply_to: Option<String>,
    /// Thread ancestry, oldest first, ending with the parent.
    pub references: Vec<String>,
    /// Text: the user's words interleaved with `>` quotes.
    pub body: String,
    /// Wrap column (clamped to 72-75).
    pub wrap: usize,
    /// Everyone on the message being answered (minus me), so the netiquette
    /// check can notice a dropped list or person.
    pub original_recipients: Vec<String>,
}

static WROTE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(wrote|writes|said|schrieb|a écrit)\s*:\s*$").expect("wrote")
});

/// True for an "On ..., X wrote:" attribution line.
pub fn is_attribution(line: &str) -> bool {
    !line.starts_with('>') && WROTE_RE.is_match(line.trim_end())
}

fn decode_words(s: &str) -> String {
    patchdrop_core::patch::decode_header(s)
}

/// Reply subject: one "Re: " in front, no "Re: Re: " or "AW: " chains.
pub fn reply_subject(subject: &str) -> String {
    let mut s = decode_words(subject).trim().to_string();
    loop {
        let l = s.to_ascii_lowercase();
        let cut = ["re:", "aw:", "sv:", "fwd:"]
            .iter()
            .find(|p| l.starts_with(*p))
            .map(|p| p.len());
        match cut {
            Some(n) if !l.starts_with("fwd:") => s = s[n..].trim_start().to_string(),
            _ => break,
        }
    }
    format!("Re: {s}")
}

fn dedup_addrs(v: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    v.into_iter()
        .map(|a| normalize_recipient(&a).unwrap_or(a))
        .filter(|a| !email_of(a).is_empty() && seen.insert(email_of(a)))
        .collect()
}

/// The quoted parent with attribution, signature removed, ready for the user
/// to answer between the quoted parts.
pub fn quote_parent(parent: &Message) -> String {
    let who = if parent.from_name.trim().is_empty() {
        parent.from_email.clone()
    } else {
        decode_words(&parent.from_name)
    };
    let body = parent.body.replace("\r\n", "\n");
    let body = match body.find("\n-- \n") {
        Some(i) => &body[..i],
        None => body.strip_suffix("\n-- ").unwrap_or(&body),
    };
    let quoted: Vec<String> = body
        .trim_end()
        .lines()
        .map(|l| {
            if l.is_empty() {
                ">".to_string()
            } else if l.starts_with('>') {
                format!(">{l}")
            } else {
                format!("> {l}")
            }
        })
        .collect();
    let date = if parent.date.trim().is_empty() {
        String::new()
    } else {
        format!("On {}, ", parent.date.trim())
    };
    let lead = if date.is_empty() {
        format!("{who} wrote:")
    } else {
        format!("{date}{who} wrote:")
    };
    format!("{lead}\n{}\n", quoted.join("\n"))
}

/// Start a reply-all to `parent`: author + original To in To, original Cc in
/// Cc (lists kept), minus every one of my addresses unless I'm the only
/// recipient left; threading headers chained; quoted text ready to answer.
pub fn reply_to(parent: &Message, from: &Identity, me: &Me, wrap: usize) -> Draft {
    let author = if parent.from_name.trim().is_empty() {
        parent.from_email.clone()
    } else {
        format_address(&decode_words(&parent.from_name), &parent.from_email)
    };
    let not_me = |a: &String| !me.is_me(a) && email_of(a) != email_of(&from.email);
    let mut to = dedup_addrs(
        std::iter::once(author.clone())
            .chain(parent.to.iter().cloned())
            .filter(not_me)
            .collect(),
    );
    let mut cc = dedup_addrs(parent.cc.iter().filter(|a| not_me(a)).cloned().collect());
    cc.retain(|c| !to.iter().any(|t| email_of(t) == email_of(c)));
    if to.is_empty() && cc.is_empty() {
        // Replying to myself with nobody else on it: keep me.
        to.push(author.clone());
    } else if to.is_empty() {
        to = std::mem::take(&mut cc);
    }
    let mut references = parent.references.clone();
    if let Some(irt) = &parent.in_reply_to {
        if !references.contains(irt) {
            references.push(irt.clone());
        }
    }
    references.retain(|r| r != &parent.msgid);
    references.push(parent.msgid.clone());
    let original_recipients = dedup_addrs(
        std::iter::once(author)
            .chain(parent.to.iter().cloned())
            .chain(parent.cc.iter().cloned())
            .filter(|a| !me.is_me(a))
            .collect(),
    );
    Draft {
        id: format!("draft-{}", patchdrop_core::util::random_id(12)),
        from: from.clone(),
        to,
        cc,
        subject: reply_subject(&parent.subject),
        in_reply_to: Some(parent.msgid.clone()),
        references,
        body: format!("{}\n", quote_parent(parent)),
        wrap: wrap.clamp(*WRAP_RANGE.start(), *WRAP_RANGE.end()),
        original_recipients,
    }
}

fn is_quote(l: &str) -> bool {
    l.starts_with('>')
}

fn is_own(l: &str) -> bool {
    !l.trim().is_empty() && !is_quote(l) && !is_attribution(l)
}

fn is_quoted_sig(l: &str) -> bool {
    l.trim_start_matches(['>', ' ']).trim_end() == "--"
}

/// Split off the user's own signature (`-- ` line and below).
fn split_signature(body: &str) -> (String, Option<String>) {
    let lines: Vec<&str> = body.lines().collect();
    if let Some(i) = lines.iter().rposition(|l| *l == "-- " || *l == "--") {
        if lines[i + 1..].iter().all(|l| !is_quote(l)) {
            return (
                lines[..i].join("\n"),
                Some(lines[i + 1..].join("\n").trim_end().to_string()),
            );
        }
    }
    (body.to_string(), None)
}

/// Trim quotes the way list readers expect: drop quoted signatures, drop
/// quoted blocks after the user's last own words (they weren't answered),
/// drop attributions with nothing quoted under them, and remove empty quote
/// lines at the edges of each quoted block.
pub fn trim_quotes(body: &str) -> String {
    let body = body.replace("\r\n", "\n");
    let (main, sig) = split_signature(&body);
    let mut lines: Vec<String> = main.lines().map(|l| l.trim_end().to_string()).collect();

    // Quoted signatures: from "> -- " to the end of that quoted block.
    let mut out: Vec<String> = Vec::new();
    let mut in_sig = false;
    for l in lines.drain(..) {
        if is_quote(&l) {
            if is_quoted_sig(&l) {
                in_sig = true;
            }
            if in_sig {
                continue;
            }
        } else {
            in_sig = false;
        }
        out.push(l);
    }
    let mut lines = out;

    // Everything after the last own line is unanswered quote.
    if let Some(last) = lines.iter().rposition(|l| is_own(l)) {
        lines.truncate(last + 1);
    }

    // Blank quote lines at block edges, and attributions with no quote below.
    let mut cleaned: Vec<String> = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        let blank_q = is_quote(l) && l.trim_start_matches(['>', ' ']).is_empty();
        if blank_q {
            let prev_q = cleaned
                .last()
                .is_some_and(|p| is_quote(p) && !p.trim_start_matches(['>', ' ']).is_empty());
            let next_q = lines[i + 1..]
                .iter()
                .find(|n| !(is_quote(n) && n.trim_start_matches(['>', ' ']).is_empty()))
                .is_some_and(|n| is_quote(n));
            if !(prev_q && next_q) {
                continue;
            }
        }
        if is_attribution(l) {
            let quoted_below = lines[i + 1..]
                .iter()
                .find(|n| !n.trim().is_empty())
                .is_some_and(|n| is_quote(n));
            if !quoted_below {
                continue;
            }
        }
        cleaned.push(l.clone());
    }
    // Collapse runs of blank lines.
    let mut final_lines: Vec<String> = Vec::new();
    for l in cleaned {
        if l.is_empty() && final_lines.last().is_some_and(|p| p.is_empty()) {
            continue;
        }
        final_lines.push(l);
    }
    while final_lines.first().is_some_and(|l| l.is_empty()) {
        final_lines.remove(0);
    }
    while final_lines.last().is_some_and(|l| l.is_empty()) {
        final_lines.pop();
    }
    let mut s = final_lines.join("\n");
    if let Some(sig) = sig.filter(|s| !s.trim().is_empty()) {
        s.push_str("\n\n-- \n");
        s.push_str(&sig);
    }
    s
}

static URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(https?|ftp|git)://\S+").expect("url"));

/// Lines the wrapper must leave exactly as they are.
pub fn is_verbatim(line: &str, in_diff: bool) -> bool {
    let t = line.trim_end();
    t.starts_with('>')
        || t.starts_with(' ')
        || t.starts_with('\t')
        || t.starts_with("diff --git")
        || t.starts_with("@@")
        || t.starts_with("index ")
        || t.starts_with("--- ")
        || t.starts_with("+++ ")
        || t == "-- "
        || (in_diff && (t.starts_with('+') || t.starts_with('-')))
        || (t.starts_with('+') && !t.starts_with("+ "))
        || patchdrop_core::patch::parse_trailer(t).is_some()
        || (t.starts_with('[')
            && t.split_once("] ").is_some_and(|(n, r)| {
                n[1..].chars().all(|c| c.is_ascii_digit()) && URL_RE.is_match(r)
            }))
        || URL_RE
            .find(t)
            .is_some_and(|m| m.start() == 0 && m.end() == t.len())
}

/// Wrap prose at `width` columns. Quotes, diff/patch lines, indented code,
/// trailers, URL-only lines and footnote links are never touched; a long URL
/// is never split. `- ` / `* ` bullets get a hanging indent.
pub fn wrap(body: &str, width: usize) -> String {
    let width = width.clamp(*WRAP_RANGE.start(), *WRAP_RANGE.end());
    let mut out: Vec<String> = Vec::new();
    let mut in_diff = false;
    let mut in_sig = false;
    for raw in body.replace("\r\n", "\n").split('\n') {
        // The signature separator keeps its trailing space; nothing else does.
        let line = if raw == "-- " { raw } else { raw.trim_end() };
        if line.starts_with("diff --git") || line.starts_with("@@ ") {
            in_diff = true;
        } else if line.is_empty() {
            in_diff = false;
        }
        if line == "-- " {
            in_sig = true;
        }
        if in_sig || line.chars().count() <= width || is_verbatim(line, in_diff) {
            out.push(line.to_string());
            continue;
        }
        let (first_prefix, rest_prefix) = if let Some(r) = line.strip_prefix("- ") {
            let _ = r;
            ("- ", "  ")
        } else if line.starts_with("* ") {
            ("* ", "  ")
        } else {
            ("", "")
        };
        let text = &line[first_prefix.len()..];
        let mut cur = first_prefix.to_string();
        let mut cur_len = cur.chars().count();
        let mut has_word = false;
        for word in text.split(' ').filter(|w| !w.is_empty()) {
            let wl = word.chars().count();
            if has_word && cur_len + 1 + wl > width {
                out.push(std::mem::take(&mut cur));
                cur = rest_prefix.to_string();
                cur_len = cur.chars().count();
                has_word = false;
            }
            if has_word {
                cur.push(' ');
                cur_len += 1;
            }
            cur.push_str(word);
            cur_len += wl;
            has_word = true;
        }
        out.push(cur);
    }
    out.join("\n")
}

/// The body exactly as it will be sent: quotes trimmed, prose wrapped.
pub fn final_body(d: &Draft) -> String {
    wrap(&trim_quotes(&d.body), d.wrap)
}

/// A fresh Message-ID on the From address's domain (no brackets).
pub fn new_message_id(from_email: &str) -> String {
    let dom = email_of(from_email)
        .split_once('@')
        .map(|(_, d)| d.to_string())
        .filter(|d| !d.is_empty() && d.contains('.'))
        .unwrap_or_else(|| "patchdrop.invalid".into());
    let ts = patchdrop_core::util::now();
    format!(
        "{}.{}-{}@{dom}",
        ts,
        std::process::id() % 100_000,
        patchdrop_core::util::random_id(14)
    )
}

/// A rendered message ready for SMTP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outgoing {
    /// The draft it came from.
    pub draft_id: String,
    /// Message-ID (no brackets).
    pub message_id: String,
    /// Envelope sender (MAIL FROM) = the send-as address.
    pub envelope_from: String,
    /// Envelope recipients (bare addresses, deduplicated).
    pub recipients: Vec<String>,
    /// The RFC 5322 message, CRLF line endings.
    pub raw: Vec<u8>,
}

fn needs_encoding(s: &str) -> bool {
    !s.is_ascii() || s.contains("=?")
}

fn encode_word(s: &str) -> String {
    use base64::Engine as _;
    // Split so each encoded word stays under 75 characters.
    let mut out = Vec::new();
    let mut chunk = String::new();
    for c in s.chars() {
        if chunk.len() + c.len_utf8() > 40 {
            out.push(std::mem::take(&mut chunk));
        }
        chunk.push(c);
    }
    if !chunk.is_empty() {
        out.push(chunk);
    }
    out.iter()
        .map(|c| {
            format!(
                "=?UTF-8?B?{}?=",
                base64::engine::general_purpose::STANDARD.encode(c.as_bytes())
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// `Name <addr>`, quoting or RFC 2047-encoding the name as needed.
pub fn format_address(name: &str, email: &str) -> String {
    let email = email.trim().trim_matches(['<', '>']);
    let name = name.trim().trim_matches('"');
    if name.is_empty() {
        return email.to_string();
    }
    if needs_encoding(name) {
        return format!("{} <{email}>", encode_word(name));
    }
    if name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || " !#$%&'*+-/=?^_`{|}~".contains(c))
    {
        format!("{name} <{email}>")
    } else {
        let esc = name.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{esc}\" <{email}>")
    }
}

fn normalize_recipient(a: &str) -> Option<String> {
    let list = mailparse::addrparse(a).ok()?;
    let info = list.extract_single_info()?;
    Some(format_address(
        &info.display_name.unwrap_or_default(),
        &info.addr,
    ))
}

fn fold_subject(s: &str) -> String {
    let s = if needs_encoding(s) {
        encode_word(s)
    } else {
        s.to_string()
    };
    let mut out = String::new();
    let mut line_len = "Subject: ".len();
    for (i, w) in s.split(' ').enumerate() {
        if i > 0 {
            if line_len + 1 + w.len() > 78 {
                out.push_str("\r\n ");
                line_len = 1;
            } else {
                out.push(' ');
                line_len += 1;
            }
        }
        out.push_str(w);
        line_len += w.len();
    }
    out
}

/// Quoted-printable for bodies with lines over 998 bytes or control bytes.
fn quoted_printable(body: &str) -> String {
    let mut out = String::new();
    for (li, line) in body.split('\n').enumerate() {
        if li > 0 {
            out.push_str("\r\n");
        }
        let mut cur = 0usize;
        let bytes = line.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            let last = i + 1 == bytes.len();
            let enc = match b {
                b'=' => true,
                b' ' | b'\t' => last,
                0x21..=0x7e => false,
                _ => true,
            };
            let piece = if enc {
                format!("={b:02X}")
            } else {
                (b as char).to_string()
            };
            if cur + piece.len() > 75 {
                out.push_str("=\r\n");
                cur = 0;
            }
            out.push_str(&piece);
            cur += piece.len();
        }
    }
    out
}

/// Render the draft into a plain-text RFC 5322 message: text/plain;
/// charset=utf-8, no format=flowed, 7bit/8bit (quoted-printable only for
/// overlong lines), no HTML, no attachments.
pub fn render(d: &Draft, date_ts: i64) -> Result<Outgoing> {
    let to: Vec<String> = d.to.iter().filter_map(|a| normalize_recipient(a)).collect();
    let cc: Vec<String> = d.cc.iter().filter_map(|a| normalize_recipient(a)).collect();
    let mut recipients: Vec<String> = to.iter().chain(cc.iter()).map(|a| email_of(a)).collect();
    let mut seen = std::collections::HashSet::new();
    recipients.retain(|r| r.contains('@') && seen.insert(r.clone()));
    if recipients.is_empty() {
        return Err(MailError::Send("Add at least one recipient.".into()));
    }
    let from_email = email_of(&d.from.email);
    if !from_email.contains('@') {
        return Err(MailError::Send(
            "Pick the address to send from first.".into(),
        ));
    }
    let message_id = new_message_id(&from_email);
    let fold = |v: &[String]| v.join(",\r\n\t");
    let mut h = String::new();
    h.push_str(&format!("From: {}\r\n", d.from.header()));
    h.push_str(&format!("To: {}\r\n", fold(&to)));
    if !cc.is_empty() {
        h.push_str(&format!("Cc: {}\r\n", fold(&cc)));
    }
    h.push_str(&format!("Subject: {}\r\n", fold_subject(&d.subject)));
    h.push_str(&format!(
        "Date: {}\r\n",
        patchdrop_core::util::rfc2822(date_ts)
    ));
    h.push_str(&format!("Message-ID: <{message_id}>\r\n"));
    if let Some(irt) = &d.in_reply_to {
        h.push_str(&format!(
            "In-Reply-To: <{}>\r\n",
            irt.trim_matches(['<', '>'])
        ));
    }
    if !d.references.is_empty() {
        // Very deep threads: keep the root and the most recent ancestors.
        let refs: Vec<&String> = if d.references.len() > 30 {
            std::iter::once(&d.references[0])
                .chain(d.references[d.references.len() - 29..].iter())
                .collect()
        } else {
            d.references.iter().collect()
        };
        h.push_str(&format!(
            "References: {}\r\n",
            refs.iter()
                .map(|r| format!("<{}>", r.trim_matches(['<', '>'])))
                .collect::<Vec<_>>()
                .join("\r\n ")
        ));
    }
    let body = final_body(d);
    let long = body.lines().any(|l| l.len() > 998);
    let ctrl = body
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t');
    let (cte, text) = if long || ctrl {
        ("quoted-printable", quoted_printable(&body))
    } else {
        (
            if body.is_ascii() { "7bit" } else { "8bit" },
            body.replace('\n', "\r\n"),
        )
    };
    h.push_str("MIME-Version: 1.0\r\n");
    h.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    h.push_str(&format!("Content-Transfer-Encoding: {cte}\r\n"));
    let raw = format!("{h}\r\n{text}\r\n").into_bytes();
    Ok(Outgoing {
        draft_id: d.id.clone(),
        message_id,
        envelope_from: from_email,
        recipients,
        raw,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parent() -> Message {
        Message {
            msgid: "rita-1@example.org".into(),
            in_reply_to: Some("p1@kernel.example".into()),
            references: vec!["cover@kernel.example".into(), "p1@kernel.example".into()],
            from_name: "Rita Reviewer".into(),
            from_email: "rita@example.org".into(),
            date: "Fri, 28 Nov 2026 12:00:00 +0000".into(),
            timestamp: 0,
            subject: "Re: [PATCH 1/2] foo: fix".into(),
            to: vec!["Dev <dev@kernel.example>".into()],
            cc: vec![
                "linux-foo@vger.kernel.org".into(),
                "Alex Maintainer <alex@example.org>".into(),
                "dev@icloud.com".into(),
            ],
            body: "On Thu, Dev wrote:\n> +\treturn -ENODEV;\n\nWhy not -ENXIO here?\n\nAlso the commit message is vague.\n\n-- \nRita\nReviewer at Example\n".into(),
        }
    }

    fn me() -> Me {
        Me {
            addresses: vec!["dev@icloud.com".into(), "dev@kernel.example".into()],
            ..Default::default()
        }
    }

    fn ident() -> Identity {
        Identity {
            name: "Dev".into(),
            email: "dev@kernel.example".into(),
        }
    }

    #[test]
    fn reply_all_threading_and_quote() {
        let d = reply_to(&parent(), &ident(), &me(), 72);
        assert_eq!(d.subject, "Re: [PATCH 1/2] foo: fix");
        assert_eq!(d.to, vec!["Rita Reviewer <rita@example.org>"]);
        assert_eq!(
            d.cc,
            vec![
                "linux-foo@vger.kernel.org",
                "Alex Maintainer <alex@example.org>"
            ]
        );
        assert_eq!(
            d.references,
            vec![
                "cover@kernel.example",
                "p1@kernel.example",
                "rita-1@example.org"
            ]
        );
        assert!(d
            .body
            .starts_with("On Fri, 28 Nov 2026 12:00:00 +0000, Rita Reviewer wrote:\n"));
        assert!(d.body.contains(">> +\treturn -ENODEV;"));
        assert!(!d.body.contains("Reviewer at Example"), "signature dropped");
    }

    #[test]
    fn only_me_keeps_me() {
        let mut p = parent();
        p.from_email = "dev@icloud.com".into();
        p.from_name = String::new();
        p.to = vec!["dev@kernel.example".into()];
        p.cc.clear();
        let d = reply_to(&p, &ident(), &me(), 72);
        assert_eq!(d.to, vec!["dev@icloud.com"]);
    }

    #[test]
    fn trims_unanswered_and_signatures() {
        let body = "On Fri, Rita wrote:\n> Why not -ENXIO here?\n>\nBecause the probe path expects ENODEV.\n\n>\n> Also the commit message is vague.\n> \n> -- \n> Rita\n\n-- \nDev\n";
        let t = trim_quotes(body);
        assert_eq!(
            t,
            "On Fri, Rita wrote:\n> Why not -ENXIO here?\nBecause the probe path expects ENODEV.\n\n-- \nDev"
        );
        // Attribution with nothing quoted under it goes.
        assert_eq!(trim_quotes("On Fri, Rita wrote:\n\nThanks!\n"), "Thanks!");
    }

    #[test]
    fn wraps_prose_never_code_quotes_urls_trailers() {
        let long = "word ".repeat(30);
        let url = format!("https://lore.kernel.org/all/{}/", "x".repeat(80));
        let body = format!(
            "{long}\n> {long}\n\tcode line that is very long {long}\n{url}\n[1] {url}\nReviewed-by: Some Very Long Name Indeed <someone.with.a.long.address@example.org>\n- bullet {long}\ndiff --git a/x b/x\n@@ -1 +1 @@\n-{long}\n+{long}\n"
        );
        let w = wrap(&body, 72);
        for l in w.lines() {
            if !l.starts_with(['>', '\t', '[', '-', '+', 'R', 'h']) {
                assert!(l.chars().count() <= 72, "{l}");
            }
        }
        assert!(w.contains(&format!("> {}", long.trim_end())));
        assert!(w.contains(&url));
        assert!(w.contains("\n  word"), "hanging indent for bullets");
        assert!(w.contains(&format!("-{}", long.trim_end())));
        assert_eq!(wrap("short", 10), "short", "width clamped to 72..75");
    }

    #[test]
    fn renders_plain_text() {
        let mut d = reply_to(&parent(), &ident(), &me(), 72);
        d.body = d.body.replace(
            "> Why not -ENXIO here?\n",
            &format!(
                "> Why not -ENXIO here?\n\nBecause the probe path {}\n",
                "expects ENODEV ".repeat(10)
            ),
        );
        let o = render(&d, 1795867200).unwrap();
        let raw = String::from_utf8(o.raw.clone()).unwrap();
        assert!(raw.contains("In-Reply-To: <rita-1@example.org>\r\n"));
        assert!(raw.contains("References: <cover@kernel.example>\r\n <p1@kernel.example>\r\n <rita-1@example.org>\r\n"));
        assert!(raw.contains("Content-Type: text/plain; charset=utf-8\r\n"));
        assert!(!raw.to_ascii_lowercase().contains("format=flowed"));
        assert!(raw.contains("Content-Transfer-Encoding: 7bit"));
        assert!(raw.contains(&format!("Message-ID: <{}>", o.message_id)));
        assert!(o.message_id.ends_with("@kernel.example"));
        assert_eq!(o.envelope_from, "dev@kernel.example");
        assert_eq!(
            o.recipients,
            vec![
                "rita@example.org",
                "linux-foo@vger.kernel.org",
                "alex@example.org"
            ]
        );
        let body = raw.split("\r\n\r\n").nth(1).unwrap();
        for l in body.split("\r\n") {
            assert!(l.chars().count() <= 75, "{l}");
        }
        assert!(
            !body.contains("commit message is vague"),
            "unanswered quote trimmed"
        );
    }

    #[test]
    fn encodes_non_ascii() {
        assert_eq!(
            format_address("Jöns", "j@x.org"),
            "=?UTF-8?B?SsO2bnM=?= <j@x.org>"
        );
        assert_eq!(
            format_address("Doe, John", "j@x.org"),
            "\"Doe, John\" <j@x.org>"
        );
        let d = Draft {
            id: "d".into(),
            from: ident(),
            to: vec!["x@y.org".into()],
            cc: vec![],
            subject: "Grüße".into(),
            in_reply_to: None,
            references: vec![],
            body: "Grüße aus Köln".into(),
            wrap: 72,
            original_recipients: vec![],
        };
        let raw = String::from_utf8(render(&d, 0).unwrap().raw).unwrap();
        assert!(raw.contains("Subject: =?UTF-8?B?"));
        assert!(raw.contains("Content-Transfer-Encoding: 8bit"));
        let mut d2 = d.clone();
        d2.body = "y".repeat(1200);
        let raw = String::from_utf8(render(&d2, 0).unwrap().raw).unwrap();
        assert!(raw.contains("quoted-printable"));
        assert!(raw.lines().all(|l| l.len() <= 998));
    }
}
