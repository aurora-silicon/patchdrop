//! Turn a lore.kernel.org thread mbox into a clean, chat-style view.

use crate::patch::{parse_subject, parse_trailer, split_mbox, Trailer};
use crate::workspace::email_of;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::LazyLock;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub msgid: String,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub from_name: String,
    pub from_email: String,
    pub date: String,
    /// Unix seconds; 0 when the Date header is unparsable.
    pub timestamp: i64,
    pub subject: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub body: String,
}

fn strip_angles(s: &str) -> String {
    s.trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .to_string()
}

fn ids(s: &str) -> Vec<String> {
    s.split_whitespace()
        .filter(|t| t.contains('@'))
        .map(strip_angles)
        .collect()
}

/// Parse one RFC 822 message.
pub fn parse_message(raw: &[u8]) -> Option<Message> {
    let parsed = mailparse::parse_mail(raw).ok()?;
    let h = &parsed.headers;
    use mailparse::MailHeaderMap;
    let msgid = strip_angles(&h.get_first_value("Message-ID")?);
    let mut from = h.get_first_value("From").unwrap_or_default();
    // The kernel.org relay sends as "Name via B4 Relay
    // <devnull+name.example.org@kernel.org>", with the sender in X-Original-From.
    let addr = email_of(&from);
    if addr.starts_with("devnull+") && addr.ends_with("@kernel.org") {
        from = h.get_first_value("X-Original-From").unwrap_or(from);
    }
    let (from_name, from_email) = match mailparse::addrparse(&from)
        .ok()
        .and_then(|l| l.extract_single_info())
    {
        Some(info) => (info.display_name.unwrap_or_default(), info.addr),
        None => (from.clone(), from.clone()),
    };
    let date = h.get_first_value("Date").unwrap_or_default();
    let timestamp = mailparse::dateparse(&date).unwrap_or(0);
    let addrs = |name: &str| -> Vec<String> {
        h.get_all_values(name)
            .iter()
            .flat_map(|v| match mailparse::addrparse(v) {
                Ok(list) => list
                    .iter()
                    .flat_map(|a| match a {
                        mailparse::MailAddr::Single(s) => vec![s.to_string()],
                        mailparse::MailAddr::Group(g) => {
                            g.addrs.iter().map(|s| s.to_string()).collect()
                        }
                    })
                    .collect::<Vec<_>>(),
                Err(_) => vec![v.clone()],
            })
            .collect()
    };
    let body = text_body(&parsed).replace("\r\n", "\n");
    Some(Message {
        msgid,
        in_reply_to: h
            .get_first_value("In-Reply-To")
            .map(|v| ids(&v))
            .and_then(|v| v.into_iter().next()),
        references: h
            .get_first_value("References")
            .map(|v| ids(&v))
            .unwrap_or_default(),
        from_name,
        from_email,
        date,
        timestamp,
        subject: h.get_first_value("Subject").unwrap_or_default(),
        to: addrs("To"),
        cc: addrs("Cc"),
        body,
    })
}

fn text_body(m: &mailparse::ParsedMail) -> String {
    if m.subparts.is_empty() {
        return m.get_body().unwrap_or_default();
    }
    for p in &m.subparts {
        if p.ctype.mimetype.eq_ignore_ascii_case("text/plain") {
            return p.get_body().unwrap_or_default();
        }
    }
    m.subparts.first().map(text_body).unwrap_or_default()
}

/// Parse a whole thread mbox (as served by lore's `t.mbox.gz`).
pub fn parse_mbox(text: &str) -> Vec<Message> {
    let mut seen = std::collections::HashSet::new();
    let mut out: Vec<Message> = split_mbox(text)
        .iter()
        .filter_map(|m| {
            // Drop the mbox "From " separator line; mailparse wants headers first.
            let m = match m.strip_prefix("From ") {
                Some(rest) => rest.split_once('\n').map(|x| x.1).unwrap_or(""),
                None => m.as_str(),
            };
            parse_message(unescape_mboxrd(m).as_bytes())
        })
        .filter(|m| seen.insert(m.msgid.clone()))
        .collect();
    out.sort_by_key(|m| m.timestamp);
    out
}

fn unescape_mboxrd(s: &str) -> String {
    s.lines()
        .map(|l| {
            let t = l.trim_start_matches('>');
            if t.starts_with("From ") && l.len() > t.len() {
                &l[1..]
            } else {
                l
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

// ---------------------------------------------------------------------------
// View model

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Block {
    Text {
        text: String,
    },
    /// Quoted text from earlier mail; `depth` 2+ is collapsed by default.
    Quote {
        text: String,
        depth: u32,
    },
    /// A review comment pinned under the diff lines it quotes.
    InlineComment {
        file: Option<String>,
        hunk: Option<String>,
        context: String,
        comment: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub msgid: String,
    pub parent: Option<String>,
    pub author: String,
    pub email: String,
    pub date: String,
    pub timestamp: i64,
    pub subject: String,
    /// Index of the patch this message is (Some(0) = cover letter), if it is one.
    pub patch_index: Option<u32>,
    pub version: u32,
    pub is_bot: bool,
    pub is_author: bool,
    pub blocks: Vec<Block>,
    pub signals: Vec<Signal>,
    pub trailers: Vec<Trailer>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalKind {
    Question,
    Alternative,
    ChangeRequest,
    Objection,
    Approval,
    Applied,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signal {
    pub kind: SignalKind,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarvestedTrailer {
    pub trailer: Trailer,
    pub given_by: String,
    pub msgid: String,
    /// Patch index the tag applies to; `None` = the whole series (given on the cover letter).
    pub patch_index: Option<u32>,
    pub patch_title: String,
    pub version: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CiState {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiResult {
    pub bot: String,
    pub state: CiState,
    pub summary: String,
    pub msgid: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Draft,
    Sent,
    UnderReview,
    ChangesRequested,
    Acked,
    Applied,
    Superseded,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadView {
    pub root: String,
    pub subject: String,
    pub entries: Vec<Entry>,
    pub trailers: Vec<HarvestedTrailer>,
    pub ci: Vec<CiResult>,
    pub status: Status,
    pub human_replies: usize,
}

const BOTS: &[(&str, &str)] = &[
    ("lkp@intel.com", "Kernel Test Robot"),
    ("syzbot", "syzbot"),
    ("patchwork-bot", "Patchwork"),
    ("pr-tracker-bot", "PR tracker"),
    ("lkft@linaro.org", "LKFT"),
    ("noreply@", "CI bot"),
    ("ci_notify", "CI bot"),
];

pub fn bot_name(email: &str, name: &str) -> Option<String> {
    let e = email.to_ascii_lowercase();
    BOTS.iter()
        .find(|(k, _)| e.contains(k))
        .map(|(_, n)| n.to_string())
        .or_else(|| {
            let n = name.to_ascii_lowercase();
            (n.contains("robot") || n.ends_with(" bot") || n.ends_with("-bot"))
                .then(|| name.to_string())
        })
}

static WROTE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(wrote|writes|said):\s*$").expect("wrote"));
static QUESTION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z][^.!?\n]{6,}\?").expect("question"));
static ALT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(instead|alternatively|why not|have you considered|would it be (better|simpler|cleaner)|a better (way|approach)|what about)\b").expect("alt")
});
static REQ_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(please (fix|change|drop|split|rework|update|use|add|remove|move|rename|resend|rebase)|could you|you should|this should|needs to be|must not|send a v\d|in v\d)\b").expect("req")
});
static NAK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?im)^(nacked-by:|nak\b)").expect("nak"));
static APPLIED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^\s*(applied|queued|pushed|picked up|merged)\b.*(thanks|to |into |for )|^\s*applied[,.!]|was applied to|has been applied").expect("applied")
});

fn is_diff_quote(s: &str) -> bool {
    s.starts_with("diff --git")
        || s.starts_with("@@")
        || s.starts_with("+++ ")
        || s.starts_with("--- a/")
        || ((s.starts_with('+') || s.starts_with('-') || s.starts_with(' ') || s.is_empty())
            && !s.starts_with("-- "))
}

/// Split a message body into blocks, pinning comments under quoted diff hunks.
pub fn body_blocks(body: &str, replying_to_patch: bool) -> Vec<Block> {
    // Cut the signature.
    let body = match body.find("\n-- \n") {
        Some(i) => &body[..i],
        None => body.strip_suffix("\n-- ").unwrap_or(body),
    };
    let lines: Vec<&str> = body.lines().collect();
    let mut blocks: Vec<Block> = Vec::new();
    let mut quote: Vec<String> = Vec::new();
    let mut quote_depth = 0u32;
    let mut text: Vec<String> = Vec::new();
    let mut file: Option<String> = None;
    let mut hunk: Option<String> = None;
    let mut diff_ctx: Vec<String> = Vec::new();
    let mut pending_diff = false;

    let flush_text = |text: &mut Vec<String>,
                      blocks: &mut Vec<Block>,
                      pending_diff: &mut bool,
                      diff_ctx: &mut Vec<String>,
                      file: &Option<String>,
                      hunk: &Option<String>| {
        let t = text.join("\n").trim().to_string();
        text.clear();
        if t.is_empty() {
            return;
        }
        if *pending_diff {
            let ctx: Vec<String> = diff_ctx.iter().rev().take(8).rev().cloned().collect();
            blocks.push(Block::InlineComment {
                file: file.clone(),
                hunk: hunk.clone(),
                context: ctx.join("\n"),
                comment: t,
            });
            *pending_diff = false;
            diff_ctx.clear();
        } else {
            blocks.push(Block::Text { text: t });
        }
    };

    for (i, line) in lines.iter().enumerate() {
        let depth = line
            .chars()
            .take_while(|c| *c == '>' || *c == ' ')
            .filter(|c| *c == '>')
            .count() as u32;
        if depth > 0 {
            flush_text(
                &mut text,
                &mut blocks,
                &mut pending_diff,
                &mut diff_ctx,
                &file,
                &hunk,
            );
            let content = strip_quote(line);
            if replying_to_patch
                && depth == 1
                && is_diff_quote(&content)
                && !content.trim().is_empty()
                || (replying_to_patch && depth == 1 && pending_diff && content.trim().is_empty())
            {
                if let Some(rest) = content.strip_prefix("diff --git a/") {
                    file = rest.split(" b/").next().map(str::to_string);
                } else if let Some(rest) = content.strip_prefix("+++ b/") {
                    file = Some(rest.trim().to_string());
                } else if content.starts_with("@@") {
                    hunk = Some(content.clone());
                    diff_ctx.clear();
                }
                if !content.starts_with("diff --git") && !content.starts_with("index ") {
                    diff_ctx.push(content);
                }
                if !quote.is_empty() {
                    push_quote(&mut blocks, &mut quote, quote_depth);
                }
                pending_diff = true;
                continue;
            }
            if pending_diff {
                // Quoted prose after diff lines: comment context ends.
                pending_diff = false;
                diff_ctx.clear();
            }
            if !quote.is_empty() && depth != quote_depth {
                push_quote(&mut blocks, &mut quote, quote_depth);
            }
            quote_depth = depth;
            quote.push(content);
            continue;
        }
        if !quote.is_empty() {
            push_quote(&mut blocks, &mut quote, quote_depth);
        }
        // Drop "On <date>, X wrote:" lines that introduce a quote.
        if WROTE_RE.is_match(line)
            && lines
                .get(i + 1)
                .is_some_and(|n| n.trim_start().starts_with('>') || n.trim().is_empty())
        {
            continue;
        }
        text.push(line.to_string());
    }
    flush_text(
        &mut text,
        &mut blocks,
        &mut pending_diff,
        &mut diff_ctx,
        &file,
        &hunk,
    );
    // A trailing quote with nothing after it (bottom-quoting) is noise.
    while matches!(blocks.last(), Some(Block::Quote { .. })) {
        blocks.pop();
    }
    if !quote.is_empty() {
        // already dropped as trailing quote
    }
    blocks
}

fn strip_quote(line: &str) -> String {
    let mut s = line;
    loop {
        let t = s.trim_start_matches(' ');
        match t.strip_prefix('>') {
            Some(r) => s = r,
            None => break,
        }
    }
    s.strip_prefix(' ').unwrap_or(s).to_string()
}

fn push_quote(blocks: &mut Vec<Block>, quote: &mut Vec<String>, depth: u32) {
    let text = quote.join("\n").trim().to_string();
    quote.clear();
    if !text.is_empty() {
        blocks.push(Block::Quote { text, depth });
    }
}

/// The reply text the person actually wrote (no quotes, no signature).
pub fn own_text(blocks: &[Block]) -> String {
    blocks
        .iter()
        .filter_map(|b| match b {
            Block::Text { text } => Some(text.as_str()),
            Block::InlineComment { comment, .. } => Some(comment.as_str()),
            Block::Quote { .. } => None,
        })
        .collect::<Vec<_>>()
        .join("\n\n")
}

pub fn signals(text: &str) -> Vec<Signal> {
    let mut out = Vec::new();
    for para in text.split("\n\n") {
        let flat = para.split_whitespace().collect::<Vec<_>>().join(" ");
        if flat.is_empty() {
            continue;
        }
        let snippet = |s: &str| -> String {
            if s.chars().count() > 160 {
                s.chars().take(157).collect::<String>() + "..."
            } else {
                s.to_string()
            }
        };
        if NAK_RE.is_match(para) {
            out.push(Signal {
                kind: SignalKind::Objection,
                text: snippet(&flat),
            });
        } else if APPLIED_RE.is_match(para) {
            out.push(Signal {
                kind: SignalKind::Applied,
                text: snippet(&flat),
            });
        } else if para
            .lines()
            .any(|l| parse_trailer(l).is_some_and(|t| t.is_approval()))
        {
            // Reported via trailers.
        } else if ALT_RE.is_match(&flat) {
            out.push(Signal {
                kind: SignalKind::Alternative,
                text: snippet(&flat),
            });
        } else if REQ_RE.is_match(&flat) {
            out.push(Signal {
                kind: SignalKind::ChangeRequest,
                text: snippet(&flat),
            });
        } else if let Some(q) = QUESTION_RE.find(&flat) {
            out.push(Signal {
                kind: SignalKind::Question,
                text: snippet(q.as_str().trim()),
            });
        }
    }
    out
}

pub fn ci_result(m: &Message, bot: &str) -> Option<CiResult> {
    let b = m.body.to_ascii_lowercase();
    let subj = m.subject.to_ascii_lowercase();
    let (state, summary) = if b.contains("build error")
        || b.contains("error:") && bot == "Kernel Test Robot"
    {
        (CiState::Fail, "Build check failed")
    } else if b.contains("build warning") || b.contains("sparse warnings") || b.contains("warning:")
    {
        (CiState::Warn, "Build warnings reported")
    } else if b.contains("regression")
        || b.contains("kernel bug")
        || b.contains("oops")
        || b.contains("crash")
    {
        (CiState::Fail, "Test regression reported")
    } else if b.contains("build success")
        || subj.contains("build success")
        || b.contains("passed")
        || b.contains("success")
    {
        (CiState::Pass, "Build & boot checks passed")
    } else if APPLIED_RE.is_match(&m.body) {
        (CiState::Pass, "Applied by the maintainer")
    } else {
        return None;
    };
    Some(CiResult {
        bot: bot.to_string(),
        state,
        summary: summary.to_string(),
        msgid: m.msgid.clone(),
    })
}

/// Build the chat-style view of a thread.
/// `author_email` identifies the submitter so their own mail is not counted as review.
pub fn build_view(messages: &[Message], author_email: &str) -> ThreadView {
    let by_id: HashMap<&str, &Message> = messages.iter().map(|m| (m.msgid.as_str(), m)).collect();
    let root = messages
        .iter()
        .find(|m| {
            m.in_reply_to
                .as_deref()
                .map(|p| !by_id.contains_key(p))
                .unwrap_or(true)
        })
        .or(messages.first());
    let root_id = root.map(|m| m.msgid.clone()).unwrap_or_default();
    let subject = root
        .map(|m| parse_subject(&m.subject).1)
        .unwrap_or_default();

    let patch_info = |m: &Message| -> Option<(u32, u32, String)> {
        let (p, title) = parse_subject(&m.subject);
        let is_reply = m
            .subject
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("re:");
        if is_reply || !m.subject.contains("PATCH") {
            return None;
        }
        Some((p.index.unwrap_or(1), p.version, title))
    };
    // Walk up the reply chain to the patch a message is about.
    let target = |m: &Message| -> Option<(u32, u32, String)> {
        let mut cur = m.in_reply_to.as_deref();
        let mut hops = 0;
        while let Some(id) = cur {
            let parent = by_id.get(id)?;
            if let Some(info) = patch_info(parent) {
                return Some(info);
            }
            cur = parent.in_reply_to.as_deref();
            hops += 1;
            if hops > 64 {
                break;
            }
        }
        None
    };

    let mut entries = Vec::new();
    let mut harvested: Vec<HarvestedTrailer> = Vec::new();
    let mut ci = Vec::new();
    let mut human = 0;
    let mut status = Status::Sent;
    let mut saw_changes = false;
    let mut saw_approval = false;
    let mut applied = false;
    let mut nak = false;
    let author_lc = author_email.to_ascii_lowercase();

    for m in messages {
        let info = patch_info(m);
        let is_author = m.from_email.eq_ignore_ascii_case(&author_lc)
            || (author_lc.is_empty() && info.is_some());
        let bot = bot_name(&m.from_email, &m.from_name);
        let target_info = target(m);
        let replying_to_patch = target_info.as_ref().is_some_and(|t| t.0 > 0);
        let blocks = if info.is_some() {
            // The patch itself: show the description only; the diff is rendered separately.
            let desc = m
                .body
                .split("\n---\n")
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            vec![Block::Text { text: desc }]
        } else {
            body_blocks(&m.body, replying_to_patch)
        };
        let mine = own_text(&blocks);
        let mut entry_trailers = Vec::new();
        let mut sig = Vec::new();
        if info.is_none() && !is_author {
            if let Some(b) = &bot {
                if let Some(r) = ci_result(m, b) {
                    if r.summary.starts_with("Applied") {
                        applied = true;
                    }
                    ci.push(r);
                }
            } else {
                human += 1;
                for l in mine.lines() {
                    if let Some(t) = parse_trailer(l.trim()) {
                        if t.is_approval() || t.key == "Nacked-by" {
                            entry_trailers.push(t.clone());
                            if t.is_approval() {
                                saw_approval = true;
                                let (idx, ver, title) =
                                    target_info.clone().unwrap_or((0, 1, subject.clone()));
                                harvested.push(HarvestedTrailer {
                                    trailer: t,
                                    given_by: if m.from_name.is_empty() {
                                        m.from_email.clone()
                                    } else {
                                        m.from_name.clone()
                                    },
                                    msgid: m.msgid.clone(),
                                    patch_index: (idx > 0).then_some(idx),
                                    patch_title: title,
                                    version: ver,
                                });
                            } else {
                                nak = true;
                            }
                        }
                    }
                }
                sig = signals(&mine);
                for s in &sig {
                    match s.kind {
                        SignalKind::Applied => applied = true,
                        SignalKind::Objection => nak = true,
                        SignalKind::ChangeRequest | SignalKind::Alternative => saw_changes = true,
                        _ => {}
                    }
                }
                if !entry_trailers.is_empty() {
                    sig.push(Signal {
                        kind: SignalKind::Approval,
                        text: entry_trailers
                            .iter()
                            .map(|t| t.line())
                            .collect::<Vec<_>>()
                            .join(", "),
                    });
                }
            }
        }
        entries.push(Entry {
            msgid: m.msgid.clone(),
            parent: m.in_reply_to.clone(),
            author: if m.from_name.is_empty() {
                m.from_email.clone()
            } else {
                m.from_name.clone()
            },
            email: m.from_email.clone(),
            date: m.date.clone(),
            timestamp: m.timestamp,
            subject: m.subject.clone(),
            patch_index: info.as_ref().map(|i| i.0),
            version: info.as_ref().map(|i| i.1).unwrap_or(0),
            is_bot: bot.is_some(),
            is_author,
            blocks,
            signals: sig,
            trailers: entry_trailers,
        });
    }
    if human > 0 {
        status = Status::UnderReview;
    }
    if saw_changes || nak {
        status = Status::ChangesRequested;
    }
    if saw_approval && !nak {
        status = Status::Acked;
    }
    if applied {
        status = Status::Applied;
    }
    ThreadView {
        root: root_id,
        subject,
        entries,
        trailers: harvested,
        ci,
        status,
        human_replies: human,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const MBOX: &str = include_str!("../tests/fixtures/thread.mbox");

    #[test]
    fn parses_thread_and_harvests() {
        let msgs = parse_mbox(MBOX);
        assert_eq!(
            msgs.len(),
            7,
            "{:#?}",
            msgs.iter().map(|m| &m.subject).collect::<Vec<_>>()
        );
        let v = build_view(&msgs, "dev@example.org");
        assert_eq!(v.root, "20261128100000.1-dev@example.org");
        assert_eq!(v.subject, "drm/radeon: VCE fixes");
        // Reviewed-by on the cover applies to the series, Acked-by on patch 2 to patch 2.
        assert_eq!(v.trailers.len(), 2, "{:#?}", v.trailers);
        let series = v.trailers.iter().find(|t| t.patch_index.is_none()).unwrap();
        assert_eq!(series.trailer.key, "Reviewed-by");
        let p2 = v
            .trailers
            .iter()
            .find(|t| t.patch_index == Some(2))
            .unwrap();
        assert_eq!(p2.trailer.key, "Acked-by");
        // Bot result parsed into a badge, not counted as review.
        assert_eq!(v.ci.len(), 1);
        assert_eq!(v.ci[0].state, CiState::Warn);
        assert_eq!(v.human_replies, 3);
        assert_eq!(v.status, Status::Acked);
        // Inline comment pinned to the hunk.
        let review = v
            .entries
            .iter()
            .find(|e| e.author == "Rita Reviewer")
            .unwrap();
        let inline = review.blocks.iter().find_map(|b| match b {
            Block::InlineComment {
                file,
                hunk,
                comment,
                context,
            } => Some((file, hunk, comment, context)),
            _ => None,
        });
        let (file, hunk, comment, context) = inline.expect("inline comment");
        assert_eq!(file.as_deref(), Some("drivers/gpu/drm/radeon/radeon_vce.c"));
        assert!(hunk.as_deref().unwrap().starts_with("@@"));
        assert!(context.contains("radeon_vce_load_fw"));
        assert!(comment.contains("error path"));
        assert!(review
            .signals
            .iter()
            .any(|s| s.kind == SignalKind::Question));
        // Signature and "wrote:" lines are gone.
        assert!(!own_text(&review.blocks).contains("wrote:"));
        assert!(!own_text(&review.blocks).contains("Rita's sig"));
    }

    #[test]
    fn applied_wins() {
        let mut msgs = parse_mbox(MBOX);
        let mut m = msgs.last().unwrap().clone();
        m.msgid = "applied@x".into();
        m.from_email = "maint@example.org".into();
        m.from_name = "Maint".into();
        m.body = "Applied to drm-misc-next, thanks!\n".into();
        m.timestamp += 100;
        msgs.push(m);
        assert_eq!(build_view(&msgs, "dev@example.org").status, Status::Applied);
    }

    #[test]
    fn relayed_patch_is_from_its_sender() {
        let parse = |from: &str| {
            let raw = format!(
                "From: {from}\nX-Original-From: Example Dev <dev@example.org>\n\
                 Subject: [PATCH] foo: fix bar\nMessage-ID: <p1@example.org>\n\nFix bar.\n"
            );
            parse_message(raw.as_bytes()).unwrap()
        };
        let m = parse("Example Dev via B4 Relay <devnull+dev.example.org@kernel.org>");
        assert_eq!(m.from_name, "Example Dev");
        assert_eq!(m.from_email, "dev@example.org");
        assert!(build_view(&[m], "dev@example.org").entries[0].is_author);
        // Only the relay's own address makes that header count.
        let m = parse("Someone Else <else@example.org>");
        assert_eq!(m.from_name, "Someone Else");
        assert_eq!(m.from_email, "else@example.org");
    }

    #[test]
    fn signals_detect_alternatives() {
        let s = signals("Have you considered using a workqueue instead?");
        assert_eq!(s[0].kind, SignalKind::Alternative);
        let s = signals("NAK, this breaks the ABI.");
        assert_eq!(s[0].kind, SignalKind::Objection);
    }
}
