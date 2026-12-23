//! Parsing and rewriting of `git format-patch` output.
//!
//! Everything here is pure string work so it can be unit tested without git.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

/// `[PATCH]` vs `[RFC PATCH]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Patch,
    Rfc,
}

/// The bracketed prefix of a patch subject, e.g. `[RFC PATCH v2 3/5]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SubjectPrefix {
    pub mode: Mode,
    pub version: u32,
    pub index: Option<u32>,
    pub total: Option<u32>,
    /// Extra keywords such as `net-next` or `RESEND`, kept in order.
    pub extra: Vec<String>,
}

impl SubjectPrefix {
    pub fn render(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if self.mode == Mode::Rfc {
            parts.push("RFC".into());
        }
        parts.push("PATCH".into());
        parts.extend(self.extra.iter().cloned());
        if self.version > 1 {
            parts.push(format!("v{}", self.version));
        }
        if let (Some(i), Some(n)) = (self.index, self.total) {
            let w = n.to_string().len();
            parts.push(format!("{i:0w$}/{n}"));
        }
        format!("[{}]", parts.join(" "))
    }
}

static PREFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*\[([^\]]*)\]\s*").expect("prefix regex"));

/// Split `[RFC PATCH v2 1/3] drm/amdgpu: fix x` into its prefix and the title.
pub fn parse_subject(subject: &str) -> (SubjectPrefix, String) {
    let subject = subject.trim();
    let mut prefix = SubjectPrefix {
        version: 1,
        ..Default::default()
    };
    let Some(caps) = PREFIX_RE.captures(subject) else {
        return (prefix, subject.to_string());
    };
    let inner = caps.get(1).map(|m| m.as_str()).unwrap_or("");
    let rest = subject[caps.get(0).unwrap().end()..].to_string();
    let mut saw_patch = false;
    for tok in inner.split_whitespace() {
        let up = tok.to_ascii_uppercase();
        if up == "PATCH" {
            saw_patch = true;
        } else if up == "RFC" {
            prefix.mode = Mode::Rfc;
        } else if let Some(v) = up.strip_prefix('V').and_then(|v| v.parse::<u32>().ok()) {
            prefix.version = v;
        } else if let Some((a, b)) = tok.split_once('/') {
            if let (Ok(a), Ok(b)) = (a.parse(), b.parse()) {
                prefix.index = Some(a);
                prefix.total = Some(b);
            } else {
                prefix.extra.push(tok.to_string());
            }
        } else {
            prefix.extra.push(tok.to_string());
        }
    }
    if !saw_patch
        && prefix.mode != Mode::Rfc
        && prefix.extra.len() == inner.split_whitespace().count()
    {
        // Not a patch prefix at all (e.g. "[GIT PULL]"): leave the subject alone.
        return (
            SubjectPrefix {
                version: 1,
                ..Default::default()
            },
            subject.to_string(),
        );
    }
    (prefix, rest)
}

/// Subject keywords that should travel with every version of a series, such
/// as the target tree in `[PATCH net 1/2]` or `[PATCH wireless]`.
///
/// PATCH, RFC, the version and the numbering are set elsewhere, and RESEND
/// only describes one posting, so they are dropped. Anything that could break
/// the bracketed prefix is dropped too, and so is a word starting with `-`:
/// these words reach `b4 prep --set-prefixes` as arguments, where `-next` or
/// `-c` would be read as options. They can come from someone else's mail.
pub fn subject_keywords<S: AsRef<str>>(words: &[S]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for w in words.iter().flat_map(|w| w.as_ref().split_whitespace()) {
        let up = w.to_ascii_uppercase();
        let is_version = up
            .strip_prefix('V')
            .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()));
        let well_formed = w
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'));
        if matches!(up.as_str(), "PATCH" | "RFC" | "RESEND")
            || is_version
            || w.starts_with('-')
            || !well_formed
            || out.iter().any(|o| o == w)
        {
            continue;
        }
        out.push(w.to_string());
    }
    out
}

/// A trailer such as `Reviewed-by: Jane Doe <jane@example.org>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Trailer {
    pub key: String,
    pub value: String,
}

impl Trailer {
    pub fn line(&self) -> String {
        format!("{}: {}", self.key, self.value)
    }
    /// Trailers a reviewer gives that should be carried into the next version.
    pub fn is_approval(&self) -> bool {
        matches!(
            self.key.to_ascii_lowercase().as_str(),
            "reviewed-by" | "acked-by" | "tested-by"
        )
    }
}

pub const KNOWN_TRAILERS: &[&str] = &[
    "Signed-off-by",
    "Reviewed-by",
    "Acked-by",
    "Tested-by",
    "Reported-by",
    "Suggested-by",
    "Co-developed-by",
    "Fixes",
    "Link",
    "Closes",
    "Cc",
    "Nacked-by",
    "Assisted-by",
];

static TRAILER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?i)(signed-off-by|reviewed-by|acked-by|tested-by|reported-by|suggested-by|co-developed-by|fixes|link|closes|cc|nacked-by|assisted-by):\s*(.+?)\s*$")
        .expect("trailer regex")
});

/// Parse a trailer line, normalising the key's case (`acked-BY` -> `Acked-by`).
pub fn parse_trailer(line: &str) -> Option<Trailer> {
    let c = TRAILER_RE.captures(line)?;
    let key_lc = c[1].to_ascii_lowercase();
    let key = KNOWN_TRAILERS
        .iter()
        .find(|k| k.to_ascii_lowercase() == key_lc)
        .map(|k| k.to_string())
        .unwrap_or_else(|| c[1].to_string());
    Some(Trailer {
        key,
        value: c[2].to_string(),
    })
}

/// One patch email as produced by `git format-patch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Patch {
    pub from: String,
    pub date: String,
    pub subject: String,
    pub prefix: SubjectPrefix,
    /// Subject without the bracketed prefix.
    pub title: String,
    /// Commit message body (after the subject, before the `---` line), trailers included.
    pub message: String,
    /// Notes between `---` and the diff (diffstat, changelog).
    pub notes: String,
    /// The diff itself (starting at the first `diff --git`).
    pub diff: String,
    pub files: Vec<String>,
    pub insertions: u32,
    pub deletions: u32,
    /// Base commit if format-patch was run with `--base`.
    pub base_commit: Option<String>,
    /// The upstream commit format-patch exported (`From <sha> Mon Sep 17 ...`).
    pub commit: Option<String>,
}

impl Patch {
    pub fn trailers(&self) -> Vec<Trailer> {
        trailer_block(&self.message)
            .into_iter()
            .filter_map(|l| parse_trailer(&l))
            .collect()
    }

    pub fn signed_off_by(&self) -> Vec<String> {
        self.trailers()
            .into_iter()
            .filter(|t| t.key == "Signed-off-by")
            .map(|t| t.value)
            .collect()
    }

    /// Subsystem prefix of the title (`drm/amdgpu: fix` -> `drm/amdgpu`).
    pub fn subsystem(&self) -> Option<String> {
        let (head, _) = self.title.split_once(": ")?;
        if head.contains(' ') && !head.contains('/') {
            return None;
        }
        Some(head.trim().to_string())
    }

    /// Re-render this patch as an mbox message with a new prefix and extra trailers.
    pub fn render(&self, prefix: &SubjectPrefix, add_trailers: &[Trailer]) -> String {
        let message = add_trailers_to_message(&self.message, add_trailers);
        let commit = self
            .commit
            .as_deref()
            .unwrap_or("0000000000000000000000000000000000000000");
        let mut out = format!(
            "From {commit} Mon Sep 17 00:00:00 2001\nFrom: {}\nDate: {}\nSubject: {} {}\n\n{}\n---\n",
            self.from,
            self.date,
            prefix.render(),
            self.title,
            message.trim_end()
        );
        if !self.notes.trim().is_empty() {
            out.push_str(self.notes.trim_end_matches('\n'));
            out.push_str("\n\n");
        }
        out.push_str(&self.diff);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out
    }
}

/// A `Key: value` line as git reads trailers: letters, digits and dashes,
/// then optional blanks before the colon. Any key, not only [`KNOWN_TRAILERS`].
static TRAILER_LINE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9-]+[ \t]*:").expect("trailer line regex"));

/// The trailer block of a commit message. It always holds what this read
/// before: the run of [`KNOWN_TRAILERS`] lines, with the space-led lines
/// between them, that ends the message. When git's rule
/// (git-interpret-trailers(1)) takes the last paragraph as trailers, the block
/// takes in that whole paragraph as well. Git takes it when every line in it is
/// a trailer, or when it has a `Signed-off-by: ` or `(cherry picked from commit `
/// line and at least a quarter of its lines are trailers; a line that starts
/// with whitespace continues the trailer above it. So the note a maintainer
/// adds between sign-offs (`[name: changed x]`, as the kernel's
/// Documentation/maintainer/modifying-patches.rst shows it) stays inside the
/// block, and a sign-off typed straight under the text, in a paragraph git
/// doesn't take, still counts.
pub fn trailer_block(message: &str) -> Vec<String> {
    let lines: Vec<&str> = message.trim_end().lines().collect();
    let mut from = lines.len();
    while from > 0 {
        let l = lines[from - 1];
        if parse_trailer(l).is_some() || (l.starts_with(' ') && from < lines.len()) {
            from -= 1;
        } else {
            break;
        }
    }
    let start = lines
        .iter()
        .rposition(|l| l.trim().is_empty())
        .map_or(0, |i| i + 1);
    let (mut trailers, mut others, mut git_made, mut in_trailer) = (0, 0, false, false);
    for l in &lines[start..] {
        if in_trailer && l.starts_with([' ', '\t']) {
            continue;
        }
        let by_git =
            l.starts_with("Signed-off-by: ") || l.starts_with("(cherry picked from commit ");
        git_made |= by_git;
        in_trailer = by_git || TRAILER_LINE_RE.is_match(l);
        if in_trailer {
            trailers += 1;
        } else {
            others += 1;
        }
    }
    if trailers > 0 && (others == 0 || (git_made && 3 * trailers >= others)) {
        from = from.min(start);
    }
    lines[from..].iter().map(|s| s.to_string()).collect()
}

/// Insert trailers above the author's Signed-off-by (the order b4 uses), skipping duplicates.
pub fn add_trailers_to_message(message: &str, add: &[Trailer]) -> String {
    let existing: Vec<Trailer> = trailer_block(message)
        .iter()
        .filter_map(|l| parse_trailer(l))
        .collect();
    let new: Vec<&Trailer> = add
        .iter()
        .filter(|t| {
            !existing
                .iter()
                .any(|e| e.key.eq_ignore_ascii_case(&t.key) && e.value == t.value)
        })
        .collect();
    if new.is_empty() {
        return message.to_string();
    }
    let block = trailer_block(message);
    let body_lines: Vec<&str> = message.trim_end().lines().collect();
    let body = body_lines[..body_lines.len() - block.len()].join("\n");
    let mut out = body.trim_end().to_string();
    out.push_str("\n\n");
    let mut lines: Vec<String> = block.clone();
    // b4 puts collected trailers before the last Signed-off-by (the submitter's chain).
    let pos = lines
        .iter()
        .rposition(|l| l.starts_with("Signed-off-by:"))
        .unwrap_or(lines.len());
    for (i, t) in new.iter().enumerate() {
        lines.insert(pos + i, t.line());
    }
    out.push_str(&lines.join("\n"));
    out.push('\n');
    out
}

/// Append the sender's `Signed-off-by: <value>` as the LAST trailer: the chain
/// runs author first, sender last. Existing trailers (other sign-offs,
/// Reviewed-by, Link, ...) are never reordered, and nothing is added if that
/// email already signed off.
pub fn append_signoff(message: &str, value: &str) -> String {
    let email = crate::workspace::email_of(value);
    let block = trailer_block(message);
    let already = block
        .iter()
        .filter_map(|l| parse_trailer(l))
        .any(|t| t.key == "Signed-off-by" && crate::workspace::email_of(&t.value) == email);
    if already {
        return message.to_string();
    }
    let mut out = message.trim_end().to_string();
    if !out.is_empty() {
        out.push_str(if block.is_empty() { "\n\n" } else { "\n" });
    }
    out.push_str("Signed-off-by: ");
    out.push_str(value.trim());
    out.push('\n');
    out
}

static FILE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^diff --git a/(\S+) b/(\S+)").expect("file regex"));

/// Parse one format-patch message.
pub fn parse_patch(text: &str) -> Option<Patch> {
    let text = text.replace("\r\n", "\n");
    let (headers, body) = text.split_once("\n\n")?;
    let mut from = String::new();
    let mut date = String::new();
    let mut subject = String::new();
    let mut commit = None;
    let mut last: Option<&str> = None;
    for line in headers.lines() {
        if let Some(rest) = line.strip_prefix("From ") {
            if !line.contains(':')
                || rest
                    .split_whitespace()
                    .next()
                    .is_some_and(|s| s.len() == 40)
            {
                commit = rest.split_whitespace().next().map(str::to_string);
                continue;
            }
        }
        if line.starts_with([' ', '\t']) {
            match last {
                Some("subject") => {
                    subject.push(' ');
                    subject.push_str(line.trim());
                }
                Some("from") => {
                    from.push(' ');
                    from.push_str(line.trim());
                }
                _ => {}
            }
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim().to_string();
        match k.as_str() {
            "from" => {
                from = decode_header(&v);
                last = Some("from");
            }
            "date" => {
                date = v;
                last = None;
            }
            "subject" => {
                subject = v;
                last = Some("subject");
            }
            _ => last = None,
        }
    }
    if subject.is_empty() {
        return None;
    }
    let subject = decode_header(&subject);
    let (prefix, title) = parse_subject(&subject);

    // Message / notes / diff split.
    let (message, after) = match body
        .find("\n---\n")
        .map(|i| (i, 5))
        .or_else(|| body.starts_with("---\n").then_some((0, 4)))
    {
        Some((i, skip)) => (body[..i].to_string(), body[i + skip..].to_string()),
        None => match body.find("\ndiff --git ") {
            Some(i) => (body[..i].to_string(), body[i + 1..].to_string()),
            None => (body.to_string(), String::new()),
        },
    };
    let (notes, diff) = match after.find("diff --git ") {
        Some(i) if i == 0 || after.as_bytes()[i - 1] == b'\n' => {
            (after[..i].to_string(), after[i..].to_string())
        }
        _ => (after.clone(), String::new()),
    };
    // Strip the trailing "-- \n2.x" signature git adds.
    let diff = match diff.rfind("\n-- \n") {
        Some(i) => diff[..=i].to_string(),
        None => diff,
    };
    let mut files = Vec::new();
    for c in FILE_RE.captures_iter(&diff) {
        let f = c[2].to_string();
        if !files.contains(&f) {
            files.push(f);
        }
    }
    let (mut ins, mut del) = (0, 0);
    for l in diff.lines() {
        if l.starts_with("+++") || l.starts_with("---") {
            continue;
        }
        if l.starts_with('+') {
            ins += 1;
        } else if l.starts_with('-') {
            del += 1;
        }
    }
    let base_commit = notes
        .lines()
        .chain(diff.lines())
        .chain(message.lines())
        .find_map(|l| {
            l.strip_prefix("base-commit: ")
                .map(|s| s.trim().to_string())
        });
    Some(Patch {
        from,
        date,
        subject,
        prefix,
        title,
        message: message.trim_matches('\n').to_string(),
        notes,
        diff,
        files,
        insertions: ins,
        deletions: del,
        base_commit,
        commit,
    })
}

/// Decode RFC 2047 encoded words (`=?UTF-8?q?...?=`) using mailparse.
pub fn decode_header(v: &str) -> String {
    if !v.contains("=?") {
        return v.to_string();
    }
    let raw = format!("X: {v}\n\n");
    match mailparse::parse_header(raw.as_bytes()) {
        Ok((h, _)) => h.get_value(),
        Err(_) => v.to_string(),
    }
}

/// Split an mbox (several patches in one file) into messages.
pub fn split_mbox(text: &str) -> Vec<String> {
    let text = text.replace("\r\n", "\n");
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    for line in text.split_inclusive('\n') {
        let is_sep = line.starts_with("From ")
            && (line.contains(" Mon Sep 17 00:00:00 2001") || looks_like_mbox_from(line));
        if is_sep && !cur.trim().is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        cur.push_str(line);
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

fn looks_like_mbox_from(line: &str) -> bool {
    // "From user@host Thu Nov 28 12:00:00 2026" or "From mboxrd@z Thu Jan  1 00:00:00 1970"
    let mut it = line.split_whitespace();
    it.next();
    let who = it.next().unwrap_or("");
    let day = it.next().unwrap_or("");
    !who.ends_with(':') && ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"].contains(&day)
}

/// Parse every patch in a set of files' contents, sorted by series index.
pub fn parse_series(texts: &[String]) -> Vec<Patch> {
    let mut patches: Vec<Patch> = texts
        .iter()
        .flat_map(|t| split_mbox(t))
        .filter_map(|m| parse_patch(&m))
        .collect();
    patches.sort_by_key(|p| p.prefix.index.unwrap_or(0));
    // A "0/N" cover letter carries no diff; callers handle it separately.
    patches
}

/// Trivial fixes PatchDrop applies silently: CRLF line endings and trailing
/// whitespace on added lines. Returns the fixed text and a description of each fix.
pub fn autofix_whitespace(text: &str) -> (String, Vec<String>) {
    let mut fixes = Vec::new();
    let mut s = text.to_string();
    if s.contains("\r\n") {
        s = s.replace("\r\n", "\n");
        fixes.push("Converted Windows line endings to Unix line endings.".to_string());
    }
    let mut trailing = 0;
    let mut in_diff = false;
    let mut out = String::with_capacity(s.len());
    for line in s.split_inclusive('\n') {
        if line.starts_with("diff --git ") {
            in_diff = true;
        }
        let (content, nl) = match line.strip_suffix('\n') {
            Some(c) => (c, "\n"),
            None => (line, ""),
        };
        if in_diff && content.starts_with('+') && !content.starts_with("+++") {
            let trimmed = content.trim_end_matches([' ', '\t']);
            if trimmed.len() != content.len() {
                trailing += 1;
                out.push_str(trimmed);
                out.push_str(nl);
                continue;
            }
        }
        out.push_str(line);
    }
    if trailing > 0 {
        fixes.push(format!(
            "Removed trailing spaces from {trailing} added line{}.",
            if trailing == 1 { "" } else { "s" }
        ));
    }
    (out, fixes)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub const SAMPLE: &str = include_str!("../tests/fixtures/0001-radeon-vce.patch");

    #[test]
    fn subject_roundtrip() {
        let (p, t) = parse_subject("[RFC PATCH v3 02/12] drm/amdgpu: do a thing");
        assert_eq!(p.mode, Mode::Rfc);
        assert_eq!(p.version, 3);
        assert_eq!((p.index, p.total), (Some(2), Some(12)));
        assert_eq!(t, "drm/amdgpu: do a thing");
        assert_eq!(p.render(), "[RFC PATCH v3 02/12]");
        let (p, t) = parse_subject("[PATCH net-next] net: x");
        assert_eq!(p.extra, vec!["net-next"]);
        assert_eq!(p.render(), "[PATCH net-next]");
        assert_eq!(t, "net: x");
        let (p, t) = parse_subject("[GIT PULL] drm fixes");
        assert_eq!(p.version, 1);
        assert_eq!(t, "[GIT PULL] drm fixes");
    }

    #[test]
    fn parses_format_patch() {
        let p = parse_patch(SAMPLE).expect("parse");
        assert_eq!(p.title, "drm/radeon: fix example VCE init");
        assert_eq!(p.subsystem().as_deref(), Some("drm/radeon"));
        assert_eq!(p.files, vec!["drivers/gpu/drm/radeon/radeon_vce.c"]);
        assert_eq!(p.signed_off_by(), vec!["Example Dev <dev@example.org>"]);
        assert!(p.insertions >= 1);
        assert!(p.diff.starts_with("diff --git"));
        assert!(!p.diff.contains("\n-- \n"));
    }

    #[test]
    fn adds_trailers_above_signoff_without_dupes() {
        let msg = "Fix it.\n\nFixes: abc (\"x\")\nSigned-off-by: A <a@x>";
        let out = add_trailers_to_message(
            msg,
            &[
                Trailer {
                    key: "Reviewed-by".into(),
                    value: "R <r@x>".into(),
                },
                Trailer {
                    key: "Fixes".into(),
                    value: "abc (\"x\")".into(),
                },
            ],
        );
        assert_eq!(
            out,
            "Fix it.\n\nFixes: abc (\"x\")\nReviewed-by: R <r@x>\nSigned-off-by: A <a@x>\n"
        );
    }

    #[test]
    fn sender_signoff_goes_last_once() {
        let me = "Example Dev <dev@example.org>";
        // Someone else's patch: author first, other trailers untouched, sender last.
        let msg = "Fix it.\n\nSigned-off-by: Ann Author <ann@example.org>\nReviewed-by: R <r@x>\nLink: https://lore.kernel.org/r/1@x";
        assert_eq!(
            append_signoff(msg, me),
            "Fix it.\n\nSigned-off-by: Ann Author <ann@example.org>\nReviewed-by: R <r@x>\nLink: https://lore.kernel.org/r/1@x\nSigned-off-by: Example Dev <dev@example.org>\n"
        );
        // No trailers yet: a new paragraph.
        assert_eq!(
            append_signoff("Fix it.\n\nLonger text.", me),
            "Fix it.\n\nLonger text.\n\nSigned-off-by: Example Dev <dev@example.org>\n"
        );
        // Already signed (any position, any case): unchanged, never duplicated or moved.
        let signed =
            "Fix.\n\nSigned-off-by: Example Dev <DEV@example.org>\nSigned-off-by: Bob <bob@x>";
        assert_eq!(append_signoff(signed, me), signed);
        let twice = append_signoff(&append_signoff("Fix.", me), me);
        assert_eq!(twice.matches("Signed-off-by").count(), 1);
        // A quoted or prose mention doesn't count as a sign-off.
        assert!(
            append_signoff("Fix.\n\nThanks Example Dev <dev@example.org>.", me)
                .ends_with("\n\nSigned-off-by: Example Dev <dev@example.org>\n")
        );
    }

    #[test]
    fn trailer_block_is_the_last_paragraph_as_git_finds_it() {
        let ann = "Ann Author <ann@example.org>";
        let me = "Example Dev <dev@example.org>";
        // A note on a changed patch, between the sign-offs, as
        // modifying-patches.rst shows it: Ann's sign-off still counts.
        let noted = format!("Fix it.\n\nSigned-off-by: {ann}\n[dev@example.org: return -ENODEV]");
        assert_eq!(trailer_block(&noted).len(), 2);
        assert_eq!(
            append_signoff(&noted, me),
            format!("{noted}\nSigned-off-by: {me}\n")
        );
        // `git cherry-pick -x` puts its line after the trailers.
        let picked = format!(
            "Fix it.\n\nSigned-off-by: {ann}\n(cherry picked from commit 0123456789abcdef0123456789abcdef01234567)"
        );
        assert_eq!(
            append_signoff(&picked, me),
            format!("{picked}\nSigned-off-by: {me}\n")
        );
        // A trailer key outside KNOWN_TRAILERS is still a trailer: no blank line before the sign-off.
        let bisected = "Fix it.\n\nBisected-by: Bea Bisect <bea@example.org>";
        assert_eq!(
            append_signoff(bisected, me),
            format!("{bisected}\nSigned-off-by: {me}\n")
        );
        // A tag already above the note is not added again.
        let reviewed = format!(
            "Fix it.\n\nReviewed-by: R <r@x>\nSigned-off-by: {ann}\n[dev@example.org: return -ENODEV]"
        );
        let tag = Trailer {
            key: "Reviewed-by".into(),
            value: "R <r@x>".into(),
        };
        assert_eq!(add_trailers_to_message(&reviewed, &[tag]), reviewed);
        // Prose that ends the message is not a trailer block, and neither is a
        // paragraph git doesn't take, unless known trailers end it.
        assert!(trailer_block("Fix it.\n\nThis was seen on boot. See the log.").is_empty());
        assert!(trailer_block("Fix it.\n\nSigned-off-by: A <a@x>\n\nMore prose.").is_empty());
        assert!(trailer_block("Fix.\n\n[a note]\nBisected-by: B <b@x>").is_empty());
        // Git takes no block under four lines of text, but the sign-off that
        // ends the message still counts, as it did before.
        assert_eq!(
            trailer_block("Fix.\n\nOne.\nTwo.\nThree.\nFour.\nSigned-off-by: A <a@x>"),
            vec!["Signed-off-by: A <a@x>"]
        );
    }

    #[test]
    fn signoff_typed_under_the_text_is_not_doubled() {
        let me = "Example Dev <dev@example.org>";
        let text = "Fix it.\n\nOne.\nTwo.\nThree.\nFour.";
        // More text lines than git's rule allows, or a spelling git doesn't
        // write: the sender's own sign-off is found, and Certify adds none.
        let mine = format!("{text}\nSigned-off-by: {me}");
        assert_eq!(append_signoff(&mine, me), mine);
        let lower = format!("Fix it.\n\nOne.\nsigned-off-by: {me}");
        assert_eq!(append_signoff(&lower, me), lower);
        // A tag already in such a run is not added again on a reroll: two
        // trailers under seven lines of text are too few for git's rule.
        let tagged =
            format!("{text}\nFive.\nSix.\nSeven.\nReviewed-by: R <r@x>\nSigned-off-by: {me}");
        let tag = Trailer {
            key: "Reviewed-by".into(),
            value: "R <r@x>".into(),
        };
        assert_eq!(add_trailers_to_message(&tagged, &[tag]), tagged);
    }

    /// A one-patch `git format-patch` message from `author` with this commit message body.
    fn format_patch(author: &str, body: &str) -> String {
        format!(
            "From 0000000000000000000000000000000000000000 Mon Sep 17 00:00:00 2001\n\
             From: {author}\n\
             Date: Fri, 28 Nov 2026 10:00:00 +0000\n\
             Subject: [PATCH] foo: return an error when the device is absent\n\
             \n\
             {body}\n\
             ---\n\
             diff --git a/drivers/foo/foo.c b/drivers/foo/foo.c\n\
             --- a/drivers/foo/foo.c\n\
             +++ b/drivers/foo/foo.c\n\
             @@ -1 +1 @@\n\
             -\treturn 0;\n\
             +\treturn -ENODEV;\n"
        )
    }

    #[test]
    fn someone_elses_signoff_is_found_under_a_note_or_the_text() {
        let ann = "Ann Author <ann@example.org>";
        let why = "foo() reported success even without a device.";
        for body in [
            format!("{why}\n\nSigned-off-by: {ann}\n[dev@example.org: return -ENODEV, not -EINVAL]"),
            format!("{why}\nThe probe result was never checked.\nThe caller used a missing device.\nSeen on every boot.\nSigned-off-by: {ann}"),
            format!("{why}\nsigned-off-by: {ann}"),
        ] {
            let p = parse_patch(&format_patch(ann, &body)).expect("parse");
            assert_eq!(p.signed_off_by(), vec![ann], "{body}");
        }
    }

    #[test]
    fn render_bumps_version() {
        let p = parse_patch(SAMPLE).unwrap();
        let mut pre = p.prefix.clone();
        pre.version = 2;
        let out = p.render(
            &pre,
            &[Trailer {
                key: "Acked-by".into(),
                value: "M <m@x>".into(),
            }],
        );
        let again = parse_patch(&out).unwrap();
        assert_eq!(again.prefix.version, 2);
        assert_eq!(again.title, p.title);
        assert!(again.trailers().iter().any(|t| t.key == "Acked-by"));
        assert_eq!(again.diff, p.diff);
    }

    #[test]
    fn autofix() {
        let t = "Subject: x\r\n\r\nbody\r\n---\r\ndiff --git a/f b/f\r\n+int x; \r\n context  \r\n";
        let (o, fixes) = autofix_whitespace(t);
        assert!(!o.contains('\r'));
        assert!(o.contains("+int x;\n"));
        assert!(o.contains(" context  \n"), "context lines untouched");
        assert_eq!(fixes.len(), 2);
    }

    #[test]
    fn splits_mbox() {
        let two = format!("{SAMPLE}{SAMPLE}");
        assert_eq!(split_mbox(&two).len(), 2);
    }

    #[test]
    fn keeps_tree_keywords_only() {
        let (p, _) = parse_subject("[PATCH net 1/2] net: thunderbolt: x");
        assert_eq!(subject_keywords(&p.extra), vec!["net"]);
        let (p, _) = parse_subject("[RESEND PATCH wireless v2] wifi: x");
        assert_eq!(subject_keywords(&p.extra), vec!["wireless"]);
        assert_eq!(
            subject_keywords(&["net-next RFC", "PATCH", "v3", "1/2", "net-next", "a]b", ""]),
            vec!["net-next"]
        );
        assert!(subject_keywords::<&str>(&[]).is_empty());
        // A word b4 would read as an option never gets through.
        let (p, _) = parse_subject("[PATCH -next] foo: fix bar");
        assert!(subject_keywords(&p.extra).is_empty());
        let (p, _) = parse_subject("[RFC PATCH -next] foo: fix bar");
        assert!(subject_keywords(&p.extra).is_empty());
        assert_eq!(subject_keywords(&["net -c"]), vec!["net"]);
        assert_eq!(
            subject_keywords(&["net", "--force-revision", "9"]),
            vec!["net", "9"]
        );
    }
}
