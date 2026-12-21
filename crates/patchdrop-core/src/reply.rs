//! Mailing-list-correct replies: 75-column plain text, interleaved quoting, threading headers.

use crate::thread::Message;
use crate::workspace::email_of;
use serde::{Deserialize, Serialize};

pub const WRAP: usize = 75;

/// Wrap prose at `width` columns. Quoted lines, diff-looking lines, trailers and
/// indented/code lines are left exactly as they are.
pub fn wrap(text: &str, width: usize) -> String {
    let mut out: Vec<String> = Vec::new();
    for para in text.replace("\r\n", "\n").split('\n') {
        let keep = para.starts_with('>')
            || para.starts_with(['+', '-', '@', ' ', '\t'])
            || crate::patch::parse_trailer(para).is_some()
            || para.chars().count() <= width;
        if keep {
            out.push(para.trim_end().to_string());
            continue;
        }
        let mut line = String::new();
        for word in para.split_whitespace() {
            if !line.is_empty() && line.chars().count() + 1 + word.chars().count() > width {
                out.push(std::mem::take(&mut line));
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
        out.push(line);
    }
    out.join("\n")
}

/// Quote a message body for a reply ("> " prefix, signature removed).
pub fn quote(body: &str) -> String {
    let body = match body.find("\n-- \n") {
        Some(i) => &body[..i],
        None => body,
    };
    body.trim_end()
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
        .collect::<Vec<_>>()
        .join("\n")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplyDraft {
    pub in_reply_to: String,
    pub references: Vec<String>,
    pub subject: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    /// What the user typed (or the AI drafted); may contain their own "> " quotes.
    pub body: String,
}

/// Prepare a reply to `parent`: reply-all (lists stay in Cc), proper threading headers,
/// attribution line and quoted original ready for interleaved answers.
pub fn draft_for(parent: &Message, me: &str) -> ReplyDraft {
    let subject = if parent.subject.to_ascii_lowercase().starts_with("re:") {
        parent.subject.clone()
    } else {
        format!("Re: {}", parent.subject)
    };
    let mut references = parent.references.clone();
    if references.last() != Some(&parent.msgid) {
        references.push(parent.msgid.clone());
    }
    // Whole addresses: xdev@example.org is not dev@example.org.
    let me = email_of(me);
    let not_me = |a: &String| me.is_empty() || email_of(a) != me;
    let from = if parent.from_name.is_empty() {
        parent.from_email.clone()
    } else {
        format!("{} <{}>", parent.from_name, parent.from_email)
    };
    let mut to = vec![from.clone()];
    to.retain(not_me);
    let mut cc: Vec<String> = parent
        .to
        .iter()
        .chain(parent.cc.iter())
        .filter(|a| not_me(a))
        .cloned()
        .collect();
    cc.retain(|a| !to.iter().any(|t| t.eq_ignore_ascii_case(a)));
    cc.dedup();
    let who = if parent.from_name.is_empty() {
        &parent.from_email
    } else {
        &parent.from_name
    };
    let body = format!(
        "On {}, {} wrote:\n{}\n\n",
        parent.date,
        who,
        quote(&parent.body)
    );
    ReplyDraft {
        in_reply_to: parent.msgid.clone(),
        references,
        subject,
        to,
        cc,
        body,
    }
}

/// Render the final RFC 822 message. `from` is the user's identity.
pub fn render(d: &ReplyDraft, from: &str, msgid: &str, date: &str) -> String {
    let fold = |v: &[String]| v.join(",\n\t");
    let mut h = format!("From: {from}\nTo: {}\n", fold(&d.to));
    if !d.cc.is_empty() {
        h.push_str(&format!("Cc: {}\n", fold(&d.cc)));
    }
    h.push_str(&format!(
        "Subject: {}\nDate: {date}\nMessage-ID: <{msgid}>\nIn-Reply-To: <{}>\nReferences: {}\nMIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: 8bit\n\n",
        d.subject,
        d.in_reply_to,
        d.references.iter().map(|r| format!("<{r}>")).collect::<Vec<_>>().join("\n "),
    ));
    let body = wrap(d.body.trim_end(), WRAP);
    format!("{h}{body}\n")
}

/// Lint a reply before sending: top-posting and HTML are the two things lists reject.
pub fn lint(d: &ReplyDraft) -> Vec<String> {
    let mut out = Vec::new();
    let lines: Vec<&str> = d.body.lines().collect();
    let first_quote = lines.iter().position(|l| l.starts_with('>'));
    let last_own = lines
        .iter()
        .rposition(|l| !l.trim().is_empty() && !l.starts_with('>') && !l.ends_with("wrote:"));
    if let (Some(q), Some(o)) = (first_quote, last_own) {
        let own_before = lines[..q]
            .iter()
            .any(|l| !l.trim().is_empty() && !l.ends_with("wrote:"));
        if own_before && o < q {
            out.push("Your reply is above the quoted text. Lists prefer answers written below each quoted part (interleaved).".into());
        }
    }
    if last_own.is_none() {
        out.push("The reply only contains quoted text.".into());
    }
    if d.body.contains("<html") || d.body.contains("<div") {
        out.push("Mailing lists reject HTML mail; PatchDrop sends plain text only.".into());
    }
    let quoted = lines.iter().filter(|l| l.starts_with('>')).count();
    if quoted > 60 && quoted > 8 * lines.len().saturating_sub(quoted).max(1) {
        out.push("Trim the quoted text to the parts you are answering.".into());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parent() -> Message {
        Message {
            msgid: "rita-1@example.org".into(),
            in_reply_to: Some("p1@x".into()),
            references: vec!["cover@x".into(), "p1@x".into()],
            from_name: "Rita Reviewer".into(),
            from_email: "rita@example.org".into(),
            date: "Fri, 28 Nov 2026 12:00:00 +0000".into(),
            timestamp: 0,
            subject: "Re: [PATCH 1/2] drm/radeon: fix".into(),
            to: vec!["Example Dev <dev@example.org>".into()],
            cc: vec!["dri-devel@lists.freedesktop.org".into()],
            body: "Why?\n\n-- \nsig\n".into(),
        }
    }

    #[test]
    fn wraps_prose_only() {
        let long = "word ".repeat(40);
        let w = wrap(&format!("{long}\n> {long}\n+{long}\nReviewed-by: A Very Long Name That Goes On And On <someone@example.org>"), 75);
        for l in w.lines() {
            if !l.starts_with(['>', '+']) && !l.starts_with("Reviewed-by") {
                assert!(l.chars().count() <= 75, "{l}");
            }
        }
        assert!(w.contains(&format!("> {}", long.trim_end())));
    }

    #[test]
    fn reply_threading() {
        let d = draft_for(&parent(), "dev@example.org");
        assert_eq!(d.subject, "Re: [PATCH 1/2] drm/radeon: fix");
        assert_eq!(d.references, vec!["cover@x", "p1@x", "rita-1@example.org"]);
        assert_eq!(d.to, vec!["Rita Reviewer <rita@example.org>"]);
        assert_eq!(d.cc, vec!["dri-devel@lists.freedesktop.org"]);
        assert!(d.body.contains("> Why?"));
        assert!(!d.body.contains("sig"));
        let mut d2 = d.clone();
        d2.body
            .push_str("Because the firmware must be loaded first.");
        let msg = render(
            &d2,
            "Example Dev <dev@example.org>",
            "reply-1@example.org",
            "Fri, 28 Nov 2026 13:00:00 +0000",
        );
        assert!(msg.contains("In-Reply-To: <rita-1@example.org>\n"));
        assert!(msg.contains("References: <cover@x>\n <p1@x>\n <rita-1@example.org>\n"));
        assert!(msg.contains("Content-Type: text/plain; charset=UTF-8"));
        assert!(lint(&d2).is_empty(), "{:?}", lint(&d2));
    }

    #[test]
    fn lint_top_posting() {
        let mut d = draft_for(&parent(), "dev@example.org");
        d.body = format!("Thanks, will fix.\n\n{}", d.body);
        assert!(lint(&d).iter().any(|l| l.contains("interleaved")));
    }

    #[test]
    fn reply_keeps_addresses_that_contain_mine() {
        let mut p = parent();
        // Both contain dev@example.org, and both are somebody else.
        p.cc.push("Dev Junior <xdev@example.org>".into());
        p.cc.push("linux-dev@example.org".into());
        let d = draft_for(&p, "dev@example.org");
        assert_eq!(d.to, vec!["Rita Reviewer <rita@example.org>"]);
        assert_eq!(
            d.cc,
            vec![
                "dri-devel@lists.freedesktop.org",
                "Dev Junior <xdev@example.org>",
                "linux-dev@example.org"
            ]
        );
    }

    #[test]
    fn reply_leaves_my_own_address_out() {
        let mut p = parent();
        // With a name, bare, and in another letter case.
        p.to = vec![
            "Example Dev <dev@example.org>".into(),
            "dev@example.org".into(),
            "Example Dev <Dev@Example.ORG>".into(),
        ];
        let d = draft_for(&p, "dev@example.org");
        assert_eq!(d.to, vec!["Rita Reviewer <rita@example.org>"]);
        assert_eq!(d.cc, vec!["dri-devel@lists.freedesktop.org"]);
        assert_eq!(draft_for(&p, "DEV@example.org"), d);
        // Without an identity nobody is left out.
        assert_eq!(draft_for(&p, "").cc.len(), 4);
    }
}
