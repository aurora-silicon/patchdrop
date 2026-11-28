//! The netiquette check that runs before every send, with findings in plain
//! English. `Block` findings stop the send; `Warn` and `Tip` are advice.

use crate::compose::{final_body, is_attribution, is_verbatim, Draft};
use crate::inbox::{email_of, is_list_address};
use mailparse::MailHeaderMap;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Worth knowing.
    Tip,
    /// Lists will frown; fix it if you can.
    Warn,
    /// Lists will reject or ignore this; sending is refused.
    Block,
}

/// One problem found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable id for the UI (`top_posting`, `html`, ...).
    pub code: String,
    /// Severity.
    pub severity: Severity,
    /// What's wrong and how to fix it, in plain English.
    pub message: String,
}

fn f(code: &str, severity: Severity, message: impl Into<String>) -> Finding {
    Finding {
        code: code.into(),
        severity,
        message: message.into(),
    }
}

static HTML_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)<(html|body|head|div|span|p|br|table|tr|td|font|b|i|u|strong|em|a\s+href)[\s/>]|</(html|body|div|span|p|table|font|b|i|strong|em|a)>|&nbsp;")
        .expect("html")
});
static FOOTER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^\s*(sent from my (iphone|ipad|android|mobile|phone|samsung|galaxy|pixel|blackberry|huawei)|sent from (mail|outlook|yahoo mail|gmail) for|get outlook for (ios|android)|sent with proton mail|sent via the samsung)").expect("footer")
});

fn is_quote(l: &str) -> bool {
    l.starts_with('>')
}

fn own(l: &str) -> bool {
    !l.trim().is_empty() && !is_quote(l) && !is_attribution(l)
}

/// Check a draft as it will be sent (after quote trimming and wrapping).
pub fn check(d: &Draft) -> Vec<Finding> {
    let mut out = Vec::new();
    let body = final_body(d);
    let (main, sig) = match body.rfind("\n-- \n") {
        Some(i) => (&body[..i], Some(&body[i + 5..])),
        None => (body.as_str(), None),
    };
    let lines: Vec<&str> = main.lines().collect();

    if d.to.is_empty() && d.cc.is_empty() {
        out.push(f(
            "no_recipients",
            Severity::Block,
            "Add at least one recipient.",
        ));
    }
    if d.subject.trim().is_empty() || d.subject.trim().eq_ignore_ascii_case("re:") {
        out.push(f(
            "no_subject",
            Severity::Warn,
            "Add a subject so people can find the thread.",
        ));
    }

    let own_lines = lines.iter().filter(|l| own(l)).count();
    if own_lines == 0 {
        out.push(f(
            "empty_reply",
            Severity::Block,
            "The reply has nothing of yours in it yet. Write your answer below the quoted part it responds to.",
        ));
    }

    // Top-posting is judged on what the user typed: sending trims the
    // unanswered quote below, which hides the problem but loses context.
    let typed: Vec<&str> = d.body.lines().collect();
    if let Some(fq) = typed.iter().position(|l| is_quote(l)) {
        let own_before = typed[..fq].iter().any(|l| own(l));
        let own_after = typed[fq..]
            .iter()
            .take_while(|l| **l != "-- ")
            .any(|l| own(l));
        if own_before && !own_after {
            out.push(f(
                "top_posting",
                Severity::Warn,
                "Your answer is above the quoted text (top-posting). Kernel lists expect answers below each quoted part they respond to; move your text under the quote. If you send it like this, the quote is left out.",
            ));
        }
    }

    if HTML_RE.is_match(&body) {
        out.push(f(
            "html",
            Severity::Block,
            "This looks like HTML. Mailing lists reject HTML mail; write plain text (PatchDrop never sends HTML).",
        ));
    }

    let mut in_diff = false;
    let mut long = 0;
    for l in &lines {
        if l.starts_with("diff --git") || l.starts_with("@@ ") {
            in_diff = true;
        } else if l.is_empty() {
            in_diff = false;
        }
        if !is_quote(l) && l.chars().count() > 75 && !is_verbatim(l, in_diff) {
            long += 1;
        }
    }
    if long > 0 {
        out.push(f(
            "long_lines",
            Severity::Warn,
            format!("{long} line(s) are wider than 75 characters and can't be wrapped (a very long word?). Break them up so they read well in every mail client."),
        ));
    }

    let quoted = lines.iter().filter(|l| is_quote(l)).count();
    let quoted_diff = lines
        .iter()
        .filter(|l| {
            let t = l.trim_start_matches(['>', ' ']);
            t.starts_with("diff --git")
                || t.starts_with("@@")
                || ((t.starts_with('+') || t.starts_with('-')) && !t.starts_with("--"))
        })
        .count();
    if own_lines > 0 && quoted_diff > 30 && own_lines <= 5 {
        out.push(f(
            "untrimmed_patch",
            Severity::Warn,
            format!("You quoted {quoted_diff} lines of the patch for a short reply. Keep only the hunk you're commenting on and delete the rest."),
        ));
    } else if own_lines > 0 && quoted > 40 && quoted > 6 * own_lines {
        out.push(f(
            "untrimmed_quote",
            Severity::Warn,
            format!("{quoted} quoted lines for {own_lines} line(s) of your own. Trim the quote to the parts you're answering."),
        ));
    }

    let have: Vec<String> =
        d.to.iter()
            .chain(d.cc.iter())
            .map(|a| email_of(a))
            .collect();
    let dropped: Vec<&String> = d
        .original_recipients
        .iter()
        .filter(|a| !have.contains(&email_of(a)))
        .collect();
    let lists: Vec<String> = dropped
        .iter()
        .filter(|a| is_list_address(a))
        .map(|a| email_of(a))
        .collect();
    let people: Vec<String> = dropped
        .iter()
        .filter(|a| !is_list_address(a))
        .map(|a| email_of(a))
        .collect();
    if !lists.is_empty() {
        out.push(f(
            "list_dropped",
            Severity::Warn,
            format!("The mailing list {} was on the original but not on your reply. Kernel discussions stay on the list; add it back to Cc.", lists.join(", ")),
        ));
    }
    if !people.is_empty() {
        out.push(f(
            "cc_dropped",
            Severity::Warn,
            format!("{} {} on the original but not on your reply. On kernel lists you reply to everyone unless there's a reason not to.", people.join(", "), if people.len() == 1 { "was" } else { "were" }),
        ));
    }

    if let Some(sig) = sig {
        let n = sig.lines().filter(|l| !l.trim().is_empty()).count();
        if n > 4 {
            out.push(f(
                "long_signature",
                Severity::Warn,
                format!("Your signature is {n} lines. Keep it to 4 lines or fewer."),
            ));
        }
    }
    if FOOTER_RE.is_match(&body) {
        out.push(f(
            "mobile_footer",
            Severity::Warn,
            "Remove the \"Sent from my ...\" footer; it's noise on a mailing list.",
        ));
    }
    out.sort_by_key(|f| std::cmp::Reverse(f.severity));
    out
}

/// MIME-level check of a rendered message (or anything about to be sent):
/// HTML, multipart, attachments, format=flowed, overlong lines.
pub fn check_raw(raw: &[u8]) -> Vec<Finding> {
    let mut out = Vec::new();
    let Ok(m) = mailparse::parse_mail(raw) else {
        return vec![f(
            "unparsable",
            Severity::Block,
            "The message couldn't be read back; it was not sent.",
        )];
    };
    let ct = m.ctype.mimetype.to_ascii_lowercase();
    if ct.starts_with("multipart/") {
        out.push(f(
            "multipart",
            Severity::Block,
            "The message has several parts (HTML, attachments or similar). Lists want a single plain-text part.",
        ));
    }
    let mut stack = vec![&m];
    while let Some(p) = stack.pop() {
        let pct = p.ctype.mimetype.to_ascii_lowercase();
        if pct == "text/html" {
            out.push(f(
                "html",
                Severity::Block,
                "The message contains HTML. Mailing lists reject HTML mail.",
            ));
        }
        let disp = p.get_content_disposition();
        if disp.disposition == mailparse::DispositionType::Attachment
            || (!pct.starts_with("text/") && !pct.starts_with("multipart/"))
        {
            out.push(f(
                "attachment",
                Severity::Block,
                "The message has an attachment. Patches go inline (Drop, Check, Send does that), and replies are text only.",
            ));
        }
        stack.extend(p.subparts.iter());
    }
    if m.ctype
        .params
        .get("format")
        .is_some_and(|v| v.eq_ignore_ascii_case("flowed"))
    {
        out.push(f(
            "format_flowed",
            Severity::Block,
            "format=flowed rewraps text and breaks patches; it must be off.",
        ));
    }
    if let Ok(body) = m.get_body() {
        if HTML_RE.is_match(&body) && !out.iter().any(|x| x.code == "html") {
            out.push(f(
                "html",
                Severity::Block,
                "This looks like HTML. Mailing lists reject HTML mail.",
            ));
        }
        let long = body
            .lines()
            .filter(|l| !l.starts_with('>') && l.chars().count() > 75 && !is_verbatim(l, false))
            .count();
        if long > 0 {
            out.push(f(
                "long_lines",
                Severity::Warn,
                format!("{long} line(s) are wider than 75 characters."),
            ));
        }
    }
    if m.headers.get_first_value("Content-Type").is_none() {
        out.push(f(
            "no_content_type",
            Severity::Tip,
            "No Content-Type header; it will be read as plain ASCII.",
        ));
    }
    out.dedup_by(|a, b| a.code == b.code);
    out.sort_by_key(|f| std::cmp::Reverse(f.severity));
    out
}

/// True when nothing blocks sending.
pub fn sendable(findings: &[Finding]) -> bool {
    !findings.iter().any(|f| f.severity == Severity::Block)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compose::Identity;

    fn draft(body: &str) -> Draft {
        Draft {
            id: "d".into(),
            from: Identity {
                name: "Dev".into(),
                email: "dev@kernel.example".into(),
            },
            to: vec!["rita@example.org".into()],
            cc: vec![
                "linux-foo@vger.kernel.org".into(),
                "alex@example.org".into(),
            ],
            subject: "Re: [PATCH] foo".into(),
            in_reply_to: Some("p@x".into()),
            references: vec!["p@x".into()],
            body: body.into(),
            wrap: 72,
            original_recipients: vec![
                "rita@example.org".into(),
                "linux-foo@vger.kernel.org".into(),
                "alex@example.org".into(),
            ],
        }
    }

    fn codes(d: &Draft) -> Vec<String> {
        check(d).into_iter().map(|f| f.code).collect()
    }

    #[test]
    fn clean_reply_passes() {
        let d = draft("On Fri, Rita wrote:\n> Why?\n\nBecause.\n\n-- \nDev\n");
        assert!(check(&d).is_empty(), "{:?}", check(&d));
    }

    #[test]
    fn each_problem_in_plain_english() {
        assert!(codes(&draft("> Why?\n")).contains(&"empty_reply".into()));
        assert!(codes(&draft("<div>Hi</div>\n")).contains(&"html".into()));
        let mut d = draft("Fine.\n");
        d.cc.retain(|c| !c.contains("vger"));
        assert!(codes(&d).contains(&"list_dropped".into()));
        let mut d = draft("Fine.\n");
        d.cc.retain(|c| !c.contains("alex"));
        assert!(codes(&d).contains(&"cc_dropped".into()));
        assert!(codes(&draft("Fine.\n\n-- \n1\n2\n3\n4\n5\n")).contains(&"long_signature".into()));
        assert!(codes(&draft("Fine.\n\nSent from my iPhone\n")).contains(&"mobile_footer".into()));
        assert!(codes(&draft(&format!("Fine {}\n", "x".repeat(90)))).contains(&"long_lines".into()));
        let patch: String = (0..40).map(|i| format!("> +line {i}\n")).collect();
        assert!(
            codes(&draft(&format!("{patch}\nNit: typo.\n"))).contains(&"untrimmed_patch".into())
        );
        let prose: String = (0..50).map(|i| format!("> prose {i}\n")).collect();
        assert!(codes(&draft(&format!("{prose}\nOk.\n"))).contains(&"untrimmed_quote".into()));
        let mut d = draft("Fine.\n");
        d.to.clear();
        d.cc.clear();
        assert!(!sendable(&check(&d)));
        for f in check(&draft("<div>x</div>")) {
            assert!(
                !f.message.contains("Content-Type") && f.message.ends_with('.'),
                "{}",
                f.message
            );
        }
    }

    #[test]
    fn top_posting_detected() {
        let d = draft(
            "Thanks, will fix in v2.\n\nOn Fri, Rita wrote:\n> Why?\n> Also this.\n\n-- \nDev\n",
        );
        assert!(codes(&d).contains(&"top_posting".to_string()));
        assert!(!codes(&draft("Thanks.\n> Why?\nBecause.\n")).contains(&"top_posting".to_string()));
        assert!(!codes(&draft("On Fri, Rita wrote:\n> Why?\nBecause.\n"))
            .contains(&"top_posting".to_string()));
    }

    #[test]
    fn raw_mime_checks() {
        let multi = b"Content-Type: multipart/alternative; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nhi\r\n--x\r\nContent-Type: text/html\r\n\r\n<p>hi</p>\r\n--x--\r\n";
        let c: Vec<String> = check_raw(multi).into_iter().map(|f| f.code).collect();
        assert!(
            c.contains(&"multipart".into()) && c.contains(&"html".into()),
            "{c:?}"
        );
        let att = b"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nhi\r\n--x\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=a.bin\r\n\r\nAAAA\r\n--x--\r\n";
        assert!(check_raw(att).iter().any(|f| f.code == "attachment"));
        let flowed = b"Content-Type: text/plain; charset=utf-8; format=flowed\r\n\r\nhi\r\n";
        assert!(check_raw(flowed).iter().any(|f| f.code == "format_flowed"));
        let ok = b"Content-Type: text/plain; charset=utf-8\r\n\r\nhi\r\n";
        assert!(check_raw(ok).is_empty());
    }
}
