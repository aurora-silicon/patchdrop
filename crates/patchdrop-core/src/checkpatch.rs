//! `checkpatch.pl` output parsing and plain-English translation.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Check,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issue {
    pub severity: Severity,
    /// checkpatch type, e.g. `LONG_LINE`.
    pub kind: String,
    /// checkpatch's own wording.
    pub raw: String,
    pub file: Option<String>,
    pub line: Option<u32>,
    /// The offending line, if checkpatch quoted it.
    pub snippet: Option<String>,
    /// Friendly title shown in the UI.
    pub title: String,
    /// One or two sentences on what to do about it.
    pub tip: String,
    /// PatchDrop can fix this one for you.
    pub autofixable: bool,
}

static HEAD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(ERROR|WARNING|CHECK):([A-Z0-9_]+):\s*(.*)$").expect("checkpatch head")
});
static FILE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"FILE:\s*([^:]+):(\d+):").expect("checkpatch file"));

/// Parse checkpatch output produced with `--show-types` (the default when run by PatchDrop).
pub fn parse(output: &str) -> Vec<Issue> {
    let mut issues = Vec::new();
    let lines: Vec<&str> = output.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let Some(c) = HEAD_RE.captures(lines[i]) else {
            i += 1;
            continue;
        };
        let severity = match &c[1] {
            "ERROR" => Severity::Error,
            "WARNING" => Severity::Warning,
            _ => Severity::Check,
        };
        let kind = c[2].to_string();
        let raw = c[3].to_string();
        let mut file = None;
        let mut line = None;
        let mut snippet = None;
        let mut j = i + 1;
        while j < lines.len() && !lines[j].trim().is_empty() && !HEAD_RE.is_match(lines[j]) {
            if let Some(f) = FILE_RE.captures(lines[j]) {
                file = Some(f[1].trim().to_string());
                line = f[2].parse().ok();
            } else if lines[j].starts_with('#') {
                // "#8: " with no file: commit message line
            } else if snippet.is_none() {
                snippet = Some(lines[j].trim_start_matches('+').to_string());
            }
            j += 1;
        }
        let (title, tip, autofixable) = translate(&kind, &raw);
        issues.push(Issue {
            severity,
            kind,
            raw,
            file,
            line,
            snippet,
            title,
            tip,
            autofixable,
        });
        i = j;
    }
    issues
}

/// Plain-English rendering of the checkpatch types contributors hit most.
pub fn translate(kind: &str, raw: &str) -> (String, String, bool) {
    let (t, tip, fix): (&str, &str, bool) = match kind {
        "LONG_LINE" | "LONG_LINE_STRING" | "LONG_LINE_COMMENT" => (
            "A code line is too long",
            "Kernel style keeps lines under 100 characters (80 is preferred). Break the line or shorten names.",
            false,
        ),
        "COMMIT_LOG_LONG_LINE" => (
            "Your description has long lines",
            "Wrap the commit description at 75 characters per line so it reads well in email.",
            false,
        ),
        "CODE_INDENT" | "LEADING_SPACE" => (
            "Indentation uses spaces",
            "The kernel indents with tabs. Replace the leading spaces with tab characters.",
            false,
        ),
        "TRAILING_WHITESPACE" => (
            "Extra spaces at the end of a line",
            "PatchDrop removes these for you before sending.",
            true,
        ),
        "DOS_LINE_ENDINGS" => (
            "Windows line endings",
            "PatchDrop converts these to Unix line endings before sending.",
            true,
        ),
        "MISSING_SIGN_OFF" | "NO_AUTHOR_SIGN_OFF" | "BAD_SIGN_OFF" => (
            "Missing your sign-off",
            "Every patch needs a 'Signed-off-by: Your Name <email>' line certifying you may submit it (the Developer's Certificate of Origin). PatchDrop adds yours when you certify the DCO in the Sign-off step.",
            false,
        ),
        "FROM_SIGN_OFF_MISMATCH" => (
            "Author and sign-off don't match",
            "The patch author's email should match one of the Signed-off-by lines.",
            false,
        ),
        "GIT_COMMIT_ID" => (
            "Commit reference format",
            "Refer to commits as 12+ characters of the hash followed by the subject in quotes and parentheses: abcdef012345 (\"subsystem: title\").",
            false,
        ),
        "BAD_FIXES_TAG" => (
            "The Fixes: tag is malformed",
            "Use 'Fixes: <12-char sha> (\"original subject\")', copied exactly from the commit being fixed.",
            false,
        ),
        "COMMIT_MESSAGE" | "MISSING_COMMIT_DESCRIPTION" => (
            "The description is missing",
            "Explain what the problem is, why it matters and how the patch fixes it. Even one paragraph helps reviewers.",
            false,
        ),
        "SPACING" => ("Spacing around code", "Add or remove spaces as kernel style requires (e.g. around operators and after keywords).", false),
        "BRACES" => ("Brace placement", "Single-statement blocks don't use braces; otherwise put the opening brace on the same line.", false),
        "SPDX_LICENSE_TAG" => ("Missing license line", "New files start with an SPDX-License-Identifier comment.", false),
        "FILE_PATH_CHANGES" => (
            "Files were added, moved or deleted",
            "Check whether MAINTAINERS needs an update for the new or moved files.",
            false,
        ),
        "EMBEDDED_FUNCTION_NAME" => ("Hard-coded function name", "Use \"%s\", __func__ instead of typing the function name in a message.", false),
        "PREFER_PR_LEVEL" | "PRINTK_WITHOUT_KERN_LEVEL" => ("Logging style", "Use a dev_*() or pr_*() helper with a log level instead of bare printk().", false),
        "UNNECESSARY_PARENTHESES" => ("Unneeded parentheses", "Remove parentheses that don't change meaning.", false),
        "BLOCK_COMMENT_STYLE" => ("Comment style", "Multi-line comments put the opening /* on its own line and each line starts with ' * '.", false),
        "TYPO_SPELLING" => ("Possible typo", "checkpatch thinks a word is misspelled; double-check it.", false),
        "EMAIL_SUBJECT" => ("Subject line style", "Use 'subsystem: short summary' in the imperative mood, under ~75 characters.", false),
        _ => ("Style note", "", false),
    };
    let tip = if tip.is_empty() {
        format!("checkpatch says: {raw}")
    } else {
        tip.to_string()
    };
    (t.to_string(), tip, fix)
}

/// Summary counts in plain English, e.g. "1 thing to fix, 2 suggestions".
pub fn summary(issues: &[Issue]) -> String {
    let errors = issues
        .iter()
        .filter(|i| i.severity == Severity::Error && !i.autofixable)
        .count();
    let warns = issues
        .iter()
        .filter(|i| i.severity != Severity::Error && !i.autofixable)
        .count();
    match (errors, warns) {
        (0, 0) => "Looks good: no style problems found.".into(),
        (e, 0) => format!("{e} thing{} to fix before sending.", plural(e)),
        (0, w) => format!("{w} suggestion{} (optional).", plural(w)),
        (e, w) => format!(
            "{e} thing{} to fix, {w} suggestion{}.",
            plural(e),
            plural(w)
        ),
    }
}

fn plural(n: usize) -> &'static str {
    if n == 1 {
        ""
    } else {
        "s"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const OUT: &str = include_str!("../tests/fixtures/checkpatch-sample.txt");

    #[test]
    fn parses_and_translates() {
        let issues = parse(OUT);
        assert_eq!(issues.len(), 4);
        assert_eq!(issues[0].kind, "LONG_LINE");
        assert_eq!(
            issues[0].file.as_deref(),
            Some("drivers/gpu/drm/radeon/radeon_vce.c")
        );
        assert_eq!(issues[0].line, Some(14));
        assert_eq!(issues[1].severity, Severity::Error);
        assert_eq!(issues[1].title, "Indentation uses spaces");
        assert_eq!(issues[3].kind, "MISSING_SIGN_OFF");
        assert!(issues[3].tip.contains("Signed-off-by"));
        assert_eq!(summary(&issues), "2 things to fix, 2 suggestions.");
    }

    #[test]
    fn unknown_type_falls_back_to_raw() {
        let (_, tip, _) = translate("SOMETHING_NEW", "odd thing");
        assert_eq!(tip, "checkpatch says: odd thing");
    }
}
