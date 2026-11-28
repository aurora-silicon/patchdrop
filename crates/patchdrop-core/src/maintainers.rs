//! Recipient discovery: parse `scripts/get_maintainer.pl` output into pills.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RecipientKind {
    Person,
    List,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Field {
    To,
    Cc,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recipient {
    pub name: String,
    pub email: String,
    pub kind: RecipientKind,
    pub field: Field,
    /// Human-readable reason: "Maintainer of RADEON and AMDGPU DRM DRIVERS".
    pub reason: String,
    /// Removed by the user; kept so the pill can be restored.
    #[serde(default)]
    pub removed: bool,
}

/// Arguments PatchDrop passes to get_maintainer.pl.
pub const GET_MAINTAINER_ARGS: &[&str] =
    &["--nogit", "--nogit-fallback", "--norolestats", "--roles"];

/// Parse get_maintainer.pl output (one recipient per line).
/// Maintainers and supporters go in To:, everyone else (reviewers, lists) in Cc:,
/// matching what `b4 prep --auto-to-cc` does.
pub fn parse(output: &str) -> Vec<Recipient> {
    let mut out: Vec<Recipient> = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() || !line.contains('@') {
            continue;
        }
        let (addr, role) = match line.rfind(" (") {
            Some(i) if line.ends_with(')') => (&line[..i], &line[i + 2..line.len() - 1]),
            _ => (line, ""),
        };
        let (name, email) = match (addr.find('<'), addr.rfind('>')) {
            (Some(a), Some(b)) if b > a => (
                addr[..a].trim().trim_matches('"').to_string(),
                addr[a + 1..b].trim().to_string(),
            ),
            _ => (String::new(), addr.trim().to_string()),
        };
        let role_lc = role.to_ascii_lowercase();
        let is_list = role_lc.contains("list")
            || (name.is_empty() && (email.contains("@vger.") || email.contains("@lists.")));
        let kind = if is_list {
            RecipientKind::List
        } else {
            RecipientKind::Person
        };
        let field = if !is_list
            && (role_lc.starts_with("maintainer") || role_lc.starts_with("supporter"))
        {
            Field::To
        } else {
            Field::Cc
        };
        let reason = friendly_role(role);
        if let Some(existing) = out
            .iter_mut()
            .find(|r| r.email.eq_ignore_ascii_case(&email))
        {
            if field == Field::To {
                existing.field = Field::To;
            }
            continue;
        }
        out.push(Recipient {
            name,
            email,
            kind,
            field,
            reason,
            removed: false,
        });
    }
    out
}

fn friendly_role(role: &str) -> String {
    let first = role.split(',').next().unwrap_or("").trim();
    let Some((kind, section)) = first.split_once(':') else {
        return match first {
            "" => String::new(),
            "blamed_fixes" => "Wrote or signed the commit this fixes".into(),
            "commit_signer" | "authored" | "added_lines" | "removed_lines" => {
                "Recently worked on these files".into()
            }
            other => capitalise(&other.replace('_', " ")),
        };
    };
    if kind.trim() == "blamed_fixes" {
        return "Wrote or signed the commit this fixes".into();
    }
    let section = section.trim();
    match kind.trim() {
        "maintainer" => format!("Maintainer of {section}"),
        "supporter" => format!("Maintains {section}"),
        "reviewer" => format!("Reviewer for {section}"),
        "odd fixer" => format!("Looks after {section}"),
        k if k.contains("list") => format!("Mailing list for {section}"),
        other => format!("{} for {section}", capitalise(other)),
    }
}

fn capitalise(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// `"Name" <email>` formatting for headers.
pub fn format_address(r: &Recipient) -> String {
    if r.name.is_empty() {
        r.email.clone()
    } else if r.name.contains([',', '"', '.', '(', ')']) {
        format!("\"{}\" <{}>", r.name.replace('"', ""), r.email)
    } else {
        format!("{} <{}>", r.name, r.email)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUT: &str = "\
Alex Deucher <alexander.deucher@amd.com> (supporter:RADEON and AMDGPU DRM DRIVERS)
\"Christian König\" <christian.koenig@amd.com> (supporter:RADEON and AMDGPU DRM DRIVERS)
David Airlie <airlied@gmail.com> (maintainer:DRM DRIVERS)
Jane Reviewer <jane@example.org> (reviewer:DRM DRIVERS)
amd-gfx@lists.freedesktop.org (open list:RADEON and AMDGPU DRM DRIVERS)
dri-devel@lists.freedesktop.org (open list:DRM DRIVERS)
linux-kernel@vger.kernel.org (open list)
Jammy Zhou <Jammy.Zhou@amd.com> (blamed_fixes)
";

    #[test]
    fn parses_pills() {
        let r = parse(OUT);
        assert_eq!(r.len(), 8);
        assert_eq!(r[7].reason, "Wrote or signed the commit this fixes");
        assert_eq!(r[7].field, Field::Cc);
        assert_eq!(r[0].name, "Alex Deucher");
        assert_eq!(r[0].field, Field::To);
        assert_eq!(r[0].reason, "Maintains RADEON and AMDGPU DRM DRIVERS");
        assert_eq!(r[1].name, "Christian König");
        assert_eq!(r[3].field, Field::Cc);
        assert_eq!(r[4].kind, RecipientKind::List);
        assert_eq!(r[4].field, Field::Cc);
        assert_eq!(
            r[4].reason,
            "Mailing list for RADEON and AMDGPU DRM DRIVERS"
        );
        assert_eq!(r[6].reason, "Open list");
        assert_eq!(
            format_address(&r[0]),
            "Alex Deucher <alexander.deucher@amd.com>"
        );
    }
}
