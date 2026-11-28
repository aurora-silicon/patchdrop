//! The Developer Certificate of Origin (DCO).
//!
//! Every patch sent to the kernel carries a `Signed-off-by:` line from each
//! person who handled it, in order: the author first, the sender last. Each
//! line certifies the DCO below. PatchDrop treats that as a legal statement a
//! HUMAN makes: the sender reads the text, ticks a box and clicks a button in
//! the app, once per submitted version. Only then does PatchDrop add their
//! `Signed-off-by:` to the patches that lack it.
//!
//! The analysis here is pure and available everywhere (the MCP server can
//! report "missing sign-off" / "DCO not certified yet"). Certifying lives in
//! [`crate::hub::Hub::certify_dco`], which is compiled only with the `send`
//! feature and is not part of the [`crate::hub::Backend`] trait the MCP server
//! holds, so an AI assistant has no way to sign off for anyone.

use crate::model::{PatchSummary, Submission};
use crate::workspace::email_of;
use serde::{Deserialize, Serialize};

/// The DCO version PatchDrop asks people to certify.
pub const DCO_VERSION: &str = "1.1";

/// DCO 1.1, verbatim from the kernel's Documentation/process/submitting-patches.rst
/// (also https://developercertificate.org).
pub const DCO_TEXT: &str = include_str!("dco/dco-1.1.txt");

/// One plain-English line per clause (a) to (d).
const SUMMARY: &str = include_str!("dco/summary.txt");

pub fn summary() -> Vec<&'static str> {
    SUMMARY.lines().filter(|l| !l.trim().is_empty()).collect()
}

/// What the human certified, recorded per submission version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DcoCertification {
    /// The sender's name and email, exactly as they appear in the sign-off.
    pub name: String,
    pub email: String,
    pub dco_version: String,
    /// Unix time of the click. Set by PatchDrop, not the caller.
    #[serde(default)]
    pub certified_at: i64,
    /// The submission version (v1, v2, ...) this certification covers.
    pub version: u32,
    /// Series tip (HEAD of the submission branch) after signing off. If the
    /// commits change, the certification no longer applies.
    #[serde(default)]
    pub tip: String,
    /// Patches (1-based) PatchDrop added the sign-off to.
    #[serde(default)]
    pub added_to: Vec<u32>,
}

impl DcoCertification {
    pub fn signoff(&self) -> String {
        signoff_line(&self.name, &self.email)
    }
}

pub fn signoff_line(name: &str, email: &str) -> String {
    format!("Signed-off-by: {} <{}>", name.trim(), email.trim())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatchDcoState {
    /// The sender's sign-off is there.
    Signed,
    /// The sender hasn't signed off; certifying adds it.
    Missing,
    /// Someone else wrote it and they haven't signed off. Only they can fix that.
    AuthorUnsigned,
}

/// Sign-off analysis of one patch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchDco {
    pub index: u32,
    pub title: String,
    /// The patch author (its `From:`). Kept as the author when someone else sends it.
    pub author: String,
    /// Every `Signed-off-by:` value, in order.
    pub signoffs: Vec<String>,
    pub sender_signed: bool,
    pub author_signed: bool,
    /// The author is not the sender: the mail carries an in-body `From: <author>`.
    pub author_differs: bool,
    /// The sender's sign-off is the last one (or there is none yet).
    pub sender_last: bool,
    pub state: PatchDcoState,
}

/// Sign-off state of a whole submission, shown in the Sign-off (DCO) step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DcoStatus {
    pub dco_version: String,
    /// `Name <email>` of the person sending.
    pub signer: String,
    /// The exact line certifying adds: `Signed-off-by: Name <email>`.
    pub signoff_line: String,
    pub version: u32,
    /// The human certified the DCO for this version and these commits.
    pub certified: bool,
    pub certification: Option<DcoCertification>,
    pub patches: Vec<PatchDco>,
}

/// Analyse the sign-off chain of each patch for a given sender identity.
pub fn analyze(patches: &[PatchSummary], sender_email: &str) -> Vec<PatchDco> {
    let me = sender_email.trim().to_ascii_lowercase();
    patches
        .iter()
        .map(|p| {
            let author = email_of(&p.author);
            let sobs: Vec<String> = p.signed_off_by.iter().map(|s| email_of(s)).collect();
            let sender_signed = !me.is_empty() && sobs.contains(&me);
            let author_differs = !author.is_empty() && author != me;
            let author_signed = author.is_empty() || sobs.contains(&author);
            let sender_last = sobs.last().is_none_or(|l| *l == me);
            let state = if author_differs && !author_signed {
                PatchDcoState::AuthorUnsigned
            } else if sender_signed {
                PatchDcoState::Signed
            } else {
                PatchDcoState::Missing
            };
            PatchDco {
                index: p.index,
                title: p.title.clone(),
                author: p.author.clone(),
                signoffs: p.signed_off_by.clone(),
                sender_signed,
                author_signed,
                author_differs,
                sender_last,
                state,
            }
        })
        .collect()
}

/// The certification that applies to the submission as it is now, if any:
/// same version, same commits, same sender.
pub fn current_certification<'a>(
    sub: &'a Submission,
    head: &str,
    sender_email: &str,
) -> Option<&'a DcoCertification> {
    sub.dco_certifications.iter().rev().find(|c| {
        c.version == sub.version
            && c.dco_version == DCO_VERSION
            && !head.is_empty()
            && c.tip == head
            && c.email.eq_ignore_ascii_case(sender_email.trim())
    })
}

pub fn status(sub: &Submission, head: &str, sender_name: &str, sender_email: &str) -> DcoStatus {
    let patches = analyze(&sub.patches, sender_email);
    let cert = current_certification(sub, head, sender_email).cloned();
    let all_signed = patches.iter().all(|p| p.state == PatchDcoState::Signed);
    DcoStatus {
        dco_version: DCO_VERSION.into(),
        signer: format!("{} <{}>", sender_name.trim(), sender_email.trim()),
        signoff_line: signoff_line(sender_name, sender_email),
        version: sub.version,
        certified: cert.is_some() && all_signed,
        certification: cert,
        patches,
    }
}

/// Plain-English reasons the series can't be submitted yet.
pub fn blockers(st: &DcoStatus, previously_certified: bool) -> Vec<String> {
    let mut out = Vec::new();
    for p in &st.patches {
        match p.state {
            PatchDcoState::AuthorUnsigned => out.push(format!(
                "Patch {} (\"{}\") was written by {}, who hasn't signed off. Their Signed-off-by has to come first, and only they can add it: ask them for it.",
                p.index, p.title, p.author
            )),
            PatchDcoState::Missing => out.push(format!(
                "Patch {} (\"{}\") doesn't have your sign-off yet. Certify the Developer Certificate of Origin in the Sign-off step and PatchDrop adds '{}'.",
                p.index, p.title, st.signoff_line
            )),
            PatchDcoState::Signed => {}
        }
    }
    if !st.certified {
        out.push(if previously_certified {
            format!(
                "DCO not certified yet for v{}: every new version needs a fresh sign-off. Read the Developer Certificate of Origin in the Sign-off step, tick the box and click Certify.",
                st.version
            )
        } else {
            format!(
                "DCO not certified yet for v{}. Read the Developer Certificate of Origin in the Sign-off step, tick the box and click Certify.",
                st.version
            )
        });
    }
    out
}

/// Non-blocking notes about the sign-off chain.
pub fn notes(st: &DcoStatus) -> Vec<(u32, String)> {
    st.patches
        .iter()
        .filter(|p| p.sender_signed && !p.sender_last)
        .map(|p| {
            (
                p.index,
                format!(
                    "Your sign-off on patch {} isn't the last one. The person sending usually signs last; if you changed the patch after {} signed, add your sign-off again at the end yourself.",
                    p.index,
                    p.signoffs.last().cloned().unwrap_or_default()
                ),
            )
        })
        .collect()
}

/// True if `text` has a `Signed-off-by:` line of its own (quoted `> ` lines don't
/// count). Tolerates odd case, spacing and look-alike dashes.
pub fn has_signoff_line(text: &str) -> bool {
    text.lines().any(|l| {
        let l = l.trim_start();
        if l.starts_with('>') {
            return false;
        }
        let Some((key, _)) = l.split_once([':', '\u{ff1a}']) else {
            return false;
        };
        let k: String = key
            .chars()
            .filter(|c| c.is_alphanumeric())
            .flat_map(char::to_lowercase)
            .collect();
        k == "signedoffby"
    })
}

/// The error an AI assistant gets when it tries to put a sign-off into text.
pub fn signoff_refusal(field: &str) -> String {
    format!(
        "The {field} contains a Signed-off-by line. Only the person sending can sign off: they certify the Developer Certificate of Origin themselves in PatchDrop's Sign-off step. Remove that line and try again."
    )
}

#[cfg(feature = "send")]
impl crate::hub::Hub {
    /// The human ticked "I certify the Developer Certificate of Origin 1.1" and
    /// clicked Certify. Adds `Signed-off-by: name <email>` to the end of every
    /// patch that lacks it and records the certification for this version.
    ///
    /// Only the desktop app's Tauri command calls this. It is not on
    /// [`crate::hub::Backend`] and is not compiled into the MCP server.
    pub fn certify_dco(
        &self,
        id: &str,
        cert: DcoCertification,
    ) -> crate::workspace::Result<Submission> {
        use crate::workspace::CoreError;
        self.with_sub(id, |ws, s| {
            let bad = |m: String| Err(CoreError::Invalid(m));
            if cert.dco_version != DCO_VERSION {
                return bad(format!(
                    "PatchDrop asks you to certify DCO {DCO_VERSION}; reload the Sign-off step."
                ));
            }
            if cert.version != s.version {
                return bad(format!(
                    "This series is now v{}. Review it and certify the DCO again.",
                    s.version
                ));
            }
            let (name, email) = (cert.name.trim(), cert.email.trim());
            if name.is_empty() || !email.contains('@') {
                return bad("Add your real name and email under Settings first; they go in your sign-off.".into());
            }
            if !email.eq_ignore_ascii_case(ws.identity.email.trim())
                || name != ws.identity.name.trim()
            {
                return bad(format!(
                    "You can only sign off as the identity you send from ({}).",
                    ws.identity.address()
                ));
            }
            if s.worktree.as_os_str().is_empty() {
                return bad("This submission was tracked from lore; there is nothing to sign.".into());
            }
            let unsigned: Vec<String> = analyze(&s.patches, email)
                .into_iter()
                .filter(|p| p.state == PatchDcoState::AuthorUnsigned)
                .map(|p| format!("patch {} ({})", p.index, p.author))
                .collect();
            if !unsigned.is_empty() {
                return bad(format!(
                    "Not certified: the author of {} hasn't signed off. Their Signed-off-by has to come first; ask them for it.",
                    unsigned.join(", ")
                ));
            }
            let added = ws.append_signoffs(s, name, email)?;
            let tip = ws.head(s)?;
            s.dco_certifications.retain(|c| c.version != s.version);
            s.dco_certifications.push(DcoCertification {
                name: name.to_string(),
                email: email.to_string(),
                dco_version: DCO_VERSION.into(),
                certified_at: crate::util::now(),
                version: s.version,
                tip,
                added_to: added,
            });
            s.last_actor = "ui".into();
            ws.preflight(s)?;
            Ok(s.clone())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(index: u32, author: &str, sobs: &[&str]) -> PatchSummary {
        PatchSummary {
            index,
            title: format!("foo: change {index}"),
            subsystem: None,
            files: vec![],
            insertions: 1,
            deletions: 1,
            author: author.into(),
            signed_off_by: sobs.iter().map(|s| s.to_string()).collect(),
            diff: String::new(),
            message: String::new(),
        }
    }

    const ME: &str = "dev@example.org";

    #[test]
    fn text_is_dco_1_1_verbatim() {
        assert!(DCO_TEXT.starts_with("Developer's Certificate of Origin 1.1\n"));
        assert!(DCO_TEXT.contains("By making a contribution to this project, I certify that:"));
        for c in ["(a) The contribution was created in whole or in part by me and I\n    have the right",
                  "(b) The contribution is based upon previous work",
                  "(c) The contribution was provided directly to me by some other\n    person who certified (a), (b) or (c) and I have not modified\n    it.",
                  "including my sign-off) is\n    maintained indefinitely"] {
            assert!(DCO_TEXT.contains(c), "{c}");
        }
        assert_eq!(summary().len(), 4);
        assert!(summary()[3].starts_with("(d)"));
    }

    #[test]
    fn analyses_the_chain() {
        let v = analyze(
            &[
                p(
                    1,
                    "Example Dev <dev@example.org>",
                    &["Example Dev <dev@example.org>"],
                ),
                p(2, "Example Dev <dev@example.org>", &[]),
                p(
                    3,
                    "Ann Author <ann@example.org>",
                    &["Ann Author <ann@example.org>"],
                ),
                p(4, "Ann Author <ann@example.org>", &[]),
                p(
                    5,
                    "Ann Author <ann@example.org>",
                    &[
                        "Ann Author <ann@example.org>",
                        "Example Dev <DEV@example.org>",
                        "Bob <bob@example.org>",
                    ],
                ),
            ],
            ME,
        );
        let st: Vec<_> = v.iter().map(|x| x.state).collect();
        use PatchDcoState::*;
        assert_eq!(st, [Signed, Missing, Missing, AuthorUnsigned, Signed]);
        assert!(!v[0].author_differs && v[2].author_differs);
        assert!(v[2].author_signed && !v[3].author_signed);
        assert!(v[0].sender_last && v[1].sender_last && !v[4].sender_last);
    }

    #[test]
    fn blockers_in_plain_english() {
        let mut s = DcoStatus {
            dco_version: DCO_VERSION.into(),
            signer: "Example Dev <dev@example.org>".into(),
            signoff_line: signoff_line("Example Dev", ME),
            version: 2,
            certified: false,
            certification: None,
            patches: analyze(&[p(1, "Ann <ann@x.org>", &["Ann <ann@x.org>"])], ME),
        };
        let b = blockers(&s, true);
        assert_eq!(b.len(), 2, "{b:?}");
        assert!(
            b[0].contains("doesn't have your sign-off")
                && b[0].contains("'Signed-off-by: Example Dev <dev@example.org>'")
        );
        assert!(b[1].starts_with("DCO not certified yet for v2") && b[1].contains("fresh"));
        s.certified = true;
        s.patches[0].state = PatchDcoState::Signed;
        assert!(blockers(&s, true).is_empty());
    }

    #[test]
    fn detects_smuggled_signoffs() {
        for t in [
            "Signed-off-by: Dev <dev@example.org>",
            "text\n  signed-off-by:x",
            "SIGNED OFF BY: x",
            "Signed\u{2011}off\u{2011}by: x",
            "Signed-off-by : x",
            "Signed_off_by\u{ff1a} x",
        ] {
            assert!(has_signoff_line(t), "{t:?}");
        }
        for t in [
            "> Signed-off-by: quoted from the patch",
            "Please add your Signed-off-by line.",
            "Reviewed-by: R <r@x>",
            "",
        ] {
            assert!(!has_signoff_line(t), "{t:?}");
        }
    }
}
