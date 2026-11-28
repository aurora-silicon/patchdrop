//! Will mail From this domain reach kernel mailing lists intact?
//!
//! Looks up MX, SPF (`v=spf1` TXT), DMARC (`_dmarc` TXT) and DKIM keys under
//! likely selectors, and explains in plain English what that means for
//! kernel lists:
//!
//! * vger.kernel.org (since its 2022 move to the subspace / mlmmj setup)
//!   and lists.linux.dev relay messages without changing them, so a valid
//!   DKIM signature survives and lore.kernel.org archives the message as
//!   received. DMARC `p=reject` is no problem there as long as your own
//!   provider signs correctly.
//! * Mailman lists (for example lists.infradead.org, lists.freedesktop.org,
//!   alsa-devel at alsa-project.org) may add footers or subject tags, which
//!   breaks DKIM; for domains with `p=reject` / `p=quarantine` they usually
//!   rewrite From to "Name via list" or wrap the message. The exact
//!   behaviour is per-list configuration, so it is stated as "may".
//!
//! DNS alone cannot prove DKIM works: a key under an unexpected selector is
//! invisible, and a published key says nothing about whether the provider
//! signs with it. "Send Test to Myself" and its Authentication-Results
//! header remain the real check.

use crate::dns::{DnsError, Resolver};
use crate::providers;
use serde::Serialize;

/// Severity of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// All good.
    Good,
    /// Worth knowing, no action needed.
    Info,
    /// Mail may land in spam or be rewritten.
    Warning,
    /// Mail is likely to be rejected.
    Problem,
}

/// Which check a finding belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Check {
    /// MX records.
    Mx,
    /// SPF.
    Spf,
    /// DKIM.
    Dkim,
    /// DMARC.
    Dmarc,
    /// Mailing-list behaviour.
    Lists,
    /// DNS itself.
    Dns,
}

/// One plain-English finding.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// Check.
    pub check: Check,
    /// Severity.
    pub level: Level,
    /// Plain-English explanation and fix.
    pub message: String,
    /// The DNS data behind it.
    pub detail: String,
}

/// A parsed DMARC record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Dmarc {
    /// Where it was found (`_dmarc.example.org`).
    pub name: String,
    /// `p=` (none / quarantine / reject).
    pub policy: String,
    /// `sp=` (subdomain policy), if set.
    pub subdomain_policy: Option<String>,
    /// `pct=`, if set.
    pub pct: Option<u8>,
    /// The policy that applies to the checked domain.
    pub effective: String,
    /// The raw record.
    pub raw: String,
}

/// What a group of mailing lists will do with this domain's mail.
#[derive(Debug, Clone, Serialize)]
pub struct ListNote {
    /// Which lists.
    pub lists: String,
    /// Plain-English expectation.
    pub message: String,
}

/// Result of [`check_domain`].
#[derive(Debug, Clone, Serialize)]
pub struct DeliverabilityReport {
    /// Domain checked.
    pub domain: String,
    /// Provider detected from the domain or its MX.
    pub provider: Option<String>,
    /// MX hosts.
    pub mx: Vec<String>,
    /// The SPF record, if exactly one was found.
    pub spf: Option<String>,
    /// DMARC, if published.
    pub dmarc: Option<Dmarc>,
    /// Selectors with a DKIM key.
    pub dkim_selectors: Vec<String>,
    /// Findings, worst first.
    pub findings: Vec<Finding>,
    /// Mailing-list expectations.
    pub lists: Vec<ListNote>,
    /// Worst level.
    pub overall: Level,
    /// One-sentence summary.
    pub summary: String,
}

/// DKIM selectors tried on every domain, in addition to the provider's.
pub const COMMON_DKIM_SELECTORS: &[&str] = &[
    "sig1",
    "google",
    "selector1",
    "selector2",
    "fm1",
    "fm2",
    "fm3",
    "protonmail",
    "protonmail2",
    "protonmail3",
    "default",
    "dkim",
    "mail",
    "s1",
    "s2",
    "k1",
    "key1",
    "zmail",
];

/// Parse a DMARC record; `None` if it isn't one.
pub fn parse_dmarc(name: &str, raw: &str, for_subdomain: bool) -> Option<Dmarc> {
    let mut tags = std::collections::BTreeMap::new();
    for part in raw.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            tags.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    if !tags
        .get("v")
        .is_some_and(|v| v.eq_ignore_ascii_case("DMARC1"))
    {
        return None;
    }
    let policy = tags
        .get("p")
        .map(|p| p.to_ascii_lowercase())
        .unwrap_or_else(|| "none".into());
    let sp = tags.get("sp").map(|p| p.to_ascii_lowercase());
    let effective = if for_subdomain {
        sp.clone().unwrap_or_else(|| policy.clone())
    } else {
        policy.clone()
    };
    Some(Dmarc {
        name: name.to_string(),
        policy,
        subdomain_policy: sp,
        pct: tags.get("pct").and_then(|p| p.parse().ok()),
        effective,
        raw: raw.to_string(),
    })
}

fn txt(r: &dyn Resolver, name: &str, findings: &mut Vec<Finding>) -> Vec<String> {
    match r.txt(name) {
        Ok(v) => v,
        Err(DnsError::NotFound) => Vec::new(),
        Err(DnsError::Failed(e)) => {
            findings.push(Finding {
                check: Check::Dns,
                level: Level::Info,
                message: format!("PatchDrop couldn't look up {name}, so this check is incomplete. Try again when you're online."),
                detail: e,
            });
            Vec::new()
        }
    }
}

/// Check the domain of `from` (an address or a bare domain).
pub fn check_domain(from: &str, resolver: &dyn Resolver) -> DeliverabilityReport {
    let domain = crate::domain_of(from).unwrap_or_else(|| crate::dns::normalize(from));
    let mut f: Vec<Finding> = Vec::new();

    // MX and provider.
    let mx: Vec<String> = match resolver.mx(&domain) {
        Ok(v) => v.into_iter().map(|m| m.exchange).collect(),
        Err(DnsError::NotFound) => Vec::new(),
        Err(DnsError::Failed(e)) => {
            f.push(Finding { check: Check::Dns, level: Level::Info, message: format!("PatchDrop couldn't look up the mail servers of {domain}. Check your connection; the results below may be incomplete."), detail: e });
            Vec::new()
        }
    };
    let provider =
        providers::by_domain(&domain).or_else(|| mx.iter().find_map(|m| providers::by_mx(m)));
    let consumer = providers::by_domain(&domain).is_some();
    if mx.is_empty() {
        f.push(Finding {
            check: Check::Mx,
            level: Level::Warning,
            message: format!("{domain} has no mail servers (MX records), so replies to this address can't be delivered and some servers reject mail from it. Add MX records at your domain host."),
            detail: "no MX".into(),
        });
    } else {
        f.push(Finding {
            check: Check::Mx,
            level: Level::Good,
            message: match provider {
                Some(p) => format!("Mail for {domain} is handled by {}.", p.name),
                None => format!("{domain} receives mail."),
            },
            detail: mx.join(", "),
        });
    }

    // SPF.
    let spfs: Vec<String> = txt(resolver, &domain, &mut f)
        .into_iter()
        .filter(|t| t.trim_start().to_ascii_lowercase().starts_with("v=spf1"))
        .collect();
    let spf = if spfs.len() == 1 {
        Some(spfs[0].clone())
    } else {
        None
    };
    match spfs.len() {
        0 => f.push(Finding {
            check: Check::Spf,
            level: Level::Warning,
            message: format!(
                "{domain} has no SPF record, which tells receiving servers who may send its mail. Without it your patches are more likely to land in spam.{}",
                provider.and_then(|p| p.spf_includes.first()).map(|i| format!(" Add a TXT record \"v=spf1 include:{i} ~all\" at your domain host.")).unwrap_or_default()
            ),
            detail: "no v=spf1 TXT record".into(),
        }),
        1 => {
            let rec = spfs[0].to_ascii_lowercase();
            let terms: Vec<&str> = rec.split_whitespace().collect();
            if terms.contains(&"+all") || terms.contains(&"all") {
                f.push(Finding { check: Check::Spf, level: Level::Warning, message: format!("The SPF record of {domain} allows anyone to send as it (+all). Receivers treat that as no protection; change it to ~all or -all."), detail: spfs[0].clone() });
            } else if let Some(p) = provider.filter(|p| !consumer && !p.spf_includes.is_empty()) {
                let has = p.spf_includes.iter().any(|i| terms.contains(&format!("include:{i}").as_str()));
                if has {
                    f.push(Finding { check: Check::Spf, level: Level::Good, message: format!("SPF allows {} to send for {domain}.", p.name), detail: spfs[0].clone() });
                } else {
                    f.push(Finding {
                        check: Check::Spf,
                        level: Level::Warning,
                        message: format!("The SPF record of {domain} doesn't include {} (include:{}). Mail you send through {} may fail SPF and land in spam; add include:{} to the record.", p.name, p.spf_includes[0], p.name, p.spf_includes[0]),
                        detail: spfs[0].clone(),
                    });
                }
            } else {
                f.push(Finding { check: Check::Spf, level: Level::Good, message: format!("{domain} publishes SPF."), detail: spfs[0].clone() });
            }
        }
        _ => f.push(Finding {
            check: Check::Spf,
            level: Level::Problem,
            message: format!("{domain} has {} SPF records; there must be exactly one, otherwise receivers treat SPF as broken. Merge them into a single TXT record.", spfs.len()),
            detail: spfs.join(" || "),
        }),
    }

    // DKIM.
    let mut selectors: Vec<&str> = provider
        .map(|p| p.dkim_selectors.to_vec())
        .unwrap_or_default();
    for s in COMMON_DKIM_SELECTORS {
        if !selectors.contains(s) {
            selectors.push(s);
        }
    }
    let mut found = Vec::new();
    let mut revoked = Vec::new();
    // Selectors whose lookup failed (timeout, server error): unknown, not absent.
    let mut unanswered = Vec::new();
    for sel in &selectors {
        let name = format!("{sel}._domainkey.{domain}");
        let recs = match resolver.txt(&name) {
            Ok(r) => r,
            Err(crate::dns::DnsError::NotFound) => continue,
            Err(crate::dns::DnsError::Failed(_)) => {
                unanswered.push(sel.to_string());
                continue;
            }
        };
        for r in recs {
            let low = r.replace(' ', "").to_ascii_lowercase();
            if !(low.contains("v=dkim1")
                || low.contains("p=")
                || low.contains("k=rsa")
                || low.contains("k=ed25519"))
            {
                continue;
            }
            let empty_key = low.split(';').any(|t| t.trim() == "p=");
            if empty_key {
                revoked.push(sel.to_string());
            } else if !found.contains(&sel.to_string()) {
                found.push(sel.to_string());
            }
        }
    }
    let expected: Vec<&str> = provider
        .filter(|_| !consumer)
        .map(|p| p.dkim_selectors.to_vec())
        .unwrap_or_default();
    if consumer {
        f.push(Finding {
            check: Check::Dkim,
            level: Level::Good,
            message: format!(
                "{} signs mail from {domain} itself.",
                provider.map(|p| p.name).unwrap_or("Your provider")
            ),
            detail: format!("selectors with keys: {}", found.join(", ")),
        });
    } else if found.is_empty()
        && (expected.iter().any(|e| unanswered.iter().any(|u| u == e))
            || (expected.is_empty() && !unanswered.is_empty()))
    {
        // Don't claim a key is missing when the DNS server never answered.
        f.push(Finding {
            check: Check::Dkim,
            level: Level::Info,
            message: format!("PatchDrop couldn't check the DKIM key for {domain}: the DNS server didn't answer in time. Send a test to yourself and look for \"dkim=pass\" in the message details."),
            detail: format!("no answer for: {}", unanswered.iter().map(|s| format!("{s}._domainkey")).collect::<Vec<_>>().join(", ")),
        });
    } else if !expected.is_empty() && !expected.iter().any(|e| found.iter().any(|x| x == e)) {
        let p = provider.map(|p| p.name).unwrap_or("your provider");
        f.push(Finding {
            check: Check::Dkim,
            level: Level::Warning,
            message: format!(
                "PatchDrop couldn't find the DKIM key {p} uses ({}) for {domain}. Without DKIM your mail can fail DMARC and be rejected or rewritten by lists. Finish the custom-domain setup in {p}; it shows the DKIM record to add.",
                expected.iter().map(|s| format!("{s}._domainkey")).collect::<Vec<_>>().join(" or ")
            ),
            detail: if found.is_empty() { "no DKIM keys under the usual selectors".into() } else { format!("other selectors with keys: {}", found.join(", ")) },
        });
    } else if found.is_empty() {
        f.push(Finding {
            check: Check::Dkim,
            level: Level::Warning,
            message: format!("PatchDrop couldn't find a DKIM key for {domain} under the usual names. It may exist under a name PatchDrop doesn't know; send a test to yourself and look for \"dkim=pass\" in the message details. Without DKIM, mail may land in spam or be rewritten by lists."),
            detail: format!("tried selectors: {}", selectors.join(", ")),
        });
    } else {
        f.push(Finding {
            check: Check::Dkim,
            level: Level::Good,
            message: format!("{domain} publishes DKIM keys ({}).", found.join(", ")),
            detail: String::new(),
        });
    }
    if !revoked.is_empty() {
        f.push(Finding { check: Check::Dkim, level: Level::Info, message: format!("DKIM key(s) {} for {domain} are revoked (empty). That's fine if your provider uses another selector.", revoked.join(", ")), detail: String::new() });
    }

    // DMARC: the domain, then its parent (organisational domain approximated
    // as the last two labels; no public-suffix list).
    let mut dmarc = txt(resolver, &format!("_dmarc.{domain}"), &mut f)
        .iter()
        .find_map(|t| parse_dmarc(&format!("_dmarc.{domain}"), t, false));
    if dmarc.is_none() {
        let labels: Vec<&str> = domain.split('.').collect();
        if labels.len() > 2 {
            let org = labels[labels.len() - 2..].join(".");
            dmarc = txt(resolver, &format!("_dmarc.{org}"), &mut f)
                .iter()
                .find_map(|t| parse_dmarc(&format!("_dmarc.{org}"), t, true));
        }
    }
    let strict = dmarc
        .as_ref()
        .is_some_and(|d| d.effective == "reject" || d.effective == "quarantine");
    match &dmarc {
        None => f.push(Finding {
            check: Check::Dmarc,
            level: Level::Info,
            message: format!("{domain} has no DMARC policy. Lists won't rewrite your From address, but some receivers trust mail without DMARC less. Adding \"v=DMARC1; p=none\" at _dmarc.{domain} is a safe start."),
            detail: "no _dmarc TXT record".into(),
        }),
        Some(d) if strict => f.push(Finding {
            check: Check::Dmarc,
            level: Level::Info,
            message: format!(
                "{domain} asks receivers to {} mail that fails DMARC (p={}). vger.kernel.org passes your mail through unchanged, so that's fine there; some Mailman-based lists will show your mail as \"{} via <list>\" instead.",
                if d.effective == "reject" { "reject" } else { "quarantine (spam-folder)" },
                d.effective,
                "Your Name"
            ),
            detail: d.raw.clone(),
        }),
        Some(d) => f.push(Finding { check: Check::Dmarc, level: Level::Good, message: format!("{domain} publishes DMARC with p={}: lists won't need to rewrite your From address.", d.effective), detail: d.raw.clone() }),
    }

    // Mailing lists.
    let dkim_ok = consumer || !found.is_empty();
    let mut lists = vec![ListNote {
        lists: "vger.kernel.org and lists.linux.dev (most kernel lists)".into(),
        message: if dkim_ok {
            "These lists pass your message on without changing it, so your DKIM signature stays valid and lore.kernel.org archives it exactly as you sent it.".into()
        } else {
            "These lists pass your message on without changing it, so how it is received depends on your own SPF/DKIM. Without DKIM it is more likely to be treated as spam by subscribers.".into()
        },
    }];
    lists.push(ListNote {
        lists: "Mailman lists (e.g. lists.infradead.org, lists.freedesktop.org, alsa-devel)".into(),
        message: if strict {
            "Because your domain's DMARC policy is strict, these lists may rewrite the From line to \"Your Name via <list>\" or wrap your message so subscribers don't reject it. The patch still carries your authorship if it has an in-body From: line; check the list archive after your first send.".into()
        } else {
            "These lists may add a footer or subject tag. With your domain's DMARC policy they shouldn't need to rewrite your From address.".into()
        },
    });

    f.sort_by_key(|x| std::cmp::Reverse(x.level));
    let overall = f.iter().map(|x| x.level).max().unwrap_or(Level::Good);
    let summary = match overall {
        Level::Problem => format!("Mail from {domain} is likely to be rejected until the problem below is fixed."),
        Level::Warning => format!("Mail from {domain} should get through, but may land in spam or be rewritten; see the warnings."),
        _ => format!("Mail from {domain} is set up well for kernel mailing lists."),
    };
    DeliverabilityReport {
        domain,
        provider: provider.map(|p| p.id.to_string()),
        mx,
        spf,
        dmarc,
        dkim_selectors: found,
        findings: f,
        lists,
        overall,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::StaticResolver;

    #[test]
    fn dmarc_parsing() {
        let d = parse_dmarc(
            "_dmarc.x",
            "v=DMARC1; p=Reject; sp=none; pct=50; rua=mailto:a@x",
            false,
        )
        .unwrap();
        assert_eq!(d.policy, "reject");
        assert_eq!(d.subdomain_policy.as_deref(), Some("none"));
        assert_eq!(d.pct, Some(50));
        assert_eq!(d.effective, "reject");
        let sub = parse_dmarc("_dmarc.x", "v=DMARC1; p=reject; sp=none", true).unwrap();
        assert_eq!(sub.effective, "none");
        assert!(parse_dmarc("_dmarc.x", "v=spf1 -all", false).is_none());
    }

    #[test]
    fn icloud_custom_domain_fully_set_up() {
        let r = StaticResolver::new()
            .with_mx("example.dev", 10, "mx01.mail.icloud.com")
            .with_mx("example.dev", 10, "mx02.mail.icloud.com")
            .with_txt("example.dev", "v=spf1 include:icloud.com ~all")
            .with_txt("example.dev", "apple-domain=abc")
            .with_txt(
                "sig1._domainkey.example.dev",
                "v=DKIM1; k=rsa; p=MIIBIjANBg",
            )
            .with_txt("_dmarc.example.dev", "v=DMARC1; p=reject");
        let rep = check_domain("jane@example.dev", &r);
        assert_eq!(rep.provider.as_deref(), Some("icloud"));
        assert_eq!(rep.dkim_selectors, vec!["sig1"]);
        assert_eq!(rep.dmarc.as_ref().unwrap().effective, "reject");
        assert_eq!(rep.overall, Level::Info, "{:#?}", rep.findings);
        assert!(rep.lists[0].message.contains("DKIM signature stays valid"));
        assert!(rep.lists[1].message.contains("via <list>"));
    }

    #[test]
    fn dkim_lookup_timeout_is_not_reported_as_missing() {
        // A home router that drops big TXT answers: the key may well exist.
        let r = StaticResolver::new()
            .with_mx("example.dev", 10, "mx01.mail.icloud.com")
            .with_txt("example.dev", "v=spf1 include:icloud.com ~all")
            .with_failure("sig1._domainkey.example.dev", "request timed out");
        let rep = check_domain("jane@example.dev", &r);
        let dkim: Vec<_> = rep
            .findings
            .iter()
            .filter(|f| f.check == Check::Dkim)
            .collect();
        assert_eq!(dkim.len(), 1, "{dkim:#?}");
        assert_eq!(dkim[0].level, Level::Info);
        assert!(
            dkim[0].message.contains("couldn't check"),
            "{}",
            dkim[0].message
        );
        assert!(!dkim[0].message.contains("couldn't find"));
    }

    #[test]
    fn missing_spf_dkim_and_double_spf() {
        let r = StaticResolver::new()
            .with_mx("bare.example", 10, "mx01.mail.icloud.com")
            .with_txt("bare.example", "v=spf1 include:_spf.google.com ~all");
        let rep = check_domain("bare.example", &r);
        assert_eq!(rep.overall, Level::Warning);
        let spf = rep.findings.iter().find(|f| f.check == Check::Spf).unwrap();
        assert!(
            spf.message.contains("include:icloud.com"),
            "{}",
            spf.message
        );
        let dkim = rep
            .findings
            .iter()
            .find(|f| f.check == Check::Dkim)
            .unwrap();
        assert!(dkim.message.contains("sig1._domainkey"), "{}", dkim.message);

        let r = StaticResolver::new()
            .with_mx("two.example", 10, "mx.two.example")
            .with_txt("two.example", "v=spf1 -all")
            .with_txt("two.example", "v=spf1 a -all");
        let rep = check_domain("x@two.example", &r);
        assert_eq!(rep.overall, Level::Problem);
        assert!(rep.summary.contains("rejected"));
    }

    #[test]
    fn subdomain_uses_org_sp_and_offline_is_reported() {
        let r = StaticResolver::new()
            .with_mx("lists.example.org", 10, "mx.example.org")
            .with_txt("lists.example.org", "v=spf1 mx -all")
            .with_txt("default._domainkey.lists.example.org", "v=DKIM1; p=abc")
            .with_txt("_dmarc.example.org", "v=DMARC1; p=reject; sp=quarantine");
        let rep = check_domain("a@lists.example.org", &r);
        let d = rep.dmarc.unwrap();
        assert_eq!(d.name, "_dmarc.example.org");
        assert_eq!(d.effective, "quarantine");

        let r = StaticResolver::new().with_failure("off.example", "network down");
        let rep = check_domain("a@off.example", &r);
        assert!(rep.findings.iter().any(|f| f.check == Check::Dns));
    }

    #[test]
    fn consumer_domain_is_good() {
        let r = StaticResolver::new()
            .with_mx("gmail.com", 5, "gmail-smtp-in.l.google.com")
            .with_txt("gmail.com", "v=spf1 redirect=_spf.google.com")
            .with_txt("_dmarc.gmail.com", "v=DMARC1; p=none; sp=quarantine");
        let rep = check_domain("a@gmail.com", &r);
        assert_eq!(rep.provider.as_deref(), Some("gmail"));
        assert_eq!(rep.overall, Level::Good, "{:#?}", rep.findings);
    }
}
