//! Find the mail settings for any address.
//!
//! The chain, in order (each step can be pointed at test servers through
//! [`DiscoveryOptions`]):
//!
//! 1. the known-provider table ([`crate::providers`]);
//! 2. MX-based provider detection: a custom domain whose MX is at Google,
//!    Microsoft, iCloud, Fastmail, Proton, Zoho, Yandex... uses that
//!    provider's flow;
//! 3. the Mozilla ISPDB (`autoconfig.thunderbird.net`, sends only the domain);
//! 4. the domain's own autoconfig (`autoconfig.<domain>` and
//!    `<domain>/.well-known/autoconfig`);
//! 5. Microsoft Autodiscover: the domain's own POX endpoint, then (only if
//!    nothing else was found) Microsoft's JSON v1 service, which receives the
//!    address;
//! 6. DNS SRV records (RFC 6186 / RFC 8314);
//! 7. a guess plus manual entry with plain-English hints.
//!
//! Steps 1-2 stop the chain when they match (unless
//! [`DiscoveryOptions::exhaustive`]), so well-known providers never cause
//! any HTTP request.

use crate::autoconfig::{self, ParsedConfig};
use crate::dns::{DnsError, Resolver};
use crate::http::Fetcher;
use crate::model::{Account, AuthMethod, Endpoint, OAuthProvider, Security, SendAs, SendAsKind};
use crate::providers::{self, AuthKind, LoginRule, Provider};
use serde::Serialize;

/// Where discovery looks. Override the URLs to point at test servers.
#[derive(Debug, Clone)]
pub struct DiscoveryUrls {
    /// Mozilla ISPDB base; the domain is appended.
    pub ispdb: String,
    /// Microsoft Autodiscover JSON v1 base; the address is appended.
    pub autodiscover_v1: String,
    /// If set, `https://<host>` for domain-owned URLs (`autoconfig.<domain>`,
    /// `<domain>/.well-known`, `autodiscover.<domain>`) becomes `<base>/<host>`.
    pub site_override: Option<String>,
}

impl Default for DiscoveryUrls {
    fn default() -> Self {
        Self {
            ispdb: "https://autoconfig.thunderbird.net/v1.1/".into(),
            autodiscover_v1:
                "https://autodiscover-s.outlook.com/autodiscover/autodiscover.json/v1.0/".into(),
            site_override: None,
        }
    }
}

impl DiscoveryUrls {
    fn site(&self, host: &str) -> String {
        match &self.site_override {
            Some(b) => format!("{}/{host}", b.trim_end_matches('/')),
            None => format!("https://{host}"),
        }
    }
}

/// Inputs for [`discover`].
pub struct DiscoveryOptions<'a> {
    /// DNS.
    pub resolver: &'a dyn Resolver,
    /// HTTP.
    pub http: &'a dyn Fetcher,
    /// URLs.
    pub urls: DiscoveryUrls,
    /// Run every step even after a confident match.
    pub exhaustive: bool,
    /// Allow HTTP lookups (ISPDB, autoconfig, Autodiscover). DNS-only if false.
    pub use_http: bool,
}

impl<'a> DiscoveryOptions<'a> {
    /// Default URLs, HTTP allowed, stop at the first confident match.
    pub fn new(resolver: &'a dyn Resolver, http: &'a dyn Fetcher) -> Self {
        Self {
            resolver,
            http,
            urls: DiscoveryUrls::default(),
            exhaustive: false,
            use_http: true,
        }
    }
}

/// Where a candidate came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// PatchDrop's provider table, by address domain.
    KnownDomain,
    /// The domain's MX records point at a known provider.
    Mx,
    /// Mozilla ISPDB.
    Ispdb,
    /// `autoconfig.<domain>`.
    Autoconfig,
    /// `<domain>/.well-known/autoconfig`.
    WellKnownAutoconfig,
    /// Exchange Autodiscover (POX) on the domain.
    AutodiscoverPox,
    /// Microsoft's Autodiscover JSON v1 service.
    AutodiscoverV1,
    /// DNS SRV records.
    Srv,
    /// Common host-name guess (`imap.<domain>`); must be verified by a probe.
    Guess,
}

/// How much to trust a candidate before probing it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Probably right; probe to confirm.
    Low,
    /// Published by the domain or inferred from DNS.
    Medium,
    /// From the provider table or an authoritative config.
    High,
}

/// A sign-in method offered for a candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuthOption {
    /// The method.
    pub method: AuthMethod,
    /// False if it cannot be used in this build (e.g. no OAuth client id).
    pub available: bool,
    /// Plain-English reason when unavailable.
    pub reason: Option<String>,
}

/// A possible configuration for the address.
#[derive(Debug, Clone, Serialize)]
pub struct Candidate {
    /// Where it came from.
    pub source: Source,
    /// How sure we are.
    pub confidence: Confidence,
    /// Provider id, if known.
    pub provider: Option<String>,
    /// Name to show ("iCloud Mail", "Mail server for example.org").
    pub provider_name: String,
    /// Incoming server.
    pub imap: Option<Endpoint>,
    /// Outgoing server.
    pub smtp: Option<Endpoint>,
    /// Suggested sign-in name; `None` means ask the user (see `login_hint`).
    pub login: Option<String>,
    /// What to sign in with, in plain English.
    pub login_hint: String,
    /// Sign-in methods, best first.
    pub auth_methods: Vec<AuthOption>,
    /// Where to create an app password.
    pub app_password_url: Option<String>,
    /// The typed address is on the user's own domain at this provider.
    pub custom_domain: bool,
    /// Exchange without IMAP/SMTP: sending needs Microsoft Graph (not
    /// supported by this crate).
    pub needs_graph: bool,
    /// Plain-English notes (send-as rules, plan requirements...).
    pub notes: Vec<String>,
    /// The From identity this address would be.
    pub identity: SendAs,
}

impl Candidate {
    /// Build an account from this candidate. `login` overrides the suggested
    /// login (required when [`Candidate::login`] is `None`).
    pub fn to_account(
        &self,
        id: &str,
        display_name: &str,
        login: Option<&str>,
        auth: AuthMethod,
    ) -> Option<Account> {
        let login = login
            .map(|s| s.to_string())
            .or_else(|| self.login.clone())?;
        let mut identity = self.identity.clone();
        identity.name = display_name.to_string();
        Some(Account {
            id: id.to_string(),
            login,
            display_name: display_name.to_string(),
            imap: self.imap.clone(),
            smtp: self.smtp.clone()?,
            auth,
            identities: vec![identity],
            provider: self.provider.clone(),
        })
    }
}

/// What happened at one discovery step (for "Show details").
#[derive(Debug, Clone, Serialize)]
pub struct StepLog {
    /// The step.
    pub source: Source,
    /// What was tried and the outcome.
    pub outcome: String,
}

/// The result of [`discover`].
#[derive(Debug, Clone, Serialize)]
pub struct Discovery {
    /// The address.
    pub email: String,
    /// Its domain.
    pub domain: String,
    /// Candidates, best first. Always non-empty for a valid address (the
    /// last one is a guess the user can edit).
    pub candidates: Vec<Candidate>,
    /// MX hosts of the domain.
    pub mx: Vec<String>,
    /// Exchange was found without IMAP/SMTP.
    pub needs_graph: bool,
    /// Per-step log.
    pub log: Vec<StepLog>,
    /// Hints for the manual-entry form (field, hint).
    pub manual_hints: Vec<(String, String)>,
    /// Plain-English problem with the address itself, if any.
    pub error: Option<String>,
}

fn oauth_option(p: OAuthProvider) -> AuthOption {
    match crate::oauth::availability(p) {
        Ok(()) => AuthOption {
            method: AuthMethod::OAuth2 { provider: p },
            available: true,
            reason: None,
        },
        Err(why) => AuthOption {
            method: AuthMethod::OAuth2 { provider: p },
            available: false,
            reason: Some(why),
        },
    }
}

fn auth_options(kinds: &[AuthKind], jmap: Option<&str>) -> Vec<AuthOption> {
    kinds
        .iter()
        .map(|k| match k {
            AuthKind::OAuth2(p) => oauth_option(*p),
            other => AuthOption {
                method: other.to_method(jmap),
                available: true,
                reason: None,
            },
        })
        .collect()
}

fn identity_for(email: &str, kind: SendAsKind) -> SendAs {
    let kind = if kind != SendAsKind::CustomDomain
        && crate::local_part_of(email).is_some_and(|l| l.contains('+'))
    {
        SendAsKind::PlusAddress
    } else {
        kind
    };
    SendAs {
        name: String::new(),
        email: email.to_string(),
        kind,
    }
}

/// A candidate straight from the provider table.
pub fn candidate_from_provider(p: &Provider, email: &str, source: Source) -> Candidate {
    let domain = crate::domain_of(email).unwrap_or_default();
    let custom = !p.owns_domain(&domain);
    let (login, login_hint) = match p.login {
        LoginRule::FullAddress => (Some(email.to_string()), format!("Sign in with {email}.")),
        LoginRule::PrimaryAddress if !custom => (Some(email.to_string()), format!("Sign in with {email}.")),
        LoginRule::PrimaryAddress => (
            None,
            format!(
                "Sign in with your primary {} address (for example you@{}), not {email}. You will still send as {email}.",
                p.name,
                p.domains.first().copied().unwrap_or("provider")
            ),
        ),
        LoginRule::UserName => (None, format!("Sign in with your {} user name, not your email address.", p.name)),
        LoginRule::BridgeUser => (
            Some(email.to_string()),
            "Use the user name the Proton Mail Bridge app shows for this account (usually your address).".to_string(),
        ),
    };
    let mut notes = vec![p.send_as_notes.to_string()];
    if custom && p.id == "microsoft365" {
        notes.push("If your organisation has turned off IMAP or SMTP sign-in, PatchDrop can't use this mailbox directly; the kernel.org web relay still works for sending patches.".into());
    }
    Candidate {
        source,
        confidence: Confidence::High,
        provider: Some(p.id.to_string()),
        provider_name: p.name.to_string(),
        imap: p.imap_for(custom),
        smtp: Some(p.smtp_for(custom)),
        login,
        login_hint: format!("{login_hint} {}", p.sign_in_hint),
        auth_methods: auth_options(p.auth, p.jmap_session_url),
        app_password_url: p.app_password_url.map(|s| s.to_string()),
        custom_domain: custom,
        needs_graph: false,
        notes,
        identity: identity_for(
            email,
            if custom {
                SendAsKind::CustomDomain
            } else {
                SendAsKind::Primary
            },
        ),
    }
}

fn candidate_from_config(
    cfg: &ParsedConfig,
    email: &str,
    domain: &str,
    source: Source,
    confidence: Confidence,
) -> Option<Candidate> {
    let imap = cfg
        .imap
        .iter()
        .find(|e| e.endpoint.security == Security::ImplicitTls)
        .or_else(|| {
            cfg.imap
                .iter()
                .find(|e| e.endpoint.security == Security::StartTls)
        })
        .or(cfg.imap.first());
    let smtp = cfg
        .smtp
        .iter()
        .find(|e| e.endpoint.security == Security::ImplicitTls)
        .or_else(|| {
            cfg.smtp
                .iter()
                .find(|e| e.endpoint.security == Security::StartTls)
        })
        .or(cfg.smtp.first());
    smtp?;
    // If the servers belong to a known provider, use its sign-in knowledge.
    let known = smtp
        .and_then(|s| providers::by_server(&s.endpoint.host, s.endpoint.port))
        .or_else(|| imap.and_then(|s| providers::by_server(&s.endpoint.host, s.endpoint.port)));
    let mut auth: Vec<AuthOption> = Vec::new();
    let listed: Vec<&String> = imap
        .iter()
        .chain(smtp.iter())
        .flat_map(|e| e.auth.iter())
        .collect();
    if listed.iter().any(|a| a.eq_ignore_ascii_case("OAuth2")) {
        if let Some(p) = known.and_then(|k| k.oauth()) {
            auth.push(oauth_option(p));
        }
    }
    if let Some(k) = known {
        for o in auth_options(k.auth, k.jmap_session_url) {
            if !auth.contains(&o) {
                auth.push(o);
            }
        }
    } else {
        auth.push(AuthOption {
            method: AuthMethod::Password,
            available: true,
            reason: None,
        });
        auth.push(AuthOption {
            method: AuthMethod::AppPassword,
            available: true,
            reason: None,
        });
    }
    let login = smtp
        .and_then(|s| s.username.clone())
        .or_else(|| imap.and_then(|s| s.username.clone()))
        .unwrap_or_else(|| email.to_string());
    let mut notes = Vec::new();
    for e in [imap, smtp].into_iter().flatten() {
        if e.endpoint.security == Security::Plain && !e.endpoint.is_loopback() {
            notes.push(format!(
                "The published settings for {} use no encryption. PatchDrop won't use that; it will try STARTTLS instead.",
                e.endpoint.host
            ));
        }
    }
    let fix = |e: &Endpoint| {
        let mut e = e.clone();
        if e.security == Security::Plain && !e.is_loopback() {
            e.security = Security::StartTls;
        }
        e
    };
    if let Some(k) = known {
        notes.push(k.send_as_notes.to_string());
    }
    Some(Candidate {
        source,
        confidence,
        provider: known.map(|k| k.id.to_string()),
        provider_name: known
            .map(|k| k.name.to_string())
            .or_else(|| cfg.display_name.clone())
            .unwrap_or_else(|| format!("Mail server for {domain}")),
        imap: imap.map(|e| fix(&e.endpoint)),
        smtp: smtp.map(|e| fix(&e.endpoint)),
        login: Some(login.clone()),
        login_hint: known
            .map(|k| k.sign_in_hint.to_string())
            .unwrap_or_else(|| format!("Sign in with {login} and your mail password (or an app password if your provider offers them).")),
        auth_methods: auth,
        app_password_url: known.and_then(|k| k.app_password_url.map(|s| s.to_string())),
        custom_domain: known.is_some_and(|k| !k.owns_domain(domain)),
        needs_graph: false,
        notes,
        identity: identity_for(email, if known.is_some_and(|k| !k.owns_domain(domain)) { SendAsKind::CustomDomain } else { SendAsKind::Primary }),
    })
}

fn same_servers(a: &Candidate, b: &Candidate) -> bool {
    a.imap == b.imap && a.smtp == b.smtp
}

/// Run the discovery chain for `email`.
pub fn discover(email: &str, opts: &DiscoveryOptions) -> Discovery {
    let email = email.trim().to_string();
    let mut d = Discovery {
        domain: crate::domain_of(&email).unwrap_or_default(),
        email: email.clone(),
        candidates: Vec::new(),
        mx: Vec::new(),
        needs_graph: false,
        log: Vec::new(),
        manual_hints: providers::manual_entry_hints()
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect(),
        error: None,
    };
    if d.domain.is_empty()
        || crate::local_part_of(&email).is_none()
        || email.contains(char::is_whitespace)
    {
        d.error = Some(format!(
            "\"{email}\" doesn't look like an email address. It should look like name@example.org."
        ));
        return d;
    }
    let domain = d.domain.clone();
    let push = |d: &mut Discovery, c: Candidate| {
        if !d.candidates.iter().any(|x| same_servers(x, &c)) {
            d.candidates.push(c);
        }
    };

    // 1. Known domain.
    if let Some(p) = providers::by_domain(&domain) {
        d.log.push(StepLog {
            source: Source::KnownDomain,
            outcome: format!("{domain} is {}", p.name),
        });
        push(
            &mut d,
            candidate_from_provider(p, &email, Source::KnownDomain),
        );
        if !opts.exhaustive {
            return finish(d);
        }
    } else {
        d.log.push(StepLog {
            source: Source::KnownDomain,
            outcome: format!("{domain} is not in the provider table"),
        });
    }

    // 2. MX.
    match opts.resolver.mx(&domain) {
        Ok(mx) => {
            d.mx = mx.iter().map(|m| m.exchange.clone()).collect();
            let hit = mx.iter().find_map(|m| providers::by_mx(&m.exchange));
            match hit {
                Some(p) => {
                    d.log.push(StepLog {
                        source: Source::Mx,
                        outcome: format!("MX {} is {}", d.mx.join(", "), p.name),
                    });
                    push(&mut d, candidate_from_provider(p, &email, Source::Mx));
                    if !opts.exhaustive {
                        return finish(d);
                    }
                }
                None => d.log.push(StepLog {
                    source: Source::Mx,
                    outcome: format!("MX {} is not a known provider", d.mx.join(", ")),
                }),
            }
        }
        Err(DnsError::NotFound) => d.log.push(StepLog {
            source: Source::Mx,
            outcome: format!("{domain} has no MX records"),
        }),
        Err(DnsError::Failed(e)) => d.log.push(StepLog {
            source: Source::Mx,
            outcome: format!("MX lookup failed: {e}"),
        }),
    }

    if opts.use_http {
        // 3. ISPDB (only the domain is sent).
        let url = format!("{}{}", opts.urls.ispdb, domain);
        if let Some(c) = fetch_mozilla(opts, &url, &email, &domain, Source::Ispdb, &mut d.log) {
            push(&mut d, c);
        }
        // 4. The domain's own autoconfig.
        if d.candidates.is_empty() || opts.exhaustive {
            let q = url::form_urlencoded::byte_serialize(email.as_bytes()).collect::<String>();
            let url = format!(
                "{}/mail/config-v1.1.xml?emailaddress={q}",
                opts.urls.site(&format!("autoconfig.{domain}"))
            );
            if let Some(c) =
                fetch_mozilla(opts, &url, &email, &domain, Source::Autoconfig, &mut d.log)
            {
                push(&mut d, c);
            }
        }
        if d.candidates.is_empty() || opts.exhaustive {
            let url = format!(
                "{}/.well-known/autoconfig/mail/config-v1.1.xml",
                opts.urls.site(&domain)
            );
            if let Some(c) = fetch_mozilla(
                opts,
                &url,
                &email,
                &domain,
                Source::WellKnownAutoconfig,
                &mut d.log,
            ) {
                push(&mut d, c);
            }
        }
        // 5. Exchange Autodiscover.
        if d.candidates.is_empty() || opts.exhaustive {
            autodiscover(opts, &email, &domain, &mut d);
        }
    }

    // 6. SRV.
    if d.candidates.is_empty() || opts.exhaustive {
        if let Some(c) = srv_candidate(opts.resolver, &email, &domain, &mut d.log) {
            push(&mut d, c);
        }
    }

    finish(d)
}

fn finish(mut d: Discovery) -> Discovery {
    // 7. Always offer an editable guess last.
    let guess = guess_candidate(&d.email, &d.domain);
    if !d.candidates.iter().any(|x| same_servers(x, &guess)) {
        d.candidates.push(guess);
    }
    // Best first; stable so chain order breaks ties.
    d.candidates
        .sort_by_key(|c| std::cmp::Reverse(c.confidence));
    d
}

fn guess_candidate(email: &str, domain: &str) -> Candidate {
    Candidate {
        source: Source::Guess,
        confidence: Confidence::Low,
        provider: None,
        provider_name: format!("Mail server for {domain}"),
        imap: Some(Endpoint::new(format!("imap.{domain}"), 993, Security::ImplicitTls)),
        smtp: Some(Endpoint::new(format!("smtp.{domain}"), 465, Security::ImplicitTls)),
        login: Some(email.to_string()),
        login_hint: "PatchDrop couldn't find published settings for this address. These are common server names; check them against your provider's help pages (search for \"IMAP settings\"), or ask whoever runs your mail.".into(),
        auth_methods: vec![
            AuthOption { method: AuthMethod::Password, available: true, reason: None },
            AuthOption { method: AuthMethod::AppPassword, available: true, reason: None },
        ],
        app_password_url: None,
        custom_domain: false,
        needs_graph: false,
        notes: vec!["If your server uses a certificate you made yourself, PatchDrop will show its fingerprint and ask you once whether to trust it.".into()],
        identity: identity_for(email, SendAsKind::Primary),
    }
}

fn fetch_mozilla(
    opts: &DiscoveryOptions,
    url: &str,
    email: &str,
    domain: &str,
    source: Source,
    log: &mut Vec<StepLog>,
) -> Option<Candidate> {
    let shown = url.split('?').next().unwrap_or(url).to_string();
    match opts
        .http
        .get(url, &[("Accept", "application/xml, text/xml")])
    {
        Ok(r) if r.status == 200 => match autoconfig::parse_mozilla(&r.body, email) {
            Ok(cfg) => {
                let c = candidate_from_config(&cfg, email, domain, source, Confidence::High);
                log.push(StepLog {
                    source,
                    outcome: match &c {
                        Some(_) => format!("{shown}: found settings"),
                        None => format!("{shown}: no outgoing server in the config"),
                    },
                });
                c
            }
            Err(e) => {
                log.push(StepLog {
                    source,
                    outcome: format!("{shown}: {e}"),
                });
                None
            }
        },
        Ok(r) => {
            log.push(StepLog {
                source,
                outcome: format!("{shown}: HTTP {}", r.status),
            });
            None
        }
        Err(e) => {
            log.push(StepLog {
                source,
                outcome: format!("{shown}: {e}"),
            });
            None
        }
    }
}

fn exchange_candidate(
    email: &str,
    domain: &str,
    source: Source,
    needs_graph: bool,
    m365: bool,
) -> Candidate {
    let mut c = match (m365, providers::by_id("microsoft365")) {
        (true, Some(p)) => candidate_from_provider(p, email, source),
        _ => guess_candidate(email, domain),
    };
    c.source = source;
    c.confidence = Confidence::Medium;
    c.needs_graph = needs_graph;
    if needs_graph {
        c.imap = None;
        c.smtp = None;
        c.provider_name = format!("Microsoft Exchange ({domain})");
        c.notes = vec![
            "Your organisation's Exchange server doesn't offer IMAP or SMTP, so PatchDrop can't connect to this mailbox directly. Ask your IT department to enable IMAP and SMTP for your mailbox, or send patches with the kernel.org web relay.".into(),
        ];
        c.auth_methods = vec![oauth_option(OAuthProvider::Microsoft)];
    }
    c
}

fn autodiscover(opts: &DiscoveryOptions, email: &str, domain: &str, d: &mut Discovery) {
    // 5a. POX on the domain's own server.
    let url = format!(
        "{}/autodiscover/autodiscover.xml",
        opts.urls.site(&format!("autodiscover.{domain}"))
    );
    let mut exchange_seen = false;
    match opts.http.post(
        &url,
        "text/xml; charset=utf-8",
        &autoconfig::pox_request(email),
        &[],
    ) {
        Ok(r) if r.status == 200 => match autoconfig::parse_pox(&r.body, email) {
            Ok(cfg) => {
                if let Some(c) = candidate_from_config(
                    &cfg,
                    email,
                    domain,
                    Source::AutodiscoverPox,
                    Confidence::Medium,
                ) {
                    d.log.push(StepLog {
                        source: Source::AutodiscoverPox,
                        outcome: format!("{url}: found IMAP/SMTP settings"),
                    });
                    d.candidates.push(c);
                    return;
                }
                if cfg.exchange {
                    d.log.push(StepLog {
                        source: Source::AutodiscoverPox,
                        outcome: format!("{url}: Exchange without IMAP/SMTP"),
                    });
                    d.needs_graph = true;
                    d.candidates.push(exchange_candidate(
                        email,
                        domain,
                        Source::AutodiscoverPox,
                        true,
                        false,
                    ));
                    return;
                }
                d.log.push(StepLog {
                    source: Source::AutodiscoverPox,
                    outcome: format!("{url}: no usable settings"),
                });
            }
            Err(e) => d.log.push(StepLog {
                source: Source::AutodiscoverPox,
                outcome: format!("{url}: {e}"),
            }),
        },
        Ok(r) if r.status == 401 || r.status == 403 => {
            // An Exchange server that wants a password before it says more.
            exchange_seen = true;
            d.log.push(StepLog {
                source: Source::AutodiscoverPox,
                outcome: format!("{url}: HTTP {} (Exchange asks for sign-in)", r.status),
            });
        }
        Ok(r) => d.log.push(StepLog {
            source: Source::AutodiscoverPox,
            outcome: format!("{url}: HTTP {}", r.status),
        }),
        Err(e) => d.log.push(StepLog {
            source: Source::AutodiscoverPox,
            outcome: format!("{url}: {e}"),
        }),
    }
    // 5b. Microsoft's JSON v1 service (sends the address to Microsoft).
    let q = url::form_urlencoded::byte_serialize(email.as_bytes()).collect::<String>();
    let url = format!("{}{q}?Protocol=AutodiscoverV1", opts.urls.autodiscover_v1);
    let shown = format!("{}…", opts.urls.autodiscover_v1);
    match opts.http.get(&url, &[("Accept", "application/json")]) {
        Ok(r) if r.status == 200 => {
            let v: serde_json::Value = serde_json::from_str(&r.body).unwrap_or_default();
            let target = v
                .get("Url")
                .and_then(|u| u.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let host = url::Url::parse(&target)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.to_string()))
                .unwrap_or_default();
            if host.ends_with("outlook.com") || host.ends_with("office365.com") {
                d.log.push(StepLog {
                    source: Source::AutodiscoverV1,
                    outcome: format!("{shown}: Microsoft 365 mailbox"),
                });
                d.candidates.push(exchange_candidate(
                    email,
                    domain,
                    Source::AutodiscoverV1,
                    false,
                    true,
                ));
            } else if !host.is_empty() {
                d.log.push(StepLog {
                    source: Source::AutodiscoverV1,
                    outcome: format!("{shown}: Exchange at {host}"),
                });
                exchange_seen = true;
            } else {
                d.log.push(StepLog {
                    source: Source::AutodiscoverV1,
                    outcome: format!("{shown}: no Exchange mailbox"),
                });
            }
        }
        Ok(r) => d.log.push(StepLog {
            source: Source::AutodiscoverV1,
            outcome: format!("{shown}: HTTP {}", r.status),
        }),
        Err(e) => d.log.push(StepLog {
            source: Source::AutodiscoverV1,
            outcome: format!("{shown}: {e}"),
        }),
    }
    if exchange_seen && d.candidates.is_empty() {
        let mut c = exchange_candidate(email, domain, Source::AutodiscoverPox, false, false);
        c.notes.insert(0, "This looks like a Microsoft Exchange server. If your organisation has IMAP and SMTP turned on, enter the server names from your IT department; otherwise PatchDrop can't connect to this mailbox directly (sending would need Microsoft Graph), and the kernel.org web relay is the way to send patches.".into());
        d.candidates.push(c);
    }
}

fn srv_candidate(
    r: &dyn Resolver,
    email: &str,
    domain: &str,
    log: &mut Vec<StepLog>,
) -> Option<Candidate> {
    // RFC 8314: implicit TLS records first; RFC 6186 STARTTLS records next.
    let look = |name: String, sec: Security, log: &mut Vec<StepLog>| -> Option<Endpoint> {
        match r.srv(&name) {
            Ok(v) => {
                let rec = v.into_iter().next()?;
                if rec.target.is_empty() {
                    log.push(StepLog {
                        source: Source::Srv,
                        outcome: format!("{name}: service explicitly not offered"),
                    });
                    return None;
                }
                log.push(StepLog {
                    source: Source::Srv,
                    outcome: format!("{name}: {}:{}", rec.target, rec.port),
                });
                Some(Endpoint::new(rec.target, rec.port, sec))
            }
            Err(_) => None,
        }
    };
    let imap = look(format!("_imaps._tcp.{domain}"), Security::ImplicitTls, log)
        .or_else(|| look(format!("_imap._tcp.{domain}"), Security::StartTls, log));
    let smtp = look(
        format!("_submissions._tcp.{domain}"),
        Security::ImplicitTls,
        log,
    )
    .or_else(|| {
        look(
            format!("_submission._tcp.{domain}"),
            Security::StartTls,
            log,
        )
    });
    if smtp.is_none() {
        log.push(StepLog {
            source: Source::Srv,
            outcome: format!("no submission SRV records for {domain}"),
        });
        return None;
    }
    let cfg = ParsedConfig {
        display_name: None,
        imap: imap
            .into_iter()
            .map(|e| autoconfig::ServerEntry {
                endpoint: e,
                username: None,
                auth: vec![],
            })
            .collect(),
        smtp: smtp
            .into_iter()
            .map(|e| autoconfig::ServerEntry {
                endpoint: e,
                username: None,
                auth: vec![],
            })
            .collect(),
        exchange: false,
        redirect_addr: None,
    };
    candidate_from_config(&cfg, email, domain, Source::Srv, Confidence::Medium)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::StaticResolver;
    use crate::http::{HttpError, HttpResponse};
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeHttp {
        routes: BTreeMap<String, (u16, String)>,
        hits: Mutex<Vec<String>>,
    }
    impl FakeHttp {
        fn route(mut self, url: &str, status: u16, body: &str) -> Self {
            self.routes
                .insert(url.to_string(), (status, body.to_string()));
            self
        }
        fn hits(&self) -> Vec<String> {
            self.hits.lock().unwrap().clone()
        }
        fn answer(&self, url: &str) -> Result<HttpResponse, HttpError> {
            self.hits.lock().unwrap().push(url.to_string());
            match self.routes.get(url) {
                Some((s, b)) => Ok(HttpResponse {
                    status: *s,
                    body: b.clone(),
                }),
                None => Ok(HttpResponse {
                    status: 404,
                    body: String::new(),
                }),
            }
        }
    }
    impl Fetcher for FakeHttp {
        fn get(&self, url: &str, _: &[(&str, &str)]) -> Result<HttpResponse, HttpError> {
            self.answer(url)
        }
        fn post(
            &self,
            url: &str,
            _: &str,
            _: &str,
            _: &[(&str, &str)],
        ) -> Result<HttpResponse, HttpError> {
            self.answer(url)
        }
    }

    #[test]
    fn known_domain_makes_no_requests() {
        let r = StaticResolver::new();
        let h = FakeHttp::default();
        let d = discover("jane@icloud.com", &DiscoveryOptions::new(&r, &h));
        assert!(h.hits().is_empty());
        let c = &d.candidates[0];
        assert_eq!(c.source, Source::KnownDomain);
        assert_eq!(c.provider.as_deref(), Some("icloud"));
        assert_eq!(c.login.as_deref(), Some("jane@icloud.com"));
        assert_eq!(c.imap.as_ref().unwrap().host, "imap.mail.me.com");
        assert_eq!(d.candidates.last().unwrap().source, Source::Guess);
    }

    #[test]
    fn icloud_custom_domain_via_mx() {
        let r = StaticResolver::new()
            .with_mx("example.dev", 10, "mx01.mail.icloud.com")
            .with_mx("example.dev", 10, "mx02.mail.icloud.com");
        let h = FakeHttp::default();
        let d = discover("jane@example.dev", &DiscoveryOptions::new(&r, &h));
        let c = &d.candidates[0];
        assert_eq!(c.source, Source::Mx);
        assert_eq!(c.provider.as_deref(), Some("icloud"));
        assert!(c.custom_domain);
        assert_eq!(c.login, None, "must ask for the primary iCloud address");
        assert!(
            c.login_hint.contains("primary iCloud Mail address"),
            "{}",
            c.login_hint
        );
        assert_eq!(c.identity.kind, SendAsKind::CustomDomain);
        assert_eq!(
            c.smtp.as_ref().unwrap(),
            &Endpoint::new("smtp.mail.me.com", 587, Security::StartTls)
        );
        assert!(h.hits().is_empty());
        let a = c
            .to_account(
                "id1",
                "Jane Doe",
                Some("jane@icloud.com"),
                AuthMethod::AppPassword,
            )
            .unwrap();
        assert_eq!(a.login, "jane@icloud.com");
        assert_eq!(a.identities[0].email, "jane@example.dev");
        assert_eq!(a.identities[0].name, "Jane Doe");
        assert!(c
            .to_account("id1", "J", None, AuthMethod::AppPassword)
            .is_none());
    }

    #[test]
    fn workspace_and_m365_and_zoho_custom_domains() {
        let r = StaticResolver::new()
            .with_mx("corp.example", 1, "smtp.google.com")
            .with_mx("ms.example", 0, "ms-example.mail.protection.outlook.com")
            .with_mx("z.example", 10, "mx.zoho.com");
        let h = FakeHttp::default();
        let o = DiscoveryOptions::new(&r, &h);
        let g = discover("a@corp.example", &o);
        assert_eq!(
            g.candidates[0].provider.as_deref(),
            Some("google-workspace")
        );
        assert!(matches!(
            g.candidates[0].auth_methods[0].method,
            AuthMethod::OAuth2 {
                provider: OAuthProvider::Google
            }
        ));
        let m = discover("a@ms.example", &o);
        assert_eq!(m.candidates[0].provider.as_deref(), Some("microsoft365"));
        assert_eq!(
            m.candidates[0].smtp.as_ref().unwrap().host,
            "smtp.office365.com"
        );
        let z = discover("a@z.example", &o);
        assert_eq!(
            z.candidates[0].imap.as_ref().unwrap().host,
            "imappro.zoho.com"
        );
    }

    #[test]
    fn ispdb_then_autoconfig_then_srv() {
        let xml = r#"<clientConfig version="1.1"><emailProvider id="x"><displayName>X Mail</displayName>
<incomingServer type="imap"><hostname>imap.x.example</hostname><port>143</port><socketType>STARTTLS</socketType><username>%EMAILLOCALPART%</username></incomingServer>
<outgoingServer type="smtp"><hostname>smtp.x.example</hostname><port>465</port><socketType>SSL</socketType><username>%EMAILLOCALPART%</username></outgoingServer>
</emailProvider></clientConfig>"#;
        let r = StaticResolver::new();
        let h = FakeHttp::default().route("https://ispdb.test/v1.1/x.example", 200, xml);
        let mut o = DiscoveryOptions::new(&r, &h);
        o.urls.ispdb = "https://ispdb.test/v1.1/".into();
        let d = discover("bob@x.example", &o);
        assert_eq!(d.candidates[0].source, Source::Ispdb);
        assert_eq!(d.candidates[0].login.as_deref(), Some("bob"));
        assert_eq!(d.candidates[0].provider_name, "X Mail");
        assert_eq!(h.hits().len(), 1);

        // Domain autoconfig with the address in the query.
        let h = FakeHttp::default().route(
            "https://site.test/autoconfig.y.example/mail/config-v1.1.xml?emailaddress=bob%2Btag%40y.example",
            200,
            &xml.replace("x.example", "y.example"),
        );
        let mut o = DiscoveryOptions::new(&r, &h);
        o.urls.ispdb = "https://ispdb.test/".into();
        o.urls.site_override = Some("https://site.test".into());
        let d = discover("bob+tag@y.example", &o);
        assert_eq!(d.candidates[0].source, Source::Autoconfig);
        assert_eq!(d.candidates[0].identity.kind, SendAsKind::PlusAddress);

        // SRV only.
        let r = StaticResolver::new()
            .with_srv("_submissions._tcp.z.example", 0, 1, 465, "mail.z.example.")
            .with_srv("_imaps._tcp.z.example", 0, 1, 993, ".")
            .with_srv("_imap._tcp.z.example", 0, 1, 143, "mail.z.example");
        let h = FakeHttp::default();
        let mut o = DiscoveryOptions::new(&r, &h);
        o.use_http = false;
        let d = discover("c@z.example", &o);
        let c = &d.candidates[0];
        assert_eq!(c.source, Source::Srv);
        assert_eq!(
            c.imap.as_ref().unwrap(),
            &Endpoint::new("mail.z.example", 143, Security::StartTls)
        );
        assert_eq!(
            c.smtp.as_ref().unwrap(),
            &Endpoint::new("mail.z.example", 465, Security::ImplicitTls)
        );
    }

    #[test]
    fn exchange_without_imap_needs_graph() {
        let pox = r#"<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006"><Response xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a"><Account><Action>settings</Action><Protocol><Type>EXCH</Type><Server>ex1</Server></Protocol><Protocol><Type>EXPR</Type><Server>owa.e.example</Server></Protocol></Account></Response></Autodiscover>"#;
        let r = StaticResolver::new();
        let h = FakeHttp::default().route(
            "https://s.test/autodiscover.e.example/autodiscover/autodiscover.xml",
            200,
            pox,
        );
        let mut o = DiscoveryOptions::new(&r, &h);
        o.urls.site_override = Some("https://s.test".into());
        o.urls.ispdb = "https://ispdb.test/".into();
        let d = discover("x@e.example", &o);
        assert!(d.needs_graph);
        assert!(d.candidates[0].needs_graph);
        assert!(d.candidates[0].smtp.is_none());
        assert!(d.candidates[0].notes[0].contains("doesn't offer IMAP or SMTP"));
    }

    #[test]
    fn autodiscover_v1_detects_m365() {
        let r = StaticResolver::new();
        let h = FakeHttp::default().route(
            "https://ad.test/v1.0/x%40m.example?Protocol=AutodiscoverV1",
            200,
            r#"{"Protocol":"AutodiscoverV1","Url":"https://autodiscover-s.outlook.com/Autodiscover/Autodiscover.xml"}"#,
        );
        let mut o = DiscoveryOptions::new(&r, &h);
        o.urls.site_override = Some("https://s.test".into());
        o.urls.ispdb = "https://ispdb.test/".into();
        o.urls.autodiscover_v1 = "https://ad.test/v1.0/".into();
        let d = discover("x@m.example", &o);
        assert_eq!(d.candidates[0].source, Source::AutodiscoverV1);
        assert_eq!(d.candidates[0].provider.as_deref(), Some("microsoft365"));
        assert!(!d.needs_graph);
    }

    #[test]
    fn nothing_found_gives_guess_and_bad_address_error() {
        let r = StaticResolver::new().with_failure("n.example", "offline");
        let h = FakeHttp::default();
        let mut o = DiscoveryOptions::new(&r, &h);
        o.use_http = false;
        let d = discover("a@n.example", &o);
        assert_eq!(d.candidates.len(), 1);
        assert_eq!(d.candidates[0].source, Source::Guess);
        assert_eq!(
            d.candidates[0].imap.as_ref().unwrap().host,
            "imap.n.example"
        );
        assert!(!d.manual_hints.is_empty());
        let bad = discover("not an address", &o);
        assert!(bad
            .error
            .unwrap()
            .contains("doesn't look like an email address"));
        assert!(bad.candidates.is_empty());
    }

    #[test]
    fn oauth_reported_unavailable_without_client_id() {
        let r = StaticResolver::new();
        let h = FakeHttp::default();
        let d = discover("a@gmail.com", &DiscoveryOptions::new(&r, &h));
        let o = &d.candidates[0].auth_methods[0];
        assert!(matches!(o.method, AuthMethod::OAuth2 { .. }));
        if option_env!("PATCHDROP_OAUTH_GOOGLE_CLIENT_ID").is_none() {
            assert!(!o.available);
            assert!(o.reason.as_ref().unwrap().contains("app password"));
        }
        assert!(d.candidates[0].auth_methods[1].available);
    }
}
