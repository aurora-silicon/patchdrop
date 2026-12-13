//! Step-by-step connection diagnostics for IMAP and SMTP.
//!
//! Each probe runs DNS → TCP → TLS → greeting/capabilities (+STARTTLS) →
//! sign-in, and for SMTP a send-as check (`MAIL FROM` + `RCPT TO` to the
//! user's own address, then `RSET` and `QUIT`). A probe never sends `DATA`,
//! so nothing can ever be delivered by it.
//!
//! Every failure carries a plain-English [`ProbeFailure::message`] for the
//! main UI and a redacted [`ProbeFailure::detail`] for "Show details".
//! Passwords and tokens never appear in either, nor in the transcript or any
//! `Debug` output.

use crate::cert::{describe, CertInfo};
use crate::dns::{DnsError, Resolver};
use crate::model::{Endpoint, Security};
use crate::providers::{self, Provider};
use crate::secret::{Redactor, Secret};
use crate::tls;
use crate::wire::{Conn, TlsFailure};
use base64::Engine;
use serde::Serialize;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

/// What to sign in with.
#[derive(Debug, Clone)]
pub enum Credential {
    /// Password, app password or Bridge password (AUTH PLAIN / LOGIN).
    Password(Secret),
    /// An OAuth2 access token (XOAUTH2).
    OAuth2Token(Secret),
    /// Do not sign in; only check that the server is reachable and secure.
    None,
}

impl Credential {
    fn secret(&self) -> Option<&Secret> {
        match self {
            Self::Password(s) | Self::OAuth2Token(s) => Some(s),
            Self::None => None,
        }
    }
}

/// Knobs for a probe.
pub struct ProbeOptions<'a> {
    /// DNS resolver (use [`crate::SystemResolver`] in the app).
    pub resolver: &'a dyn Resolver,
    /// Timeout for connecting and for each server reply.
    pub timeout: Duration,
    /// Extra trusted CA certificates (DER). Normally empty.
    pub extra_roots: Vec<Vec<u8>>,
    /// Trust the operating system's certificate store as well as the Mozilla
    /// bundle. True by default.
    pub use_system_roots: bool,
    /// Provider id to word messages for; detected from the host if `None`.
    pub provider: Option<String>,
}

impl<'a> ProbeOptions<'a> {
    /// Defaults: 15 s timeout, system + Mozilla roots.
    pub fn new(resolver: &'a dyn Resolver) -> Self {
        Self {
            resolver,
            timeout: Duration::from_secs(15),
            extra_roots: Vec::new(),
            use_system_roots: true,
            provider: None,
        }
    }
}

/// One stage of a probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    /// Look up the server name.
    Dns,
    /// Open the TCP connection.
    Tcp,
    /// TLS handshake and certificate check.
    Tls,
    /// Server greeting and capabilities (CAPABILITY / EHLO).
    Greeting,
    /// STARTTLS upgrade.
    StartTls,
    /// Sign in.
    Auth,
    /// SMTP only: is the From address accepted?
    SendAs,
    /// Polite goodbye (LOGOUT / RSET + QUIT).
    Close,
}

/// The result of one step.
#[derive(Debug, Clone, Serialize)]
pub struct StepResult {
    /// Which step.
    pub step: Step,
    /// Whether it worked.
    pub ok: bool,
    /// Plain-English summary.
    pub message: String,
}

/// The category of a failure, for UI decisions (e.g. show a trust prompt).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    /// Unencrypted connection to a server that is not on this computer.
    PlainRefused,
    /// The host name does not exist.
    DnsNotFound,
    /// DNS lookup failed (offline?).
    DnsFailed,
    /// Connection refused.
    ConnectRefused,
    /// No answer in time.
    Timeout,
    /// Network unreachable or other connect error.
    ConnectFailed,
    /// The certificate is not trusted; [`ProbeFailure::certificate`] holds
    /// it for a trust prompt.
    CertUntrusted,
    /// The certificate differs from the one the user trusted.
    CertChanged,
    /// TLS could not be set up (often: wrong security setting for the port).
    TlsFailed,
    /// STARTTLS was required but the server does not offer it.
    NoStartTls,
    /// The server did not speak the expected protocol.
    Protocol,
    /// The server refused the connection in its greeting.
    ServerRefused,
    /// No sign-in method in common.
    AuthUnsupported,
    /// User name or password refused.
    AuthRejected,
    /// OAuth token refused or expired.
    OAuthRejected,
    /// The From address may not be used with this account.
    SendAsRejected,
    /// The server answered something unexpected after sign-in.
    ServerError,
}

/// Why a probe stopped.
#[derive(Debug, Clone, Serialize)]
pub struct ProbeFailure {
    /// Step that failed.
    pub step: Step,
    /// Category.
    pub kind: FailureKind,
    /// What to tell the user, in plain English, with the fix.
    pub message: String,
    /// Technical detail for "Show details" (redacted, never contains secrets).
    pub detail: String,
    /// For [`FailureKind::CertUntrusted`] / [`FailureKind::CertChanged`]:
    /// the certificate to show in the trust prompt.
    pub certificate: Option<CertInfo>,
}

/// Everything a probe found out.
#[derive(Debug, Clone, Serialize)]
pub struct ProbeReport {
    /// `imap` or `smtp`.
    pub protocol: &'static str,
    /// The endpoint probed.
    pub endpoint: Endpoint,
    /// Steps in order; the last one failed if [`ProbeReport::failure`] is set.
    pub steps: Vec<StepResult>,
    /// Why it stopped, if it did.
    pub failure: Option<ProbeFailure>,
    /// The server certificate, when TLS was used.
    pub certificate: Option<CertInfo>,
    /// Capabilities / EHLO keywords as the server sent them.
    pub capabilities: Vec<String>,
    /// SASL mechanisms the server offers.
    pub auth_mechanisms: Vec<String>,
    /// The username that authenticated (may differ from the input login when
    /// iCloud password auth falls back to the bare name part).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_login: Option<String>,
    /// Redacted protocol transcript.
    pub transcript: Vec<String>,
}

impl ProbeReport {
    /// True if every step worked.
    pub fn ok(&self) -> bool {
        self.failure.is_none()
    }
}

struct Ctx<'a> {
    ep: &'a Endpoint,
    opts: &'a ProbeOptions<'a>,
    provider: Option<&'static Provider>,
    redactor: Redactor,
    report: ProbeReport,
    login: String,
}

type Fail = Box<ProbeFailure>;

impl Ctx<'_> {
    fn ok(&mut self, step: Step, message: impl Into<String>) {
        self.report.steps.push(StepResult {
            step,
            ok: true,
            message: message.into(),
        });
    }
    fn fail(
        &self,
        step: Step,
        kind: FailureKind,
        message: String,
        detail: impl AsRef<str>,
    ) -> Fail {
        Box::new(ProbeFailure {
            step,
            kind,
            message,
            detail: self.redactor.redact(detail.as_ref()),
            certificate: None,
        })
    }
    fn host(&self) -> &str {
        &self.ep.host
    }
    fn is_bridge(&self) -> bool {
        self.provider.map(|p| p.id) == Some("proton") && self.ep.is_loopback()
    }
    fn finish(mut self, conn: Option<Conn>, r: Result<(), Fail>) -> ProbeReport {
        if let Some(c) = conn {
            self.report.transcript = c.transcript;
        }
        if let Err(f) = r {
            self.report.steps.push(StepResult {
                step: f.step,
                ok: false,
                message: f.message.clone(),
            });
            self.report.failure = Some(*f);
        }
        self.report
    }
}

fn new_ctx<'a>(
    protocol: &'static str,
    ep: &'a Endpoint,
    login: &str,
    cred: &Credential,
    opts: &'a ProbeOptions<'a>,
) -> Ctx<'a> {
    let provider = opts
        .provider
        .as_deref()
        .and_then(providers::by_id)
        .or_else(|| providers::by_server(&ep.host, ep.port));
    let mut redactor = Redactor::new();
    if let Some(s) = cred.secret() {
        redactor.add(s.expose());
        let b64 = base64::engine::general_purpose::STANDARD;
        redactor.add(&b64.encode(format!("\0{login}\0{}", s.expose())));
        if provider.map(|p| p.id) == Some("icloud") {
            if let Some(bare) = icloud_local_part(login) {
                redactor.add(&b64.encode(format!("\0{bare}\0{}", s.expose())));
            }
        }
        redactor.add(&b64.encode(xoauth2_raw(login, s.expose())));
    }
    Ctx {
        ep,
        opts,
        provider,
        redactor,
        login: login.to_string(),
        report: ProbeReport {
            protocol,
            endpoint: ep.clone(),
            steps: Vec::new(),
            failure: None,
            certificate: None,
            capabilities: Vec::new(),
            auth_mechanisms: Vec::new(),
            accepted_login: None,
            transcript: Vec::new(),
        },
    }
}

fn xoauth2_raw(login: &str, token: &str) -> String {
    format!("user={login}\x01auth=Bearer {token}\x01\x01")
}

// ---------------------------------------------------------------- connect

fn connect(cx: &mut Ctx) -> Result<Conn, Fail> {
    let ep = cx.ep;
    if ep.security == Security::Plain && !ep.is_loopback() {
        return Err(cx.fail(
            Step::Dns,
            FailureKind::PlainRefused,
            format!(
                "PatchDrop won't connect to {} without encryption: your password and mail would cross the network readable by anyone. Choose SSL/TLS or STARTTLS. Unencrypted connections are only allowed to a server on this computer, such as Proton Mail Bridge.",
                ep.host
            ),
            "security = plain on a non-loopback host",
        ));
    }
    let addrs: Vec<IpAddr> = match cx.opts.resolver.ip(&ep.host) {
        Ok(a) => a,
        Err(DnsError::NotFound) => {
            return Err(cx.fail(
                Step::Dns,
                FailureKind::DnsNotFound,
                format!(
                    "The server name \"{}\" doesn't exist. Check the spelling of the server name.",
                    ep.host
                ),
                format!("no A/AAAA records for {}", ep.host),
            ))
        }
        Err(DnsError::Failed(e)) => {
            let msg = format!(
                "PatchDrop couldn't look up \"{}\". Check your internet connection.",
                ep.host
            );
            return Err(cx.fail(Step::Dns, FailureKind::DnsFailed, msg, e));
        }
    };
    if ep.security == Security::Plain && !addrs.iter().all(|a| a.is_loopback()) {
        return Err(cx.fail(
            Step::Dns,
            FailureKind::PlainRefused,
            format!("\"{}\" points to another computer, so PatchDrop won't use it without encryption. Choose SSL/TLS or STARTTLS.", ep.host),
            format!("plain security but {} resolves to {addrs:?}", ep.host),
        ));
    }
    cx.ok(
        Step::Dns,
        format!(
            "Found {} ({}).",
            ep.host,
            addrs
                .iter()
                .map(|a| a.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    );

    let mut last_err = None;
    let mut tcp = None;
    for ip in &addrs {
        match TcpStream::connect_timeout(&SocketAddr::new(*ip, ep.port), cx.opts.timeout) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let Some(tcp) = tcp else {
        let e = last_err.unwrap_or_else(|| std::io::Error::other("no address"));
        let (kind, message) = match e.kind() {
            std::io::ErrorKind::ConnectionRefused if cx.is_bridge() => (
                FailureKind::ConnectRefused,
                "Proton Mail Bridge doesn't seem to be running on this computer. Open the Bridge app, make sure you are signed in there, and try again.".to_string(),
            ),
            std::io::ErrorKind::ConnectionRefused => (
                FailureKind::ConnectRefused,
                format!(
                    "{} is reachable but isn't accepting connections on port {}. Check the port number ({}).",
                    ep.host,
                    ep.port,
                    port_hint(cx.report.protocol)
                ),
            ),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => (
                FailureKind::Timeout,
                format!(
                    "{} didn't answer on port {}. A firewall or your network may be blocking it (some networks block mail ports), or the port is wrong ({}).",
                    ep.host,
                    ep.port,
                    port_hint(cx.report.protocol)
                ),
            ),
            _ => (
                FailureKind::ConnectFailed,
                format!("PatchDrop couldn't reach {} on port {}. Check your internet connection.", ep.host, ep.port),
            ),
        };
        return Err(cx.fail(Step::Tcp, kind, message, e.to_string()));
    };
    let _ = tcp.set_read_timeout(Some(cx.opts.timeout));
    let _ = tcp.set_write_timeout(Some(cx.opts.timeout));
    let _ = tcp.set_nodelay(true);
    cx.ok(Step::Tcp, format!("Connected to port {}.", ep.port));
    let mut conn = Conn::plain(tcp, cx.redactor.clone());
    if ep.security == Security::ImplicitTls {
        tls_upgrade(cx, &mut conn, Step::Tls)?;
    }
    Ok(conn)
}

fn port_hint(protocol: &str) -> &'static str {
    if protocol == "imap" {
        "incoming mail is usually 993 with SSL/TLS, or 143 with STARTTLS"
    } else {
        "outgoing mail is usually 465 with SSL/TLS, or 587 with STARTTLS"
    }
}

fn tls_upgrade(cx: &mut Ctx, conn: &mut Conn, step: Step) -> Result<(), Fail> {
    let ep = cx.ep;
    let (cfg, seen) = tls::client_config(
        ep.trusted_cert_sha256.as_deref(),
        &cx.opts.extra_roots,
        cx.opts.use_system_roots,
    )
    .map_err(|e| {
        cx.fail(
            step,
            FailureKind::TlsFailed,
            "PatchDrop couldn't prepare a secure connection.".into(),
            e,
        )
    })?;
    let name = tls::server_name(&ep.host).map_err(|e| {
        cx.fail(
            step,
            FailureKind::TlsFailed,
            format!("\"{}\" is not a valid server name.", ep.host),
            e,
        )
    })?;
    let r = conn.start_tls(cfg, name);
    let seen = seen.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let cert = seen.leaf.as_deref().map(describe);
    cx.report.certificate = cert.clone();
    match r {
        Ok(()) => {
            let msg = if seen.pinned_ok {
                "Secure connection set up with the certificate you trusted.".to_string()
            } else {
                "Secure connection set up; the certificate is valid.".to_string()
            };
            cx.ok(step, msg);
            Ok(())
        }
        Err(TlsFailure::Rustls(rustls::Error::InvalidCertificate(ce))) => {
            if seen.pin_mismatch {
                let mut f = cx.fail(
                    step,
                    FailureKind::CertChanged,
                    format!(
                        "The security certificate of {} has changed since you trusted it. That happens when a server is reinstalled (or Proton Mail Bridge is reset), but it can also mean someone is intercepting the connection. Only trust the new certificate if you know why it changed.",
                        ep.host
                    ),
                    format!("pinned fingerprint mismatch; presented {}", cert.as_ref().map(|c| c.sha256.as_str()).unwrap_or("?")),
                );
                f.certificate = cert;
                return Err(f);
            }
            let why = match &ce {
                rustls::CertificateError::Expired
                | rustls::CertificateError::ExpiredContext { .. } => "it has expired",
                rustls::CertificateError::NotValidForName
                | rustls::CertificateError::NotValidForNameContext { .. } => {
                    "it was issued for a different server name"
                }
                rustls::CertificateError::UnknownIssuer => {
                    if cert.as_ref().is_some_and(|c| c.self_signed) {
                        "it was made by the server itself (self-signed), not by a trusted authority"
                    } else {
                        "it wasn't issued by an authority this computer trusts"
                    }
                }
                _ => "it couldn't be verified",
            };
            let message = if cx.is_bridge() {
                "Proton Mail Bridge uses its own security certificate. Check that the fingerprint below matches the one in Bridge (Settings > Export TLS certificates), then choose Trust to continue.".to_string()
            } else {
                format!(
                    "The security certificate of {} isn't trusted: {why}. If this is your own server, check that the fingerprint below matches your server's certificate, then choose Trust. If you didn't set this server up yourself, don't continue.",
                    ep.host
                )
            };
            let mut f = cx.fail(
                step,
                FailureKind::CertUntrusted,
                message,
                format!("certificate error: {ce:?}"),
            );
            f.certificate = cert;
            Err(f)
        }
        Err(TlsFailure::Rustls(e)) => Err(cx.fail(
            step,
            FailureKind::TlsFailed,
            tls_mismatch_message(cx),
            format!("TLS error: {e}"),
        )),
        Err(TlsFailure::Io(e)) => Err(cx.fail(
            step,
            FailureKind::TlsFailed,
            tls_mismatch_message(cx),
            format!("TLS handshake: {e}"),
        )),
    }
}

fn tls_mismatch_message(cx: &Ctx) -> String {
    let ep = cx.ep;
    match ep.security {
        Security::ImplicitTls => format!(
            "PatchDrop couldn't set up a secure connection with {} on port {}. The server may expect STARTTLS on this port instead of SSL/TLS ({}).",
            ep.host, ep.port, port_hint(cx.report.protocol)
        ),
        _ => format!(
            "PatchDrop couldn't set up a secure connection with {} after STARTTLS. Check the security setting and port ({}).",
            ep.host, port_hint(cx.report.protocol)
        ),
    }
}

fn read(cx: &Ctx, conn: &mut Conn, step: Step) -> Result<String, Fail> {
    conn.read_line().map_err(|e| io_fail(cx, step, e))
}

fn write(
    cx: &Ctx,
    conn: &mut Conn,
    step: Step,
    line: &str,
    shown: Option<&str>,
) -> Result<(), Fail> {
    conn.write_line(line, shown)
        .map_err(|e| io_fail(cx, step, e))
}

fn io_fail(cx: &Ctx, step: Step, e: std::io::Error) -> Fail {
    let timeout = matches!(
        e.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    );
    let kind = if timeout {
        FailureKind::Timeout
    } else {
        FailureKind::Protocol
    };
    let msg = if step == Step::Greeting && cx.ep.security != Security::ImplicitTls {
        // The classic mix-up: STARTTLS/plain chosen for an SSL/TLS port.
        format!(
            "{} {} on port {}. It probably expects SSL/TLS on this port instead of {} ({}).",
            cx.host(),
            if timeout {
                "accepted the connection but said nothing"
            } else {
                "closed the connection right away"
            },
            cx.ep.port,
            if cx.ep.security == Security::StartTls {
                "STARTTLS"
            } else {
                "no encryption"
            },
            port_hint(cx.report.protocol)
        )
    } else if timeout {
        format!("{} stopped answering. Try again in a moment.", cx.host())
    } else {
        format!(
            "The connection to {} was closed unexpectedly. Check the server name, port and security setting.",
            cx.host()
        )
    };
    cx.fail(step, kind, msg, e.to_string())
}

// ------------------------------------------------------------------- IMAP

/// Check an IMAP account step by step. Signs in (unless `secret` is
/// [`Credential::None`]) and logs out; reads no mail.
pub fn probe_imap(
    ep: &Endpoint,
    login: &str,
    secret: &Credential,
    opts: &ProbeOptions,
) -> ProbeReport {
    let mut cx = new_ctx("imap", ep, login, secret, opts);
    let mut conn = match connect(&mut cx) {
        Ok(c) => c,
        Err(f) => return cx.finish(None, Err(f)),
    };
    let r = imap_session(&mut cx, &mut conn, secret);
    conn.close();
    cx.finish(Some(conn), r)
}

struct Imap {
    tag: u32,
}

impl Imap {
    fn next_tag(&mut self) -> String {
        self.tag += 1;
        format!("p{}", self.tag)
    }
}

/// Read untagged lines until the tagged completion; returns (untagged, tagged line).
fn imap_until_tagged(
    cx: &Ctx,
    conn: &mut Conn,
    step: Step,
    tag: &str,
) -> Result<(Vec<String>, String), Fail> {
    let mut untagged = Vec::new();
    loop {
        let l = read(cx, conn, step)?;
        if l.starts_with(&format!("{tag} ")) {
            return Ok((untagged, l[tag.len() + 1..].to_string()));
        }
        untagged.push(l);
    }
}

fn parse_imap_caps(line: &str) -> Option<Vec<String>> {
    let up = line.to_ascii_uppercase();
    let idx = up.find("CAPABILITY ")?;
    let rest = &line[idx + "CAPABILITY ".len()..];
    let rest = rest.split(']').next().unwrap_or(rest);
    Some(rest.split_whitespace().map(|s| s.to_string()).collect())
}

fn imap_capability(
    cx: &mut Ctx,
    conn: &mut Conn,
    im: &mut Imap,
    step: Step,
) -> Result<Vec<String>, Fail> {
    let tag = im.next_tag();
    write(cx, conn, step, &format!("{tag} CAPABILITY"), None)?;
    let (untagged, done) = imap_until_tagged(cx, conn, step, &tag)?;
    if !done.to_ascii_uppercase().starts_with("OK") {
        return Err(cx.fail(
            step,
            FailureKind::Protocol,
            format!("{} didn't answer like an IMAP server.", cx.host()),
            done,
        ));
    }
    Ok(untagged
        .iter()
        .find_map(|l| l.starts_with("* ").then(|| parse_imap_caps(l)).flatten())
        .unwrap_or_default())
}

fn has_cap(caps: &[String], c: &str) -> bool {
    caps.iter().any(|x| x.eq_ignore_ascii_case(c))
}

fn imap_quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn imap_session(cx: &mut Ctx, conn: &mut Conn, cred: &Credential) -> Result<(), Fail> {
    let mut im = Imap { tag: 0 };
    let greet = read(cx, conn, Step::Greeting)?;
    let up = greet.to_ascii_uppercase();
    if up.starts_with("* BYE") {
        return Err(cx.fail(
            Step::Greeting,
            FailureKind::ServerRefused,
            format!("{} refused the connection. It may be busy or blocking your network; try again later.", cx.host()),
            greet,
        ));
    }
    if !(up.starts_with("* OK") || up.starts_with("* PREAUTH")) {
        return Err(cx.fail(
            Step::Greeting,
            FailureKind::Protocol,
            format!("{} on port {} doesn't look like an incoming (IMAP) mail server. Check the server name and port.", cx.host(), cx.ep.port),
            greet,
        ));
    }
    let mut caps = match parse_imap_caps(&greet) {
        Some(c) => c,
        None => imap_capability(cx, conn, &mut im, Step::Greeting)?,
    };
    cx.ok(
        Step::Greeting,
        "The server answered as an IMAP mail server.",
    );

    if cx.ep.security == Security::StartTls {
        if !has_cap(&caps, "STARTTLS") {
            return Err(cx.fail(
                Step::StartTls,
                FailureKind::NoStartTls,
                format!("{} doesn't offer encryption (STARTTLS) on port {}, so PatchDrop won't send your password to it. Try SSL/TLS on port 993.", cx.host(), cx.ep.port),
                format!("capabilities: {}", caps.join(" ")),
            ));
        }
        let tag = im.next_tag();
        write(cx, conn, Step::StartTls, &format!("{tag} STARTTLS"), None)?;
        let (_, done) = imap_until_tagged(cx, conn, Step::StartTls, &tag)?;
        if !done.to_ascii_uppercase().starts_with("OK") {
            return Err(cx.fail(
                Step::StartTls,
                FailureKind::NoStartTls,
                format!(
                    "{} refused to switch to an encrypted connection.",
                    cx.host()
                ),
                done,
            ));
        }
        if conn.has_buffered() {
            return Err(cx.fail(
                Step::StartTls,
                FailureKind::TlsFailed,
                format!("{} sent unexpected data while switching to encryption. PatchDrop stopped to keep your password safe.", cx.host()),
                "bytes after STARTTLS OK (possible STARTTLS injection)",
            ));
        }
        tls_upgrade(cx, conn, Step::StartTls)?;
        caps = imap_capability(cx, conn, &mut im, Step::StartTls)?;
    }
    cx.report.capabilities = caps.clone();
    cx.report.auth_mechanisms = caps
        .iter()
        .filter_map(|c| {
            c.get(..5)
                .filter(|p| p.eq_ignore_ascii_case("AUTH="))
                .map(|_| c[5..].to_ascii_uppercase())
        })
        .collect();

    if !matches!(cred, Credential::None) {
        imap_auth(cx, conn, &mut im, cred, &caps)?;
    }

    let tag = im.next_tag();
    let _ = write(cx, conn, Step::Close, &format!("{tag} LOGOUT"), None);
    let _ = imap_until_tagged(cx, conn, Step::Close, &tag);
    Ok(())
}

fn is_icloud_mail_domain(login: &str) -> bool {
    let trimmed = login.trim();
    match trimmed.rsplit_once('@') {
        Some((_, domain)) => matches!(
            domain.to_ascii_lowercase().as_str(),
            "icloud.com" | "me.com" | "mac.com"
        ),
        None => true,
    }
}

fn icloud_local_part(login: &str) -> Option<&str> {
    let (local, domain) = login.trim().rsplit_once('@')?;
    if local.is_empty() {
        return None;
    }
    match domain.to_ascii_lowercase().as_str() {
        "icloud.com" | "me.com" | "mac.com" => Some(local),
        _ => None,
    }
}

fn imap_auth(
    cx: &mut Ctx,
    conn: &mut Conn,
    im: &mut Imap,
    cred: &Credential,
    caps: &[String],
) -> Result<(), Fail> {
    let login = cx.login.clone();
    match imap_auth_once(cx, conn, im, cred, caps, &login)? {
        Ok(()) => {
            cx.report.accepted_login = Some(login.clone());
            cx.ok(Step::Auth, format!("Signed in as {login}."));
            Ok(())
        }
        Err(first_done) => {
            if cx.provider.map(|p| p.id) == Some("icloud")
                && matches!(cred, Credential::Password(_))
            {
                if let Some(bare) = icloud_local_part(&login) {
                    if let Ok(Ok(())) = imap_auth_once(cx, conn, im, cred, caps, bare) {
                        cx.report.accepted_login = Some(bare.to_string());
                        cx.ok(Step::Auth, format!("Signed in as {bare}."));
                        return Ok(());
                    }
                }
            }
            Err(auth_rejected(cx, cred, &first_done))
        }
    }
}

fn imap_auth_once(
    cx: &mut Ctx,
    conn: &mut Conn,
    im: &mut Imap,
    cred: &Credential,
    caps: &[String],
    login: &str,
) -> Result<Result<(), String>, Fail> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let sasl_ir = has_cap(caps, "SASL-IR");
    let tag = im.next_tag();
    let (mech, blob) = match cred {
        Credential::OAuth2Token(t) => {
            if !has_cap(caps, "AUTH=XOAUTH2") {
                return Err(auth_unsupported(cx, "XOAUTH2", caps));
            }
            ("XOAUTH2", b64.encode(xoauth2_raw(login, t.expose())))
        }
        Credential::Password(p) => {
            if has_cap(caps, "AUTH=PLAIN") {
                ("PLAIN", b64.encode(format!("\0{login}\0{}", p.expose())))
            } else if !has_cap(caps, "LOGINDISABLED") {
                ("LOGIN", String::new())
            } else {
                return Err(auth_unsupported(cx, "PLAIN or LOGIN", caps));
            }
        }
        Credential::None => return Ok(Ok(())),
    };
    let done = if mech == "LOGIN" {
        let Credential::Password(p) = cred else {
            unreachable!()
        };
        write(
            cx,
            conn,
            Step::Auth,
            &format!(
                "{tag} LOGIN {} {}",
                imap_quote(login),
                imap_quote(p.expose())
            ),
            Some(&format!("{tag} LOGIN {} ********", imap_quote(login))),
        )?;
        imap_until_tagged(cx, conn, Step::Auth, &tag)?.1
    } else {
        if sasl_ir {
            write(
                cx,
                conn,
                Step::Auth,
                &format!("{tag} AUTHENTICATE {mech} {blob}"),
                Some(&format!("{tag} AUTHENTICATE {mech} ********")),
            )?;
        } else {
            write(
                cx,
                conn,
                Step::Auth,
                &format!("{tag} AUTHENTICATE {mech}"),
                None,
            )?;
            let l = read(cx, conn, Step::Auth)?;
            if !l.starts_with('+') {
                return Err(cx.fail(
                    Step::Auth,
                    FailureKind::Protocol,
                    format!("{} didn't accept the sign-in request.", cx.host()),
                    l,
                ));
            }
            write(cx, conn, Step::Auth, &blob, Some("********"))?;
        }
        let mut extra = String::new();
        loop {
            let l = read(cx, conn, Step::Auth)?;
            if let Some(rest) = l.strip_prefix('+') {
                // XOAUTH2 error challenge: base64 JSON; answer with an empty line.
                if let Ok(j) = b64.decode(rest.trim()) {
                    extra = String::from_utf8_lossy(&j).into_owned();
                }
                write(cx, conn, Step::Auth, "", None)?;
                continue;
            }
            if l.starts_with(&format!("{tag} ")) {
                break format!(
                    "{}{}",
                    &l[tag.len() + 1..],
                    if extra.is_empty() {
                        String::new()
                    } else {
                        format!(" ({extra})")
                    }
                );
            }
        }
    };
    if done.to_ascii_uppercase().starts_with("OK") {
        Ok(Ok(()))
    } else {
        Ok(Err(done))
    }
}

fn auth_unsupported(cx: &Ctx, wanted: &str, caps: &[String]) -> Fail {
    let message = if wanted == "XOAUTH2" {
        format!("{} doesn't support signing in with your browser account (OAuth). Use an app password instead.", cx.host())
    } else {
        format!("{} doesn't offer a sign-in method PatchDrop can use. If it works only inside your company network, connect to it (or the VPN) first.", cx.host())
    };
    cx.fail(
        Step::Auth,
        FailureKind::AuthUnsupported,
        message,
        format!("wanted {wanted}; server offers: {}", caps.join(" ")),
    )
}

fn auth_rejected(cx: &Ctx, cred: &Credential, server: &str) -> Fail {
    let login = &cx.login;
    if matches!(cred, Credential::OAuth2Token(_)) {
        let who = match cx.provider.and_then(|p| p.oauth()) {
            Some(crate::model::OAuthProvider::Google) => "Google",
            Some(crate::model::OAuthProvider::Microsoft) => "Microsoft",
            Some(crate::model::OAuthProvider::Yahoo) => "Yahoo",
            None => "your provider",
        };
        let extra = if cx.provider.map(|p| p.id) == Some("microsoft365") {
            " If it keeps failing, your organisation may have turned off IMAP/SMTP sign-in (SMTP AUTH) for your mailbox; ask your IT department."
        } else {
            ""
        };
        return cx.fail(
            Step::Auth,
            FailureKind::OAuthRejected,
            format!("Your sign-in with {who} was refused or has expired. Sign in again with {who}.{extra}"),
            server,
        );
    }
    let message = match cx.provider.map(|p| p.id) {
        Some("icloud") if !is_icloud_mail_domain(login) => "Your sign-in was refused. iCloud Mail signs in with your @icloud.com address (Settings > Apple Account > iCloud > iCloud Mail on a Mac/iPhone shows it) and an app-specific password (account.apple.com under Sign-In and Security > App-Specific Passwords), not your Apple ID email.".to_string(),
        Some("icloud") => format!(
            "Your password was refused. iCloud needs an app-specific password, not your Apple Account password: create one at account.apple.com under Sign-In and Security > App-Specific Passwords. Sign in with your primary iCloud address ({login}), even if you send from an alias or a custom domain."
        ),
        Some("gmail") | Some("google-workspace") => "Your password was refused. Google doesn't accept your normal password here: use \"Sign in with Google\", or create an app password at myaccount.google.com/apppasswords (it needs 2-Step Verification). For work or school accounts your administrator may have turned app passwords off.".to_string(),
        Some("outlook") | Some("microsoft365") => "Your password was refused. Microsoft no longer lets mail apps sign in with a password; use \"Sign in with Microsoft\" instead.".to_string(),
        Some("fastmail") => "Your password was refused. Fastmail needs an app password, not your normal password: create one in Fastmail under Settings > Privacy & Security > Manage app passwords and access.".to_string(),
        Some("yahoo") | Some("aol") => "Your password was refused. Create an app password in your account's security settings (Generate app password) and use that instead of your normal password.".to_string(),
        Some("yandex") => "Your password was refused. Yandex needs an app password: create one at id.yandex.com > Security > App passwords, and allow mail apps in Yandex Mail settings.".to_string(),
        Some("zoho") | Some("zoho-eu") | Some("zoho-in") => "Your password was refused. Check that IMAP access is on in Zoho Mail settings; if you use two-factor sign-in, create an app-specific password in Zoho Accounts > Security.".to_string(),
        Some("proton") => "Bridge refused the user name or password. Copy both from the Proton Mail Bridge app (open Bridge, pick your account, Mailbox details); the Bridge password is not your Proton password.".to_string(),
        Some("kernel-org") => "kernel.org refused the user name or password. Use your kernel.org user name (not your email address) and the password shown by `ssh git@gitolite.kernel.org getsmtppass`.".to_string(),
        Some("gmx") | Some("gmx-com") | Some("mailcom") => "Your password was refused. Check the password, and that POP3/IMAP access is turned on in your webmail settings.".to_string(),
        _ => format!(
            "The server refused the user name \"{login}\" or the password. Check both. If your provider offers app passwords (often required with two-factor sign-in), create one and use it here."
        ),
    };
    cx.fail(Step::Auth, FailureKind::AuthRejected, message, server)
}

// ------------------------------------------------------------------- SMTP

/// Check an SMTP account step by step, including whether `from` may be used
/// as the sender. Sends `MAIL FROM:<from>` and `RCPT TO:<from>`, then `RSET`
/// and `QUIT`. Never sends `DATA`: nothing is delivered.
///
/// Some providers only check the `From:` header once a message is sent, which
/// a probe cannot see; "Send Test to Myself" remains the final check.
pub fn probe_smtp(
    ep: &Endpoint,
    login: &str,
    secret: &Credential,
    from: &str,
    opts: &ProbeOptions,
) -> ProbeReport {
    let mut cx = new_ctx("smtp", ep, login, secret, opts);
    let mut conn = match connect(&mut cx) {
        Ok(c) => c,
        Err(f) => return cx.finish(None, Err(f)),
    };
    conn.smtp_guard = true;
    let r = smtp_session(&mut cx, &mut conn, secret, from);
    conn.close();
    cx.finish(Some(conn), r)
}

struct Reply {
    code: u16,
    lines: Vec<String>,
}

impl Reply {
    fn text(&self) -> String {
        self.lines.join(" | ")
    }
}

fn smtp_reply(cx: &Ctx, conn: &mut Conn, step: Step) -> Result<Reply, Fail> {
    let mut lines = Vec::new();
    loop {
        let l = read(cx, conn, step)?;
        let code = l.get(..3).and_then(|c| c.parse::<u16>().ok());
        let Some(code) = code else {
            return Err(cx.fail(
                step,
                FailureKind::Protocol,
                format!("{} on port {} doesn't look like an outgoing (SMTP) mail server. Check the server name and port.", cx.host(), cx.ep.port),
                l,
            ));
        };
        let more = l.as_bytes().get(3) == Some(&b'-');
        lines.push(l.get(4..).unwrap_or("").to_string());
        if !more {
            return Ok(Reply { code, lines });
        }
    }
}

fn smtp_cmd(
    cx: &Ctx,
    conn: &mut Conn,
    step: Step,
    line: &str,
    shown: Option<&str>,
) -> Result<Reply, Fail> {
    write(cx, conn, step, line, shown)?;
    smtp_reply(cx, conn, step)
}

fn ehlo_name(conn_local: Option<IpAddr>) -> String {
    match conn_local {
        Some(IpAddr::V4(a)) => format!("[{a}]"),
        Some(IpAddr::V6(a)) => format!("[IPv6:{a}]"),
        None => "[127.0.0.1]".into(),
    }
}

fn smtp_ehlo(cx: &mut Ctx, conn: &mut Conn, step: Step, name: &str) -> Result<Vec<String>, Fail> {
    let r = smtp_cmd(cx, conn, step, &format!("EHLO {name}"), None)?;
    if r.code != 250 {
        return Err(cx.fail(
            step,
            FailureKind::Protocol,
            format!("{} didn't accept PatchDrop's greeting.", cx.host()),
            r.text(),
        ));
    }
    Ok(r.lines.into_iter().skip(1).collect())
}

fn smtp_session(cx: &mut Ctx, conn: &mut Conn, cred: &Credential, from: &str) -> Result<(), Fail> {
    let greet = smtp_reply(cx, conn, Step::Greeting)?;
    if greet.code != 220 {
        return Err(cx.fail(
            Step::Greeting,
            FailureKind::ServerRefused,
            format!("{} refused the connection. It may be busy, or blocking connections from your network; try again later.", cx.host()),
            greet.text(),
        ));
    }
    // Identify by address literal: never leak this computer's host name.
    let name = ehlo_name(None);
    let mut caps = smtp_ehlo(cx, conn, Step::Greeting, &name)?;
    cx.ok(
        Step::Greeting,
        "The server answered as an SMTP mail server.",
    );

    if cx.ep.security == Security::StartTls {
        if !caps.iter().any(|c| c.eq_ignore_ascii_case("STARTTLS")) {
            return Err(cx.fail(
                Step::StartTls,
                FailureKind::NoStartTls,
                format!(
                    "{} doesn't offer encryption (STARTTLS) on port {}, so PatchDrop won't send your password to it. Try SSL/TLS on port 465.",
                    cx.host(),
                    cx.ep.port
                ),
                format!("EHLO: {}", caps.join(" | ")),
            ));
        }
        let r = smtp_cmd(cx, conn, Step::StartTls, "STARTTLS", None)?;
        if r.code != 220 {
            return Err(cx.fail(
                Step::StartTls,
                FailureKind::NoStartTls,
                format!(
                    "{} refused to switch to an encrypted connection.",
                    cx.host()
                ),
                r.text(),
            ));
        }
        if conn.has_buffered() {
            return Err(cx.fail(
                Step::StartTls,
                FailureKind::TlsFailed,
                format!("{} sent unexpected data while switching to encryption. PatchDrop stopped to keep your password safe.", cx.host()),
                "bytes after 220 STARTTLS (possible STARTTLS injection)",
            ));
        }
        tls_upgrade(cx, conn, Step::StartTls)?;
        caps = smtp_ehlo(cx, conn, Step::StartTls, &name)?;
    }
    cx.report.capabilities = caps.clone();
    let mechs: Vec<String> = caps
        .iter()
        .filter_map(|c| {
            let up = c.to_ascii_uppercase();
            up.strip_prefix("AUTH ")
                .or_else(|| up.strip_prefix("AUTH="))
                .map(|m| m.to_string())
        })
        .flat_map(|m| {
            m.split_whitespace()
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
        })
        .collect();
    cx.report.auth_mechanisms = mechs.clone();

    if !matches!(cred, Credential::None) {
        smtp_auth(cx, conn, cred, &mechs)?;
    }

    if !from.trim().is_empty() {
        smtp_send_as(cx, conn, from)?;
    }

    let _ = smtp_cmd(cx, conn, Step::Close, "RSET", None);
    let _ = smtp_cmd(cx, conn, Step::Close, "QUIT", None);
    Ok(())
}

fn smtp_auth(
    cx: &mut Ctx,
    conn: &mut Conn,
    cred: &Credential,
    mechs: &[String],
) -> Result<(), Fail> {
    let login = cx.login.clone();
    let r = smtp_auth_once(cx, conn, cred, mechs, &login)?;
    if r.code == 235 {
        cx.report.accepted_login = Some(login.clone());
        cx.ok(Step::Auth, format!("Signed in as {login}."));
        return Ok(());
    }
    if r.code == 530 && cx.ep.security == Security::Plain {
        return Err(cx.fail(
            Step::Auth,
            FailureKind::AuthUnsupported,
            format!(
                "{} wants an encrypted connection before signing in. Choose STARTTLS.",
                cx.host()
            ),
            r.text(),
        ));
    }
    if cx.provider.map(|p| p.id) == Some("icloud") && matches!(cred, Credential::Password(_)) {
        if let Some(bare) = icloud_local_part(&login) {
            if let Ok(r2) = smtp_auth_once(cx, conn, cred, mechs, bare) {
                if r2.code == 235 {
                    cx.report.accepted_login = Some(bare.to_string());
                    cx.ok(Step::Auth, format!("Signed in as {bare}."));
                    return Ok(());
                }
            }
        }
    }
    Err(auth_rejected(cx, cred, &format!("{} {}", r.code, r.text())))
}

fn smtp_auth_once(
    cx: &mut Ctx,
    conn: &mut Conn,
    cred: &Credential,
    mechs: &[String],
    login: &str,
) -> Result<Reply, Fail> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let has = |m: &str| mechs.iter().any(|x| x == m);
    let caps_for_msg: Vec<String> = mechs.iter().map(|m| format!("AUTH={m}")).collect();
    let r = match cred {
        Credential::OAuth2Token(t) => {
            if !has("XOAUTH2") {
                return Err(auth_unsupported(cx, "XOAUTH2", &caps_for_msg));
            }
            let blob = b64.encode(xoauth2_raw(login, t.expose()));
            let mut r = smtp_cmd(
                cx,
                conn,
                Step::Auth,
                &format!("AUTH XOAUTH2 {blob}"),
                Some("AUTH XOAUTH2 ********"),
            )?;
            if r.code == 334 {
                // Error details as base64 JSON; reply empty to get the final code.
                let detail = b64
                    .decode(r.lines.first().map(|s| s.trim()).unwrap_or(""))
                    .map(|v| String::from_utf8_lossy(&v).into_owned())
                    .unwrap_or_default();
                r = smtp_cmd(cx, conn, Step::Auth, "", None)?;
                r.lines.push(detail);
            }
            r
        }
        Credential::Password(p) => {
            if has("PLAIN") {
                let blob = b64.encode(format!("\0{login}\0{}", p.expose()));
                smtp_cmd(
                    cx,
                    conn,
                    Step::Auth,
                    &format!("AUTH PLAIN {blob}"),
                    Some("AUTH PLAIN ********"),
                )?
            } else if has("LOGIN") {
                let r = smtp_cmd(cx, conn, Step::Auth, "AUTH LOGIN", None)?;
                if r.code != 334 {
                    r
                } else {
                    let r = smtp_cmd(cx, conn, Step::Auth, &b64.encode(login), None)?;
                    if r.code != 334 {
                        r
                    } else {
                        smtp_cmd(
                            cx,
                            conn,
                            Step::Auth,
                            &b64.encode(p.expose()),
                            Some("********"),
                        )?
                    }
                }
            } else {
                return Err(auth_unsupported(cx, "PLAIN or LOGIN", &caps_for_msg));
            }
        }
        Credential::None => {
            return Ok(Reply {
                code: 235,
                lines: vec![],
            });
        }
    };
    Ok(r)
}

fn smtp_send_as(cx: &mut Ctx, conn: &mut Conn, from: &str) -> Result<(), Fail> {
    let addr = from.trim().trim_start_matches('<').trim_end_matches('>');
    if addr.contains(['<', '>', '\r', '\n', ' ']) || crate::domain_of(addr).is_none() {
        return Err(cx.fail(
            Step::SendAs,
            FailureKind::SendAsRejected,
            format!("\"{from}\" is not a valid email address."),
            "invalid from",
        ));
    }
    let r = smtp_cmd(cx, conn, Step::SendAs, &format!("MAIL FROM:<{addr}>"), None)?;
    if r.code != 250 {
        return Err(send_as_rejected(
            cx,
            addr,
            &format!("MAIL FROM: {} {}", r.code, r.text()),
        ));
    }
    let r = smtp_cmd(cx, conn, Step::SendAs, &format!("RCPT TO:<{addr}>"), None)?;
    if !(r.code == 250 || r.code == 251) {
        let t = r.text().to_ascii_lowercase();
        let sender_problem = t.contains("sender")
            || t.contains("from")
            || t.contains("5.7.")
            || t.contains("not owned")
            || t.contains("not allowed to send");
        if sender_problem {
            return Err(send_as_rejected(
                cx,
                addr,
                &format!("RCPT TO: {} {}", r.code, r.text()),
            ));
        }
        return Err(cx.fail(
            Step::SendAs,
            FailureKind::ServerError,
            format!("{} accepted the sender {addr} but wouldn't take a test recipient. Sending may still work; use \"Send Test to Myself\" to be sure.", cx.host()),
            format!("RCPT TO: {} {}", r.code, r.text()),
        ));
    }
    cx.ok(
        Step::SendAs,
        format!("The server accepts {addr} as the sender. (Nothing was sent.)"),
    );
    Ok(())
}

fn send_as_rejected(cx: &Ctx, from: &str, detail: &str) -> Fail {
    let login = &cx.login;
    let message = match cx.provider.map(|p| p.id) {
        Some("icloud") => format!(
            "iCloud won't send as {from}. Only addresses on this iCloud account can be used: add it as an iCloud+ custom email domain address or an alias (iCloud Settings > iCloud Mail on icloud.com, or Settings > your name > iCloud > iCloud Mail on iPhone), then try again. Keep signing in as {login}."
        ),
        Some("gmail") | Some("google-workspace") => format!(
            "Google won't send as {from}. Add it in Gmail settings under Accounts > Send mail as (and confirm the email Google sends), then try again."
        ),
        Some("outlook") | Some("microsoft365") => format!(
            "Microsoft won't send as {from}. Your account needs \"Send As\" permission for that address; ask your administrator, or pick your own address."
        ),
        Some("fastmail") => format!("Fastmail won't send as {from}. Add it as an alias or sending identity in Fastmail settings first."),
        Some("proton") => format!("Bridge won't send as {from}. It must be one of the addresses on your Proton account."),
        Some("kernel-org") => format!("mail.kernel.org won't send as {from}. Use your @kernel.org address with this account."),
        _ => format!(
            "The server won't let {login} send as {from}. Use an address that belongs to this account, or add {from} as an alias or identity with your provider first."
        ),
    };
    cx.fail(Step::SendAs, FailureKind::SendAsRejected, message, detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imap_caps_parsing() {
        let c = parse_imap_caps("* OK [CAPABILITY IMAP4rev1 SASL-IR AUTH=PLAIN] ready").unwrap();
        assert_eq!(c, vec!["IMAP4rev1", "SASL-IR", "AUTH=PLAIN"]);
        let c = parse_imap_caps("* CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED").unwrap();
        assert!(has_cap(&c, "starttls"));
        assert!(parse_imap_caps("* OK hi").is_none());
    }

    #[test]
    fn quoting() {
        assert_eq!(imap_quote(r#"a"b\c"#), r#""a\"b\\c""#);
        assert_eq!(
            xoauth2_raw("u@x", "tok"),
            "user=u@x\x01auth=Bearer tok\x01\x01"
        );
        assert_eq!(ehlo_name(Some("10.0.0.2".parse().unwrap())), "[10.0.0.2]");
    }

    #[test]
    fn credential_debug_is_redacted() {
        let c = Credential::Password(Secret::new("s3cret-pw"));
        assert!(!format!("{c:?}").contains("s3cret"));
    }

    #[test]
    fn plain_off_loopback_refused_without_network() {
        let r = crate::dns::StaticResolver::new();
        let ep = Endpoint::new("mail.example.org", 25, Security::Plain);
        let rep = probe_smtp(&ep, "u", &Credential::None, "", &ProbeOptions::new(&r));
        let f = rep.failure.unwrap();
        assert_eq!(f.kind, FailureKind::PlainRefused);
        assert_eq!(f.step, Step::Dns);
    }

    #[test]
    fn icloud_login_domain_and_local_part() {
        assert!(is_icloud_mail_domain("jane@icloud.com"));
        assert!(is_icloud_mail_domain("jane@ME.COM"));
        assert!(is_icloud_mail_domain("jane@mac.com"));
        assert!(is_icloud_mail_domain("jane"));
        assert!(!is_icloud_mail_domain("jane@gmail.com"));
        assert!(!is_icloud_mail_domain("jane@example.org"));

        assert_eq!(icloud_local_part("jane@icloud.com"), Some("jane"));
        assert_eq!(icloud_local_part("jane@me.com"), Some("jane"));
        assert_eq!(icloud_local_part("jane@mac.com"), Some("jane"));
        assert_eq!(icloud_local_part("jane"), None);
        assert_eq!(icloud_local_part("jane@gmail.com"), None);
        assert_eq!(icloud_local_part("@icloud.com"), None);
    }
}
