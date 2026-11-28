//! OAuth2 sign-in for XOAUTH2: authorization code + PKCE (RFC 7636) with a
//! loopback redirect on `127.0.0.1` and a random port (RFC 8252), token
//! refresh, and the XOAUTH2 SASL string.
//!
//! Client ids are baked in at build time from the environment
//! (`PATCHDROP_OAUTH_GOOGLE_CLIENT_ID`, `PATCHDROP_OAUTH_MICROSOFT_CLIENT_ID`,
//! `PATCHDROP_OAUTH_YAHOO_CLIENT_ID`, and optional `..._CLIENT_SECRET`, which
//! Google and Yahoo issue to desktop apps but which is not a real secret).
//! Without a client id the method is reported unavailable with a
//! plain-English reason, and app passwords keep working.

use crate::http::Fetcher;
use crate::model::OAuthProvider;
use crate::secret::Secret;
use base64::Engine;
use rand::Rng;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Everything needed to talk to one OAuth provider.
#[derive(Debug, Clone)]
pub struct OAuthConfig {
    /// Which provider.
    pub provider: OAuthProvider,
    /// Authorization endpoint (opened in the browser).
    pub auth_url: String,
    /// Token endpoint.
    pub token_url: String,
    /// Scopes to request.
    pub scopes: Vec<String>,
    /// Public client id.
    pub client_id: String,
    /// "Secret" issued to installed apps by some providers (not confidential).
    pub client_secret: Option<String>,
    /// Extra query parameters for the authorization URL.
    pub extra_auth_params: Vec<(String, String)>,
}

fn name(p: OAuthProvider) -> &'static str {
    match p {
        OAuthProvider::Google => "Google",
        OAuthProvider::Microsoft => "Microsoft",
        OAuthProvider::Yahoo => "Yahoo",
    }
}

fn build_ids(p: OAuthProvider) -> (Option<&'static str>, Option<&'static str>) {
    match p {
        OAuthProvider::Google => (
            option_env!("PATCHDROP_OAUTH_GOOGLE_CLIENT_ID"),
            option_env!("PATCHDROP_OAUTH_GOOGLE_CLIENT_SECRET"),
        ),
        OAuthProvider::Microsoft => (
            option_env!("PATCHDROP_OAUTH_MICROSOFT_CLIENT_ID"),
            option_env!("PATCHDROP_OAUTH_MICROSOFT_CLIENT_SECRET"),
        ),
        OAuthProvider::Yahoo => (
            option_env!("PATCHDROP_OAUTH_YAHOO_CLIENT_ID"),
            option_env!("PATCHDROP_OAUTH_YAHOO_CLIENT_SECRET"),
        ),
    }
}

/// `Ok` if this build can sign in with `p`; otherwise a plain-English reason.
pub fn availability(p: OAuthProvider) -> Result<(), String> {
    match build_ids(p).0 {
        Some(id) if !id.trim().is_empty() => Ok(()),
        _ => Err(format!(
            "\"Sign in with {}\" isn't set up in this build of PatchDrop. Use an app password instead; it works just as well.",
            name(p)
        )),
    }
}

impl OAuthConfig {
    /// The built-in configuration for `p`, if this build has a client id.
    pub fn for_provider(p: OAuthProvider) -> Result<Self, String> {
        availability(p)?;
        let (id, secret) = build_ids(p);
        Ok(Self::with_client(p, id.unwrap_or_default(), secret))
    }

    /// The standard endpoints and scopes for `p` with an explicit client id.
    pub fn with_client(p: OAuthProvider, client_id: &str, client_secret: Option<&str>) -> Self {
        let (auth, token, scopes, extra): (&str, &str, &[&str], &[(&str, &str)]) = match p {
            OAuthProvider::Google => (
                "https://accounts.google.com/o/oauth2/v2/auth",
                "https://oauth2.googleapis.com/token",
                &["https://mail.google.com/"],
                &[("access_type", "offline"), ("prompt", "consent")],
            ),
            OAuthProvider::Microsoft => (
                "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
                "https://login.microsoftonline.com/common/oauth2/v2.0/token",
                &[
                    "https://outlook.office.com/IMAP.AccessAsUser.All",
                    "https://outlook.office.com/SMTP.Send",
                    "offline_access",
                ],
                &[("prompt", "select_account")],
            ),
            OAuthProvider::Yahoo => (
                "https://api.login.yahoo.com/oauth2/request_auth",
                "https://api.login.yahoo.com/oauth2/get_token",
                &["mail-w"],
                &[],
            ),
        };
        Self {
            provider: p,
            auth_url: auth.into(),
            token_url: token.into(),
            scopes: scopes.iter().map(|s| s.to_string()).collect(),
            client_id: client_id.into(),
            client_secret: client_secret
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            extra_auth_params: extra
                .iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect(),
        }
    }
}

/// A PKCE verifier and its S256 challenge.
pub struct Pkce {
    /// The verifier (kept private until the token exchange).
    pub verifier: Secret,
    /// `BASE64URL(SHA256(verifier))`.
    pub challenge: String,
}

const UNRESERVED: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";

fn random_string(n: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..n)
        .map(|_| UNRESERVED[rng.gen_range(0..UNRESERVED.len())] as char)
        .collect()
}

/// S256 challenge for a verifier.
pub fn pkce_challenge(verifier: &str) -> String {
    use sha2::{Digest, Sha256};
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// A fresh PKCE pair (64-character verifier).
pub fn pkce() -> Pkce {
    let v = random_string(64);
    Pkce {
        challenge: pkce_challenge(&v),
        verifier: Secret::new(v),
    }
}

/// Tokens from the provider. Store them in the OS keychain with
/// [`TokenSet::to_keychain_string`]; `Debug` never shows them.
#[derive(Debug, Clone)]
pub struct TokenSet {
    /// Short-lived access token for XOAUTH2.
    pub access_token: Secret,
    /// Long-lived refresh token, if the provider issued one.
    pub refresh_token: Option<Secret>,
    /// Expiry as Unix seconds.
    pub expires_at: Option<u64>,
    /// Granted scopes.
    pub scope: Option<String>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl TokenSet {
    /// True if the access token expires within `margin`.
    pub fn expires_within(&self, margin: Duration) -> bool {
        match self.expires_at {
            Some(t) => now_unix() + margin.as_secs() >= t,
            None => false,
        }
    }

    /// Serialise for the OS keychain (contains the tokens!).
    pub fn to_keychain_string(&self) -> String {
        serde_json::json!({
            "access_token": self.access_token.expose(),
            "refresh_token": self.refresh_token.as_ref().map(|s| s.expose()),
            "expires_at": self.expires_at,
            "scope": self.scope,
        })
        .to_string()
    }

    /// Parse what [`TokenSet::to_keychain_string`] wrote.
    pub fn from_keychain_string(s: &str) -> Option<Self> {
        let v: serde_json::Value = serde_json::from_str(s).ok()?;
        Some(Self {
            access_token: Secret::new(v.get("access_token")?.as_str()?),
            refresh_token: v
                .get("refresh_token")
                .and_then(|r| r.as_str())
                .map(Secret::new),
            expires_at: v.get("expires_at").and_then(|e| e.as_u64()),
            scope: v
                .get("scope")
                .and_then(|e| e.as_str())
                .map(|s| s.to_string()),
        })
    }
}

/// What went wrong while signing in.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OAuthError {
    /// This build has no client id for the provider.
    #[error("{0}")]
    Unavailable(String),
    /// The user said no, or closed the page.
    #[error(
        "Sign-in was cancelled. Nothing was changed; you can try again or use an app password."
    )]
    Denied(String),
    /// Nobody came back to the loopback page in time.
    #[error("PatchDrop didn't hear back from the browser. Finish signing in there, or try again.")]
    Timeout,
    /// The redirect did not carry our state value (possible forgery).
    #[error(
        "The sign-in reply didn't match this request, so PatchDrop ignored it. Please try again."
    )]
    StateMismatch,
    /// The token endpoint refused (expired refresh token, revoked consent...).
    #[error("{message}")]
    Refused {
        /// Plain-English message.
        message: String,
        /// OAuth error code and description from the provider.
        detail: String,
    },
    /// Network or local I/O failure.
    #[error("PatchDrop couldn't reach the sign-in service. Check your internet connection and try again.")]
    Network(String),
}

/// An authorization request waiting for the browser to come back.
pub struct AuthRequest {
    /// Open this URL in the user's browser.
    pub url: String,
    /// The loopback redirect URI that was registered in the request.
    pub redirect_uri: String,
    state: String,
    pkce: Pkce,
    listener: TcpListener,
}

fn query(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

/// Start a sign-in: bind `127.0.0.1` on a random port and build the URL to
/// open. `login_hint` pre-fills the account in the provider's page.
pub fn begin(cfg: &OAuthConfig, login_hint: Option<&str>) -> Result<AuthRequest, OAuthError> {
    let listener =
        TcpListener::bind("127.0.0.1:0").map_err(|e| OAuthError::Network(e.to_string()))?;
    let port = listener
        .local_addr()
        .map_err(|e| OAuthError::Network(e.to_string()))?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{port}/");
    let state = random_string(32);
    let pkce = pkce();
    let scope = cfg.scopes.join(" ");
    let mut pairs: Vec<(&str, &str)> = vec![
        ("response_type", "code"),
        ("client_id", &cfg.client_id),
        ("redirect_uri", &redirect_uri),
        ("scope", &scope),
        ("state", &state),
        ("code_challenge", &pkce.challenge),
        ("code_challenge_method", "S256"),
    ];
    for (k, v) in &cfg.extra_auth_params {
        pairs.push((k, v));
    }
    if let Some(h) = login_hint {
        pairs.push(("login_hint", h));
    }
    let sep = if cfg.auth_url.contains('?') { '&' } else { '?' };
    let url = format!("{}{sep}{}", cfg.auth_url, query(&pairs));
    Ok(AuthRequest {
        url,
        redirect_uri,
        state,
        pkce,
        listener,
    })
}

const DONE_PAGE: &str = "<!doctype html><meta charset=utf-8><title>PatchDrop</title><body style=\"font-family:system-ui;margin:3em\"><h1>You're signed in</h1><p>You can close this window and go back to PatchDrop.</p>";
const FAIL_PAGE: &str = "<!doctype html><meta charset=utf-8><title>PatchDrop</title><body style=\"font-family:system-ui;margin:3em\"><h1>Sign-in didn't finish</h1><p>Go back to PatchDrop to try again.</p>";

fn respond(mut s: &TcpStream, status: &str, body: &str) {
    let _ = write!(
        s,
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n{body}",
        body.len()
    );
    let _ = s.flush();
}

impl AuthRequest {
    /// Wait for the browser to hit the loopback redirect and return the
    /// authorization code. Requests for other paths (favicon...) are ignored.
    pub fn wait_for_code(&self, timeout: Duration) -> Result<Secret, OAuthError> {
        let deadline = Instant::now() + timeout;
        self.listener
            .set_nonblocking(true)
            .map_err(|e| OAuthError::Network(e.to_string()))?;
        loop {
            let (stream, _) = match self.listener.accept() {
                Ok(s) => s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(OAuthError::Timeout);
                    }
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
                Err(e) => return Err(OAuthError::Network(e.to_string())),
            };
            let _ = stream.set_nonblocking(false);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut buf = Vec::new();
            let mut tmp = [0u8; 2048];
            let mut s = &stream;
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 16 * 1024 {
                match s.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                }
            }
            let req = String::from_utf8_lossy(&buf);
            let target = req
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("");
            let parsed = url::Url::parse(&format!("http://127.0.0.1{target}")).ok();
            let Some(u) = parsed.filter(|u| u.path() == "/") else {
                respond(&stream, "404 Not Found", "");
                continue;
            };
            let get = |k: &str| {
                u.query_pairs()
                    .find(|(a, _)| a == k)
                    .map(|(_, v)| v.into_owned())
            };
            if get("state").as_deref() != Some(self.state.as_str()) {
                respond(&stream, "400 Bad Request", FAIL_PAGE);
                return Err(OAuthError::StateMismatch);
            }
            if let Some(err) = get("error") {
                respond(&stream, "200 OK", FAIL_PAGE);
                return Err(OAuthError::Denied(err));
            }
            match get("code") {
                Some(code) if !code.is_empty() => {
                    respond(&stream, "200 OK", DONE_PAGE);
                    return Ok(Secret::new(code));
                }
                _ => {
                    respond(&stream, "400 Bad Request", FAIL_PAGE);
                    return Err(OAuthError::Denied("no code".into()));
                }
            }
        }
    }

    /// Wait for the code and exchange it for tokens.
    pub fn finish(
        self,
        cfg: &OAuthConfig,
        http: &dyn Fetcher,
        timeout: Duration,
    ) -> Result<TokenSet, OAuthError> {
        let code = self.wait_for_code(timeout)?;
        exchange_code(cfg, http, &code, &self.pkce.verifier, &self.redirect_uri)
    }
}

fn token_request<'a>(
    cfg: &'a OAuthConfig,
    http: &dyn Fetcher,
    mut pairs: Vec<(&'a str, &'a str)>,
    old_refresh: Option<&Secret>,
) -> Result<TokenSet, OAuthError> {
    pairs.push(("client_id", &cfg.client_id));
    if let Some(s) = &cfg.client_secret {
        pairs.push(("client_secret", s));
    }
    let body = query(&pairs);
    let r = http
        .post(
            &cfg.token_url,
            "application/x-www-form-urlencoded",
            &body,
            &[("Accept", "application/json")],
        )
        .map_err(|e| OAuthError::Network(e.0))?;
    let v: serde_json::Value = serde_json::from_str(&r.body).unwrap_or_default();
    if r.status != 200 || v.get("access_token").and_then(|a| a.as_str()).is_none() {
        let code = v
            .get("error")
            .and_then(|e| e.as_str())
            .unwrap_or("")
            .to_string();
        let desc = v
            .get("error_description")
            .and_then(|e| e.as_str())
            .unwrap_or("")
            .to_string();
        // Never echo request data back; only the provider's error fields.
        let detail = format!("HTTP {}: {code} {desc}", r.status)
            .trim()
            .to_string();
        let who = name(cfg.provider);
        let message = match code.as_str() {
            "invalid_grant" => format!("Your sign-in with {who} has expired or was revoked. Sign in with {who} again."),
            "invalid_client" | "unauthorized_client" => format!("{who} didn't accept this copy of PatchDrop's sign-in. Use an app password instead."),
            "access_denied" | "consent_required" | "interaction_required" => {
                format!("{who} needs you to approve PatchDrop's access again. Sign in with {who} again; for a work or school account your administrator may have to approve it.")
            }
            _ => format!("{who} refused the sign-in. Try again, or use an app password."),
        };
        return Err(OAuthError::Refused { message, detail });
    }
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(|x| x.to_string());
    Ok(TokenSet {
        access_token: Secret::new(s("access_token").unwrap_or_default()),
        // Providers may omit the refresh token on refresh: keep the old one.
        refresh_token: s("refresh_token")
            .map(Secret::new)
            .or_else(|| old_refresh.cloned()),
        expires_at: v
            .get("expires_in")
            .and_then(|e| {
                e.as_u64()
                    .or_else(|| e.as_str().and_then(|x| x.parse().ok()))
            })
            .map(|e| now_unix() + e),
        scope: s("scope"),
    })
}

/// Exchange an authorization code for tokens.
pub fn exchange_code(
    cfg: &OAuthConfig,
    http: &dyn Fetcher,
    code: &Secret,
    verifier: &Secret,
    redirect_uri: &str,
) -> Result<TokenSet, OAuthError> {
    token_request(
        cfg,
        http,
        vec![
            ("grant_type", "authorization_code"),
            ("code", code.expose()),
            ("code_verifier", verifier.expose()),
            ("redirect_uri", redirect_uri),
        ],
        None,
    )
}

/// Get a new access token with a refresh token.
pub fn refresh(
    cfg: &OAuthConfig,
    http: &dyn Fetcher,
    refresh_token: &Secret,
) -> Result<TokenSet, OAuthError> {
    let scope = cfg.scopes.join(" ");
    let mut pairs = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token.expose()),
    ];
    if cfg.provider == OAuthProvider::Microsoft {
        pairs.push(("scope", &scope));
    }
    token_request(cfg, http, pairs, Some(refresh_token))
}

/// The base64 XOAUTH2 SASL initial response:
/// `base64("user=" login "\x01auth=Bearer " token "\x01\x01")`.
pub fn xoauth2_sasl(login: &str, access_token: &Secret) -> Secret {
    Secret::new(base64::engine::general_purpose::STANDARD.encode(format!(
        "user={login}\x01auth=Bearer {}\x01\x01",
        access_token.expose()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{HttpError, HttpResponse};
    use std::sync::Mutex;

    #[test]
    fn pkce_rfc7636_vector() {
        // RFC 7636 appendix B.
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        let p = pkce();
        assert_eq!(p.verifier.expose().len(), 64);
        assert_eq!(p.challenge, pkce_challenge(p.verifier.expose()));
    }

    #[test]
    fn xoauth2_string() {
        let s = xoauth2_sasl(
            "someuser@example.com",
            &Secret::new("ya29.vF9dft4qmTc2Nvb3RlckBhdHRhdmlzdGEuY29tCg"),
        );
        // Google's documented example.
        assert_eq!(
            s.expose(),
            "dXNlcj1zb21ldXNlckBleGFtcGxlLmNvbQFhdXRoPUJlYXJlciB5YTI5LnZGOWRmdDRxbVRjMk52YjNSbGNrQmhkSFJoZG1semRHRXVZMjl0Q2cBAQ=="
        );
    }

    #[test]
    fn microsoft_scopes_and_auth_url() {
        let cfg = OAuthConfig::with_client(OAuthProvider::Microsoft, "cid", None);
        assert!(cfg.auth_url.contains("/common/"));
        assert!(cfg.scopes.contains(&"offline_access".to_string()));
        assert!(cfg
            .scopes
            .iter()
            .any(|s| s.ends_with("IMAP.AccessAsUser.All")));
        assert!(cfg.scopes.iter().any(|s| s.ends_with("SMTP.Send")));
        let req = begin(&cfg, Some("jane@contoso.com")).unwrap();
        let u = url::Url::parse(&req.url).unwrap();
        let q: std::collections::BTreeMap<_, _> = u.query_pairs().into_owned().collect();
        assert_eq!(q["code_challenge_method"], "S256");
        assert!(q["redirect_uri"].starts_with("http://127.0.0.1:"));
        assert_eq!(q["login_hint"], "jane@contoso.com");
        assert_eq!(q["client_id"], "cid");
        assert!(q["scope"].contains("SMTP.Send"));
    }

    #[test]
    fn availability_without_client_id() {
        if option_env!("PATCHDROP_OAUTH_YAHOO_CLIENT_ID").is_none() {
            let e = availability(OAuthProvider::Yahoo).unwrap_err();
            assert!(e.contains("app password"));
            assert!(OAuthConfig::for_provider(OAuthProvider::Yahoo).is_err());
        }
    }

    struct MockToken {
        bodies: Mutex<Vec<String>>,
        reply: (u16, String),
    }
    impl Fetcher for MockToken {
        fn get(&self, _: &str, _: &[(&str, &str)]) -> Result<HttpResponse, HttpError> {
            Err(HttpError("unexpected GET".into()))
        }
        fn post(
            &self,
            url: &str,
            ct: &str,
            body: &str,
            _: &[(&str, &str)],
        ) -> Result<HttpResponse, HttpError> {
            assert_eq!(url, "https://token.test/token");
            assert_eq!(ct, "application/x-www-form-urlencoded");
            self.bodies.lock().unwrap().push(body.to_string());
            Ok(HttpResponse {
                status: self.reply.0,
                body: self.reply.1.clone(),
            })
        }
    }

    fn test_cfg() -> OAuthConfig {
        let mut c =
            OAuthConfig::with_client(OAuthProvider::Google, "cid", Some("installed-app-secret"));
        c.token_url = "https://token.test/token".into();
        c
    }

    #[test]
    fn full_loopback_flow_and_refresh() {
        let cfg = test_cfg();
        let req = begin(&cfg, None).unwrap();
        let q: std::collections::BTreeMap<_, _> = url::Url::parse(&req.url)
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect();
        let state = q["state"].clone();
        let redirect = req.redirect_uri.clone();
        let port = redirect
            .trim_start_matches("http://127.0.0.1:")
            .trim_end_matches('/')
            .to_string();
        let browser = std::thread::spawn(move || {
            // A stray favicon request first, then the real redirect.
            for path in [
                "/favicon.ico".to_string(),
                format!("/?state={state}&code=auth-code-123&scope=x"),
            ] {
                let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
                write!(s, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
                let mut out = String::new();
                let _ = s.read_to_string(&mut out);
                if path.starts_with("/?") {
                    assert!(out.contains("You're signed in"));
                }
            }
        });
        let http = MockToken {
            bodies: Mutex::new(vec![]),
            reply: (200, r#"{"access_token":"at-1","refresh_token":"rt-1","expires_in":3599,"token_type":"Bearer"}"#.into()),
        };
        let verifier = req.pkce.verifier.expose().to_string();
        let t = req.finish(&cfg, &http, Duration::from_secs(10)).unwrap();
        browser.join().unwrap();
        assert_eq!(t.access_token.expose(), "at-1");
        assert_eq!(t.refresh_token.as_ref().unwrap().expose(), "rt-1");
        assert!(!t.expires_within(Duration::from_secs(60)));
        assert!(!format!("{t:?}").contains("at-1"));
        let body = http.bodies.lock().unwrap()[0].clone();
        let form: std::collections::BTreeMap<_, _> = url::form_urlencoded::parse(body.as_bytes())
            .into_owned()
            .collect();
        assert_eq!(form["grant_type"], "authorization_code");
        assert_eq!(form["code"], "auth-code-123");
        assert_eq!(form["code_verifier"], verifier);
        assert_eq!(form["redirect_uri"], redirect);
        assert_eq!(form["client_secret"], "installed-app-secret");

        // Refresh keeps the old refresh token when none is returned.
        let http = MockToken {
            bodies: Mutex::new(vec![]),
            reply: (200, r#"{"access_token":"at-2","expires_in":"60"}"#.into()),
        };
        let t2 = refresh(&cfg, &http, t.refresh_token.as_ref().unwrap()).unwrap();
        assert_eq!(t2.access_token.expose(), "at-2");
        assert_eq!(t2.refresh_token.as_ref().unwrap().expose(), "rt-1");
        assert!(t2.expires_within(Duration::from_secs(120)));
        let ks = t2.to_keychain_string();
        let back = TokenSet::from_keychain_string(&ks).unwrap();
        assert_eq!(back.access_token.expose(), "at-2");
        assert_eq!(back.expires_at, t2.expires_at);
    }

    #[test]
    fn refresh_errors_are_plain_english_and_secret_free() {
        let cfg = test_cfg();
        let http = MockToken {
            bodies: Mutex::new(vec![]),
            reply: (400, r#"{"error":"invalid_grant","error_description":"Token has been expired or revoked."}"#.into()),
        };
        let e = refresh(&cfg, &http, &Secret::new("rt-secret-xyz")).unwrap_err();
        let OAuthError::Refused { message, detail } = &e else {
            panic!("{e:?}")
        };
        assert!(message.contains("expired or was revoked"));
        assert!(detail.contains("invalid_grant"));
        assert!(!format!("{e:?}{e}").contains("rt-secret-xyz"));
    }

    #[test]
    fn state_mismatch_and_denied() {
        let cfg = test_cfg();
        for (q, want) in [
            ("state=wrong&code=x", OAuthError::StateMismatch),
            (
                "STATE&error=access_denied",
                OAuthError::Denied("access_denied".into()),
            ),
        ] {
            let req = begin(&cfg, None).unwrap();
            let state = url::Url::parse(&req.url)
                .unwrap()
                .query_pairs()
                .find(|(k, _)| k == "state")
                .unwrap()
                .1
                .into_owned();
            let port = req
                .redirect_uri
                .trim_start_matches("http://127.0.0.1:")
                .trim_end_matches('/')
                .to_string();
            let q = q.replace("STATE", &format!("state={state}"));
            let t = std::thread::spawn(move || {
                let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
                write!(s, "GET /?{q} HTTP/1.1\r\n\r\n").unwrap();
                let mut out = String::new();
                let _ = s.read_to_string(&mut out);
            });
            assert_eq!(
                req.wait_for_code(Duration::from_secs(10)).unwrap_err(),
                want
            );
            t.join().unwrap();
        }
        let req = begin(&cfg, None).unwrap();
        assert_eq!(
            req.wait_for_code(Duration::from_millis(100)).unwrap_err(),
            OAuthError::Timeout
        );
    }
}
