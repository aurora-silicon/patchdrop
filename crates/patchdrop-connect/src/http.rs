//! HTTP behind a trait so discovery and OAuth can be tested offline.

use std::io::Read;
use std::time::Duration;

/// An HTTP response.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    /// Status code.
    pub status: u16,
    /// Body as text (lossy UTF-8), capped at 1 MiB.
    pub body: String,
}

/// A failed request (no response at all).
#[derive(Debug, Clone, thiserror::Error)]
#[error("{0}")]
pub struct HttpError(pub String);

/// The HTTP requests PatchDrop's account linking makes.
pub trait Fetcher: Send + Sync {
    /// GET with extra headers.
    fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<HttpResponse, HttpError>;
    /// POST a body with a content type and extra headers.
    fn post(
        &self,
        url: &str,
        content_type: &str,
        body: &str,
        headers: &[(&str, &str)],
    ) -> Result<HttpResponse, HttpError>;
}

/// The real client (ureq + rustls). No cookies, no telemetry, a generic
/// user agent, 10 s timeouts, at most 3 redirects.
pub struct UreqFetcher {
    agent: ureq::Agent,
}

impl Default for UreqFetcher {
    fn default() -> Self {
        Self::new()
    }
}

impl UreqFetcher {
    /// A new client.
    pub fn new() -> Self {
        Self {
            agent: ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(10))
                .redirects(3)
                .user_agent("PatchDrop")
                .build(),
        }
    }

    fn finish(r: Result<ureq::Response, ureq::Error>) -> Result<HttpResponse, HttpError> {
        let resp = match r {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(ureq::Error::Transport(t)) => return Err(HttpError(t.to_string())),
        };
        let status = resp.status();
        let mut body = Vec::new();
        resp.into_reader()
            .take(1 << 20)
            .read_to_end(&mut body)
            .map_err(|e| HttpError(e.to_string()))?;
        Ok(HttpResponse {
            status,
            body: String::from_utf8_lossy(&body).into_owned(),
        })
    }
}

impl Fetcher for UreqFetcher {
    fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<HttpResponse, HttpError> {
        let mut req = self.agent.get(url);
        for (k, v) in headers {
            req = req.set(k, v);
        }
        Self::finish(req.call())
    }

    fn post(
        &self,
        url: &str,
        content_type: &str,
        body: &str,
        headers: &[(&str, &str)],
    ) -> Result<HttpResponse, HttpError> {
        let mut req = self.agent.post(url).set("Content-Type", content_type);
        for (k, v) in headers {
            req = req.set(k, v);
        }
        Self::finish(req.send_string(body))
    }
}
