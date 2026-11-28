//! lore.kernel.org and Patchwork clients. Base URLs are configurable so tests
//! (and self-hosted public-inbox / Patchwork instances) can point elsewhere.

use crate::thread::{parse_mbox, Message, Status};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::time::Duration;

#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("could not reach {0}: {1}")]
    Http(String, String),
    #[error("unexpected response from {0}: {1}")]
    Decode(String, String),
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("PatchDrop/", env!("CARGO_PKG_VERSION")))
        .build()
}

fn get_bytes(url: &str) -> Result<Vec<u8>, NetError> {
    let resp = agent()
        .get(url)
        .call()
        .map_err(|e| NetError::Http(url.into(), e.to_string()))?;
    let mut buf = Vec::new();
    resp.into_reader()
        .take(64 << 20)
        .read_to_end(&mut buf)
        .map_err(|e| NetError::Http(url.into(), e.to_string()))?;
    Ok(buf)
}

fn gunzip_if_needed(buf: Vec<u8>) -> Vec<u8> {
    if buf.starts_with(&[0x1f, 0x8b]) {
        let mut out = Vec::new();
        if flate2::read::GzDecoder::new(&buf[..])
            .read_to_end(&mut out)
            .is_ok()
        {
            return out;
        }
    }
    buf
}

/// Percent-encode a Message-ID for a URL path segment the way public-inbox expects.
pub fn encode_msgid(id: &str) -> String {
    let id = id.trim().trim_start_matches('<').trim_end_matches('>');
    let mut s = String::new();
    for b in id.bytes() {
        match b {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b'@'
            | b'+'
            | b'='
            | b'!'
            | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b','
            | b';'
            | b':' => s.push(b as char),
            _ => s.push_str(&format!("%{b:02X}")),
        }
    }
    s
}

/// Message-ID from a lore link (`https://lore.kernel.org/<list or r>/<msgid>/[t.mbox.gz]`),
/// `<msgid>` or a bare msgid.
pub fn msgid_from_link(s: &str) -> String {
    let s = s.trim();
    let s = match s.find("://") {
        Some(i) => {
            let path: Vec<&str> = s[i + 3..].split('/').collect();
            path.get(2).copied().unwrap_or("")
        }
        None => s,
    };
    let s = s.trim_start_matches('<').trim_end_matches('>');
    let mut out = String::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v as char);
                i += 3;
                continue;
            }
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoreClient {
    pub base: String,
}

impl Default for LoreClient {
    fn default() -> Self {
        Self {
            base: "https://lore.kernel.org".into(),
        }
    }
}

impl LoreClient {
    pub fn thread_url(&self, msgid: &str) -> String {
        format!(
            "{}/all/{}/t.mbox.gz",
            self.base.trim_end_matches('/'),
            encode_msgid(msgid)
        )
    }
    pub fn web_url(&self, msgid: &str) -> String {
        format!(
            "{}/all/{}/",
            self.base.trim_end_matches('/'),
            encode_msgid(msgid)
        )
    }
    pub fn fetch_thread(&self, msgid: &str) -> Result<Vec<Message>, NetError> {
        let url = self.thread_url(msgid);
        let buf = gunzip_if_needed(get_bytes(&url)?);
        let text = String::from_utf8_lossy(&buf);
        let msgs = parse_mbox(&text);
        if msgs.is_empty() {
            return Err(NetError::Decode(url, "no messages in thread".into()));
        }
        Ok(msgs)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchworkClient {
    pub base: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchworkState {
    pub instance: String,
    pub state: String,
    /// Aggregate CI check: pending / success / warning / fail.
    pub check: String,
    pub web_url: String,
}

impl PatchworkClient {
    pub fn kernel_org() -> Self {
        Self {
            base: "https://patchwork.kernel.org".into(),
        }
    }
    pub fn freedesktop() -> Self {
        Self {
            base: "https://patchwork.freedesktop.org".into(),
        }
    }
    pub fn lookup(&self, msgid: &str) -> Result<Option<PatchworkState>, NetError> {
        let id = msgid.trim().trim_start_matches('<').trim_end_matches('>');
        let url = format!(
            "{}/api/patches/?msgid={}",
            self.base.trim_end_matches('/'),
            encode_msgid(id)
        );
        let buf = get_bytes(&url)?;
        let v: serde_json::Value = serde_json::from_slice(&buf)
            .map_err(|e| NetError::Decode(url.clone(), e.to_string()))?;
        let first = v.as_array().and_then(|a| a.first()).cloned();
        Ok(first.map(|p| PatchworkState {
            instance: self.base.clone(),
            state: p["state"].as_str().unwrap_or("new").to_string(),
            check: p["check"].as_str().unwrap_or("pending").to_string(),
            web_url: p["web_url"].as_str().unwrap_or("").to_string(),
        }))
    }
}

/// Map a Patchwork state onto PatchDrop's lifecycle.
pub fn status_from_patchwork(state: &str) -> Option<Status> {
    Some(match state {
        "new" => Status::Sent,
        "under-review" => Status::UnderReview,
        "changes-requested" => Status::ChangesRequested,
        "accepted" | "awaiting-upstream" | "mainlined" | "queued" => Status::Applied,
        "superseded" => Status::Superseded,
        "rejected" | "not-applicable" => Status::Rejected,
        _ => return None,
    })
}

/// Combine thread-derived and Patchwork status: an explicit maintainer action in
/// Patchwork wins over heuristics, otherwise the furthest stage seen wins.
pub fn merge_status(thread: Status, pw: Option<Status>) -> Status {
    match pw {
        Some(
            s
            @ (Status::Applied | Status::ChangesRequested | Status::Superseded | Status::Rejected),
        ) => s,
        Some(s) => s.max(thread),
        None => thread,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let l = LoreClient::default();
        assert_eq!(
            l.thread_url("<a/b@x>"),
            "https://lore.kernel.org/all/a%2Fb@x/t.mbox.gz"
        );
    }

    #[test]
    fn links() {
        assert_eq!(
            msgid_from_link("https://lore.kernel.org/amd-gfx/20261112-x-v7-0-6@amd.com/"),
            "20261112-x-v7-0-6@amd.com"
        );
        assert_eq!(
            msgid_from_link("https://lore.kernel.org/r/a%2Fb@x"),
            "a/b@x"
        );
        assert_eq!(msgid_from_link("<a@b>"), "a@b");
    }

    #[test]
    fn status_merge() {
        assert_eq!(
            merge_status(Status::Acked, status_from_patchwork("new")),
            Status::Acked
        );
        assert_eq!(
            merge_status(Status::Acked, status_from_patchwork("accepted")),
            Status::Applied
        );
        assert_eq!(
            merge_status(Status::Sent, status_from_patchwork("under-review")),
            Status::UnderReview
        );
    }
}
