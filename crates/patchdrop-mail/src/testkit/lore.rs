//! Mock lore / public-inbox: search (`POST /all/?q=...` with `x=m`) and
//! thread (`GET /all/<msgid>/t.mbox.gz`) endpoints serving mbox.gz.

use crate::lore::to_mbox;
use mailparse::MailHeaderMap;
use std::io::Write;
use std::sync::{Arc, Mutex};

/// A running mock lore server.
pub struct MockLore {
    pub port: u16,
    pub messages: Arc<Mutex<Vec<Vec<u8>>>>,
    /// Decoded search strings, in order.
    pub queries: Arc<Mutex<Vec<String>>>,
    /// Every request path.
    pub hits: Arc<Mutex<Vec<String>>>,
}

fn form_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
                out.push(b'%');
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn gz(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(data).expect("gzip");
    e.finish().expect("gzip")
}

struct Parsed {
    id: String,
    refs: Vec<String>,
    addrs: String,
    list: String,
    body: String,
    date: i64,
}

fn parse(raw: &[u8]) -> Parsed {
    let m = patchdrop_core::thread::parse_message(raw);
    let (h, _) = mailparse::parse_headers(raw).unwrap_or_default();
    let mut refs = Vec::new();
    let mut addrs = String::new();
    let mut body = String::new();
    let mut date = 0;
    let mut id = String::new();
    if let Some(m) = m {
        refs = m.references.clone();
        refs.extend(m.in_reply_to.clone());
        addrs =
            format!("{} {} {}", m.from_email, m.to.join(" "), m.cc.join(" ")).to_ascii_lowercase();
        body = m.body.clone();
        date = m.timestamp;
        id = m.msgid;
    }
    Parsed {
        id,
        refs,
        addrs,
        list: h
            .get_first_value("List-Id")
            .unwrap_or_default()
            .to_ascii_lowercase(),
        body,
        date,
    }
}

fn ymd_ts(d: &str) -> Option<i64> {
    if d.len() != 8 {
        return None;
    }
    let mon = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let m: usize = d[4..6].parse().ok()?;
    mailparse::dateparse(&format!(
        "{} {} {} 00:00:00 +0000",
        &d[6..8],
        mon.get(m - 1)?,
        &d[..4]
    ))
    .ok()
}

/// Tiny evaluator for the query shapes `LoreQuery` produces:
/// `(t1 OR t2 ...) AND d:YYYYMMDD..`.
fn matches(q: &str, p: &Parsed) -> bool {
    let (terms, date) = match q.split_once(" AND d:") {
        Some((t, d)) => (t, Some(d.trim_end_matches(".."))),
        None if q.starts_with("d:") => ("", Some(q[2..].trim_end_matches(".."))),
        None => (q, None),
    };
    if let Some(d) = date.and_then(ymd_ts) {
        if p.date < d {
            return false;
        }
    }
    let terms = terms.trim().trim_start_matches('(').trim_end_matches(')');
    if terms.is_empty() {
        return true;
    }
    terms.split(" OR ").any(|t| {
        let t = t.trim();
        if let Some(a) = t.strip_prefix("a:") {
            p.addrs.contains(&a.to_ascii_lowercase())
        } else if let Some(f) = t.strip_prefix("dfn:") {
            p.body.contains(&format!("diff --git a/{f}")) || p.body.contains(&format!("+++ b/{f}"))
        } else if let Some(l) = t.strip_prefix("l:") {
            p.list.contains(&l.to_ascii_lowercase())
        } else {
            false
        }
    })
}

impl MockLore {
    /// Start an empty server.
    pub fn start() -> MockLore {
        let server = tiny_http::Server::http("127.0.0.1:0").expect("bind");
        let port = server.server_addr().to_ip().expect("ip").port();
        let messages: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let queries = Arc::new(Mutex::new(Vec::new()));
        let hits = Arc::new(Mutex::new(Vec::new()));
        let (m, q, h) = (messages.clone(), queries.clone(), hits.clone());
        std::thread::spawn(move || {
            for mut req in server.incoming_requests() {
                let url = req.url().to_string();
                h.lock().unwrap().push(url.clone());
                let mut body = String::new();
                let _ = req.as_reader().read_to_string(&mut body);
                let all: Vec<Vec<u8>> = m.lock().unwrap().clone();
                let parsed: Vec<Parsed> = all.iter().map(|r| parse(r)).collect();
                let pick: Vec<usize> = if let Some(qs) = url.strip_prefix("/all/?") {
                    let mut query = String::new();
                    let mut threads = false;
                    for kv in qs.split('&') {
                        match kv.split_once('=') {
                            Some(("q", v)) => query = form_decode(v),
                            Some(("t", "1")) => threads = true,
                            _ => {}
                        }
                    }
                    q.lock().unwrap().push(query.clone());
                    let mut idx: Vec<usize> = (0..parsed.len())
                        .filter(|&i| matches(&query, &parsed[i]))
                        .collect();
                    if threads {
                        let mut ids: std::collections::HashSet<String> =
                            std::collections::HashSet::new();
                        for &i in &idx {
                            ids.insert(parsed[i].id.clone());
                            ids.extend(parsed[i].refs.iter().cloned());
                        }
                        idx = (0..parsed.len())
                            .filter(|&i| {
                                ids.contains(&parsed[i].id)
                                    || parsed[i].refs.iter().any(|r| ids.contains(r))
                            })
                            .collect();
                    }
                    if body.contains("x=m") {
                        idx
                    } else {
                        Vec::new()
                    }
                } else if let Some(rest) = url.strip_prefix("/all/") {
                    let id = form_decode(rest.split('/').next().unwrap_or(""));
                    let root = parsed
                        .iter()
                        .find(|p| p.id == id)
                        .map(|p| p.refs.first().cloned().unwrap_or(p.id.clone()))
                        .unwrap_or(id);
                    (0..parsed.len())
                        .filter(|&i| parsed[i].id == root || parsed[i].refs.contains(&root))
                        .collect()
                } else {
                    Vec::new()
                };
                let resp = if pick.is_empty() {
                    tiny_http::Response::from_data(Vec::new()).with_status_code(404)
                } else {
                    let mbox = to_mbox(pick.iter().map(|&i| all[i].as_slice()));
                    tiny_http::Response::from_data(gz(&mbox)).with_status_code(200)
                };
                let _ = req.respond(resp);
            }
        });
        MockLore {
            port,
            messages,
            queries,
            hits,
        }
    }

    /// Base URL for `LoreInbox::new`.
    pub fn base(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// Publish a message.
    pub fn add(&self, raw: &[u8]) {
        self.messages.lock().unwrap().push(raw.to_vec());
    }
}
