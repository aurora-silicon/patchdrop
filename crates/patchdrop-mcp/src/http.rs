//! Streamable-HTTP transport on 127.0.0.1 with a bearer token.
//!
//! The desktop app runs this. It writes `mcp.json` (port + token, mode 0600)
//! into its data directory so the stdio bridge and local clients can find it.

use crate::McpServer;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Discovery {
    pub url: String,
    pub port: u16,
    pub token: String,
    pub pid: u32,
}

pub fn discovery_path(data_dir: &Path) -> PathBuf {
    data_dir.join("mcp.json")
}

pub struct HttpHandle {
    pub discovery: Discovery,
    server: Arc<tiny_http::Server>,
    path: PathBuf,
}

impl Drop for HttpHandle {
    fn drop(&mut self) {
        self.server.unblock();
        let _ = std::fs::remove_file(&self.path);
    }
}

fn token() -> String {
    use rand::Rng;
    let mut r = rand::thread_rng();
    (0..32).map(|_| format!("{:02x}", r.gen::<u8>())).collect()
}

/// Start serving `mcp` on 127.0.0.1:`port` (0 = any free port).
pub fn serve(mcp: Arc<McpServer>, data_dir: &Path, port: u16) -> std::io::Result<HttpHandle> {
    let server = Arc::new(
        tiny_http::Server::http(("127.0.0.1", port))
            .map_err(|e| std::io::Error::other(e.to_string()))?,
    );
    let port = server
        .server_addr()
        .to_ip()
        .map(|a| a.port())
        .unwrap_or(port);
    let discovery = Discovery {
        url: format!("http://127.0.0.1:{port}/mcp"),
        port,
        token: token(),
        pid: std::process::id(),
    };
    let path = discovery_path(data_dir);
    std::fs::create_dir_all(data_dir)?;
    patchdrop_core::config::write_private(
        &path,
        serde_json::to_string_pretty(&discovery).unwrap().as_bytes(),
    )?;
    let expected = format!("Bearer {}", discovery.token);
    let srv = server.clone();
    std::thread::Builder::new().name("patchdrop-mcp-http".into()).spawn(move || {
        for mut req in srv.incoming_requests() {
            let get = |r: &tiny_http::Request, n: &str| {
                r.headers().iter().find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(n)).map(|h| h.value.as_str().to_string())
            };
            let (origin, auth) = (get(&req, "Origin"), get(&req, "Authorization"));
            let respond = |req: tiny_http::Request, code: u16, body: String| {
                let ct = tiny_http::Header::from_bytes("Content-Type", "application/json").unwrap();
                let _ = req.respond(tiny_http::Response::from_string(body).with_status_code(code).with_header(ct));
            };
            // DNS-rebinding / drive-by browser protection: no web page may talk to us.
            if let Some(o) = origin {
                if o != "null" && !o.starts_with("tauri://") && !o.starts_with("http://tauri.localhost") {
                    respond(req, 403, r#"{"error":"forbidden origin"}"#.into());
                    continue;
                }
            }
            if auth.as_deref() != Some(expected.as_str()) {
                respond(req, 401, r#"{"error":"missing or wrong bearer token (see mcp.json in the PatchDrop data folder)"}"#.into());
                continue;
            }
            if req.url().split('?').next() != Some("/mcp") {
                respond(req, 404, r#"{"error":"not found"}"#.into());
                continue;
            }
            if *req.method() != tiny_http::Method::Post {
                respond(req, 405, r#"{"error":"POST JSON-RPC to /mcp"}"#.into());
                continue;
            }
            let mut body = String::new();
            use std::io::Read;
            if req.as_reader().take(4 << 20).read_to_string(&mut body).is_err() {
                respond(req, 400, r#"{"error":"bad body"}"#.into());
                continue;
            }
            let Ok(msg) = serde_json::from_str::<Value>(&body) else {
                respond(req, 400, r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}"#.into());
                continue;
            };
            let out = if let Some(batch) = msg.as_array() {
                let v: Vec<Value> = batch.iter().filter_map(|m| mcp.handle(m)).collect();
                if v.is_empty() { None } else { Some(Value::Array(v)) }
            } else {
                mcp.handle(&msg)
            };
            match out {
                Some(v) => respond(req, 200, v.to_string()),
                None => {
                    let _ = req.respond(tiny_http::Response::empty(202));
                }
            }
        }
    })?;
    Ok(HttpHandle {
        discovery,
        server,
        path,
    })
}
