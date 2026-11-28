//! stdio <-> running-app bridge used by `patchdrop --mcp-stdio` and `patchdrop-mcp`.
//!
//! It forwards to the running PatchDrop app (which owns all state and the UI
//! where the human approves sends). If the app is not running it still answers
//! `initialize`/`tools/list` and tells the assistant to open the app.

use crate::http::{discovery_path, Discovery};
use crate::McpServer;
use serde_json::Value;
use std::path::{Path, PathBuf};

pub const APP_ID: &str = "org.aurorasilicon.patchdrop";

/// PatchDrop's data directory (same location Tauri uses for the app).
pub fn data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("PATCHDROP_DATA_DIR") {
        return PathBuf::from(d);
    }
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(APP_ID)
}

fn discovery(dir: &Path) -> Option<Discovery> {
    let b = std::fs::read(discovery_path(dir)).ok()?;
    serde_json::from_slice(&b).ok()
}

fn forward(d: &Discovery, msg: &Value) -> Result<Option<Value>, String> {
    let r = ureq::post(&d.url)
        .set("Authorization", &format!("Bearer {}", d.token))
        .set("Accept", "application/json, text/event-stream")
        .send_json(msg.clone());
    match r {
        Ok(resp) if resp.status() == 202 => Ok(None),
        Ok(resp) => resp
            .into_json::<Value>()
            .map(Some)
            .map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    }
}

/// Serve MCP on stdin/stdout until it closes.
pub fn run(dir: &Path) -> std::io::Result<()> {
    let offline = McpServer::offline();
    crate::stdio::serve(|msg| {
        // Re-read discovery each time so the bridge survives app restarts.
        if let Some(d) = discovery(dir) {
            if let Ok(v) = forward(&d, msg) {
                return v;
            }
        }
        offline.handle(msg)
    })
}
