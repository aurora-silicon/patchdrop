//! `patchdrop-mcp`: stdio MCP endpoint for Claude Desktop / Claude Code / Cursor.
//!
//! It forwards to the running PatchDrop app (which owns all state and the UI
//! where the human approves sends). If the app is not running, it still
//! answers `initialize`/`tools/list` and tells the assistant to open the app.

use patchdrop_mcp::http::{discovery_path, Discovery};
use patchdrop_mcp::McpServer;
use serde_json::Value;
use std::path::PathBuf;

const APP_ID: &str = "org.aurorasilicon.patchdrop";

fn data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("PATCHDROP_DATA_DIR") {
        return PathBuf::from(d);
    }
    dirs::data_dir().unwrap_or_else(|| PathBuf::from(".")).join(APP_ID)
}

fn discovery() -> Option<Discovery> {
    let b = std::fs::read(discovery_path(&data_dir())).ok()?;
    serde_json::from_slice(&b).ok()
}

fn forward(d: &Discovery, msg: &Value) -> Result<Option<Value>, String> {
    let r = ureq::post(&d.url)
        .set("Authorization", &format!("Bearer {}", d.token))
        .set("Accept", "application/json, text/event-stream")
        .send_json(msg.clone());
    match r {
        Ok(resp) if resp.status() == 202 => Ok(None),
        Ok(resp) => resp.into_json::<Value>().map(Some).map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    }
}

fn main() {
    if std::env::args().any(|a| a == "--help" || a == "-h") {
        println!("patchdrop-mcp: MCP server for PatchDrop (stdio). Add it to your AI client as a stdio server.\nIt cannot send mail; sending always needs a click in the PatchDrop app.");
        return;
    }
    let offline = McpServer::offline();
    let res = patchdrop_mcp::stdio::serve(|msg| {
        // Re-read discovery each time so the bridge survives app restarts.
        if let Some(d) = discovery() {
            match forward(&d, msg) {
                Ok(v) => return v,
                Err(_) => {}
            }
        }
        offline.handle(msg)
    });
    if let Err(e) = res {
        eprintln!("patchdrop-mcp: {e}");
        std::process::exit(1);
    }
}
