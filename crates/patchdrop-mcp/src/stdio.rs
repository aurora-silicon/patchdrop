//! Newline-delimited JSON-RPC over stdin/stdout.

use serde_json::Value;
use std::io::{BufRead, Write};

/// Serve until stdin closes. `handle` returns the response for a request (None for notifications).
pub fn serve(mut handle: impl FnMut(&Value) -> Option<Value>) -> std::io::Result<()> {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => handle(&msg),
            Err(_) => Some(
                serde_json::json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}),
            ),
        };
        if let Some(r) = resp {
            writeln!(out, "{}", r)?;
            out.flush()?;
        }
    }
    Ok(())
}
