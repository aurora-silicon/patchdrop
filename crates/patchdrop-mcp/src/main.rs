//! `patchdrop-mcp`: stdio MCP endpoint for Claude Desktop / Claude Code / Cursor.
//! The desktop app binary offers the same with `patchdrop --mcp-stdio`.

fn main() {
    if std::env::args().any(|a| a == "--help" || a == "-h") {
        println!("patchdrop-mcp: MCP server for PatchDrop (stdio). Add it to your AI client as a stdio server.\nIt cannot send mail; sending always needs a click in the PatchDrop app.");
        return;
    }
    if let Err(e) = patchdrop_mcp::bridge::run(&patchdrop_mcp::bridge::data_dir()) {
        eprintln!("patchdrop-mcp: {e}");
        std::process::exit(1);
    }
}
