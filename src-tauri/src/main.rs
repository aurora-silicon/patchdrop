// Hide the console window on Windows release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // `patchdrop --mcp-stdio`: run as the MCP stdio bridge for AI assistants (no window).
    if std::env::args().any(|a| a == "--mcp-stdio") {
        if let Err(e) = patchdrop_mcp::bridge::run(&patchdrop_mcp::bridge::data_dir()) {
            eprintln!("patchdrop: {e}");
            std::process::exit(1);
        }
        return;
    }
    patchdrop_app::run()
}
