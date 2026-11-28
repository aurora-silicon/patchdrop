//! PatchDrop core library.
//!
//! Pure logic (patch parsing, checkpatch translation, thread cleanup, reply
//! formatting) plus the git/b4 workspace and the human-approval send gate.
//! Mail can only be sent with the `send` feature, which only the desktop app
//! enables; see [`approval`].

pub mod approval;
pub mod b4;
pub mod checkpatch;
pub mod config;
pub mod dco;
pub mod hub;
pub mod lore;
pub mod maintainers;
pub mod model;
pub mod patch;
pub mod reply;
pub mod run;
pub mod thread;
pub mod util;
pub mod workspace;

#[cfg(feature = "send")]
pub mod send;

/// True when this build of the core can send mail. The MCP crate's guardrail
/// test asserts this is false when it is built on its own.
pub const SEND_COMPILED: bool = cfg!(feature = "send");
