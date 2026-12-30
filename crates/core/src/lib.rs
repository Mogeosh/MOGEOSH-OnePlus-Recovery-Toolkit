//! MOGEOSH OnePlus Recovery Toolkit core.
//!
//! This crate intentionally contains no device-specific credentials, keys,
//! factory binaries, or authorization bypass logic. It provides parsing,
//! validation, planning and simulation primitives that can be reused by a
//! transport layer without silently writing to a phone.

pub mod avb;
pub mod error;
pub mod firehose;
pub mod gpt;
pub mod manifest;
pub mod safety;
pub mod sahara;
pub mod simulator;
pub mod sparse;
pub mod transport;
pub mod ufs;

pub use error::{Error, Result};

/// Toolkit version reported by the CLI and GUI.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
