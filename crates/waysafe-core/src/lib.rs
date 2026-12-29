//! Types, evidence rules, reports and scoring. No network, no processes.

pub mod adjudicate;
pub mod case;
pub mod coverage;
pub mod cwe;
pub mod documents;
pub mod error;
pub mod finding;
pub mod inventory;
pub mod known;
pub mod manifest;
pub mod paths;
pub mod report;
pub mod types;
pub mod util;

pub use error::{Error, Result};

/// The one place that names the program in machine-readable output.
pub const TOOL_NAME: &str = "waysafe";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
