//! The hosted trial: anyone can have one public GitHub repository checked.

pub mod config;
pub mod github;
pub mod http;
pub mod identity;
pub mod limits;
pub mod outside;
pub mod public;
pub mod queue;
pub mod state;

/// Lines for the operator. They can contain details that visitors must not see.
fn log(line: std::fmt::Arguments) {
    eprintln!("{line}");
}
