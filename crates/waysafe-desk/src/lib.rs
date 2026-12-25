//! The control page: starts reviews and tests, follows them and shows their results in a
//! browser on this computer. It listens only here, and only to whoever has its link.

mod http;
mod log;
pub mod results;
pub mod runs;
mod service;
pub mod settings;

pub use http::Desk;
