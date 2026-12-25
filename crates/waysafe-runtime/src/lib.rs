//! Everything that runs other programs or talks to a model.

pub mod advisories;
pub mod audit;
pub mod environment;
pub mod history;
pub mod model;
pub mod pipeline;
pub mod process;
pub mod ranking;
pub mod reproduction;
pub mod research;
pub mod review;
pub mod scanners;

/// What a scan was asked to do.
#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    pub target: String,
    pub output_dir: String,
    pub max_file_bytes: u64,
    pub python_command: String,
    pub semgrep_config: Option<String>,
    pub known_findings_path: Option<String>,
    pub sarif: bool,
    pub sarif_confirmed_only: bool,
    /// Keep source excerpts out of the transcript and the folder of cut tool outputs.
    pub redact_tool_outputs: bool,
}
