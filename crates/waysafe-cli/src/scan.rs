use std::path::Path;

use clap::Args;
use waysafe_core::paths::absolute;
use waysafe_core::report::ReportPaths;
use waysafe_core::types::{FindingStatus, ScanReport};
use waysafe_core::util::number;
use waysafe_core::{Error, Result};
use waysafe_runtime::{ScanOptions, pipeline};

pub const PYTHON: &str = if cfg!(windows) { "py" } else { "python3" };

/// The flags that `scan` and `research` have in common. A value may start with `-`, and
/// the last one counts if a flag is repeated.
#[derive(Args)]
pub struct SourceArgs {
    /// Local source directory to analyze
    target: String,
    /// Report output directory
    #[arg(short, long, value_name = "directory", default_value = "reports", allow_hyphen_values = true)]
    output: String,
    /// Maximum source file size
    #[arg(long, value_name = "number", default_value = "2", allow_hyphen_values = true)]
    max_file_mb: String,
    /// Python interpreter command
    #[arg(long, value_name = "command", default_value = PYTHON, allow_hyphen_values = true)]
    python: String,
    /// Trusted local Semgrep ruleset
    #[arg(long, value_name = "path", allow_hyphen_values = true)]
    semgrep_config: Option<String>,
    /// Local JSON baseline of known findings
    #[arg(long, value_name = "path", allow_hyphen_values = true)]
    known_findings: Option<String>,
    /// Also emit a SARIF 2.1.0 report for GitHub Code Scanning / CI
    #[arg(long)]
    sarif: bool,
}

impl SourceArgs {
    pub fn options(self) -> Result<ScanOptions> {
        let max_file_mb = positive(&self.max_file_mb, "--max-file-mb")?;
        let path = |raw: Option<String>| raw.filter(|p| !p.is_empty()).map(|p| absolute(&p)).transpose();
        Ok(ScanOptions {
            target: self.target,
            // Still as typed: a network path must be recognised before it is resolved.
            output_dir: self.output,
            max_file_bytes: (max_file_mb * 1024.0 * 1024.0) as u64,
            python_command: self.python,
            semgrep_config: path(self.semgrep_config)?,
            known_findings_path: path(self.known_findings)?,
            sarif: self.sarif,
            ..ScanOptions::default()
        })
    }
}

/// ` 2 `, `1e-3` and `0x1` are fine.
pub fn positive(raw: &str, flag: &str) -> Result<f64> {
    let value = number::parse(raw);
    if value.is_finite() && value > 0.0 {
        Ok(value)
    } else {
        Err(Error::new(format!("{flag} must be a positive number.")))
    }
}

pub async fn run(args: SourceArgs) -> Result<()> {
    let result = pipeline::scan(args.options()?).await?;
    let report = &result.report;
    print_status(report);
    println!("Manifest files: {}", report.manifest.file_count);
    println!(
        "Candidates retained: {}",
        report.findings.iter().filter(|f| f.status != FindingStatus::Rejected).count()
    );
    print_paths(&result.paths, result.sarif.as_deref());
    Ok(())
}

pub fn print_status(report: &ScanReport) {
    let reasons = match report.run_status_reasons.as_slice() {
        [] => String::new(),
        reasons => format!(" ({})", reasons.join("; ")),
    };
    println!("Run: {}", report.run_id);
    println!("Run status: {}{reasons}", report.run_status);
}

pub fn print_paths(paths: &ReportPaths, sarif: Option<&Path>) {
    println!("JSON report: {}", paths.json.display());
    println!("Markdown report: {}", paths.markdown.display());
    if let Some(sarif) = sarif {
        println!("SARIF report: {}", sarif.display());
    }
}
