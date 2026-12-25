//! Facts about the machine that a later reproduction needs. A tool that is missing is
//! simply not recorded.

use std::path::Path;
use std::time::Duration;

use regex::Regex;
use waysafe_core::TOOL_VERSION;
use waysafe_core::types::{Extra, ReportEnvironment};
use waysafe_core::util::text::trim_space;
use waysafe_core::util::time;

use crate::ScanOptions;
use crate::process::Process;
use crate::scanners::Python;

pub async fn capture(options: &ScanOptions) -> ReportEnvironment {
    let captured_at = time::now_iso();
    let semgrep = async {
        options.semgrep_config.as_ref()?;
        probe("semgrep", r"([0-9]+\.[0-9]+\.[0-9]+)").await
    };
    let (python_version, semgrep_version, git_commit) =
        tokio::join!(python_version(&options.python_command), semgrep, git_commit(&options.target));
    ReportEnvironment {
        captured_at,
        platform: platform(),
        waysafe_version: Some(TOOL_VERSION.to_owned()),
        python_worker_version: Some(Python::WORKER_VERSION.to_owned()),
        python_command: Some(options.python_command.clone()).filter(|c| !c.is_empty()),
        python_version,
        semgrep_version,
        git_commit,
        extra: Extra::new(),
    }
}

const PYTHON_VERSION: &str = r"Python (\S+)";

/// Such as `linux x64`.
fn platform() -> String {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        arch => arch,
    };
    format!("{} {arch}", std::env::consts::OS)
}

/// The version that `--version` of the Python command prints.
pub async fn python_version(command: &str) -> Option<String> {
    probe(command, PYTHON_VERSION).await
}

async fn probe(command: &str, pattern: &str) -> Option<String> {
    let folder = std::env::current_dir().ok()?;
    let run = Process::new(command, &folder)
        .args(["--version"])
        .timeout(Duration::from_secs(15))
        .max_output(100_000)
        .run();
    let out = run.await.ok().filter(|o| o.succeeded())?;
    let text = format!("{}\n{}", out.stdout, out.stderr);
    Some(Regex::new(pattern).ok()?.captures(&text)?[1].to_owned())
}

async fn git_commit(target: &str) -> Option<String> {
    let folder = Path::new(target);
    if !folder.join(".git").exists() {
        return None;
    }
    let run = Process::new("git", folder).args(["rev-parse", "HEAD"]).timeout(Duration::from_secs(10)).run();
    let out = run.await.ok().filter(|o| o.succeeded())?;
    Some(trim_space(&out.stdout).to_owned()).filter(|commit| commit.len() == 40)
}
