use std::time::{Duration, Instant};

use serde_json::{Value, json};
use waysafe_core::types::*;
use waysafe_core::util::collate::locale_compare;
use waysafe_core::util::text::trim_space;

use super::{Failure, finish, new_coverage};
use crate::ScanOptions;
use crate::process::Process;

/// Python code is read by Python's own parser, in this worker. It needs an interpreter,
/// but no packages.
const WORKER: &str = include_str!("../../assets/security_worker.py");

pub struct Python;

impl Python {
    /// Raise this with every change of the worker.
    pub const WORKER_VERSION: &str = "2";
    pub const NAME: &str = "python-ast-taint-hunter";
    pub const DESCRIPTION: &str = "Trace attacker-controlled Python values into command, code, SQL, template, deserialization, and path sinks.";

    pub async fn run(options: &ScanOptions, manifest: &RunManifest) -> AgentRunResult {
        let started = Instant::now();
        let files: Vec<&str> = manifest
            .files
            .iter()
            .filter(|f| f.language == "python")
            .map(|f| f.relative_path.as_str())
            .collect();
        let mut coverage = new_coverage(Self::NAME, "python", files.len());
        coverage.analyzed_files = Some(0);
        if files.is_empty() {
            let notes = vec!["No Python files were present.".to_owned()];
            return finish(Self::NAME, started, coverage, Ok((vec![], notes)));
        }
        let outcome = analyze(options, manifest, &files, &mut coverage).await.map_err(|e| {
            coverage.failed = true;
            format!("Python worker unavailable: {e}")
        });
        finish(Self::NAME, started, coverage, outcome)
    }
}

async fn analyze(
    options: &ScanOptions,
    manifest: &RunManifest,
    files: &[&str],
    coverage: &mut ScannerCoverage,
) -> Result<(Vec<Finding>, Vec<String>), Failure> {
    // A private folder, removed when this function returns.
    let folder = tempfile::Builder::new().prefix("waysafe-python-").tempdir().map_err(|e| e.to_string())?;
    let put = |name: &str, body: &str| {
        let path = folder.path().join(name);
        std::fs::write(&path, body).map_err(|e| e.to_string())?;
        path.into_os_string()
            .into_string()
            .map_err(|_| "The temporary folder's name is not valid UTF-8.".to_owned())
    };
    let worker = put("security_worker.py", WORKER)?;
    let list = put("files.json", &json!({ "files": files }).to_string())?;

    let current = std::env::current_dir().map_err(|e| e.to_string())?;
    let run = Process::new(&options.python_command, &current)
        .args([worker.as_str(), "--target", &manifest.root, "--files", &list])
        .timeout(Duration::from_secs(180))
        .run();
    let out = run.await.map_err(|e| e.to_string())?;
    if out.timed_out {
        coverage.timed_out = true;
        return Err("Python AST worker timed out.".into());
    }
    if out.exit_code != Some(0) {
        let code = out.exit_code.map_or("null".to_owned(), |c| c.to_string());
        return Err(match trim_space(&out.stderr) {
            "" => format!("Python worker exited {code}"),
            message => message.to_owned(),
        });
    }

    let malformed = || "Python worker returned a malformed result envelope.".to_owned();
    let mut output: Value = serde_json::from_str(&out.stdout).map_err(|e| format!("invalid JSON: {e}"))?;
    let analyzed = output["filesAnalyzed"].as_u64().ok_or_else(malformed)?;
    let Some(Value::Array(findings)) = output.get_mut("findings").map(Value::take) else {
        return Err(malformed());
    };
    let mut findings: Vec<Finding> = findings
        .into_iter()
        .map(serde_json::from_value)
        .collect::<Result<_, _>>()
        .map_err(|_| malformed())?;
    let errors: Vec<String> = match output.get_mut("errors").map(Value::take) {
        None | Some(Value::Null) => vec![],
        Some(errors) => serde_json::from_value(errors).map_err(|_| malformed())?,
    };
    // Whatever the worker says, this evidence was made by a scanner.
    for item in findings.iter_mut().flat_map(|f| &mut f.evidence) {
        if item.provenance.replace(Provenance::Scanner).is_none() {
            item.layout = EvidenceLayout::Stamped;
        }
    }
    findings.sort_by(|a, b| locale_compare(&a.id, &b.id));

    coverage.analyzed_files = Some(analyzed);
    coverage.skipped_files = (files.len() as u64).saturating_sub(analyzed);
    coverage.skip_reasons.clone_from(&errors);
    let mut notes = vec![format!(
        "Analyzed {analyzed}/{} Python files with AST-based intraprocedural taint tracking.",
        files.len()
    )];
    notes.extend(errors);
    Ok((findings, notes))
}
