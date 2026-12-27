//! `waysafe scan`: from a folder to a report, without a model.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::task::spawn_blocking;
use uuid::Uuid;
use waysafe_core::adjudicate::{Context, ValidationSummary, adjudicate};
use waysafe_core::finding::deduplicate;
use waysafe_core::report::{ReportPaths, write_reports, write_sarif};
use waysafe_core::types::*;
use waysafe_core::util::time;
use waysafe_core::{Error, Result, inventory, manifest, paths};

use crate::scanners::{self, JavaScript, Python, Semgrep};
use crate::{ScanOptions, environment};

pub struct ScanResult {
    pub report: ScanReport,
    pub paths: ReportPaths,
    pub sarif: Option<PathBuf>,
}

pub async fn scan(mut options: ScanOptions) -> Result<ScanResult> {
    let started_at = time::now_iso();
    let run_id = new_run_id("scan", &started_at);
    options.target = paths::validate_target(&options.target)?;
    options.output_dir = paths::validate_output(&options.target, &options.output_dir)?;

    let (inventory, manifest) = take_inventory(&options).await?;
    let environment = environment::capture(&options).await;
    let agents = run_scanners(&options, &manifest).await;

    let candidates = deduplicate(agents.iter().flat_map(|a| a.findings.clone()).collect());
    let (findings, mut summary) = check_evidence(&options, &manifest, candidates, vec![]).await?;
    summary.post_run_drift = drift(&manifest).await?;

    let Assessment { status, reasons, limitations } =
        assess(&agents, &summary, options.semgrep_config.is_some(), gaps(&inventory));
    let report = ScanReport {
        schema_version: "1.3".to_owned(),
        run_id,
        started_at,
        completed_at: time::now_iso(),
        target: options.target.clone(),
        run_status: status,
        run_status_reasons: reasons,
        inventory: Arc::unwrap_or_clone(inventory),
        manifest: report_manifest(manifest, summary.changed_files),
        environment: Some(environment),
        agents,
        findings,
        limitations,
        model: None,
        judges: None,
        second_judge: None,
        extra: Extra::new(),
    };

    let folder = Path::new(&options.output_dir);
    let refused = |e| cannot_write(&options, e);
    let paths = write_reports(&report, folder).map_err(refused)?;
    let sarif = options
        .sarif
        .then(|| write_sarif(&report, folder, options.sarif_confirmed_only))
        .transpose()
        .map_err(refused)?;
    Ok(ScanResult { report, paths, sarif })
}

pub(crate) fn cannot_write(options: &ScanOptions, e: std::io::Error) -> Error {
    Error::new(format!("Cannot write the report to {}: {e}", options.output_dir))
}

/// `scan-2026-01-02T03-04-05-678Z-` and eight random hexadecimal digits.
pub(crate) fn new_run_id(kind: &str, started_at: &str) -> String {
    let random = Uuid::new_v4().simple().to_string();
    format!("{kind}-{}-{}", started_at.replace([':', '.'], "-"), &random[..8])
}

/// Reading and hashing a repository would hold up the async tasks.
pub(crate) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    spawn_blocking(work).await.map_err(|e| Error::new(format!("An internal task failed: {e}")))?
}

pub(crate) async fn take_inventory(options: &ScanOptions) -> Result<(Arc<Inventory>, Arc<RunManifest>)> {
    let (target, max_file_bytes) = (options.target.clone(), options.max_file_bytes);
    blocking(move || {
        let inventory = inventory::build(&target, max_file_bytes)?;
        let manifest = manifest::build(&inventory)?;
        Ok((Arc::new(inventory), Arc::new(manifest)))
    })
    .await
}

/// Compares what findings cite with the files as they were at the start.
pub(crate) async fn check_evidence(
    options: &ScanOptions,
    manifest: &Arc<RunManifest>,
    findings: Vec<Finding>,
    corroborating: Vec<Finding>,
) -> Result<(Vec<Finding>, ValidationSummary)> {
    let (manifest, known) = (manifest.clone(), options.known_findings_path.clone());
    blocking(move || {
        let context = Context {
            manifest: Some(&manifest),
            corroborating: &corroborating,
            known_findings_path: known.as_deref(),
            is_proven: false,
        };
        adjudicate(findings, &context).map_err(|e| Error::new(e.to_string()))
    })
    .await
}

/// Files that are not what they were at the start.
pub(crate) async fn drift(manifest: &Arc<RunManifest>) -> Result<Vec<String>> {
    let manifest = manifest.clone();
    blocking(move || Ok(manifest.drift())).await
}

pub(crate) fn report_manifest(manifest: Arc<RunManifest>, changed_files: Vec<String>) -> ReportManifest {
    ReportManifest {
        file_count: manifest.files.len() as u64,
        total_bytes: manifest.files.iter().map(|f| f.size).sum(),
        changed_files,
        files: Arc::unwrap_or_clone(manifest).files,
        extra: Extra::new(),
    }
}

/// All scanners at the same time. Each reports its own failure, so one of them cannot
/// stop the others.
async fn run_scanners(options: &ScanOptions, manifest: &RunManifest) -> Vec<AgentRunResult> {
    let (javascript, python, semgrep) = tokio::join!(
        JavaScript::run(manifest),
        Python::run(options, manifest),
        Semgrep::run(options, manifest)
    );
    let mut results = vec![javascript, python, semgrep];
    results.iter_mut().for_each(scanners::accept);
    results
}

pub struct Assessment {
    pub status: RunStatus,
    pub reasons: Vec<String>,
    pub limitations: Vec<String>,
}

/// Source files that no scanner got to see.
pub(crate) fn gaps(inventory: &Inventory) -> Vec<String> {
    let folders = inventory.unreadable_folders.as_ref().map_or(0, Vec::len);
    [
        (
            inventory.skipped_files,
            "source file(s) left out (too large, or not a regular file with a safe name)",
        ),
        (folders as u64, "folder(s) could not be read"),
    ]
    .into_iter()
    .filter(|(count, _)| *count > 0)
    .map(|(count, what)| format!("{count} {what}"))
    .collect()
}

/// A run is complete only if every enabled scanner finished without skipping a file and
/// no file changed. An incomplete run must never look complete.
pub fn assess(
    agents: &[AgentRunResult],
    summary: &ValidationSummary,
    semgrep_enabled: bool,
    gaps: Vec<String>,
) -> Assessment {
    let mut reasons = vec![];
    let mut limitations: Vec<String> = [
        "Static evidence does not prove exploitability; candidates remain triaged until reproduced in an isolated authorized environment.",
        "The local known-findings baseline is not a substitute for CVE, vendor advisory, issue tracker, commit-history, and private disclosure research.",
        "No candidate is automatically labeled a zero-day.",
    ]
    .map(str::to_owned)
    .to_vec();

    let enabled = || agents.iter().filter(|a| semgrep_enabled || a.agent != Semgrep::NAME);
    for AgentRunResult { agent, available, coverage, .. } in enabled() {
        match coverage {
            _ if !available => reasons.push(format!("{agent} failed")),
            Some(c) if c.timed_out => reasons.push(format!("{agent} timed out")),
            Some(c) if c.failed => reasons.push(format!("{agent} failed")),
            Some(c) if c.skipped_files > 0 => {
                reasons.push(format!("{agent} left {} eligible file(s) unanalyzed", c.skipped_files));
            }
            _ => {}
        }
    }

    reasons.extend(gaps);

    let drift = &summary.post_run_drift;
    let mut changed: Vec<&str> = vec![];
    for file in summary.changed_files.iter().chain(drift) {
        if !changed.contains(&file.as_str()) {
            changed.push(file);
        }
    }
    if !drift.is_empty() {
        reasons.push(format!("{} file(s) changed during the run (post-run drift check)", drift.len()));
    }
    if !changed.is_empty() {
        reasons.push(format!("{} file(s) changed after the manifest was created", changed.len()));
        limitations.push(format!(
            "Files changed during the run and could not be verified against the snapshot: {}{}. Re-run the scan on a stable tree.",
            changed[..changed.len().min(10)].join(", "),
            if changed.len() > 10 { ", …" } else { "" }
        ));
    }
    if let Some(error) = &summary.baseline_error {
        reasons.push("known-findings baseline could not be loaded".to_owned());
        limitations.push(error.clone());
    }
    if summary.rejected_fabricated > 0 {
        limitations.push(format!(
            "{} candidate(s) were rejected because their cited evidence does not match the scanned snapshot.",
            summary.rejected_fabricated
        ));
    }
    if !semgrep_enabled {
        limitations.push("Semgrep was disabled because no trusted local ruleset was supplied.".to_owned());
    }

    let all_failed = enabled().next().is_some() && enabled().all(|a| !a.available);
    let status = match (all_failed, reasons.is_empty()) {
        (true, _) => RunStatus::Failed,
        (_, true) => RunStatus::Complete,
        _ => RunStatus::Partial,
    };
    let mut seen = std::collections::HashSet::new();
    reasons.retain(|r| seen.insert(r.clone()));
    Assessment { status, reasons, limitations }
}
