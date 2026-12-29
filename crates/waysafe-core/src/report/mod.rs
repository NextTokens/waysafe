//! Turning a report into the files people and tools read.

mod markdown;
mod sarif;
mod transcript;

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::paths::file_in;
use crate::types::*;
use crate::util::{json, number};

pub use sarif::is_confirmed_for_gate;
pub use transcript::redact;

/// The validator name of the model judge. Its verdicts are advice only.
pub const REDTEAM_VALIDATOR_ID: &str = "redteam-verifier";
/// That of the second judge, another model, which only gets what the first has not confirmed.
pub const SECOND_JUDGE_ID: &str = "second-judge";

/// What the renderers need, from any report version. `None` means the version did not
/// record it.
#[derive(Clone, Copy)]
pub struct ReportView<'a> {
    pub run_id: &'a str,
    pub started_at: &'a str,
    pub completed_at: &'a str,
    pub target: &'a str,
    pub run_status: Option<(RunStatus, &'a [String])>,
    pub manifest: Option<&'a ReportManifest>,
    pub environment: Option<&'a ReportEnvironment>,
    pub agents: &'a [AgentRunResult],
    pub findings: &'a [Finding],
    pub limitations: &'a [String],
    pub model: Option<&'a ModelRunSummary>,
    pub judges: Option<&'a JudgeSummary>,
    pub second_judge: Option<&'a JudgeSummary>,
}

impl<'a> From<&'a ScanReport> for ReportView<'a> {
    fn from(r: &'a ScanReport) -> Self {
        Self {
            run_id: &r.run_id,
            started_at: &r.started_at,
            completed_at: &r.completed_at,
            target: &r.target,
            run_status: Some((r.run_status, &r.run_status_reasons)),
            manifest: Some(&r.manifest),
            environment: r.environment.as_ref(),
            agents: &r.agents,
            findings: &r.findings,
            limitations: &r.limitations,
            model: r.model.as_ref(),
            judges: r.judges.as_ref(),
            second_judge: r.second_judge.as_ref(),
        }
    }
}

impl<'a> From<&'a ReportV1> for ReportView<'a> {
    fn from(r: &'a ReportV1) -> Self {
        Self {
            run_id: &r.run_id,
            started_at: &r.started_at,
            completed_at: &r.completed_at,
            target: &r.target,
            run_status: None,
            manifest: None,
            environment: None,
            agents: &r.agents,
            findings: &r.findings,
            limitations: &r.limitations,
            model: None,
            judges: None,
            second_judge: None,
        }
    }
}

pub fn render_markdown<'a>(report: impl Into<ReportView<'a>>) -> String {
    markdown::render(report.into())
}

/// SARIF 2.1.0. `confirmed_only` keeps what a strict pull-request gate should act on.
pub fn render_sarif<'a>(report: impl Into<ReportView<'a>>, confirmed_only: bool) -> Value {
    sarif::render(report.into(), confirmed_only, "")
}

/// The same for a report about one folder of a project, such as `server/api/`. GitHub looks for
/// the files from the top of the project.
pub fn render_sarif_in<'a>(folder: &str, report: impl Into<ReportView<'a>>, confirmed_only: bool) -> Value {
    sarif::render(report.into(), confirmed_only, folder)
}

#[derive(Debug, Clone)]
pub struct ReportPaths {
    pub json: PathBuf,
    pub markdown: PathBuf,
}

pub fn write_reports(report: &ScanReport, dir: &Path) -> io::Result<ReportPaths> {
    fs::create_dir_all(dir)?;
    let paths = ReportPaths {
        json: file_in(dir, &format!("{}.json", report.run_id)),
        markdown: file_in(dir, &format!("{}.md", report.run_id)),
    };
    fs::write(&paths.json, json::document(report))?;
    fs::write(&paths.markdown, render_markdown(report))?;
    Ok(paths)
}

pub fn write_sarif(report: &ScanReport, dir: &Path, confirmed_only: bool) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let path = file_in(dir, &format!("{}.sarif", report.run_id));
    fs::write(&path, json::document(&render_sarif(report, confirmed_only)))?;
    Ok(path)
}

pub fn write_transcript(transcript: &Transcript, dir: &Path, redacted: bool) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let path = file_in(dir, &format!("{}.transcript.json", transcript.run_id));
    let text =
        if redacted { json::document(&redact(transcript.clone())) } else { json::document(transcript) };
    fs::write(&path, text)?;
    Ok(path)
}

fn last_verifier(finding: &Finding) -> Option<(&ValidationRecord, f64)> {
    finding.validation.iter().rev().find_map(|r| Some((r, r.verifier_confidence?)))
}

/// How many findings a report leads with after a comparison.
const MAIN: usize = 3;

/// After a comparison: the first ones in its order, and if there was a judge, only those
/// that were confirmed. What only the second judge has confirmed comes last, so that it takes
/// no place away. None if the findings were not compared.
pub fn main_findings(findings: &[Finding], is_judged: bool) -> Option<Vec<&Finding>> {
    let mut order: Vec<&Finding> = findings.iter().filter(|f| f.status != FindingStatus::Rejected).collect();
    if order.iter().all(|f| f.priority().is_none()) {
        return None;
    }
    order.retain(|f| f.priority().is_some() && (!is_judged || confirmed_by(f).is_some()));
    order.sort_by_key(|f| (confirmed_by(f).filter(|_| is_judged), f.priority()));
    order.truncate(MAIN);
    Some(order)
}

/// What the first and the second judge say about a finding.
pub fn opinions(finding: &Finding) -> [Option<&ValidationRecord>; 2] {
    let last = |judge: &str| finding.validation.iter().rev().find(|r| r.validator == judge);
    [last(REDTEAM_VALIDATOR_ID), last(SECOND_JUDGE_ID)]
}

/// The first judge that has confirmed a finding: 0, or 1 for the second one.
pub fn confirmed_by(finding: &Finding) -> Option<usize> {
    opinions(finding).iter().position(|said| said.is_some_and(|j| j.verdict == Verdict::Confirmed))
}

fn percent(confidence: f64) -> String {
    number::to_fixed(confidence * 100.0, 0) + "%"
}

/// An empty text counts as missing.
fn filled(text: &Option<String>) -> Option<&str> {
    text.as_deref().filter(|t| !t.is_empty())
}
