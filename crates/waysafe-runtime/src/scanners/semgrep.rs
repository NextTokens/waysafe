use std::collections::HashSet;
use std::path::Path;
use std::time::{Duration, Instant};

use serde::Deserialize;
use waysafe_core::finding::finding_id;
use waysafe_core::paths;
use waysafe_core::types::*;
use waysafe_core::util::collate::locale_compare;
use waysafe_core::util::path;
use waysafe_core::util::text::{trim_space, utf16_prefix};

use super::{Failure, finish, new_coverage};
use crate::ScanOptions;
use crate::process::Process;

const NO_FILE_COVERAGE: &str =
    "Semgrep does not report per-file analysis coverage; eligible-file counts reflect the run manifest only.";

pub struct Semgrep;

impl Semgrep {
    pub const NAME: &str = "semgrep-adapter";
    pub const DESCRIPTION: &str =
        "Run a trusted local Semgrep ruleset and normalize its findings into the evidence model.";

    /// Runs only with a ruleset the user trusts and names.
    pub async fn run(options: &ScanOptions, manifest: &RunManifest) -> AgentRunResult {
        let started = Instant::now();
        let mut coverage = new_coverage(Self::NAME, "multi", manifest.files.len());
        let Some(rules) = options.semgrep_config.as_deref() else {
            let note = "Disabled: pass --semgrep-config with a trusted local ruleset to enable Semgrep.";
            return finish(Self::NAME, started, coverage, Err(note.to_owned()));
        };
        let outcome = analyze(options, rules, manifest, &mut coverage).await.map_err(|e| {
            coverage.failed = true;
            format!("Semgrep unavailable: {e}")
        });
        finish(Self::NAME, started, coverage, outcome)
    }
}

#[derive(Deserialize)]
struct Report {
    #[serde(default)]
    results: Vec<Match>,
}

#[derive(Deserialize)]
struct Match {
    check_id: String,
    path: String,
    start: Start,
    extra: Details,
}

#[derive(Deserialize)]
struct Start {
    line: i64,
}

#[derive(Deserialize)]
struct Details {
    message: String,
    severity: Option<String>,
    lines: Option<String>,
    metadata: Option<Metadata>,
}

#[derive(Deserialize)]
struct Metadata {
    cwe: Option<OneOrMany>,
    category: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

async fn analyze(
    options: &ScanOptions,
    rules: &str,
    manifest: &RunManifest,
    coverage: &mut ScannerCoverage,
) -> Result<(Vec<Finding>, Vec<String>), Failure> {
    let run = Process::new("semgrep", Path::new(&options.target))
        .args(["scan", "--config", rules, "--json", "--quiet", "."])
        .timeout(Duration::from_secs(600))
        .max_output(50_000_000)
        .run();
    let out = run.await.map_err(|e| e.to_string())?;
    if out.timed_out {
        coverage.timed_out = true;
        return Err("Semgrep timed out.".into());
    }
    if out.exit_code != Some(0) {
        return Err(match trim_space(&out.stderr) {
            "" => "Semgrep failed.".to_owned(),
            message => message.to_owned(),
        });
    }
    let report: Report = serde_json::from_str(&out.stdout).map_err(|e| format!("invalid JSON: {e}"))?;

    // Semgrep walks the folder itself, so it can see files that are not in this run.
    let known: HashSet<&str> = manifest.files.iter().map(|f| f.relative_path.as_str()).collect();
    let total = report.results.len();
    let mut findings: Vec<Finding> = report
        .results
        .into_iter()
        .filter_map(|m| {
            let file = relative_to(&options.target, &m.path);
            known.contains(file.as_str()).then(|| to_finding(m, file))
        })
        .collect();
    findings.sort_by(|a, b| locale_compare(&a.id, &b.id));

    let outside = total - findings.len();
    if outside > 0 {
        coverage.skip_reasons.push(format!(
            "{outside} Semgrep result(s) referenced files outside the run manifest and were discarded."
        ));
    }
    coverage.skip_reasons.push(NO_FILE_COVERAGE.to_owned());
    let mut notes = vec![format!("Semgrep returned {} findings within the run manifest.", findings.len())];
    notes.extend(coverage.skip_reasons.iter().cloned());
    Ok((findings, notes))
}

fn relative_to(target: &str, raw: &str) -> String {
    let raw = paths::plain(raw);
    let relative = if path::is_absolute(&raw) { path::relative(target, &raw) } else { raw };
    let posix = relative.replace('\\', "/");
    posix.strip_prefix("./").unwrap_or(&posix).to_owned()
}

fn to_finding(m: Match, file: String) -> Finding {
    let (cwe, category) = m.extra.metadata.map_or((None, None), |meta| (meta.cwe, meta.category));
    let cwe = match cwe {
        Some(OneOrMany::One(cwe)) => Some(cwe),
        Some(OneOrMany::Many(list)) => list.into_iter().next(),
        None => None,
    };
    let severity = match m.extra.severity.map(|s| s.to_lowercase()).as_deref() {
        Some("error") => Severity::High,
        Some("warning") => Severity::Medium,
        _ => Severity::Low,
    };
    Finding {
        id: finding_id(&[&m.check_id, &file, &m.start.line.to_string()]),
        title: m.check_id,
        category: category.unwrap_or_else(|| "semgrep_finding".to_owned()),
        cwe: cwe.filter(|c| !c.is_empty()),
        severity,
        confidence: 0.65,
        status: FindingStatus::Candidate,
        description: m.extra.message.clone(),
        attack_scenario: "Requires contextual exploitability analysis.".to_owned(),
        remediation: "Review the matched rule guidance and replace the unsafe construct.".to_owned(),
        source: Semgrep::NAME.to_owned(),
        evidence: vec![Evidence {
            kind: EvidenceKind::ToolOutput,
            tool: Semgrep::NAME.to_owned(),
            detail: m.extra.message,
            provenance: Some(Provenance::Scanner),
            file: Some(file),
            line: Some(m.start.line),
            snippet: m.extra.lines.filter(|l| !l.is_empty()).map(|l| utf16_prefix(&l, 300)),
            layout: EvidenceLayout::Traced,
            extra: Extra::new(),
        }],
        validation: vec![],
        novelty: NoveltyRecord::default(),
        tags: vec!["static-analysis".to_owned(), "semgrep".to_owned()],
        related_findings: None,
        extra: Extra::new(),
    }
}
