//! Independent checking of evidence. No model takes part: a finding advances only if the
//! source text it cites is really there.

use std::fs;

use indexmap::IndexSet;
use serde_json::Value;

use crate::error::Error;
use crate::finding::InvalidTransition;
use crate::manifest::{Snapshot, SnapshotCache};
use crate::paths;
use crate::types::*;
use crate::util::text::{collapse_whitespace, is_blank, split_lines, trim_space, utf16_len};
use crate::util::time;

pub const ADJUDICATOR_ID: &str = "independent-evidence-adjudicator";

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ValidationSummary {
    /// Cited files that changed between the manifest and the check.
    pub changed_files: Vec<String>,
    /// Filled in by the pipeline after the run.
    pub post_run_drift: Vec<String>,
    /// Findings whose evidence is not in the snapshot.
    pub rejected_fabricated: u64,
    /// Findings that stay candidates because their files changed.
    pub unverifiable: u64,
    pub baseline_error: Option<String>,
}

#[derive(Default)]
pub struct Context<'a> {
    pub manifest: Option<&'a RunManifest>,
    /// Scanner findings that can confirm a submitted source-to-sink connection.
    pub corroborating: &'a [Finding],
    pub known_findings_path: Option<&'a str>,
    /// WaySafe itself has just seen the effect of these findings. It is never read from a
    /// file: whatever a report or a case says about its own proof can be written by anybody.
    pub is_proven: bool,
}

/// Fails only when a finding arrives in a state from which its verdict is not reachable.
pub fn adjudicate(
    findings: Vec<Finding>,
    context: &Context,
) -> Result<(Vec<Finding>, ValidationSummary), InvalidTransition> {
    let mut summary = ValidationSummary::default();
    let known = match context.known_findings_path.filter(|p| !p.is_empty()).map(load_known) {
        None => Vec::new(),
        Some(Ok(known)) => known,
        Some(Err(e)) => {
            summary.baseline_error = Some(e.to_string());
            Vec::new()
        }
    };
    let mut cache = context.manifest.map(SnapshotCache::new);
    let findings = findings
        .into_iter()
        .map(|f| {
            let judged = judge(f, cache.as_mut(), context, &mut summary)?;
            apply_baseline(judged, &known)
        })
        .collect::<Result<_, _>>()?;
    Ok((findings, summary))
}

/// Why this evidence would be rejected, in words that help to correct it. The same rules as
/// in the check itself.
pub fn problems(finding: &Finding, manifest: &RunManifest) -> Vec<String> {
    let mut cache = SnapshotCache::new(manifest);
    let mut found = vec![];
    for (at, item) in finding.evidence.iter().enumerate().filter(|(_, e)| e.has_file()) {
        let file = item.file.as_deref().unwrap_or_default();
        let (Some(Snapshot::Unchanged(lines)), Some(line)) = (cache.get(file), item.line) else { continue };
        let number = at + 1;
        let Some(anchor) = usize::try_from(line).ok().filter(|l| (1..=lines.len()).contains(l)) else {
            found.push(format!(
                "evidence {number}: {file} has {} lines, so there is no line {line}",
                lines.len()
            ));
            continue;
        };
        if item.snippet.as_ref().is_some_and(|s| !snippet_matches(s, anchor - 1, lines)) {
            let actual: String = lines[anchor - 1].chars().take(300).collect();
            found.push(format!(
                "evidence {number}: the quote is not at {file}:{line}, where the file has: {actual}"
            ));
        }
    }
    if found.is_empty() {
        let context = Context { manifest: Some(manifest), ..Context::default() };
        if let Ok((judged, _)) = adjudicate(vec![finding.clone()], &context)
            && let Some(last) =
                judged[0].validation.last().filter(|_| judged[0].status == FindingStatus::Rejected)
        {
            found.push(format!(
                "{} Give at least one `sink` and one `source` or `data_flow` item, each with its file and line",
                last.rationale
            ));
        }
    }
    found
}

struct Decision {
    status: FindingStatus,
    confidence: Option<f64>,
    rationale: String,
}

impl Decision {
    fn new(status: FindingStatus, confidence: f64, rationale: impl Into<String>) -> Self {
        Self { status, confidence: Some(confidence), rationale: rationale.into() }
    }
    fn reject(rationale: impl Into<String>) -> Self {
        Self { status: FindingStatus::Rejected, confidence: None, rationale: rationale.into() }
    }
}

fn judge(
    finding: Finding,
    cache: Option<&mut SnapshotCache>,
    context: &Context,
    summary: &mut ValidationSummary,
) -> Result<Finding, InvalidTransition> {
    let has = |kind: EvidenceKind| finding.evidence.iter().any(|e| e.kind == kind);
    if !has(EvidenceKind::Sink) && !has(EvidenceKind::DataFlow) && !has(EvidenceKind::ToolOutput) {
        let decision = Decision::reject("No dangerous sink or data-flow evidence was supplied.");
        return record(finding, decision, None);
    }
    // Only a reproduction worker's own evidence counts, and only while it runs. A model can
    // claim a reproduction, and a file can claim to come from the worker.
    let is_from_worker = |e: &Evidence| {
        e.kind == EvidenceKind::Reproduction && e.provenance == Some(Provenance::ReproductionWorker)
    };
    let reproduced = context.is_proven && finding.evidence.iter().any(is_from_worker);

    let has_manifest = cache.is_some();
    let (checks, unverified) = cache.map_or_else(Default::default, |c| verify(&finding, c, summary));
    let mut decision = decide(&finding, &checks, has_manifest, unverified, context.corroborating);
    match decision.status {
        FindingStatus::Rejected
            if checks.unknown_paths + checks.line_mismatches + checks.snippet_mismatches > 0 =>
        {
            summary.rejected_fabricated += 1;
        }
        FindingStatus::Candidate if unverified > 0 => summary.unverifiable += 1,
        _ => {}
    }
    if decision.status == FindingStatus::Rejected {
        return record(finding, decision, Some(checks));
    }

    if reproduced && decision.status == FindingStatus::Candidate {
        decision = Decision::new(
            FindingStatus::Triaged,
            0.7,
            decision.rationale
                + " Advanced via trusted reproduction-worker evidence that independently demonstrated the \
                   security effect.",
        );
    }
    let triaged = decision.status == FindingStatus::Triaged;
    let checks = (checks.paths_checked + checks.locations_checked > 0).then_some(checks);
    let finding = record(finding, decision, checks)?;
    if reproduced && triaged {
        return finding.transition(FindingStatus::Reproduced)?.transition(FindingStatus::Validated);
    }
    Ok(finding)
}

fn decide(
    finding: &Finding,
    checks: &EvidenceChecks,
    has_manifest: bool,
    unverified: u64,
    corroborating: &[Finding],
) -> Decision {
    use FindingStatus::{Candidate, Triaged};

    if checks.unknown_paths > 0 {
        return Decision::reject(format!(
            "Evidence cites {} path(s) outside the run manifest; the cited source does not belong to the \
             authorized snapshot.",
            checks.unknown_paths
        ));
    }
    if checks.line_mismatches + checks.snippet_mismatches > 0 {
        return Decision::reject(format!(
            "Cited evidence does not match the scanned snapshot ({} line, {} snippet mismatches); treat as \
             fabricated or stale.",
            checks.line_mismatches, checks.snippet_mismatches
        ));
    }
    if !has_manifest {
        let why = "No run manifest was supplied, so cited evidence could not be verified against a snapshot.";
        return Decision::new(Candidate, 0.4, why);
    }
    if unverified > 0 {
        let why = format!(
            "Evidence could not be verified: {unverified} cited file(s) changed after the run manifest was created."
        );
        return Decision::new(Candidate, 0.3, why);
    }

    let located = |kind: EvidenceKind| {
        finding.evidence.iter().filter(move |e| e.kind == kind && e.has_file() && e.line.is_some())
    };
    let source = located(EvidenceKind::Source).next();
    let sink = located(EvidenceKind::Sink).next();
    let flow = located(EvidenceKind::DataFlow).next();
    let verified = format!(
        "Verified {} cited path(s), {} line(s), and {} snippet(s)",
        checks.paths_checked, checks.locations_checked, checks.snippets_checked
    );

    if let (Some(source), Some(sink)) = (source, sink.or(flow)) {
        // Real locations do not prove that the source reaches the sink. A scanner's trace
        // does; a claim stays a hypothesis.
        let machine_traced = finding.evidence.iter().any(|e| {
            e.provenance == Some(Provenance::Scanner)
                && matches!(e.kind, EvidenceKind::Source | EvidenceKind::Sink)
        });
        if machine_traced || is_corroborated(finding, corroborating) {
            let quoted = |e: &Evidence| e.snippet.as_ref().is_some_and(|s| !trim_space(s).is_empty());
            let confidence = if quoted(source) && quoted(sink) { 0.9 } else { 0.8 };
            let why = format!(
                "{verified} against the run manifest snapshot; the source-to-sink connection is backed by an \
                 independent machine trace."
            );
            return Decision::new(Triaged, confidence, why);
        }
        let why = format!(
            "{verified} against the run manifest snapshot: the cited locations are real source text. However, \
             no independent machine trace links this source to this sink — the connection remains \
             submitter-claimed and must be treated as a hypothesis pending reproduction."
        );
        return Decision::new(Triaged, 0.7, why);
    }
    if let Some(sink) = sink
        && located(EvidenceKind::DataFlow).any(|f| f.file != sink.file || f.line != sink.line)
        && checks.snippets_checked >= 1
    {
        let confidence = if is_corroborated(finding, corroborating) { 0.8 } else { 0.65 };
        let why = format!(
            "{verified} across sink and data-flow locations against the run manifest snapshot (no separate \
             source entry was tagged; connection remains submitter-claimed pending reproduction)."
        );
        return Decision::new(Triaged, confidence, why);
    }
    if located(EvidenceKind::ToolOutput).next().is_some() {
        let why = "Verified the matched location against the run manifest snapshot (single-engine result; no \
                   independent source-to-sink path was checked).";
        return Decision::new(Triaged, 0.7, why);
    }
    let labelled = |kind: EvidenceKind| finding.evidence.iter().any(|e| e.kind == kind);
    if labelled(EvidenceKind::Source) && (labelled(EvidenceKind::Sink) || labelled(EvidenceKind::DataFlow)) {
        let why =
            "Narrative evidence without verifiable file and line locations; retained as a hypothesis only.";
        return Decision::new(Candidate, 0.4, why);
    }
    Decision::reject("No attacker-controlled source or verified location was supplied.")
}

fn record(
    mut finding: Finding,
    decision: Decision,
    checks: Option<EvidenceChecks>,
) -> Result<Finding, InvalidTransition> {
    finding.validation.push(ValidationRecord {
        validator: ADJUDICATOR_ID.to_owned(),
        verdict: match decision.status {
            FindingStatus::Rejected => Verdict::Rejected,
            FindingStatus::Triaged => Verdict::Confirmed,
            _ => Verdict::Inconclusive,
        },
        rationale: decision.rationale,
        reproduced_at: None,
        verifier_confidence: decision.confidence,
        checks,
        extra: Extra::new(),
    });
    finding.transition(decision.status)
}

/// Checks every item that names a file. Also returns how many could not be checked.
fn verify(
    finding: &Finding,
    cache: &mut SnapshotCache,
    summary: &mut ValidationSummary,
) -> (EvidenceChecks, u64) {
    let mut checks = EvidenceChecks::default();
    let mut changed = IndexSet::new();
    let mut unverified = 0;
    for item in finding.evidence.iter().filter(|e| e.has_file()) {
        let file = item.file.as_deref().unwrap_or_default();
        let Some(snapshot) = cache.get(file) else {
            checks.unknown_paths += 1;
            continue;
        };
        checks.paths_checked += 1;
        let Snapshot::Unchanged(lines) = snapshot else {
            changed.insert(file);
            unverified += 1;
            continue;
        };
        let Some(line) = item.line else { continue };
        let Some(line) = usize::try_from(line).ok().filter(|l| (1..=lines.len()).contains(l)) else {
            checks.line_mismatches += 1;
            continue;
        };
        checks.locations_checked += 1;
        match &item.snippet {
            None => {}
            Some(snippet) if snippet_matches(snippet, line - 1, lines) => checks.snippets_checked += 1,
            Some(_) => checks.snippet_mismatches += 1,
        }
    }
    checks.changed_files = changed.len() as u64;
    for file in changed {
        if !summary.changed_files.iter().any(|f| f == file) {
            summary.changed_files.push(file.to_owned());
        }
    }
    (checks, unverified)
}

/// Whether a quoted excerpt is really at the cited line (`anchor`, from 0).
///
/// - One line must be part of exactly that line and have at least 3 visible characters,
///   unless it is the whole line.
/// - Several lines must match consecutive lines. The cited line may be any of them, and
///   blank lines may be left out, but no code may be skipped.
/// - Case and spacing do not matter. A backslash before a quote may be dropped, because
///   models often do that when copying.
fn snippet_matches(snippet: &str, anchor: usize, lines: &[String]) -> bool {
    let quoted: Vec<String> = split_lines(snippet).into_iter().map(normalize).collect();
    let Some(first) = quoted.iter().position(|l| !l.is_empty()) else { return false };
    let last = quoted.iter().rposition(|l| !l.is_empty()).unwrap_or(first);
    let quoted = &quoted[first..=last];

    if let [only] = quoted {
        let source = normalize(&lines[anchor]);
        return line_contains(&source, only) && (visible_len(only) >= 3 || source == *only);
    }

    // The excerpt as quoted, blank lines included, at every position that covers the anchor.
    if lines.len() >= quoted.len() {
        let from = anchor.saturating_sub(quoted.len() - 1);
        let to = anchor.min(lines.len() - quoted.len());
        if (from..=to).any(|start| matches_block(quoted, &lines[start..])) {
            return true;
        }
    }

    // Again without blank lines on either side.
    let quoted: Vec<&String> = quoted.iter().filter(|l| !l.is_empty()).collect();
    let source: Vec<(usize, String)> =
        lines.iter().map(|l| normalize(l)).enumerate().filter(|(_, l)| !l.is_empty()).collect();
    let long_enough = quoted.iter().map(|l| visible_len(l)).sum::<usize>() >= 3;
    long_enough
        && source.windows(quoted.len()).any(|window| {
            let (start, end) = (window[0].0, window[window.len() - 1].0);
            (start..=end).contains(&anchor)
                && window.iter().zip(&quoted).all(|((_, source), quoted)| line_contains(source, quoted))
        })
}

fn matches_block(quoted: &[String], lines: &[String]) -> bool {
    let mut visible = 0;
    let mut whole_line = false;
    for (quoted, source) in quoted.iter().zip(lines).filter(|(q, _)| !q.is_empty()) {
        let source = normalize(source);
        if !line_contains(&source, quoted) {
            return false;
        }
        visible += visible_len(quoted);
        whole_line |= source == *quoted;
    }
    visible >= 3 || whole_line
}

fn line_contains(source: &str, quoted: &str) -> bool {
    source.contains(quoted) || unescape_quotes(source).contains(quoted)
}

/// Drops a single backslash before a quote. A doubled one is a real character, for
/// example in code that escapes quotes, and must still match.
fn unescape_quotes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut previous = None;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let escapes_quote =
            c == '\\' && previous != Some('\\') && matches!(chars.peek(), Some('\'' | '"' | '`'));
        if !escapes_quote {
            out.push(c);
        }
        previous = Some(c);
    }
    out
}

fn normalize(line: &str) -> String {
    trim_space(&collapse_whitespace(line)).to_lowercase()
}

fn visible_len(line: &str) -> usize {
    let visible: String = line.chars().filter(|c| !is_blank(*c)).collect();
    utf16_len(&visible)
}

/// A scanner found the same kind of issue at the same sink, give or take one line.
fn is_corroborated(finding: &Finding, traces: &[Finding]) -> bool {
    let Some((file, line)) = finding.sink_location() else { return false };
    traces.iter().any(|trace| {
        trace.sink_location().is_some_and(|(f, l)| f == file && l.abs_diff(line) <= 1)
            && is_same_issue(finding, trace)
    })
}

fn is_same_issue(a: &Finding, b: &Finding) -> bool {
    let cwe = |f: &Finding| f.cwe.as_deref().filter(|c| !c.is_empty()).map(|c| trim_space(c).to_uppercase());
    cwe(a).is_some() && cwe(a) == cwe(b) || normalize_category(&a.category) == normalize_category(&b.category)
}

fn normalize_category(category: &str) -> String {
    let mut out = String::new();
    for c in category.to_lowercase().chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    out.trim_matches('_').to_owned()
}

fn load_known(path: &str) -> Result<Vec<Value>, Error> {
    let failed = |e: String| {
        Error::new(format!("Known-findings baseline could not be loaded ({e}); novelty remains not_checked."))
    };
    let path_text = paths::absolute(path)?;
    let bytes = fs::read(&path_text).map_err(|e| failed(format!("{e}, open '{path_text}'")))?;
    let (value, _) =
        crate::documents::parse_json(&String::from_utf8_lossy(&bytes)).map_err(|e| failed(e.to_string()))?;
    match value {
        Value::Array(items) if items.contains(&Value::Null) => {
            Err(failed("it contains an empty entry".into()))
        }
        Value::Array(items) => Ok(items),
        _ => Err(Error::new(format!("Known-findings file must contain a JSON array: {path}"))),
    }
}

/// Compares a validated finding with the user's list of known ones.
fn apply_baseline(mut finding: Finding, known: &[Value]) -> Result<Finding, InvalidTransition> {
    if known.is_empty() || finding.status != FindingStatus::Validated {
        return Ok(finding);
    }
    let location = finding.sink_location();
    let is_known = known.iter().any(|item| {
        item["id"] == finding.id
            || item["category"] == finding.category
                && item.get("file").map(Value::as_str) == location.map(|(file, _)| Some(file))
                && item.get("line").map(Value::as_f64) == location.map(|(_, line)| Some(line as f64))
    });
    let (status, novelty, rationale) = if is_known {
        (FindingStatus::Known, NoveltyStatus::Known, "Matched the supplied known-findings baseline.")
    } else {
        (
            FindingStatus::NoveltyChecked,
            NoveltyStatus::NoMatchFound,
            "No match was found in the supplied local baseline; broader advisory research remains required.",
        )
    };
    finding.novelty = NoveltyRecord {
        status: novelty,
        sources: vec!["local-known-findings".to_owned()],
        checked_at: Some(time::now_iso()),
        rationale: Some(rationale.to_owned()),
        extra: Extra::new(),
    };
    finding.transition(status)
}
