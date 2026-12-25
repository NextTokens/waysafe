//! The discovery scanners. Their output is untrusted: they can propose findings but not
//! decide how far a finding has come or where its evidence was made.

mod javascript;
mod python;
mod semgrep;

use std::time::Instant;

use waysafe_core::types::*;

pub use javascript::JavaScript;
pub use python::Python;
pub use semgrep::Semgrep;

/// Text for the user when a scanner could not finish.
type Failure = String;

fn new_coverage(scanner: &str, language: &str, eligible_files: usize) -> ScannerCoverage {
    ScannerCoverage {
        scanner: scanner.to_owned(),
        languages: vec![language.to_owned()],
        eligible_files: eligible_files as u64,
        analyzed_files: None,
        skipped_files: 0,
        skip_reasons: vec![],
        failed: false,
        timed_out: false,
        extra: Extra::new(),
    }
}

/// The findings and notes of a run, or the note that says why there are none.
fn finish(
    scanner: &str,
    started: Instant,
    coverage: ScannerCoverage,
    outcome: Result<(Vec<Finding>, Vec<String>), String>,
) -> AgentRunResult {
    let available = outcome.is_ok();
    let (findings, notes) = outcome.unwrap_or_else(|note| (vec![], vec![note]));
    AgentRunResult {
        agent: scanner.to_owned(),
        findings,
        notes,
        duration_ms: started.elapsed().as_millis() as u64,
        available,
        coverage: Some(coverage),
        extra: Extra::new(),
    }
}

/// Drops findings without evidence and undoes any claim to be more than a candidate.
pub fn accept(result: &mut AgentRunResult) {
    result.findings.retain(|f| !f.evidence.is_empty());
    for finding in &mut result.findings {
        if finding.status != FindingStatus::Candidate || finding.novelty.status != NoveltyStatus::NotChecked {
            finding.status = FindingStatus::Candidate;
            finding.novelty = NoveltyRecord::default();
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn scanners_cannot_promote_their_own_findings() {
        let finding = |status: &str, novelty: &str, evidence: serde_json::Value| {
            json!({ "id": status, "title": "", "category": "", "severity": "low", "confidence": 1, "status": status,
                "description": "", "attackScenario": "", "remediation": "", "source": "", "evidence": evidence,
                "validation": [], "novelty": { "status": novelty, "sources": ["x"] }, "tags": [] })
        };
        let item = json!([{ "kind": "sink", "tool": "t", "detail": "d" }]);
        let mut result: AgentRunResult =
            serde_json::from_value(json!({ "agent": "a", "notes": [], "durationMs": 0,
            "available": true, "findings": [
                finding("candidate", "not_checked", json!([])),
                finding("probable_zero_day", "no_match_found", item.clone()),
                finding("candidate", "known", item),
            ] }))
            .unwrap();
        accept(&mut result);
        assert_eq!(result.findings.len(), 2);
        for f in &result.findings {
            assert_eq!((f.status, &f.novelty), (FindingStatus::Candidate, &NoveltyRecord::default()));
        }
    }
}
