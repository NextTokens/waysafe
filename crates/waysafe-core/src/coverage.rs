//! What the model actually looked at during a run.

use std::collections::HashSet;

use indexmap::{IndexMap, IndexSet};

use crate::types::{AgentRunResult, Extra, ModelCoverage, RunManifest, ToolFailure};
use crate::util::text::{cmp_utf16, utf16_prefix};

#[derive(Debug, Clone, Default)]
pub struct CoverageLedger {
    pub list_calls: u64,
    pub search_calls: u64,
    pub files_listed: IndexSet<String>,
    pub files_read: IndexSet<String>,
    scanner_runs: IndexMap<String, u64>,
    scanner_results: IndexMap<String, AgentRunResult>,
    tool_failures: Vec<ToolFailure>,
}

impl CoverageLedger {
    pub fn record_scanner(&mut self, scanner: &str, result: Option<AgentRunResult>) {
        *self.scanner_runs.entry(scanner.to_owned()).or_insert(0) += 1;
        if let Some(result) = result {
            self.scanner_results.insert(scanner.to_owned(), result);
        }
    }

    pub fn record_failure(&mut self, tool: &str, error: &str) {
        if self.tool_failures.len() < 200 {
            let (tool, error) = (tool.to_owned(), utf16_prefix(error, 500));
            self.tool_failures.push(ToolFailure { tool, error, extra: Extra::new() });
        }
    }

    pub fn scanner_results(&self) -> impl Iterator<Item = &AgentRunResult> {
        self.scanner_results.values()
    }

    pub fn summarize(&self, manifest: &RunManifest) -> ModelCoverage {
        let covered = self.covered_languages();
        let uninspected_files = manifest
            .files
            .iter()
            .filter(|f| !self.files_read.contains(&f.relative_path) && !covered.contains(f.language.as_str()))
            .map(|f| f.relative_path.clone())
            .collect();
        let mut runs: Vec<(&String, &u64)> = self.scanner_runs.iter().collect();
        runs.sort_by(|a, b| cmp_utf16(a.0, b.0));
        ModelCoverage {
            list_calls: self.list_calls,
            search_calls: self.search_calls,
            files_read: self.files_read.len() as u64,
            files_listed: self.files_listed.len() as u64,
            scanner_runs: runs.into_iter().map(|(name, n)| (name.clone(), *n)).collect(),
            tool_failures: self.tool_failures.clone(),
            uninspected_files,
            extra: Extra::new(),
        }
    }

    /// Languages whose files were all analysed by a scanner that finished cleanly.
    fn covered_languages(&self) -> HashSet<&str> {
        let mut covered = HashSet::new();
        for scanner in self.scanner_runs.keys() {
            if let Some(result) = self.scanner_results.get(scanner) {
                match &result.coverage {
                    _ if !result.available => continue,
                    Some(c) if c.failed || c.timed_out || c.skipped_files > 0 => continue,
                    // A scanner that does not count files, such as Semgrep, proves nothing.
                    Some(c) if c.analyzed_files.is_none() => continue,
                    Some(c) => {
                        covered.extend(c.languages.iter().map(String::as_str).filter(|l| *l != "multi"));
                        continue;
                    }
                    None => {}
                }
            }
            match scanner.as_str() {
                "javascript-ast-taint-hunter" => covered.extend(["javascript", "typescript"]),
                "python-ast-taint-hunter" => covered.extend(["python"]),
                _ => {}
            }
        }
        covered
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn manifest() -> RunManifest {
        let file = |name: &str, language: &str| json!({ "relativePath": name, "absolutePath": name, "language": language, "extension": "", "size": 1, "sha256": "" });
        let files = [file("a.js", "javascript"), file("b.py", "python"), file("c.yml", "config")];
        serde_json::from_value(json!({ "root": "/r", "createdAt": "", "files": files })).unwrap()
    }

    fn result(coverage: Value) -> Option<AgentRunResult> {
        let mut all = json!({ "scanner": "s", "languages": ["python"], "eligibleFiles": 1, "analyzedFiles": 1,
            "skippedFiles": 0, "skipReasons": [], "failed": false, "timedOut": false });
        all.as_object_mut().unwrap().extend(coverage.as_object().unwrap().clone());
        serde_json::from_value(
            json!({ "agent": "x", "findings": [], "notes": [], "durationMs": 1, "available": true, "coverage": all }),
        )
        .unwrap()
    }

    #[test]
    fn only_a_clean_scan_covers_a_language() {
        for (coverage, uninspected) in [
            (json!({}), vec!["a.js", "c.yml"]),
            (json!({ "languages": ["multi"] }), vec!["a.js", "b.py", "c.yml"]),
            (json!({ "failed": true }), vec!["a.js", "b.py", "c.yml"]),
            (json!({ "timedOut": true }), vec!["a.js", "b.py", "c.yml"]),
            (json!({ "skippedFiles": 1 }), vec!["a.js", "b.py", "c.yml"]),
            (json!({ "analyzedFiles": null }), vec!["a.js", "b.py", "c.yml"]),
        ] {
            let mut ledger = CoverageLedger::default();
            ledger.record_scanner("python-ast-taint-hunter", result(coverage.clone()));
            assert_eq!(ledger.summarize(&manifest()).uninspected_files, uninspected, "{coverage}");
        }
    }

    #[test]
    fn counts_and_limits() {
        let mut ledger = CoverageLedger::default();
        ledger.record_scanner("javascript-ast-taint-hunter", None);
        ledger.record_scanner("b", None);
        ledger.record_scanner("b", None);
        ledger.files_read.insert("c.yml".into());
        for _ in 0..201 {
            ledger.record_failure("t", &"é".repeat(501));
        }
        let summary = ledger.summarize(&manifest());
        assert_eq!(summary.uninspected_files, ["b.py"]);
        assert_eq!(json!(summary.scanner_runs).to_string(), r#"{"b":2,"javascript-ast-taint-hunter":1}"#);
        assert_eq!(summary.tool_failures.len(), 200);
        assert_eq!(summary.tool_failures[0].error.chars().count(), 500);
    }
}
