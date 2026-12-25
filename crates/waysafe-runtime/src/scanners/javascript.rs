use std::time::Instant;

use waysafe_core::types::*;
use waysafe_core::util::collate::locale_compare;
use waysafe_core::util::text::decode_utf8;

use super::{finish, new_coverage};

pub struct JavaScript;

impl JavaScript {
    pub const NAME: &str = "javascript-ast-taint-hunter";
    pub const DESCRIPTION: &str =
        "Trace attacker-controlled JavaScript and TypeScript expressions into dangerous sinks.";

    /// Parsing takes processor time, so it runs apart from the async tasks. Health checks
    /// and event streams keep working during a large scan.
    pub async fn run(manifest: &RunManifest) -> AgentRunResult {
        let files: Vec<ManifestFile> = manifest
            .files
            .iter()
            .filter(|f| matches!(f.language.as_str(), "javascript" | "typescript"))
            .cloned()
            .collect();
        let started = Instant::now();
        let count = files.len();
        let work = tokio::task::spawn_blocking(move || Self::scan(&files));
        work.await.unwrap_or_else(|e| {
            let mut coverage = new_coverage(Self::NAME, "javascript", count);
            coverage.failed = true;
            finish(Self::NAME, started, coverage, Err(format!("Scanner worker failed: {e}")))
        })
    }

    fn scan(files: &[ManifestFile]) -> AgentRunResult {
        let started = Instant::now();
        let mut findings = vec![];
        let mut skipped = vec![];
        for file in files {
            let result = std::fs::read(&file.absolute_path)
                .map_err(|e| e.to_string())
                .and_then(|bytes| waysafe_js::scan(&decode_utf8(&bytes), &file.relative_path, Self::NAME));
            match result {
                Ok(found) => findings.extend(found),
                Err(reason) => skipped.push(format!("{}: {reason}", file.relative_path)),
            }
        }
        findings.sort_by(|a: &Finding, b| locale_compare(&a.id, &b.id));

        let analyzed = files.len() - skipped.len();
        let mut coverage = new_coverage(Self::NAME, "javascript", files.len());
        coverage.languages.push("typescript".to_owned());
        coverage.analyzed_files = Some(analyzed as u64);
        coverage.skipped_files = skipped.len() as u64;
        coverage.skip_reasons = skipped;
        let note = format!(
            "Analyzed {analyzed}/{} JavaScript/TypeScript files with compiler-AST taint tracking.",
            files.len()
        );
        finish(Self::NAME, started, coverage, Ok((findings, vec![note])))
    }
}
