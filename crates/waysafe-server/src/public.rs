//! Reports as visitors may see them: without folders of the server, without what it runs
//! on, without the model's name, and without the error texts of other services.

use std::fs;
use std::sync::LazyLock;

use regex::{NoExpand, Regex};
use serde_json::{Value, json};
use waysafe_core::documents::{Document, open};
use waysafe_core::report::{render_markdown, render_sarif};
use waysafe_core::types::ScanReport;
use waysafe_core::util::json::document;

use crate::state::SavedPaths;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Json,
    Markdown,
    Sarif,
}

static CLONE_PATH: LazyLock<Regex> = LazyLock::new(|| {
    let end = r#"[^\s`'")\]]*"#;
    Regex::new(&format!(r"(?:[A-Za-z]:\\{end}|/{end})waysafe-clone-{end}")).expect("a valid pattern")
});

pub fn hide_paths(text: &str, target: Option<&str>, repo_url: &str) -> String {
    let mut out = text.to_owned();
    if let Some(target) = target.filter(|target| !target.is_empty()) {
        out = out.replace(target, repo_url).replace(&target.replace('\\', "/"), repo_url);
    }
    CLONE_PATH.replace_all(&out, NoExpand(repo_url)).into_owned()
}

/// The texts that our own code writes in front of an error of another program or service.
fn hide_errors(text: &str) -> String {
    static ERROR: LazyLock<Regex> = LazyLock::new(|| {
        let what = "Model run failed|Red-team verification failed|Python worker unavailable|Semgrep unavailable|Scanner worker failed";
        Regex::new(&format!(r"(?s)\A({what}): .*")).expect("a valid pattern")
    });
    ERROR.replace(text, "$1.").into_owned()
}

fn clean(value: &mut Value, hide: &dyn Fn(&str) -> String) {
    match value {
        Value::String(text) => *text = hide(text),
        Value::Array(items) => items.iter_mut().for_each(|item| clean(item, hide)),
        Value::Object(fields) => fields.values_mut().for_each(|field| clean(field, hide)),
        _ => {}
    }
}

/// The whole report without anything internal. All three formats are made from it.
fn public_report(report: ScanReport, repo_url: &str) -> Option<ScanReport> {
    static JUDGE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"Adversarial judge verdicts via \S+ are").expect("a valid pattern"));
    let target = report.target.clone();
    let mut value = json!(report);
    clean(&mut value, &|text| hide_errors(&hide_paths(text, Some(&target), repo_url)));
    let mut report: ScanReport = serde_json::from_value(value).ok()?;
    report.target = repo_url.to_owned();
    report.environment = None;
    report.inventory.root = repo_url.to_owned();
    for file in &mut report.inventory.files {
        file.absolute_path.clone_from(&file.relative_path);
    }
    for file in &mut report.manifest.files {
        file.absolute_path.clone_from(&file.relative_path);
    }
    for limitation in &mut report.limitations {
        *limitation = JUDGE.replace(limitation, "Adversarial judge verdicts are").into_owned();
    }
    if let Some(model) = &mut report.model {
        model.provider = Some(String::new());
        model.model = Some(String::new());
        model.total_tokens = None;
        model.extra.clear();
        if model.stop_reason.starts_with("error") {
            model.stop_reason = "error".to_owned();
        }
    }
    for judges in [&mut report.judges, &mut report.second_judge].into_iter().flatten() {
        judges.provider = None;
        judges.model = None;
        judges.total_tokens = None;
        judges.extra.clear();
    }
    report.extra.clear();
    report.inventory.extra.clear();
    report.manifest.extra.clear();
    Some(report)
}

fn load(paths: &SavedPaths, repo_url: &str) -> Option<ScanReport> {
    let text = fs::read_to_string(&paths.json_path).ok()?;
    match open(&text).ok()?.document {
        Document::Report(report) => public_report(*report, repo_url),
        _ => None,
    }
}

/// The report for the page. `None` if it cannot be read.
pub fn page_report(paths: &SavedPaths, repo_url: &str) -> Option<Value> {
    let r = load(paths, repo_url)?;
    let files = r.manifest.files.iter().map(|f| {
        json!({ "relativePath": f.relative_path, "language": f.language, "size": f.size, "sha256": f.sha256 })
    });
    let mut out = json!({
        "schemaVersion": r.schema_version,
        "runId": r.run_id,
        "target": r.target,
        "startedAt": r.started_at,
        "completedAt": r.completed_at,
        "runStatus": r.run_status,
        "runStatusReasons": r.run_status_reasons,
        "manifest": {
            "fileCount": r.manifest.file_count,
            "totalBytes": r.manifest.total_bytes,
            "changedFiles": r.manifest.changed_files,
            "files": files.collect::<Vec<_>>(),
        },
        "findings": r.findings,
        "limitations": r.limitations,
    });
    if let Some(m) = &r.model {
        out["model"] = json!({ "turns": m.turns, "toolCalls": m.tool_calls, "stopReason": m.stop_reason });
        if let Some(coverage) = &m.coverage {
            out["model"]["coverage"] = json!(coverage);
        }
    }
    if let Some(judges) = &r.judges {
        out["judges"] = json!(judges);
    }
    if let Some(judges) = &r.second_judge {
        out["secondJudge"] = json!(judges);
    }
    Some(out)
}

/// A file to download. `None` if it cannot be read.
pub fn download(paths: &SavedPaths, format: Format, repo_url: &str) -> Option<String> {
    match format {
        Format::Json => page_report(paths, repo_url).map(|report| document(&report)),
        Format::Markdown => load(paths, repo_url).map(|report| render_markdown(&report)).or_else(|| {
            static ENVIRONMENT: LazyLock<Regex> =
                LazyLock::new(|| Regex::new(r"## Environment\r?\n").expect("a valid pattern"));
            let mut text = fs::read_to_string(&paths.markdown_path).ok()?;
            if let Some(start) = ENVIRONMENT.find(&text) {
                let end = text[start.end()..].find("\n## ").map_or(text.len(), |at| start.end() + at);
                text.replace_range(start.start()..end, "");
            }
            Some(hide_paths(&text, None, repo_url))
        }),
        Format::Sarif => {
            let saved = fs::read_to_string(paths.sarif_path.as_ref()?).ok()?;
            let made = load(paths, repo_url).map(|report| document(&render_sarif(&report, false)));
            Some(made.unwrap_or_else(|| hide_paths(&saved, None, repo_url)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Nothing of the server, its services or their error texts may be in any format.
    #[test]
    fn hides_everything_internal() {
        let path = "/srv/tmp/waysafe-clone-Ab12Cd/repo";
        let evidence = |kind: &str| json!({ "kind": kind, "tool": "t", "detail": format!("see {path}/a.js"), "file": "a.js", "line": 1, "snippet": format!("open('{path}/x')") });
        let report = json!({
            "schemaVersion": "1.3", "runId": "research-1", "startedAt": "s", "completedAt": "c", "target": path, "runStatus": "failed", "runStatusReasons": ["model run failed", format!("bad {path}")],
            "inventory": { "root": path, "skippedFiles": 0, "languages": {}, "files": [{ "absolutePath": format!("{path}/a.js"), "relativePath": "a.js", "extension": ".js", "language": "javascript", "size": 1 }] },
            "manifest": { "fileCount": 1, "totalBytes": 1, "changedFiles": [], "files": [{ "absolutePath": format!("{path}/a.js"), "relativePath": "a.js", "extension": ".js", "language": "javascript", "size": 1, "sha256": "0" }] },
            "environment": { "platform": "SECRET-OS", "arch": "x", "capturedAt": "t" },
            "agents": [{ "agent": "security-researcher", "findings": [], "notes": [format!("saw {path}"), "Model run failed: HTTP 500 from SECRET-HOST\nSECRET-BODY", "Python worker unavailable: SECRET-TRACE"], "durationMs": 1, "available": false }],
            "findings": [{
                "id": "f", "title": format!("Title {path}"), "category": "c", "severity": "high", "confidence": 0.9, "status": "triaged", "description": format!("D {path}"), "attackScenario": "A", "remediation": "R", "source": "s",
                "evidence": [evidence("source"), evidence("sink")], "novelty": { "status": "not_checked", "sources": [] }, "tags": [],
                "validation": [{ "validator": "redteam-verifier", "verdict": "inconclusive", "rationale": "Red-team verification failed: SECRET-KEY", "at": "t" }],
            }],
            "limitations": ["Adversarial judge verdicts via SECRET-PROVIDER/SECRET-MODEL are advisory"],
            "model": { "provider": "SECRET-PROVIDER", "model": "SECRET-MODEL", "agent": "a", "turns": 1, "toolCalls": 1, "stopReason": "error: SECRET-HOST", "totalTokens": 5 },
            "judges": { "provider": "SECRET-PROVIDER", "model": "SECRET-MODEL", "judged": 1, "confirmed": 0, "rejected": 0, "inconclusive": 1, "refusals": 0, "errors": 1, "totalTokens": 7 },
            "secondJudge": { "provider": "SECRET-PROVIDER", "model": "SECRET-MODEL", "judged": 1, "confirmed": 1, "rejected": 0, "inconclusive": 0, "refusals": 0, "errors": 0, "totalTokens": 7 },
        });
        let folder = tempfile::tempdir().unwrap();
        let file = |name: &str| folder.path().join(name).to_str().unwrap().to_owned();
        fs::write(file("r.json"), report.to_string()).unwrap();
        fs::write(file("r.sarif"), "{}").unwrap();
        let paths = SavedPaths {
            json_path: file("r.json"),
            markdown_path: file("none"),
            sarif_path: Some(file("r.sarif")),
            extra: Default::default(),
        };
        for format in [Format::Json, Format::Markdown, Format::Sarif] {
            let text = download(&paths, format, "https://github.com/a/b").unwrap();
            assert!(
                !text.contains("SECRET") && !text.contains("clone-") && !text.contains("/srv/"),
                "{text}"
            );
            assert!(text.contains("https://github.com/a/b"));
        }
        let page = page_report(&paths, "https://github.com/a/b").unwrap();
        assert_eq!(page["model"]["stopReason"], "error");
        assert_eq!(page["findings"][0]["validation"][0]["rationale"], "Red-team verification failed.");
    }
}
