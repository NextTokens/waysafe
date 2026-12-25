//! Evidence decisions.

mod common;

use std::fs;
use std::path::PathBuf;

use common::*;
use serde_json::{Value, json};
use waysafe_core::adjudicate::{Context, ValidationSummary, adjudicate};
use waysafe_core::types::{Finding, RunManifest};
use waysafe_core::{inventory, manifest, paths};

struct Work {
    dir: PathBuf,
    manifest: RunManifest,
}

impl Work {
    fn new(name: &str, files: &Value) -> Self {
        let dir = std::env::temp_dir().join(format!("waysafe-adjudicate-{name}-{}", std::process::id()));
        fs::create_dir_all(dir.join("tree")).unwrap();
        let dir = PathBuf::from(paths::text(&dir.canonicalize().unwrap()).unwrap());
        for (file, body) in files.as_object().unwrap() {
            fs::write(dir.join("tree").join(file), body.as_str().unwrap()).unwrap();
        }
        let found = inventory::build(&paths::text(&dir.join("tree")).unwrap(), 1024 * 1024).unwrap();
        let manifest = manifest::build(&found).unwrap();
        fs::write(dir.join("tree/stale.py"), "after = 1\n").unwrap();
        fs::remove_file(dir.join("tree/gone.py")).unwrap();
        Self { dir, manifest }
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn finding(evidence: Value) -> Finding {
    serde_json::from_value(json!({
        "id": "f1", "title": "T", "category": "command-injection", "severity": "high", "confidence": 0.8,
        "status": "candidate", "description": "D", "attackScenario": "A", "remediation": "R", "source": "s",
        "evidence": evidence, "validation": [], "novelty": { "status": "not_checked", "sources": [] }, "tags": [],
    }))
    .unwrap()
}

#[test]
fn every_kind_provenance_and_snapshot_state() {
    let g = stored("adjudication/matrix.json");
    let work = Work::new("matrix", &g["files"]);
    // The stored decisions are those for an effect that WaySafe has just seen itself.
    let context = Context { manifest: Some(&work.manifest), is_proven: true, ..Default::default() };
    let claimed = Context { manifest: Some(&work.manifest), ..Default::default() };
    let mut without_proof = 0;
    assert_eq!(list(&g["rows"]).len(), 1080);
    for row in list(&g["rows"]) {
        let (kind, provenance, state) = (&row[0], &row[1], row[2].as_str().unwrap());
        let mut item = json!({ "kind": kind, "tool": "t", "detail": "d" });
        item.as_object_mut().unwrap().extend(g["states"][state].as_object().unwrap().clone());
        if !provenance.is_null() {
            item["provenance"] = provenance.clone();
        }
        let evidence = match row[3].as_str().unwrap() {
            "alone" => json!([item]),
            "with source" => json!([item, g["source"]]),
            _ => json!([item, g["sink"]]),
        };
        // The same evidence out of a file is a claim: it never makes a finding validated.
        let (said, _) = adjudicate(vec![finding(evidence.clone())], &claimed).unwrap();
        assert!(!matches!(said[0].status.as_str(), "reproduced" | "validated"), "{row}");
        without_proof += usize::from(row[4] == "validated");
        let (out, summary) = adjudicate(vec![finding(evidence)], &context).unwrap();
        let last = json!(out[0].validation.last().unwrap());
        let checks = last["checks"].as_object().map(|c| c.values().cloned().collect::<Vec<_>>());
        let got = json!([
            kind,
            provenance,
            state,
            row[3],
            out[0].status,
            last["verdict"],
            last["verifierConfidence"],
            last["rationale"],
            checks,
            [json!(summary.rejected_fabricated), json!(summary.unverifiable), json!(summary.changed_files)],
        ]);
        assert_eq!(got, *row);
    }
    assert!(without_proof > 0);
}

fn summary_json(s: &ValidationSummary) -> Value {
    let mut out = json!({ "changedFiles": s.changed_files, "postRunDrift": s.post_run_drift,
        "rejectedFabricated": s.rejected_fabricated, "unverifiable": s.unverifiable });
    if let Some(e) = &s.baseline_error {
        out["baselineError"] = json!(e);
    }
    out
}

#[test]
fn decisions() {
    let files = stored("adjudication/matrix.json")["files"].clone();
    let work = Work::new("decisions", &files);
    let baselines = json!({
        "known by id": [{ "id": "f1" }],
        "known by place": [{ "category": "command-injection", "file": "app.py", "line": 4 }],
        "known place, other line": [{ "category": "command-injection", "file": "app.py", "line": 5 }],
        "known, category compared exactly": [{ "category": "Command-Injection", "file": "app.py", "line": 4 }],
        "known list empty": [],
        "known applies only to validated": [{ "id": "f1" }],
        "known not a list": { "a": 1 },
        "known list with odd items": [1, "x", {}],
        "known list with null": [null],
    });
    for case in list(&stored("adjudication/decisions.json")) {
        let name = case["name"].as_str().unwrap();
        let findings: Vec<Finding> = serde_json::from_value(case["findings"].clone()).unwrap();
        let corroborating: Vec<Finding> =
            serde_json::from_value(case["options"].get("corroborating").cloned().unwrap_or(json!([])))
                .unwrap();
        // The error text names the file, so it must have the captured name.
        let file = match name {
            "known not a list" => "object.json",
            "known missing" => "missing.json",
            _ => "known.json",
        };
        let path = paths::file_in(&work.dir, file);
        if name == "known not JSON" {
            fs::write(&path, "{nope").unwrap();
        } else if let Some(baseline) = baselines.get(name) {
            fs::write(&path, baseline.to_string()).unwrap();
        }
        let context = Context {
            manifest: (case["options"]["withManifest"] != false).then_some(&work.manifest),
            corroborating: &corroborating,
            known_findings_path: name.starts_with("known").then_some(path.to_str().unwrap()),
            is_proven: true,
        };
        let (out, summary) = match adjudicate(findings, &context) {
            Ok(done) => done,
            Err(e) => {
                assert_eq!(e.to_string(), case["error"], "{name}");
                continue;
            }
        };
        if matches!(name, "known not JSON" | "known missing" | "known list with null") {
            // The detail in parentheses comes from the system.
            let error = summary.baseline_error.unwrap();
            assert!(error.starts_with("Known-findings baseline could not be loaded ("), "{error}");
            assert!(error.ends_with("); novelty remains not_checked."), "{error}");
            assert_eq!(out[0].status.as_str(), "validated");
            continue;
        }
        let result: Vec<Value> = out
            .iter()
            .map(|f| {
                let mut novelty = json!(f.novelty);
                if novelty.get("checkedAt").is_some() {
                    novelty["checkedAt"] = "<time>".into();
                }
                json!({ "status": f.status, "validation": f.validation, "novelty": novelty })
            })
            .collect();
        assert_eq!(json!(result).to_string(), case["result"].to_string(), "{name}");
        let expected = case["summary"].to_string().replace("<root:work>", work.dir.to_str().unwrap());
        let sorted = |mut summary: Value| {
            // Their order means nothing.
            summary["changedFiles"].as_array_mut().unwrap().sort_by_key(Value::to_string);
            summary
        };
        let expected: Value = serde_json::from_str(&expected).unwrap();
        assert_eq!(sorted(summary_json(&summary)), sorted(expected), "{name}");
    }
}

#[test]
fn snippets() {
    let g = stored("adjudication/snippets.json");
    let work = Work::new("snippets", &g["files"]);
    let context = Context { manifest: Some(&work.manifest), ..Default::default() };
    for row in list(&g["rows"]) {
        if row["line"].is_f64() {
            // A line of 1.5 cannot be submitted, and Rust cannot hold it.
            continue;
        }
        let item = json!([{ "kind": "tool_output", "tool": "t", "detail": "d", "provenance": "model",
            "file": row["file"], "line": row["line"], "snippet": row["snippet"] }]);
        let (out, _) = adjudicate(vec![finding(item)], &context).unwrap();
        let checks = out[0].validation[0].checks.as_ref().unwrap();
        let verdict = match (checks.snippets_checked, checks.snippet_mismatches, checks.line_mismatches) {
            (1, ..) => "match",
            (_, 1, _) => "mismatch",
            (_, _, 1) => "no such line",
            _ => "not checked",
        };
        assert_eq!(verdict, row["verdict"], "{row}");
    }
}
