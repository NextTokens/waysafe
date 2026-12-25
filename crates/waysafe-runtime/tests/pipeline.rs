//! The scan pipeline.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use waysafe_core::adjudicate::ValidationSummary;
use waysafe_core::paths;
use waysafe_core::types::AgentRunResult;
#[cfg(unix)]
use waysafe_core::types::{FindingStatus, RunStatus, ScanReport};
use waysafe_runtime::ScanOptions;
use waysafe_runtime::pipeline::{assess, scan};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn stored(path: &str) -> Value {
    serde_json::from_str(&fs::read_to_string(root().join("tests/expected").join(path)).unwrap()).unwrap()
}

#[test]
fn run_status() {
    for case in stored("adapters/run-status.json").as_array().unwrap() {
        let agents: Vec<AgentRunResult> = case["agents"]
            .as_array()
            .unwrap()
            .iter()
            .map(|agent| {
                // Only the fields that matter here are stored.
                let mut agent = agent.clone();
                agent["findings"] = json!([]);
                agent["notes"] = json!([]);
                agent["durationMs"] = json!(0);
                if agent["coverage"].is_object() {
                    agent["coverage"]["scanner"] = json!("s");
                    agent["coverage"]["languages"] = json!([]);
                    agent["coverage"]["skipReasons"] = json!([]);
                }
                serde_json::from_value(agent).unwrap()
            })
            .collect();
        let list = |key: &str| serde_json::from_value(case["summary"][key].clone()).unwrap();
        let summary = ValidationSummary {
            changed_files: list("changedFiles"),
            post_run_drift: list("postRunDrift"),
            rejected_fabricated: case["summary"]["rejectedFabricated"].as_u64().unwrap(),
            unverifiable: case["summary"]["unverifiable"].as_u64().unwrap(),
            baseline_error: case["summary"]["baselineError"].as_str().map(str::to_owned),
        };
        let semgrep = case["options"]["semgrepConfig"].as_str().is_some_and(|c| !c.is_empty());
        let got = assess(&agents, &summary, semgrep, vec![]);
        let got = json!({ "runStatus": got.status, "runStatusReasons": got.reasons, "limitations": got.limitations });
        assert_eq!(got, case["result"], "{}", case["name"]);
    }
}

struct Work(tempfile::TempDir);

impl Work {
    fn new(fixture: &str) -> Self {
        let work = Self(tempfile::tempdir().unwrap());
        let from = root().join("tests/fixtures").join(fixture);
        fs::create_dir(work.path(fixture)).unwrap();
        for file in fs::read_dir(from).unwrap() {
            let file = file.unwrap();
            fs::copy(file.path(), work.path(fixture).join(file.file_name())).unwrap();
        }
        work
    }
    fn path(&self, name: &str) -> PathBuf {
        PathBuf::from(paths::text(&self.0.path().canonicalize().unwrap()).unwrap()).join(name)
    }
    fn options(&self, target: &str) -> ScanOptions {
        ScanOptions {
            target: self.path(target).to_str().unwrap().to_owned(),
            output_dir: self.path("reports").to_str().unwrap().to_owned(),
            max_file_bytes: 2 << 20,
            python_command: "python3".to_owned(),
            ..ScanOptions::default()
        }
    }
}

/// Replaces what differs between runs and machines, as the capture did.
fn normalise(value: &mut Value, folder: &str) {
    match value {
        Value::Object(fields) => {
            for (key, value) in fields {
                match key.as_str() {
                    "startedAt" | "completedAt" | "capturedAt" => *value = json!("<time>"),
                    "durationMs" => *value = json!("<duration>"),
                    "runId" => *value = json!("scan-<run>"),
                    _ => normalise(value, folder),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|v| normalise(v, folder)),
        Value::String(text) => *text = text.replace(folder, "<root:work>"),
        _ => {}
    }
}

fn has_python() -> bool {
    let found = std::process::Command::new("python3").arg("--version").output().is_ok();
    if !found {
        eprintln!("skipped: no python3 on this machine");
    }
    found
}

#[tokio::test]
async fn reports_of_the_fixtures() {
    if !has_python() {
        return;
    }
    for name in ["sample-app", "accuracy"] {
        let work = Work::new(name);
        let result = scan(work.options(name)).await.unwrap();
        let saved = fs::read_to_string(&result.paths.json).unwrap();
        let mut got: Value = serde_json::from_str(&saved).unwrap();
        normalise(&mut got, work.path("").to_str().unwrap().trim_end_matches(['/', '\\']));
        let mut expected = stored(&format!("reports/{name}.json"));
        assert_eq!(got["environment"]["waysafeVersion"], waysafe_core::TOOL_VERSION);
        // Facts about the machine and the version.
        for report in [&mut got, &mut expected] {
            assert!(
                report["environment"]["pythonVersion"].is_string()
                    && report["environment"]["platform"].is_string()
            );
            for fact in ["pythonVersion", "platform", "waysafeVersion"] {
                report["environment"][fact] = json!("");
            }
        }
        assert_eq!(got.to_string(), expected.to_string(), "{name}");
        assert!(result.paths.markdown.exists() && result.sarif.is_none());
    }
}

/// A stand-in for Python that changes the repository while it is being scanned.
#[cfg(unix)]
#[tokio::test]
async fn a_change_during_the_run_is_noticed() {
    use std::os::unix::fs::PermissionsExt;
    let work = Work::new("sample-app");
    let command = work.path("python");
    let changed = work.path("sample-app/vulnerable.ts");
    let script = format!(
        "#!/bin/sh\n[ \"$1\" = --version ] || echo '// x' >> '{}'\necho '{{\"filesAnalyzed\":1,\"findings\":[]}}'\n",
        changed.display()
    );
    fs::write(&command, script).unwrap();
    fs::set_permissions(&command, fs::Permissions::from_mode(0o755)).unwrap();
    let mut options = work.options("sample-app");
    options.python_command = command.to_str().unwrap().to_owned();
    let report: ScanReport = scan(options).await.unwrap().report;
    assert_eq!(report.run_status, RunStatus::Partial);
    assert_eq!(report.manifest.changed_files, ["vulnerable.ts"]);
    assert_eq!(
        report.run_status_reasons,
        [
            "1 file(s) changed during the run (post-run drift check)",
            "1 file(s) changed after the manifest was created"
        ]
    );
    // Evidence in a changed file cannot be checked, so the findings go no further.
    assert!(!report.findings.is_empty());
    assert!(report.findings.iter().all(|f| f.status == FindingStatus::Candidate));
}

#[tokio::test]
async fn a_file_that_cannot_be_parsed_makes_the_run_partial() {
    let work = Work::new("sample-app");
    fs::write(work.path("sample-app/broken.js"), "eval(req.body").unwrap();
    fs::remove_file(work.path("sample-app/vulnerable.py")).unwrap();
    let report = scan(work.options("sample-app")).await.unwrap().report;
    assert_eq!(report.run_status_reasons, ["javascript-ast-taint-hunter left 1 eligible file(s) unanalyzed"]);
    let coverage = report.agents[0].coverage.as_ref().unwrap();
    assert_eq!((coverage.analyzed_files, coverage.skipped_files), (Some(1), 1));
    assert!(coverage.skip_reasons[0].starts_with("broken.js: Syntax error: "), "{:?}", coverage.skip_reasons);
}

#[cfg(unix)]
#[tokio::test]
async fn gaps_make_the_run_partial() {
    use std::os::unix::fs::PermissionsExt;
    if std::process::Command::new("python3").arg("--version").output().is_err() {
        eprintln!("skipped: no python3 on this machine, which would be one more gap");
        return;
    }
    let work = Work::new("sample-app");
    let locked = work.path("sample-app/locked");
    fs::create_dir(&locked).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read_dir(&locked).is_ok() {
        eprintln!("skipped: permissions do not apply to this user");
        return;
    }
    fs::write(work.path("sample-app/large.js"), "x".repeat(2000)).unwrap();
    fs::write(work.path("sample-app/secret.js"), "x").unwrap();
    fs::set_permissions(work.path("sample-app/secret.js"), fs::Permissions::from_mode(0o000)).unwrap();
    let mut options = work.options("sample-app");
    options.max_file_bytes = 1999;
    let report = scan(options).await;
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    let report = report.unwrap().report;
    assert_eq!(report.run_status, RunStatus::Partial);
    let gaps = [
        // `secret.js`
        "javascript-ast-taint-hunter left 1 eligible file(s) unanalyzed",
        "1 source file(s) left out (too large, or not a regular file with a safe name)",
        "1 folder(s) could not be read",
        "1 file(s) changed during the run (post-run drift check)",
        "1 file(s) changed after the manifest was created",
    ];
    assert_eq!(report.run_status_reasons, gaps);
    assert_eq!(report.inventory.unreadable_folders.unwrap(), ["locked"]);
    assert!(!report.findings.is_empty());
}

#[tokio::test]
async fn hostile_python_costs_only_its_own_file() {
    if !has_python() {
        return;
    }
    let work = Work::new("sample-app");
    let calls = 60;
    for (name, text) in [
        ("null.py", "a = 1\0\n".to_owned()),
        ("long.py", format!("a = 1{}\n", "+1".repeat(50_000))),
        ("deep.py", format!("a = {}1{}\n", "(".repeat(5_000), ")".repeat(5_000))),
        ("calls.py", format!("import os\nos.system({}1{})\n", "f(".repeat(calls), ")".repeat(calls))),
    ] {
        fs::write(work.path("sample-app").join(name), text).unwrap();
    }
    let started = std::time::Instant::now();
    let report = scan(work.options("sample-app")).await.unwrap().report;
    assert!(started.elapsed().as_secs() < 30);
    let python = &report.agents[1];
    let coverage = python.coverage.as_ref().unwrap();
    assert!(python.available && !python.findings.is_empty());
    // The rest was read, also the file with nested calls.
    assert_eq!(
        (coverage.analyzed_files, coverage.skipped_files),
        (Some(2), 3),
        "{:?}",
        coverage.skip_reasons
    );
}
