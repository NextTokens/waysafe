//! `waysafe scan` and `waysafe agents` as a user runs them.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn stored(name: &str) -> Vec<Value> {
    serde_json::from_str(&fs::read_to_string(root().join("tests/expected/cli").join(name)).unwrap()).unwrap()
}

fn args(case: &Value) -> Vec<String> {
    serde_json::from_value(case["args"].clone()).unwrap()
}

fn waysafe(folder: &Path, args: &[String], path: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_waysafe"))
        .args(args)
        .current_dir(folder)
        .env_clear()
        .env("PATH", path)
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap()
}

fn work() -> (tempfile::TempDir, PathBuf) {
    let work = tempfile::tempdir().unwrap();
    let folder = work.path().canonicalize().unwrap().join("values");
    for (name, body) in
        [("known.json", "[]"), ("bad.json", "{"), ("app-file.txt", "x"), ("none/keep.txt", "x")]
    {
        fs::create_dir_all(folder.join(name).parent().unwrap()).unwrap();
        fs::write(folder.join(name), body).unwrap();
    }
    fs::create_dir(folder.join("app")).unwrap();
    for name in ["vulnerable.py", "vulnerable.ts"] {
        fs::copy(root().join("tests/fixtures/sample-app").join(name), folder.join("app").join(name)).unwrap();
    }
    (work, folder)
}

#[test]
fn scan() {
    if Command::new("python3").arg("--version").output().is_err() {
        eprintln!("skipped: no python3 on this machine");
        return;
    }
    let run_id = regex::Regex::new(r"scan-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d-\d{3}Z-[0-9a-f]{8}").unwrap();
    let (_work, folder) = work();
    let path = std::env::var("PATH").unwrap();
    for case in stored("scan.json") {
        let args = args(&case);
        let out = waysafe(&folder, &args, &path);
        let clean = |bytes: &[u8]| {
            let plain = text(bytes).replace(folder.parent().unwrap().to_str().unwrap(), "<root:work>");
            run_id.replace_all(&plain, "scan-<run>").into_owned()
        };
        assert_eq!(clean(&out.stdout), case["stdout"], "{args:?}");
        assert_eq!(out.status.code(), case["code"].as_i64().map(|c| c as i32), "{args:?}");
        match case["thrown"].as_str() {
            None => assert_eq!(clean(&out.stderr), case["stderr"], "{args:?}"),
            Some(e) => assert_eq!(clean(&out.stderr), format!("Error: {e}\n"), "{args:?}"),
        }
    }
}

#[test]
fn usage_errors_exit_with_1() {
    let (_work, folder) = work();
    let mut checked = 0;
    for case in stored("usage-errors.json") {
        let args = args(&case);
        let out = waysafe(&folder, &args, "");
        assert_eq!((out.status.code(), text(&out.stdout)), (Some(1), ""), "{args:?}");
        assert!(!out.stderr.is_empty(), "{args:?}");
        checked += 1;
    }
    assert_eq!(checked, 38);
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 5, "a wrong command wrote something");
}

#[test]
fn agents() {
    let case = &stored("agents.json")[0];
    let out = waysafe(Path::new("/"), &args(case), "");
    assert_eq!(text(&out.stdout), case["stdout"]);
    assert!(out.status.success());
}

#[test]
fn semgrep_findings_reach_the_report() {
    let (_work, folder) = work();
    let bin = folder.join("bin");
    fs::create_dir(&bin).unwrap();
    let result = r#"{"results":[{"check_id":"r","path":"./vulnerable.ts","start":{"line":5},"extra":{"message":"m","severity":"ERROR","lines":""}}]}"#;
    fs::write(
        bin.join("semgrep"),
        format!("#!/bin/sh\n[ \"$1\" = scan ] && echo '{result}' || echo 1.2.3\n"),
    )
    .unwrap();
    fs::set_permissions(bin.join("semgrep"), fs::Permissions::from_mode(0o755)).unwrap();
    let args = ["scan", "app", "--semgrep-config", "known.json", "--sarif"].map(str::to_owned);
    let out = waysafe(&folder, &args, bin.to_str().unwrap());
    let stdout = text(&out.stdout);
    // Python is not on this PATH.
    assert!(stdout.contains("Run status: partial (python-ast-taint-hunter failed)\n"), "{stdout}");
    let report = stdout.lines().find_map(|l| l.strip_prefix("JSON report: ")).unwrap();
    let report: Value = serde_json::from_str(&fs::read_to_string(report).unwrap()).unwrap();
    assert_eq!(report["environment"]["semgrepVersion"], "1.2.3");
    assert!(report["findings"].as_array().unwrap().iter().any(|f| f["source"] == "semgrep-adapter"));
}
