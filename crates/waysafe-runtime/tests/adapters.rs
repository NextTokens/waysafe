//! What the adapters make of their programs, with scripts that stand in for them.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use waysafe_core::types::{AgentRunResult, RunManifest};
use waysafe_core::{inventory, manifest};
use waysafe_runtime::scanners::{Python, Semgrep};
use waysafe_runtime::{ScanOptions, environment};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn stored(name: &str) -> Vec<Value> {
    let text = fs::read_to_string(root().join("tests/expected/adapters").join(name)).unwrap();
    serde_json::from_str(&text).unwrap()
}

struct Work(tempfile::TempDir);

impl Work {
    fn new() -> Self {
        let work = Self(tempfile::tempdir().unwrap());
        for (name, body) in [
            ("tree/a.py", "a = 1\n"),
            ("tree/b.py", "b = 2\n"),
            ("tree/c.js", "c\n"),
            ("no-python/c.js", "c\n"),
        ] {
            let path = work.0.path().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, body).unwrap();
        }
        fs::create_dir(work.0.path().join("bin")).unwrap();
        work
    }
    fn path(&self, name: &str) -> String {
        self.0.path().canonicalize().unwrap().join(name).to_str().unwrap().to_owned()
    }
    fn script(&self, name: &str, body: &str) -> String {
        let path = self.path(name);
        fs::write(
            &path,
            format!(
                "#!/bin/sh\n{}\n",
                body.replace("<root:work>", &self.path("")[..self.path("").len() - 1])
            ),
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }
    fn manifest(&self, name: &str) -> RunManifest {
        manifest::build(&inventory::build(&self.path(name), 1_000_000).unwrap()).unwrap()
    }
    fn options(&self, python: String) -> ScanOptions {
        ScanOptions { target: self.path("tree"), python_command: python, ..Default::default() }
    }
    fn normalise(&self, value: impl serde::Serialize) -> Value {
        let mut value = json!(value);
        for (key, replacement) in [("durationMs", "<duration>"), ("capturedAt", "<time>")] {
            if value.get(key).is_some() {
                value[key] = replacement.into();
            }
        }
        let text = value.to_string().replace(self.path("").trim_end_matches('/'), "<root:work>");
        let folder = regex::Regex::new("waysafe-python-[A-Za-z0-9]{6}").unwrap();
        let mut text = folder.replace_all(&text, "<tmp-python>").into_owned();
        // On a Mac it is behind a link and has two names.
        let temp = std::env::temp_dir();
        for name in [temp.canonicalize().unwrap(), temp] {
            text = text.replace(name.to_str().unwrap().trim_end_matches('/'), "<root:tmp>");
        }
        serde_json::from_str(&text).unwrap()
    }
}

/// Compares everything, but only the start of a note that ends in a system's or a JSON
/// parser's own words.
fn compare(name: &Value, mut got: Value, expected: &Value, foreign: &[&str], prefix: &str) {
    let mut expected = expected.clone();
    if foreign.contains(&name.as_str().unwrap()) {
        for value in [&mut got, &mut expected] {
            assert!(value["notes"][0].as_str().unwrap().starts_with(prefix), "{value}");
            value["notes"] = json!([]);
        }
    }
    assert_eq!(got.to_string(), expected.to_string(), "{name}");
}

#[tokio::test]
async fn python_worker_results() {
    let work = Work::new();
    let (tree, no_python) = (work.manifest("tree"), work.manifest("no-python"));
    for (i, case) in stored("python.json").iter().enumerate() {
        let command = match &case["script"] {
            Value::String(body) => work.script(&format!("python-{i}"), body),
            _ => work.path("missing"),
        };
        let manifest = if case["name"] == "no Python files" { &no_python } else { &tree };
        let got = Python::run(&work.options(command), manifest).await;
        let foreign = ["not JSON", "no output", "null", "program missing"];
        compare(&case["name"], work.normalise(got), &case["result"], &foreign, "Python worker unavailable: ");
    }
}

/// `PATH` is shared by the whole process, so everything that needs a stand-in `semgrep`
/// runs in this one test.
#[tokio::test]
async fn semgrep_results_and_version_probes() {
    let work = Work::new();
    let tree = work.manifest("tree");
    // Found through PATH, which only a child process of this test could change safely.
    if std::env::var("WAYSAFE_TEST_BIN").is_err() {
        let test = std::env::current_exe().unwrap();
        let out = std::process::Command::new(test)
            .args(["--exact", "semgrep_results_and_version_probes", "--nocapture"])
            .env("WAYSAFE_TEST_BIN", work.path("bin"))
            .env("PATH", format!("{}:/usr/bin:/bin", work.path("bin")))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"));
        return;
    }
    let semgrep = PathBuf::from(std::env::var("WAYSAFE_TEST_BIN").unwrap()).join("semgrep");
    let install = |body: &str| {
        let from = work.script("semgrep", body);
        fs::copy(from, &semgrep).unwrap();
    };

    for case in stored("semgrep.json") {
        let mut options = work.options("python3".into());
        if case["name"] != "not enabled" {
            options.semgrep_config = Some("/rules/r.yml".into());
        }
        if let Value::String(body) = &case["script"] {
            install(body);
        }
        let got = Semgrep::run(&options, &tree).await;
        compare(
            &case["name"],
            work.normalise(got),
            &case["result"],
            &["not JSON", "program missing"],
            "Semgrep unavailable: ",
        );
    }

    let git = |args: &[&str]| {
        let done = std::process::Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "init.defaultBranch=main"])
            .args(args)
            .current_dir(work.path("repo"))
            .env("HOME", work.path(""))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00Z")
            .status()
            .unwrap();
        assert!(done.success());
    };
    fs::create_dir(work.path("repo")).unwrap();
    git(&["init", "-q"]);
    for case in stored("environment.json") {
        if case["name"] == "repository" {
            git(&["commit", "-q", "--allow-empty", "-m", "x"]);
        }
        let command = match &case["python"] {
            Value::String(body) => work.script("python-probe", body),
            _ => work.path("missing"),
        };
        let mut options = work.options(command);
        options.target = work.path(case["target"].as_str().unwrap());
        if let Value::String(body) = &case["semgrep"] {
            install(body);
            options.semgrep_config = Some("x".into());
        }
        let mut got = environment::capture(&options).await;
        assert!(got.platform.contains(' '));
        got.platform = String::new();
        let mut got = work.normalise(got);
        // Facts about this program and this machine.
        for ours in ["platform", "waysafeVersion", "pythonWorkerVersion"] {
            assert!(got.as_object_mut().unwrap().remove(ours).is_some());
        }
        assert_eq!(got, case["result"], "{}", case["name"]);
    }
}

/// The worker finds the same things with every version of Python.
#[tokio::test]
async fn real_worker_on_the_fixtures() {
    if std::process::Command::new("python3").arg("--version").output().is_err() {
        eprintln!("skipped: no python3 on this machine");
        return;
    }
    let worker: Value =
        serde_json::from_str(&fs::read_to_string(root().join("tests/expected/python/worker.json")).unwrap())
            .unwrap();
    for name in ["accuracy", "sample-app"] {
        let target = root().join("tests/fixtures").join(name).to_str().unwrap().to_owned();
        let manifest = manifest::build(&inventory::build(&target, 1_000_000).unwrap()).unwrap();
        let options = ScanOptions { target, python_command: "python3".into(), ..Default::default() };
        let got: AgentRunResult = Python::run(&options, &manifest).await;
        assert!(got.available, "{:?}", got.notes);
        let run = worker["runs"].as_array().unwrap().iter().find(|r| r["name"] == name).unwrap();
        let expected: Value = serde_json::from_str(run["stdout"].as_str().unwrap()).unwrap();
        let sorted = |findings: Value| {
            let mut findings = findings.as_array().unwrap().clone();
            for item in findings.iter_mut().flat_map(|f| f["evidence"].as_array_mut().unwrap()) {
                item["provenance"] = "scanner".into();
            }
            findings.sort_by_key(|f| f["id"].to_string());
            Value::Array(findings)
        };
        assert_eq!(sorted(json!(got.findings)), sorted(expected["findings"].clone()), "{name}");
    }
}
