//! `waysafe ui` with the real scanners: from the start of the program to a report.
#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use reqwest::{Client, redirect};
use serde_json::{Value, json};

#[tokio::test]
async fn scans_a_project_from_the_page() {
    if Command::new("python3").arg("--version").output().is_err() {
        eprintln!("skipped: no python3 on this machine");
        return;
    }
    let data = tempfile::tempdir().unwrap();
    let mut program = Command::new(env!("CARGO_BIN_EXE_waysafe"))
        .args(["ui", "--no-open", "--port", "0", "--data", data.path().to_str().unwrap()])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(program.stdout.take().unwrap()).lines().map(Result::unwrap);
    let link = lines.find(|l| l.contains("http://127.0.0.1:")).unwrap().trim().to_owned();
    let base = link.split("/open").next().unwrap().to_owned();
    let client = Client::builder().no_proxy().redirect(redirect::Policy::none()).build().unwrap();
    let opened = client.get(&link).send().await.unwrap();
    let cookie = opened.headers()["set-cookie"].to_str().unwrap().split(';').next().unwrap().to_owned();
    let get = async |path: String| {
        let answer = client.get(format!("{base}{path}")).header("cookie", &cookie).send().await.unwrap();
        answer.text().await.unwrap()
    };
    let project = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/sample-app");
    let start = client.post(format!("{base}/api/start/scan")).header("cookie", &cookie);
    let start =
        start.header("content-type", "application/json").body(json!({ "folder": project }).to_string());
    let started: Value = serde_json::from_str(&start.send().await.unwrap().text().await.unwrap()).unwrap();
    let id = started["id"].as_str().unwrap();
    let end = Instant::now() + Duration::from_secs(30);
    let run = loop {
        let run: Value = serde_json::from_str(&get(format!("/api/runs/{id}")).await).unwrap();
        if run["status"] == "finished" {
            break run;
        }
        assert!(Instant::now() < end && run["status"] != "failed", "{run}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let findings = run["report"]["findings"].as_array().unwrap();
    assert!(findings.len() > 2 && findings.iter().all(|f| f["file"].is_string() && f["line"].is_u64()));
    assert!(get(format!("/api/runs/{id}/report/markdown")).await.starts_with("# "));
    assert!(get(format!("/api/runs/{id}/report/sarif")).await.contains("\"2.1.0\""));

    assert!(Command::new("kill").args(["-INT", &program.id().to_string()]).status().unwrap().success());
    assert!(program.wait().unwrap().success());
}
