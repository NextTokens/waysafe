//! `waysafe research` as a user runs it. The model is a small
//! server in this process, reached through the real HTTP client.
#![cfg(unix)]

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use regex::Regex;
use serde_json::{Value, json};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn stored(name: &str) -> Vec<Value> {
    serde_json::from_str(&fs::read_to_string(root().join("tests/expected/cli").join(name)).unwrap()).unwrap()
}

type Requests = Arc<Mutex<Vec<Value>>>;

/// Submits one finding, then says it is done. Confirms whatever it is asked to judge, unless
/// the model is `strict`.
fn answer(sent: &Value) -> Value {
    let messages = sent["messages"].as_array().unwrap();
    let system = messages[0]["content"].as_str().unwrap_or_default();
    let question = messages.get(1).and_then(|m| m["content"].as_str()).unwrap_or_default();
    let (text, calls) = if question.contains("Another reviewer reports this flaw") {
        let verdict = if sent["model"] == "strict" { "rejected" } else { "confirmed" };
        (json!(json!({ "decision": verdict, "likelihood": 90, "reason": "Seen." }).to_string()), None)
    } else if question.contains("File under review: vulnerable.py") {
        let flaw = json!({ "title": "Shell command from request", "line": 2, "entry": 1, "severity": "high", "certainty": 90 });
        (json!(json!({ "flaws": [flaw] }).to_string()), None)
    } else if question.contains("File under review") {
        (json!(r#"{"flaws": []}"#), None)
    } else if system.contains("red-team verification") {
        let decision = r#"{"decision":"confirmed","evidenceChecked":["vulnerable.py:1"],"reason":"checked"}"#;
        (json!(format!("```json\n{decision}\n```")), None)
    } else if messages.len() == 2 {
        let input = json!({
            "title": "Shell command from request", "category": "command-injection", "cwe": "CWE-78", "severity": "high",
            "confidence": 0.9, "description": "D", "attackScenario": "A", "remediation": "R",
            "evidence": [
                { "kind": "source", "detail": "s", "file": "vulnerable.py", "line": 1 },
                { "kind": "sink", "detail": "k", "file": "vulnerable.py", "line": 2 },
            ],
        });
        let call = json!({ "id": "call0", "function": { "name": "findings_submit", "arguments": input.to_string() } });
        (Value::Null, Some(json!([call])))
    } else {
        (json!("Done."), None)
    };
    let mut message = json!({ "content": text });
    let reason = if calls.is_some() { "tool_calls" } else { "stop" };
    if let Some(calls) = calls {
        message["tool_calls"] = calls;
    }
    json!({ "choices": [{ "finish_reason": reason, "message": message }], "usage": { "prompt_tokens": 10, "completion_tokens": 5 } })
}

fn serve(stream: TcpStream, requests: &Requests) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let url = line.split(' ').nth(1).unwrap_or_default().to_owned();
    let mut headers = HashMap::new();
    loop {
        line.clear();
        reader.read_line(&mut line)?;
        let Some((name, value)) = line.trim().split_once(':') else { break };
        headers.insert(name.to_lowercase(), value.trim().to_owned());
    }
    let mut body = vec![0; headers.get("content-length").map_or(0, |n| n.parse().unwrap())];
    reader.read_exact(&mut body)?;
    let sent: Value = serde_json::from_slice(&body)?;
    let first = &sent["messages"][0]["content"];
    let system = first.as_str().map_or(first.clone(), |s| json!(s.chars().take(40).collect::<String>()));
    requests.lock().unwrap().push(json!({
        "url": url, "authorization": headers.get("authorization"), "model": sent["model"],
        "tools": sent["tools"].as_array().map_or(0, Vec::len), "system": system,
    }));
    let reply = answer(&sent).to_string();
    let mut stream = reader.into_inner();
    write!(
        stream,
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
        reply.len()
    )
}

struct Setup {
    _temp: tempfile::TempDir,
    folder: PathBuf,
    endpoint: String,
    requests: Requests,
}

impl Setup {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let folder = temp.path().canonicalize().unwrap().join("research");
        fs::create_dir_all(folder.join("app")).unwrap();
        fs::write(folder.join("known.json"), "[]").unwrap();
        for name in ["vulnerable.py", "vulnerable.ts"] {
            fs::copy(root().join("tests/fixtures/sample-app").join(name), folder.join("app").join(name))
                .unwrap();
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap().to_string();
        let requests = Requests::default();
        let seen = Arc::clone(&requests);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                serve(stream.unwrap(), &seen).unwrap();
            }
        });
        Self { _temp: temp, folder, endpoint, requests }
    }

    fn check(&self, case: &Value) {
        let work = self.folder.parent().unwrap().to_str().unwrap();
        let real = |text: &str| text.replace("<root:endpoint>", &self.endpoint).replace("<root:work>", work);
        let args: Vec<String> =
            case["args"].as_array().unwrap().iter().map(|a| real(a.as_str().unwrap())).collect();
        let variables = case["env"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(k, v)| (k.clone(), real(v.as_str().unwrap())));
        self.requests.lock().unwrap().clear();
        let out = Command::new(env!("CARGO_BIN_EXE_waysafe"))
            .args(&args)
            .current_dir(&self.folder)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap())
            .envs(variables)
            .output()
            .unwrap();
        let run_id = Regex::new(r"research-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d-\d{3}Z-[0-9a-f]{8}").unwrap();
        let clean = |text: &str| {
            let text = text.replace(work, "<root:work>").replace(&self.endpoint, "<root:endpoint>");
            run_id.replace_all(&text, "research-<run>").into_owned()
        };
        let stderr = clean(std::str::from_utf8(&out.stderr).unwrap());
        let expected_error = case["thrown"].as_str();
        assert_eq!(clean(std::str::from_utf8(&out.stdout).unwrap()), case["stdout"], "{args:?} {stderr}");
        assert_eq!(stderr, expected_error.map(|e| format!("Error: {e}\n")).unwrap_or_default(), "{args:?}");
        assert_eq!(out.status.code(), Some(i32::from(expected_error.is_some())), "{args:?}");
        if expected_error.is_none() && case.get("requests").is_some() {
            assert_eq!(json!(*self.requests.lock().unwrap()), case["requests"], "{args:?}");
        }
        if let Some(files) = case["files"].as_array().filter(|_| expected_error.is_none()) {
            let at = args.iter().rposition(|a| a == "-o").unwrap() + 1;
            let folder = fs::read_dir(self.folder.join(&args[at])).unwrap();
            let mut names: Vec<String> =
                folder.map(|f| clean(f.unwrap().file_name().to_str().unwrap())).collect();
            names.sort();
            assert_eq!(json!(names), json!(files), "{args:?}");
        }
    }
}

fn has_python() -> bool {
    Command::new("python3").arg("--version").output().is_ok()
}

#[test]
fn research() {
    if !has_python() {
        eprintln!("skipped: no python3 on this machine");
        return;
    }
    let setup = Setup::new();
    for file in ["research.json", "research-errors.json", "research-environment.json"] {
        for case in stored(file) {
            setup.check(&case);
        }
    }
}

/// The address of a proxy in the environment must not receive source code.
#[test]
fn ignores_proxy_variables() {
    if !has_python() {
        return;
    }
    let setup = Setup::new();
    let mut case = stored("research.json").swap_remove(0);
    case["env"] = json!({ "http_proxy": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9", "ALL_PROXY": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9" });
    setup.check(&case);
}

/// WaySafe picks the files and asks about each one. The model needs no tools.
#[test]
fn reviews_file_by_file() {
    let setup = Setup::new();
    let endpoint = format!("http://{}/v1", setup.endpoint);
    let run = |more: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_waysafe"))
            .args(["research", "app", "-o", "out", "--model", "m", "--base-url", &endpoint])
            .args(["--allow-insecure-http-base-url", "--judge"])
            .args(more)
            .current_dir(&setup.folder)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap())
            .env("OPENAI_API_KEY", "k")
            .output()
            .unwrap()
    };
    let out = run(&["--review", "10", "--cwe", "CWE-78,22"]);
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(out.status.success(), "{stdout} {}", String::from_utf8_lossy(&out.stderr));
    let requests = setup.requests.lock().unwrap().clone();
    // Two files and one check. There is nothing to compare.
    assert_eq!((requests.len(), requests.iter().all(|r| r["tools"] == 0)), (3, true), "{requests:?}");
    let report = stdout.lines().find_map(|l| l.strip_prefix("JSON report: ")).unwrap();
    let report: Value =
        serde_json::from_str(&fs::read_to_string(setup.folder.join(report)).unwrap()).unwrap();
    let finding = &report["findings"][0];
    assert_eq!((&finding["cwe"], &finding["status"]), (&json!("CWE-78"), &json!("triaged")));
    assert_eq!(report["judges"]["confirmed"], 1);

    let out = run(&["--cwe", "78"]);
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("--review"));
    let out = run(&["--review", "1", "--cwe", "x"]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("not a CWE number"));
}

/// The second judge is another model with its own service and key. It is asked about what the
/// first one has rejected, in the same run or later.
#[test]
fn a_second_judge_has_its_own_service() {
    let (setup, other) = (Setup::new(), Setup::new());
    let [endpoint, second] = [&setup, &other].map(|s| format!("http://{}/v1", s.endpoint));
    let run = |more: &[&str]| {
        for setup in [&setup, &other] {
            setup.requests.lock().unwrap().clear();
        }
        let out = Command::new(env!("CARGO_BIN_EXE_waysafe"))
            .args(["research", "app", "-o", "out", "--base-url", &endpoint, "--allow-insecure-http-base-url"])
            .args(more)
            .current_dir(&setup.folder)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap())
            .env("OPENAI_API_KEY", "k1")
            .env("WAYSAFE_SECOND_JUDGE_API_KEY", "k2")
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        let asked = [&setup, &other].map(|s| {
            let seen = s.requests.lock().unwrap().clone();
            seen.iter().map(|r| json!([r["model"], r["authorization"]])).collect::<Vec<_>>()
        });
        let report = text.lines().find_map(|l| l.strip_prefix("JSON report: ")).map(str::to_owned);
        (report, text, String::from_utf8(out.stderr).unwrap(), asked)
    };
    let read = |report: &str| -> Value {
        serde_json::from_str(&fs::read_to_string(setup.folder.join(report)).unwrap()).unwrap()
    };
    let review = ["--model", "m", "--review", "10", "--cwe", "78", "--judge-model"];
    let two = [&review[..], &["strict", "--second-judge-model", "kind", "--second-judge-base-url", &second]];
    let (report, text, error, asked) = run(&two.concat());
    let report = read(&report.unwrap_or_else(|| panic!("{error}")));
    assert!(
        text.contains(&format!("Second judge will send source excerpts to {} (http://", other.endpoint)),
        "{text}"
    );
    assert!(
        text.contains("Second judge: openai-compatible/kind (1 confirmed, 0 rejected, 0 inconclusive)"),
        "{text}"
    );
    // Each key goes to its own service only.
    let own = json!(["m", "Bearer k1"]);
    assert_eq!(json!(asked), json!([[own, own, ["strict", "Bearer k1"]], [["kind", "Bearer k2"]]]));
    let said = |report: &Value| -> Value {
        let all = report["findings"][0]["validation"].as_array().unwrap().iter();
        let judge =
            |v: &&Value| ["redteam-verifier", "second-judge"].contains(&v["validator"].as_str().unwrap());
        all.filter(judge).map(|v| json!([v["validator"], v["verdict"]])).collect()
    };
    let both = json!([["redteam-verifier", "rejected"], ["second-judge", "confirmed"]]);
    assert_eq!(said(&report), both);

    // The same later, with the report of a run that had only one judge.
    let (first, _, _, _) = run(&[&review[..], &["strict"]].concat());
    let first = first.unwrap();
    assert_eq!(said(&read(&first)), json!([["redteam-verifier", "rejected"]]));
    let again = ["--recheck", &first, "--unconfirmed", "--cwe", "78", "--model"];
    let (later, text, error, asked) = run(&[&again[..], &["kind"]].concat());
    assert_eq!(json!(asked), json!([[["kind", "Bearer k1"]], []]), "{error}");
    assert!(text.contains("Judge: openai-compatible/strict (0 confirmed, 1 rejected"), "{text}");
    let later = read(&later.unwrap());
    assert_eq!(said(&later), both);
    assert_eq!(
        (&later["judges"]["model"], &later["secondJudge"]["model"]),
        (&json!("strict"), &json!("kind"))
    );
    // It has been confirmed, so there is nothing left to ask.
    let (kind, ..) = run(&[&review[..], &["kind"]].concat());
    let kind = kind.unwrap();
    let (report, _, _, asked) = run(&["--recheck", &kind, "--unconfirmed", "--model", "strict"]);
    assert_eq!((json!(asked), &read(&report.unwrap())["secondJudge"]), (json!([[], []]), &Value::Null));

    let (unjudged, ..) = run(&["--model", "m", "--review", "10"]);
    let unjudged = unjudged.unwrap();
    for (more, expected) in [
        (vec!["--recheck", &first, "--unconfirmed", "--model", "strict"], "strict was the first judge"),
        (vec!["--recheck", &unjudged, "--unconfirmed", "--model", "x"], "No judge has looked at this report"),
        (vec!["--unconfirmed", "--model", "x"], "--recheck"),
        (vec!["--model", "m", "--review", "1", "--judge", "--second-judge-model", "m"], "another model"),
        (vec!["--model", "m", "--second-judge-provider", "openai"], "--second-judge-model"),
    ] {
        let (report, _, error, asked) = run(&more);
        assert!(report.is_none() && error.contains(expected), "{more:?} {error}");
        assert_eq!(json!(asked), json!([[], []]), "nothing may be paid for");
    }
}

/// Another model judges what an earlier review has found, and nothing else is asked.
#[test]
fn a_second_opinion_asks_only_the_judge() {
    let setup = Setup::new();
    let endpoint = format!("http://{}/v1", setup.endpoint);
    let run = |model: &str, more: &[&str]| {
        setup.requests.lock().unwrap().clear();
        let out = Command::new(env!("CARGO_BIN_EXE_waysafe"))
            .args(["research", "app", "-o", "out", "--model", model, "--base-url", &endpoint])
            .arg("--allow-insecure-http-base-url")
            .args(more)
            .current_dir(&setup.folder)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap())
            .env("OPENAI_API_KEY", "k")
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        let report = text.lines().find_map(|l| l.strip_prefix("JSON report: ")).map(str::to_owned);
        (report, String::from_utf8(out.stderr).unwrap(), setup.requests.lock().unwrap().clone())
    };
    let read = |report: &str| -> Value {
        serde_json::from_str(&fs::read_to_string(setup.folder.join(report)).unwrap()).unwrap()
    };
    let (first, ..) = run("m", &["--review", "10", "--cwe", "78", "--judge"]);
    let first = first.unwrap();
    let id = read(&first)["findings"][0]["id"].as_str().unwrap().to_owned();

    let (second, error, asked) = run("other", &["--recheck", &first, "--finding", &id, "--cwe", "78"]);
    assert_eq!((asked.len(), &asked[0]["model"]), (1, &json!("other")), "{error}");
    let second = read(&second.unwrap());
    assert_eq!(second["findings"].as_array().unwrap().len(), 1);
    let finding = &second["findings"][0];
    assert_eq!((&finding["id"], &finding["status"]), (&json!(id), &json!("triaged")));
    // Nothing of the first opinion is left in it.
    let judged = |v: &&Value| v["validator"] == "redteam-verifier";
    assert_eq!(finding["validation"].as_array().unwrap().iter().filter(judged).count(), 1);
    assert_eq!((&second["judges"]["model"], &second["judges"]["confirmed"]), (&json!("other"), &json!(1)));

    // A report that brings its own proof.
    let mut claimed = read(&first);
    let evidence = json!({ "kind": "reproduction", "tool": "reproduction-worker", "detail": "d", "provenance": "reproduction-worker" });
    for agent in claimed["agents"].as_array_mut().unwrap() {
        for finding in agent["findings"].as_array_mut().unwrap() {
            finding["evidence"].as_array_mut().unwrap().push(evidence.clone());
        }
    }
    fs::write(setup.folder.join("claimed.json"), claimed.to_string()).unwrap();
    let (report, error, _) = run("other", &["--recheck", "claimed.json"]);
    let report = read(&report.unwrap_or_else(|| panic!("{error}")));
    assert_eq!(report["findings"][0]["status"], "triaged");

    // The code is not the same any more, so there is nothing to ask.
    fs::write(setup.folder.join("app/vulnerable.py"), "print('new')\n").unwrap();
    let (third, _, asked) = run("other", &["--recheck", &first]);
    assert_eq!((&read(&third.unwrap())["findings"][0]["status"], asked.len()), (&json!("rejected"), 0));

    for (more, expected) in [
        (vec!["--recheck", &first, "--finding", "none"], "it has no finding none"),
        (vec!["--recheck", "known.json"], "Cannot read the report known.json"),
        (vec!["--recheck", &first, "--review", "3"], "cannot be used with"),
        (vec!["--finding", "x"], "--recheck"),
    ] {
        let (report, error, _) = run("other", &more);
        assert!(report.is_none() && error.contains(expected), "{more:?} {error}");
    }
}
