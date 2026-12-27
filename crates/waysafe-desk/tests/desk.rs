//! The control page as a browser sees it. Scripts stand in for the programs that it starts,
//! so no model is asked.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use reqwest::{Client, redirect};
use serde_json::{Value, json};
use waysafe_desk::Desk;
use waysafe_desk::runs::Programs;
use waysafe_runtime::model::verifier::read_decision;

/// Finishes four projects, 1000 tokens each. Hangs after the second, but only once. For RealVuln
/// it copies what lies in the folder `real`.
const BENCH: &str = r#"#!/bin/sh
here=$(dirname "$0"); main=HERE; kind=$1
echo "$@" >> "$main/args"; echo "$OPENAI_API_KEY|$WAYSAFE_JUDGE_API_KEY" >> "$main/keys"
echo "$ANTHROPIC_API_KEY|$ANTHROPIC_WORKSPACE_ID" >> "$main/claude"
while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done
if [ "$kind" = realvuln ]; then mkdir -p "$out"; cp -r "$main/real/." "$out"; [ ! -f "$main/slow" ] || sleep 60; exit; fi
mkdir -p "$out"; echo '{"totalAdvisories":4,"phases":["a"]}' > "$out/sample-manifest.json"; echo '{"params":{"settings":{"review":15}}}' > "$out/run-fingerprint.json"
touch "$out/vloc-results.jsonl"; n=$(wc -l < "$out/vloc-results.jsonl")
while [ $n -lt 4 ]; do n=$((n+1))
  echo "{\"alphaId\":\"p$n\",\"repoFullName\":\"o/p$n\",\"ecosystem\":\"npm\",\"phase\":\"a\",\"outcome\":\"scored\",\"researcherTokens\":1000,\"groundTruthFiles\":[\"src/a.js\"],\"submittedJudgePrimary\":[\"src/$([ $n = 1 ] && echo b || echo a).js\"]}" >> "$out/vloc-results.jsonl"
  if [ $n = 2 ] && [ ! -f "$out/hung" ]; then touch "$out/hung"; sleep 60; fi
done
echo "Error: secret problem" >&2; [ ! -f "$main/fail" ]
"#;

/// Writes the report that lies next to it. If it is told to leave a gap, it does so once.
const WAYSAFE: &str = r#"#!/bin/sh
main=HERE; echo "$@" >> "$main/args"; echo "$OPENAI_API_KEY|$WAYSAFE_JUDGE_API_KEY|$WAYSAFE_SECOND_JUDGE_API_KEY" >> "$main/three"
while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done
mkdir -p "$out"; cp "$main/report.json" "$out/research-2026-01-01T00-00-00-000Z-00000000.json"
rm -f "$out/answers-so-far.jsonl"; [ ! -f "$main/gap" ] || mv "$main/gap" "$out/answers-so-far.jsonl"
"#;

struct Page {
    folder: tempfile::TempDir,
    desk: Option<Desk>,
    client: Client,
    base: String,
    cookie: String,
    lan: bool,
}

impl Page {
    async fn open() -> Self {
        let folder = tempfile::tempdir().unwrap();
        for (name, script) in [("waysafe-bench", BENCH), ("waysafe", WAYSAFE)] {
            let program = folder.path().join(name);
            fs::write(&program, script.replace("HERE", folder.path().to_str().unwrap())).unwrap();
            fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::create_dir_all(folder.path().join("vloc/data")).unwrap();
        fs::write(folder.path().join("vloc/data/manifest.csv"), "").unwrap();
        fs::write(folder.path().join("keys"), "").unwrap();
        fs::write(folder.path().join("my.env"), "KEY_ONE=secret-one\nKEY_TWO=secret-two\n").unwrap();
        let service = |id: &str, key: Option<&str>, port: u16, by_hand: bool| {
            json!({ "id": id, "name": id, "provider": "openai-compatible", "baseUrl": format!("http://127.0.0.1:{port}/v1"),
                "keyName": key, "models": [{ "name": "m", "label": "Model <M>", "input": 0.1, "output": 0.5 }], "byHandOnly": by_hand })
        };
        let settings = json!({
            "connections": [service("one", Some("KEY_ONE"), 1, false), service("two", Some("KEY_TWO"), 2, false),
                service("free", None, 3, false), service("hand", Some("KEY_ONE"), 4, true), service("gone", Some("KEY_NO"), 5, false)],
            "tests": [{ "id": "t", "name": "T", "kind": "vloc", "folder": folder.path().join("vloc"), "cases": 4, "ids": ["p1", "p2"],
                "reviewer": { "connection": "one", "model": "m" } }],
            "keyFiles": [folder.path().join("my.env")],
        });
        let data = folder.path().join("data");
        fs::create_dir(&data).unwrap();
        fs::write(data.join("settings.json"), settings.to_string()).unwrap();
        let mut page = Self {
            folder,
            desk: None,
            client: Client::builder().no_proxy().redirect(redirect::Policy::none()).build().unwrap(),
            base: String::new(),
            cookie: String::new(),
            lan: false,
        };
        page.start().await;
        page
    }

    async fn start(&mut self) {
        let programs = Programs {
            waysafe: self.folder.path().join("waysafe"),
            bench: Some(self.folder.path().join("waysafe-bench")),
        };
        let desk =
            Desk::start(&self.folder.path().join("data"), programs, 0, vec![], self.lan).await.unwrap();
        self.base = format!("http://{}", desk.address);
        let opened = self.client.get(&desk.link).send().await.unwrap();
        assert_eq!((opened.status().as_u16(), &opened.headers()["location"]), (303, &"/".parse().unwrap()));
        let cookie = opened.headers()["set-cookie"].to_str().unwrap().to_owned();
        assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"));
        self.cookie = cookie.split(';').next().unwrap().to_owned();
        self.desk = Some(desk);
    }

    async fn get(&self, path: &str) -> String {
        let answer = self.client.get(format!("{}{path}", self.base)).header("cookie", &self.cookie);
        answer.send().await.unwrap().text().await.unwrap()
    }

    async fn ask(&self, path: &str) -> Value {
        serde_json::from_str(&self.get(path).await).unwrap()
    }

    async fn tell(&self, path: &str, body: Value) -> Result<Value, String> {
        let request = self.client.post(format!("{}{path}", self.base)).header("cookie", &self.cookie);
        let answer =
            request.header("content-type", "application/json").body(body.to_string()).send().await.unwrap();
        let is_good = answer.status().is_success();
        let value: Value = serde_json::from_str(&answer.text().await.unwrap()).unwrap();
        if is_good { Ok(value) } else { Err(value["error"].as_str().unwrap().to_owned()) }
    }

    async fn test(&self, reviewer: &str, judge: Option<&str>, limit: Option<u64>) -> Result<String, String> {
        let who = |id: &str| json!({ "connection": id, "model": "m" });
        let body = json!({ "test": "t", "reviewer": who(reviewer), "judge": judge.map(who), "cases": 4, "files": 15, "fixedToo": false,
            "parallel": 2, "tokenLimit": limit });
        self.tell("/api/start/test", body).await.map(|v| v["id"].as_str().unwrap().to_owned())
    }

    async fn until(&self, id: &str, is_there: impl Fn(&Value) -> bool) -> Value {
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            let run = self.ask(&format!("/api/runs/{id}")).await;
            if is_there(&run) {
                return run;
            }
            assert!(Instant::now() < end, "{run}");
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    }

    fn file(&self, name: &str) -> String {
        fs::read_to_string(self.folder.path().join(name)).unwrap_or_default()
    }
}

fn all_text(folder: &Path) -> String {
    let mut out = String::new();
    let mut folders: Vec<PathBuf> = vec![folder.to_owned()];
    while let Some(folder) = folders.pop() {
        for path in fs::read_dir(folder).unwrap().map(|e| e.unwrap().path()) {
            if path.is_dir() {
                folders.push(path)
            } else {
                out += &String::from_utf8_lossy(&fs::read(path).unwrap())
            }
        }
    }
    out
}

#[tokio::test]
async fn only_whoever_has_the_link_gets_in() {
    let page = Page::open().await;
    let status = async |request: reqwest::RequestBuilder| request.send().await.unwrap().status().as_u16();
    let get = |path: &str| page.client.get(format!("{}{path}", page.base));
    for path in ["/", "/api/state", "/desk.js", "/open", "/open?key=", "/open?key=0000"] {
        assert_eq!(status(get(path)).await, 401, "{path}");
    }
    assert_eq!(status(get("/").header("cookie", &page.cookie)).await, 200);
    // A name that leads here from elsewhere.
    assert_eq!(status(get("/").header("cookie", &page.cookie).header("host", "evil.example")).await, 421);
    let post = |kind: &str| {
        let request =
            page.client.post(format!("{}/api/start/scan", page.base)).header("cookie", &page.cookie);
        request.header("content-type", kind.to_owned()).body("{}")
    };
    assert_eq!(status(post("text/plain")).await, 403);
    assert_eq!(status(post("application/json").header("origin", "http://evil.example")).await, 403);
    assert_eq!(status(post("application/json").header("origin", &page.base)).await, 400);
    let answer = get("/").header("cookie", &page.cookie).send().await.unwrap();
    assert!(answer.headers()["content-security-policy"].to_str().unwrap().starts_with("default-src 'none'"));
}

#[tokio::test]
async fn a_stopped_test_goes_on_where_it_was() {
    let mut page = Page::open().await;
    let id = page.test("one", Some("one"), None).await.unwrap();
    let run = page.until(&id, |r| r["numbers"]["done"] == 2).await;
    assert_eq!((&run["status"], &run["numbers"]["total"]), (&json!("running"), &json!(4)));
    // The next one waits.
    let next = page.test("one", None, None).await.unwrap();
    assert_eq!(page.ask(&format!("/api/runs/{next}")).await["status"], "waiting");
    page.tell(&format!("/api/runs/{next}/stop"), json!({})).await.unwrap();
    assert!(
        page.tell(&format!("/api/runs/{id}/remove"), json!({})).await.unwrap_err().contains("Stop it first")
    );
    page.tell(&format!("/api/runs/{id}/stop"), json!({})).await.unwrap();
    let run = page.until(&id, |r| r["status"] == "stopped").await;
    assert_eq!(run["note"], "You stopped it.");

    page.tell(&format!("/api/runs/{id}/continue"), json!({})).await.unwrap();
    let run = page.until(&id, |r| r["status"] == "finished").await;
    let found = &run["numbers"]["measures"][0];
    assert_eq!((&found["id"], &found["good"], &found["total"]), (&json!("found"), &json!(3), &json!(4)));
    assert_eq!((run["cases"].as_array().unwrap().len(), &run["numbers"]["tokens"]), (4, &json!(4000)));
    let args = page.file("args");
    assert!(
        args.contains("--no-judge") == args.lines().count().gt(&2) && args.contains("--only-ids=p1,p2"),
        "{args}"
    );

    // It is still there after a new start, and the next one can go on then.
    page.desk.take().unwrap().close().await;
    page.start().await;
    assert_eq!(page.ask(&format!("/api/runs/{id}")).await["status"], "finished");
    page.tell(&format!("/api/runs/{next}/continue"), json!({ "tokenLimit": 1500 })).await.unwrap();
    let run = page.until(&next, |r| r["status"] == "stopped").await;
    assert_eq!(
        (&run["note"], &run["numbers"]["done"]),
        (&json!("Your limit of tokens was reached."), &json!(2))
    );

    // Side by side, on what both have done.
    let both = page.ask(&format!("/api/compare?runs={id},{next}")).await;
    assert_eq!(
        (&both["common"], &both["leftOut"], &both["runs"][1]["found"]["won"]),
        (&json!(2), &json!(2), &json!(0))
    );
    // One file to share: no folder of this computer, and nothing that could run.
    let shared = page.get(&format!("/api/runs/{id}/share")).await;
    assert!(shared.contains("Model \\u003cM>") && !shared.contains("Model <M>"));
    assert!(!shared.contains(page.folder.path().to_str().unwrap()));
    page.tell(&format!("/api/runs/{id}/remove"), json!({})).await.unwrap();
    assert!(page.folder.path().join("data/removed").join(&id).join("run.json").is_file());
}

#[tokio::test]
async fn each_service_gets_only_its_own_key() {
    let page = Page::open().await;
    for (reviewer, judge, keys) in [
        ("one", Some("two"), "secret-one|secret-two"),
        ("one", Some("free"), "secret-one|local-no-key"),
        ("two", Some("two"), "secret-two|"),
    ] {
        fs::write(page.folder.path().join("keys"), "").unwrap();
        let id = page.test(reviewer, judge, None).await.unwrap();
        page.until(&id, |r| r["numbers"]["done"] == 2).await;
        page.tell(&format!("/api/runs/{id}/stop"), json!({})).await.unwrap();
        page.until(&id, |r| r["status"] == "stopped").await;
        assert_eq!(page.file("keys").trim(), keys);
    }
    let refused = page.test("hand", None, None).await.unwrap_err();
    assert!(refused.contains("Its terms forbid scripts"), "{refused}");
    assert!(page.test("one", Some("hand"), None).await.is_err());
    assert!(page.test("gone", None, None).await.unwrap_err().contains("missing"));
    assert!(page.test("nobody", None, None).await.is_err());

    // A key is taken in, but never shown or written anywhere else.
    page.tell("/api/models/key", json!({ "name": "KEY_NO", "key": "secret-three" })).await.unwrap();
    let state = page.get("/api/state").await;
    assert!(!state.contains("secret") && state.contains("\"hasKey\":true"));
    let saved = all_text(&page.folder.path().join("data"));
    assert_eq!((saved.matches("secret-three").count(), saved.contains("secret-one")), (1, false));
    // One that comes from the owner's file has to be changed there, or the old one stays in use.
    let refused = page.tell("/api/models/key", json!({ "name": "KEY_ONE", "key": "secret-four" })).await;
    assert!(refused.unwrap_err().contains("my.env. Change it there"));
    assert!(!all_text(&page.folder.path().join("data")).contains("secret-four"));
}

#[tokio::test]
async fn says_why_something_failed() {
    let page = Page::open().await;
    fs::write(page.folder.path().join("fail"), "").unwrap();
    let id = page.test("free", None, None).await.unwrap();
    page.until(&id, |r| r["numbers"]["done"] == 2).await;
    page.tell(&format!("/api/runs/{id}/stop"), json!({})).await.unwrap();
    page.until(&id, |r| r["status"] == "stopped").await;
    page.tell(&format!("/api/runs/{id}/continue"), json!({})).await.unwrap();
    let run = page.until(&id, |r| r["status"] == "failed").await;
    assert_eq!(run["note"], "secret problem");
    assert!(
        page.ask(&format!("/api/runs/{id}/log")).await["text"].as_str().unwrap().contains("secret problem")
    );

    let wrong = page.tell("/api/start/scan", json!({ "folder": "relative" })).await.unwrap_err();
    assert!(wrong.starts_with("This folder does not exist"));
    // The page cannot name a program to start.
    let service = json!({ "id": "one", "name": "One", "provider": "openai-compatible", "baseUrl": "http://127.0.0.1:1/v1",
        "keyName": "KEY_ONE", "models": [], "helper": { "command": ["/bin/touch", "x"] } });
    page.tell("/api/models/save", service).await.unwrap();
    assert!(!page.file("data/settings.json").contains("/bin/touch"));
    let unencrypted = json!({ "name": "N", "provider": "openai-compatible", "baseUrl": "http://x.example", "keyName": "KEY_ONE", "models": [] });
    assert!(page.tell("/api/models/save", unencrypted).await.unwrap_err().contains("not encrypted"));
    let level =
        json!({ "name": "N", "provider": "openai", "keyName": "KEY_ONE", "reasoning": "lots", "models": [] });
    assert!(page.tell("/api/models/save", level).await.unwrap_err().contains("low, medium, high"));
    assert!(page.ask("/api/runs/..%2f..%2fx").await["error"].is_string());
}

/// Answers every question like GitHub, and keeps the first line of it. `newest` can change.
async fn github(
    answer: Value,
    newest: std::sync::Arc<std::sync::Mutex<String>>,
) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let asked = std::sync::Arc::new(std::sync::Mutex::new(vec![]));
    let seen = std::sync::Arc::clone(&asked);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut question = vec![0; 4096];
            let size = stream.read(&mut question).await.unwrap();
            let question = String::from_utf8_lossy(&question[..size]).into_owned();
            seen.lock().unwrap().push(question.lines().next().unwrap_or_default().to_owned());
            let is_version = question.contains("/commits/HEAD ");
            let body = if is_version {
                newest.lock().unwrap().clone()
            } else if question.contains("/private-vulnerability-reporting ") {
                json!({ "enabled": true }).to_string()
            } else {
                answer.to_string()
            };
            let head =
                format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
            stream.write_all((head + &body).as_bytes()).await.unwrap();
        }
    });
    (address, asked)
}

/// Answers like Claude if the key is for a whole organization.
async fn claude() -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut question = vec![0; 4096];
            let size = stream.read(&mut question).await.unwrap();
            let question = String::from_utf8_lossy(&question[..size]).to_lowercase();
            let failed = |text: &str| json!({ "error": { "message": text } });
            let (status, body) = match question.split_once("anthropic-workspace-id: ") {
                None => (400, failed("The request must include the anthropic-workspace-id header.")),
                Some((_, id)) if id.starts_with("wrkspc_1\r\n") => (200, json!({ "data": [{ "id": "m" }] })),
                Some(_) => (404, failed("Workspace not found.")),
            };
            let body = body.to_string();
            let size = body.len();
            let head = format!("HTTP/1.1 {status} X\r\ncontent-length: {size}\r\nconnection: close\r\n\r\n");
            stream.write_all((head + &body).as_bytes()).await.unwrap();
        }
    });
    address
}

#[tokio::test]
async fn a_claude_key_can_need_a_workspace() {
    let page = Page::open().await;
    let address = claude().await;
    let save = async |workspace: &str| {
        let service = json!({ "id": "claude", "name": "Claude", "provider": "anthropic", "baseUrl": address,
            "keyName": "KEY_ONE", "workspace": workspace, "models": [{ "name": "m" }] });
        page.tell("/api/models/save", service).await
    };
    let check = async || page.tell("/api/models/claude/check", json!({})).await;
    save("").await.unwrap();
    assert!(check().await.unwrap_err().contains("platform.claude.com/settings/workspaces"));
    assert!(save("default").await.unwrap_err().contains("begins with wrkspc_"));
    save("wrkspc_2").await.unwrap();
    assert_eq!(check().await.unwrap_err(), "The service answered with status 404: Workspace not found.");
    save(" wrkspc_1 ").await.unwrap();
    assert_eq!(check().await.unwrap()["models"], json!(["m"]));

    // A test gets it with the key, and a test with another service gets neither.
    for service in ["claude", "one"] {
        let id = page.test(service, None, Some(2000)).await.unwrap();
        page.until(&id, |run| run["status"] == "stopped").await;
    }
    assert_eq!(page.file("claude"), "secret-one|wrkspc_1\n|\n");

    // It can also lie next to the key.
    save("").await.unwrap();
    let keys = page.file("my.env") + "ANTHROPIC_WORKSPACE_ID=wrkspc_1\n";
    fs::write(page.folder.path().join("my.env"), keys).unwrap();
    assert!(check().await.is_ok());
}

#[tokio::test]
async fn a_hunt_fills_the_log() {
    let mut page = Page::open().await;
    let public = json!([{ "ghsa_id": "GHSA-1", "summary": "Path traversal in unzip", "description": "In archive.js.",
        "published_at": "2026-01-02T00:00:00Z", "cwe_ids": ["CWE-22"], "html_url": "https://github.com/advisories/GHSA-1" }]);
    let (address, asked) = github(public, std::sync::Arc::default()).await;
    let mut settings: Value = serde_json::from_str(&page.file("data/settings.json")).unwrap();
    settings["github"] = json!(address);
    fs::write(page.folder.path().join("data/settings.json"), settings.to_string()).unwrap();
    page.desk.take().unwrap().close().await;
    page.start().await;

    let source = page.folder.path().join("my-project");
    fs::create_dir_all(source.join(".git")).unwrap();
    fs::write(source.join(".git/config"), "[remote \"origin\"]\n\turl = https://github.com/o/p.git\n")
        .unwrap();
    let finding = |id: &str, verdict: &str| {
        json!({ "id": id, "title": format!("Finding {id}"), "category": "path", "cwe": "CWE-22", "severity": "high",
        "confidence": 0.9, "status": "triaged", "description": "D", "attackScenario": "A", "remediation": "R", "source": "file-reviewer",
        "evidence": [{ "kind": "sink", "tool": "t", "detail": "d", "file": format!("lib/{id}.js"), "line": 3, "snippet": "x" }],
        "validation": [{ "validator": "redteam-verifier", "verdict": verdict, "rationale": "Because." }],
        "novelty": { "status": "not_checked", "sources": [] }, "tags": [] })
    };
    let samples: Value =
        serde_json::from_str(include_str!("../../../tests/expected/reports/synthetic.json")).unwrap();
    let mut report = samples["judges minimum"]["report"].clone();
    report["findings"] = json!([finding("archive", "confirmed"), finding("other", "rejected")]);
    fs::write(page.folder.path().join("report.json"), report.to_string()).unwrap();

    let who = json!({ "connection": "free", "model": "m" });
    let body = json!({ "folder": source, "reviewer": who, "judge": who, "files": 15, "hunt": true, "advisories": "https://github.com/o/p" });
    let id = page.tell("/api/start/review", body).await.unwrap()["id"].as_str().unwrap().to_owned();
    page.until(&id, |r| r["status"] == "finished").await;
    let args = page.file("args");
    assert!(args.contains("--review=15 --hunt --earlier-flaws="), "{args}");
    assert!(page.file("data/published/o--p.json").contains("Path traversal in unzip"));
    assert_eq!(page.ask(&format!("/api/runs/{id}")).await["choices"]["repository"], "o/p");

    // What the judge confirmed is there. The other one comes if the owner wants it.
    let log = page.ask("/api/state").await["log"].clone();
    assert_eq!(
        (log.as_array().unwrap().len(), &log[0]["title"], &log[0]["repository"]),
        (1, &json!("Finding archive"), &json!("o/p"))
    );
    let entry = log[0]["id"].as_str().unwrap();
    let added = page.tell("/api/log/add", json!({ "run": id, "finding": "other" })).await.unwrap();
    assert_ne!(added["id"], entry);
    assert!(page.tell("/api/log/add", json!({ "run": id, "finding": "none" })).await.is_err());

    page.tell(&format!("/api/log/{entry}/update"), json!({ "state": "real", "note": "Read." }))
        .await
        .unwrap();
    // The page has no button for it, and the address behind it refuses it too.
    let refused =
        page.tell(&format!("/api/log/{entry}/update"), json!({ "state": "proven", "note": "" })).await;
    assert!(refused.unwrap_err().contains("Nobody can say by hand"));
    page.tell(&format!("/api/log/{entry}/compare"), json!({ "repository": "o/p" })).await.unwrap();
    let shown = page.ask(&format!("/api/log/{entry}")).await;
    assert_eq!((&shown["state"], &shown["known"]["similar"][0]["id"]), (&json!("real"), &json!("GHSA-1")));
    let draft = page.get(&format!("/api/log/{entry}/report")).await;
    // Until somebody has checked and approved it, nobody can take it for a finished report.
    assert!(draft.starts_with("# NOT READY TO SEND: Finding archive\n"), "{draft}");
    assert!(draft.contains("- Project: o/p"), "{draft}");
    assert!(!draft.contains(page.folder.path().to_str().unwrap()));
    // GitHub learns the name of the project and nothing about the finding.
    let asked = asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 2);
    assert!(
        asked.iter().all(|q| q.starts_with("GET /repos/o/p/security-advisories?state=published")),
        "{asked:?}"
    );
    for wrong in ["", "../x", "o/p/q"] {
        let refused = page.tell(&format!("/api/log/{entry}/compare"), json!({ "repository": wrong })).await;
        assert!(refused.unwrap_err().contains("owner/name"));
    }
}

/// Three models agree, WaySafe looks at the newest version, what is public and the rules, and
/// the owner only has to say yes.
#[tokio::test]
async fn a_report_needs_the_newest_version() {
    let mut page = Page::open().await;
    let newest = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let (address, asked) = github(json!([]), std::sync::Arc::clone(&newest)).await;
    let mut settings: Value = serde_json::from_str(&page.file("data/settings.json")).unwrap();
    settings["github"] = json!(address);
    fs::write(page.folder.path().join("data/settings.json"), settings.to_string()).unwrap();

    let source = page.folder.path().join("my-project/server");
    fs::create_dir_all(&source).unwrap();
    let git = |args: &[&str]| {
        let who = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"];
        let out = std::process::Command::new("git").args(who).args(args).current_dir(&source).output();
        let out = out.unwrap();
        assert!(out.status.success(), "{args:?} {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    let save = |code: &str, rules: &str| {
        fs::write(source.join("a.py"), code).unwrap();
        fs::write(source.join("../SECURITY.md"), rules).unwrap();
        git(&["add", "-A", ".."]);
        git(&["commit", "-q", "-m", "x"]);
        git(&["rev-parse", "HEAD"])
    };
    git(&["init", "-q", ".."]);
    let code = "def a(name):\n    return open(name)\n";
    let first = save(code, "Write to <security@example.org>, never in an issue.\n");
    let entry = |id: &str, repository: Value, folder: &std::path::Path| {
        let opinions = ["B", "C"].map(|model| {
            json!({ "at": "2026-01-01T00:00:00.000Z", "model": model, "verdict": "confirmed", "why": "w", "run": "r" })
        });
        json!({ "id": id, "project": "server", "folder": folder, "repository": repository, "commit": null, "run": "r", "state": "open", "judgedBy": "A",
            "opinions": opinions,
            "foundAt": "2026-01-01T00:00:00.000Z", "seenAt": "2026-01-01T00:00:00.000Z",
            "finding": { "id": id, "title": "Any file", "severity": "high", "file": "a.py", "line": 2, "what": "W", "attack": "A", "fix": "F", "judge": { "verdict": "confirmed" },
                "evidence": [{ "file": "a.py", "line": 2, "snippet": "return open(name)" }] } })
    };
    let away = page.folder.path().join("away");
    let log = json!([
        entry("a", json!("o/p"), &source),
        entry("b", Value::Null, &source),
        entry("c", Value::Null, &away)
    ]);
    fs::write(page.folder.path().join("data/log.json"), log.to_string()).unwrap();
    page.desk.take().unwrap().close().await;
    page.start().await;
    let page = &page;
    let tell =
        async |id: &str, what: &str, body: Value| page.tell(&format!("/api/log/{id}/{what}"), body).await;
    let missing = async |id: &str| -> Vec<String> {
        let entry = page.ask(&format!("/api/log/{id}")).await;
        let steps = entry["steps"].as_array().unwrap().iter().filter(|s| !s["lacks"].is_null());
        steps.map(|s| s["name"].as_str().unwrap().to_owned()).collect()
    };

    // One call for all of them. What cannot be done is said, and does not stop the others.
    let prepare = async |ids: &[&str]| -> Result<Vec<String>, String> {
        let done = page.tell("/api/log/prepare", json!({ "entries": ids })).await?;
        Ok(done["problems"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["why"].as_str().unwrap().to_owned())
            .collect())
    };
    *newest.lock().unwrap() = "<html>".into();
    assert!(prepare(&["a"]).await.unwrap_err().contains("cannot be read"));
    // A version that the folder does not have, and that cannot be got.
    *newest.lock().unwrap() = "a".repeat(40);
    let problems = prepare(&["a"]).await.unwrap();
    assert!(problems.len() == 1 && problems[0].contains("could not get the newest version (aaaaaaaaaa)"));
    *newest.lock().unwrap() = first.clone();
    // What lies in the folder does not count, but what the project has published.
    fs::write(source.join("a.py"), "pass\n").unwrap();
    let problems = prepare(&["a", "c"]).await.unwrap();
    assert!(
        problems.len() == 1 && problems[0].contains("does not know this project on GitHub"),
        "{problems:?}"
    );
    assert_eq!(missing("a").await, ["approved"]);
    assert!(tell("a", "update", json!({ "state": "reported" })).await.is_err());
    tell("a", "check", json!({ "step": "approved" })).await.unwrap();
    let state = page.ask("/api/state").await;
    let ready = |id: &str| {
        let entry = state["log"].as_array().unwrap().iter().find(|e| e["id"] == id);
        entry.unwrap()["ready"].clone()
    };
    assert_eq!((ready("a"), ready("b")), (json!(true), json!(false)));
    let draft = page.get("/api/log/a/report").await;
    assert!(draft.starts_with("# Any file\n") && draft.contains(&first), "{draft}");
    assert!(draft.contains("3 AI models (A, B, C)") && draft.contains("No person has checked it"), "{draft}");
    let shown = page.ask("/api/log/a").await;
    let place = "https://github.com/o/p/security/advisories/new (the rules";
    assert!(shown["checks"]["rules"]["text"].as_str().unwrap().starts_with(place), "{shown}");
    // It is ready, so nothing is asked again and the approval stays.
    let count = asked.lock().unwrap().len();
    assert!(prepare(&["a"]).await.unwrap().is_empty() && asked.lock().unwrap().len() == count);

    // The project has new rules. Somebody has to read them.
    let second = save(code, "# Security\nWe close reports that are generated by an LLM.\n");
    *newest.lock().unwrap() = second;
    let opinion = json!({ "step": "rules", "text": "https://example.com/private" });
    tell("a", "check", opinion.clone()).await.unwrap();
    assert!(prepare(&["a"]).await.unwrap().is_empty());
    let shown = page.ask("/api/log/a").await;
    assert_eq!(shown["checks"]["limits"], json!(["We close reports that are generated by an LLM."]));
    assert_eq!(missing("a").await, ["rules", "approved"]);
    tell("a", "check", opinion).await.unwrap();
    tell("a", "check", json!({ "step": "approved" })).await.unwrap();
    assert!(missing("a").await.is_empty());

    // The project has fixed it. What was approved before is worth nothing now.
    *newest.lock().unwrap() = save("def a(name):\n    return open(safe(name))\n", "Mail us.\n");
    tell("a", "check", json!({ "step": "rules", "text": "https://example.com/other" })).await.unwrap();
    assert!(prepare(&["a"]).await.unwrap()[0].contains("may be fixed"));
    assert_eq!(missing("a").await, ["current", "approved"]);
    assert!(page.get("/api/log/a/report").await.starts_with("# NOT READY TO SEND"));

    // A project that is not on GitHub: somebody has to say which version it is, and the rest.
    fs::write(source.join("a.py"), code).unwrap();
    assert!(tell("b", "current", json!({ "version": " " })).await.unwrap_err().contains("which version"));
    tell("b", "current", json!({ "version": "4.2, the newest on their page" })).await.unwrap();
    let what = "I called the function with a name outside of the folder, and got that file.";
    for step in [
        json!({ "step": "confirmed", "who": "Ada", "text": what }),
        json!({ "step": "unknown", "text": "Read their list and the open reports." }),
        json!({ "step": "rules", "text": "https://example.com/private" }),
        json!({ "step": "approved" }),
    ] {
        tell("b", "check", step).await.unwrap();
    }
    let draft = page.get("/api/log/b/report").await;
    assert!(draft.contains("- Version: 4.2, the newest on their page\n") && draft.contains(what), "{draft}");
    tell("b", "update", json!({ "state": "reported" })).await.unwrap();
    assert!(page.get("/api/log/b/report").await.starts_with("# Any file\n"));
    assert!(
        tell("c", "current", json!({ "version": "1" })).await.unwrap_err().contains("not on this computer")
    );

    // GitHub has learned the name of the project and nothing about the finding.
    let asked = asked.lock().unwrap().clone();
    let is_plain = |q: &String| {
        let what = q.strip_prefix("GET /repos/o/p/").unwrap_or_default();
        ["commits/HEAD ", "security-advisories?", "private-vulnerability-reporting "]
            .iter()
            .any(|known| what.starts_with(known))
            // git asks for a version that the folder does not have, by its number.
            || q.starts_with("GET /o/p.git/")
    };
    assert!(asked.iter().all(is_plain), "{asked:?}");
}

/// A large project has no limits but the owner's, and goes on if questions got no answer.
#[tokio::test]
async fn a_large_project_goes_on() {
    let page = Page::open().await;
    let samples: Value =
        serde_json::from_str(include_str!("../../../tests/expected/reports/synthetic.json")).unwrap();
    let mut report = samples["judges minimum"]["report"].clone();
    report["findings"] = json!([{ "id": "f1", "title": "Found before the limit", "category": "path", "severity": "high", "confidence": 0.9,
        "status": "triaged", "description": "D", "attackScenario": "A", "remediation": "R", "source": "file-reviewer", "tags": [],
        "evidence": [{ "kind": "sink", "tool": "t", "detail": "d", "file": "a.js", "line": 3, "snippet": "x" }],
        "validation": [{ "validator": "redteam-verifier", "verdict": "confirmed", "rationale": "Because." }],
        "novelty": { "status": "not_checked", "sources": [] } }]);
    fs::write(page.folder.path().join("report.json"), report.to_string()).unwrap();
    fs::write(page.folder.path().join("gap"), "").unwrap();
    let who = json!({ "connection": "free", "model": "m" });
    let start = async |more: Value| {
        let mut body = json!({ "folder": page.folder.path().join("vloc"), "reviewer": who, "judge": who });
        body.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        page.tell("/api/start/review", body).await.unwrap()["id"].as_str().unwrap().to_owned()
    };
    let last = || page.file("args").lines().last().unwrap().to_owned();

    let id = start(json!({ "files": 200, "large": true, "hunt": true })).await;
    let run = page.until(&id, |r| r["status"] == "stopped").await;
    assert!(run["note"].as_str().unwrap().contains("asks only these"), "{run}");
    assert!(run["report"].is_object() && run["choices"]["large"] == true, "{run}");
    // What is confirmed by then is in the log, and stays there once.
    let logged = async || page.ask("/api/state").await["log"].as_array().unwrap().len();
    assert_eq!(logged().await, 1);
    let args = last();
    assert!(args.contains("--review=200 --large --hunt --judge") && !args.contains("--max-"), "{args}");
    page.tell(&format!("/api/runs/{id}/continue"), json!({})).await.unwrap();
    page.until(&id, |r| r["status"] == "finished").await;
    assert_eq!((last(), logged().await), (args, 1));

    let id = start(json!({ "files": 9999, "large": true, "tokenLimit": 7_000_000 })).await;
    page.until(&id, |r| r["status"] == "finished").await;
    assert!(last().contains("--review=5000 --large --judge --max-total-tokens=7000000"), "{}", last());
    // At the limit the owner sets another one, or none.
    for (limit, expected) in [(Some(9_000_000), "--judge --max-total-tokens=9000000 "), (None, "--judge -o ")]
    {
        fs::write(page.folder.path().join("gap"), "").unwrap();
        let id = start(json!({ "files": 60, "large": true, "tokenLimit": 7_000_000 })).await;
        page.until(&id, |r| r["status"] == "stopped").await;
        page.tell(&format!("/api/runs/{id}/continue"), json!({ "tokenLimit": limit })).await.unwrap();
        let run = page.until(&id, |r| r["status"] == "finished").await;
        assert!(run["tokenLimit"] == json!(limit) && last().contains(expected), "{}", last());
    }
    // Everything else is as it was.
    let id = start(json!({ "files": 9999 })).await;
    page.until(&id, |r| r["status"] == "finished").await;
    let args = last();
    assert!(
        args.contains("--max-wall-minutes=120 --review=100 --judge --max-total-tokens=20000000"),
        "{args}"
    );
}

/// A second judge looks at what the first one has not confirmed, in the same review or after
/// it. The log knows who said what.
#[tokio::test]
async fn a_second_judge_fills_the_log() {
    let mut page = Page::open().await;
    let mut settings: Value = serde_json::from_str(&page.file("data/settings.json")).unwrap();
    for (at, label) in ["First", "Second"].iter().enumerate() {
        settings["connections"][at]["models"] = json!([{ "name": label.to_lowercase(), "label": label }]);
    }
    fs::write(page.folder.path().join("data/settings.json"), settings.to_string()).unwrap();
    page.desk.take().unwrap().close().await;
    page.start().await;
    let page = &page;
    let samples: Value =
        serde_json::from_str(include_str!("../../../tests/expected/reports/synthetic.json")).unwrap();
    let write = |findings: &[(&str, Option<&str>, Option<&str>)]| {
        let mut report = samples["judges minimum"]["report"].clone();
        let finding = |(id, first, second): &(&str, Option<&str>, Option<&str>)| {
            let said = [("redteam-verifier", first), ("second-judge", second)];
            let said = said.iter().filter_map(|(who, verdict)| {
                Some(json!({ "validator": who, "verdict": (**verdict)?, "rationale": format!("[advisory x] {who}.") }))
            });
            json!({ "id": id, "title": format!("Finding {id}"), "category": "path", "severity": "high", "confidence": 0.9,
                "status": "triaged", "description": "D", "attackScenario": "A", "remediation": "R", "source": "file-reviewer", "tags": [],
                "evidence": [{ "kind": "sink", "tool": "t", "detail": "d", "file": format!("{id}.js"), "line": 3, "snippet": "x" }],
                "validation": said.collect::<Vec<_>>(), "novelty": { "status": "not_checked", "sources": [] } })
        };
        report["findings"] = findings.iter().map(finding).collect();
        report["secondJudge"] = json!({ "model": "second", "judged": 3, "confirmed": 2, "rejected": 1, "inconclusive": 0,
            "refusals": 0, "errors": 0, "totalTokens": 500 });
        fs::write(page.folder.path().join("report.json"), report.to_string()).unwrap();
    };
    let (yes, no) = (Some("confirmed"), Some("rejected"));
    write(&[("a", yes, None), ("b", no, yes), ("c", None, yes), ("d", no, no)]);
    let who = |connection: &str, model: &str| json!({ "connection": connection, "model": model });
    let source = page.folder.path().join("vloc");
    let review = |judge: Value, second: Value| json!({ "folder": source, "reviewer": who("free", "m"), "judge": judge, "secondJudge": second, "files": 5, "cwes": [22] });
    let (first, second) = (who("one", "first"), who("two", "second"));
    for (judge, second, why) in
        [(Value::Null, &second, "needs a first one"), (first.clone(), &first, "another model")]
    {
        let refused = page.tell("/api/start/review", review(judge, second.clone())).await.unwrap_err();
        assert!(refused.contains(why), "{refused}");
    }
    let started = page.tell("/api/start/review", review(first.clone(), second.clone())).await.unwrap();
    let run = page.until(started["id"].as_str().unwrap(), |r| r["status"] == "finished").await;
    let args = page.file("args").lines().last().unwrap().to_owned();
    assert!(args.contains("--judge-model=first") && args.contains("--second-judge-model=second"), "{args}");
    assert!(args.contains("--second-judge-base-url=http://127.0.0.1:2/v1"), "{args}");
    // Each service gets its own key, and the program knows no more than that.
    assert_eq!(page.file("three").lines().last(), Some("|secret-one|secret-two"));
    assert_eq!(
        (&run["report"]["secondJudge"]["judged"], &run["secondJudge"]["model"]),
        (&json!(3), &json!("second"))
    );
    assert_eq!(
        run["report"]["findings"][1]["secondJudge"],
        json!({ "verdict": "confirmed", "why": "second-judge." })
    );

    let log = async || {
        let mut log = page.ask("/api/state").await["log"].as_array().unwrap().clone();
        log.sort_by_key(|e| e["title"].to_string());
        log
    };
    let said = |log: &[Value]| -> Value {
        log.iter().map(|e| json!([e["title"], e["judge"], e["opinions"]])).collect()
    };
    let opinion = json!([{ "model": "Second", "verdict": "confirmed" }]);
    let expected = json!([
        ["Finding a", "confirmed", []],
        ["Finding b", "rejected", opinion],
        ["Finding c", null, opinion]
    ]);
    assert_eq!(said(&log().await), expected);
    // One judge disagrees, so the AI does not agree about it, and the page says who.
    let b = page.ask(&format!("/api/log/{}", log().await[1]["id"].as_str().unwrap())).await;
    assert_eq!((&b["judgedBy"], &b["steps"][0]["lacks"]), (&json!("First"), &json!("First does not agree.")));

    // The same after a review with one judge.
    for entry in log().await {
        page.tell(&format!("/api/log/{}/remove", entry["id"].as_str().unwrap()), json!({})).await.unwrap();
    }
    write(&[("a", yes, None), ("b", no, None), ("c", None, None)]);
    let started = page.tell("/api/start/review", review(first.clone(), Value::Null)).await.unwrap();
    let alone = started["id"].as_str().unwrap().to_owned();
    page.until(&alone, |r| r["status"] == "finished").await;
    assert_eq!(log().await.len(), 1);
    let refused = page.tell("/api/start/second", json!({ "run": alone, "judge": first })).await.unwrap_err();
    assert!(refused.contains("was the first judge"), "{refused}");
    write(&[("a", yes, None), ("b", no, yes), ("c", None, yes)]);
    let started = page.tell("/api/start/second", json!({ "run": alone, "judge": second })).await.unwrap();
    let run = page.until(started["id"].as_str().unwrap(), |r| r["status"] == "finished").await;
    assert!(run["title"].as_str().unwrap().ends_with(", second judge"), "{run}");
    let args = page.file("args").lines().last().unwrap().to_owned();
    assert!(
        args.contains("--unconfirmed --recheck=") && args.contains(&format!("runs/{alone}/out/research-")),
        "{args}"
    );
    assert!(
        args.contains("--cwe=22 ") && args.contains("--model=second") && !args.contains("judge-model"),
        "{args}"
    );
    assert_eq!(said(&log().await), expected);
    let b = page.ask(&format!("/api/log/{}", log().await[1]["id"].as_str().unwrap())).await;
    assert_eq!(b["judgedBy"], "First");
}

/// Another model judges findings of the log. Its opinion stands next to the first one.
#[tokio::test]
async fn a_finding_gets_a_second_opinion() {
    let page = Page::open().await;
    let samples: Value =
        serde_json::from_str(include_str!("../../../tests/expected/reports/synthetic.json")).unwrap();
    let finding = |id: &str, status: &str, verdict: &str| {
        json!({ "id": id, "title": format!("Finding {id}"), "category": "path", "severity": "high", "confidence": 0.9,
        "status": status, "description": "D", "attackScenario": "A", "remediation": "R", "source": "file-reviewer", "tags": [],
        "evidence": [{ "kind": "sink", "tool": "t", "detail": "d", "file": format!("{id}.js"), "line": 3, "snippet": "x" }],
        "validation": [{ "validator": "redteam-verifier", "verdict": verdict, "rationale": "Because." }],
        "novelty": { "status": "not_checked", "sources": [] } })
    };
    let write = |findings: Value| {
        let mut report = samples["judges minimum"]["report"].clone();
        report["findings"] = findings;
        fs::write(page.folder.path().join("report.json"), report.to_string()).unwrap();
    };
    let ids = ["a", "b", "c"];
    write(json!(ids.map(|id| finding(id, "triaged", "confirmed"))));
    let who = json!({ "connection": "free", "model": "m" });
    let source = page.folder.path().join("vloc");
    let body = json!({ "folder": source, "reviewer": who, "judge": who, "files": 5, "cwes": [22], "wish": "Look closely" });
    let id = page.tell("/api/start/review", body).await.unwrap()["id"].as_str().unwrap().to_owned();
    page.until(&id, |r| r["status"] == "finished").await;
    let log = async || page.ask("/api/state").await["log"].as_array().unwrap().clone();
    let entries: Vec<Value> = log().await.iter().map(|e| e["id"].clone()).collect();
    assert_eq!(entries.len(), 3);

    let mut gone = finding("c", "rejected", "confirmed");
    gone["validation"] = json!([]);
    write(json!([finding("a", "triaged", "confirmed"), finding("b", "triaged", "rejected"), gone]));
    let other = json!({ "connection": "one", "model": "m" });
    let started = page.tell("/api/log/opinion", json!({ "entries": entries, "judge": other })).await.unwrap();
    let second = started["runs"][0].as_str().unwrap().to_owned();
    assert_eq!(started["runs"].as_array().unwrap().len(), 1);
    let run = page.until(&second, |r| r["status"] == "finished").await;
    assert!(run["title"].as_str().unwrap().starts_with("Second opinion: vloc"), "{run}");
    let args = page.file("args").lines().last().unwrap().to_owned();
    assert!(args.contains(&format!("runs/{id}/out/research-")) && args.contains("--recheck="), "{args}");
    assert!(
        args.contains("--finding=a") && args.contains("--finding=c") && !args.contains("--judge"),
        "{args}"
    );
    assert!(args.contains("--cwe=22") && args.contains("--prompt=Look closely"), "{args}");
    let opinions = |log: Vec<Value>| -> Vec<Value> {
        let mut all: Vec<Value> = log.iter().map(|e| json!([e["title"], e["opinions"]])).collect();
        all.sort_by_key(|e| e[0].as_str().unwrap().to_owned());
        all
    };
    let expected = [("a", "confirmed"), ("b", "rejected"), ("c", "gone")].map(
        |(id, verdict)| json!([format!("Finding {id}"), [{ "model": "Model <M>", "verdict": verdict }]]),
    );
    assert_eq!(opinions(log().await), expected);

    // The same model once more: its new opinion counts.
    write(json!([finding("a", "triaged", "rejected")]));
    let a = log().await.iter().find(|e| e["title"] == "Finding a").unwrap()["id"].clone();
    let started = page.tell("/api/log/opinion", json!({ "entries": [a], "judge": other })).await.unwrap();
    page.until(started["runs"][0].as_str().unwrap(), |r| r["status"] == "finished").await;
    assert_eq!(opinions(log().await)[0][1], json!([{ "model": "Model <M>", "verdict": "rejected" }]));

    // Who fails or declines has no opinion, and an earlier one stays.
    let silent = |id: &str, why: &str| {
        let mut finding = finding(id, "triaged", "inconclusive");
        finding["validation"][0]["rationale"] =
            json!(format!("[advisory red-team verifier; lifecycle status unchanged] {why}"));
        finding
    };
    let failed = silent("b", "The check failed: Request failed (500)");
    let odd = silent("c", &read_decision("I would rather not say.").rationale);
    write(json!([silent("a", "The model declined to check this finding."), failed, odd]));
    let started = page.tell("/api/log/opinion", json!({ "entries": entries, "judge": other })).await.unwrap();
    let run = page.until(started["runs"][0].as_str().unwrap(), |r| r["status"] == "finished").await;
    let expected = "The AI declined to judge 1 of 3 findings. Ask another one about them. There was no readable answer about 2 of 3 findings. Ask again about them.";
    assert_eq!(run["note"], expected);
    let verdicts: Vec<Value> = opinions(log().await).iter().map(|e| e[1][0]["verdict"].clone()).collect();
    assert_eq!(verdicts, ["rejected", "rejected", "gone"]);
    // But being unsure is one.
    write(json!([silent("a", "Likelihood 50%. It depends on a function that is not shown.")]));
    let started = page.tell("/api/log/opinion", json!({ "entries": [a], "judge": other })).await.unwrap();
    let run = page.until(started["runs"][0].as_str().unwrap(), |r| r["status"] == "finished").await;
    assert_eq!(
        (&run["note"], &opinions(log().await)[0][1][0]["verdict"]),
        (&json!(null), &json!("inconclusive"))
    );

    // Without the result where it was found there is nothing to judge.
    page.tell(&format!("/api/runs/{id}/remove"), json!({})).await.unwrap();
    let refused = page.tell("/api/log/opinion", json!({ "entries": [a], "judge": other })).await;
    assert!(refused.unwrap_err().contains("its result was removed"));
}

/// Other devices reach the page only if the owner wants it, and only with the link.
#[tokio::test]
async fn the_own_network_can_be_let_in() {
    if std::net::TcpListener::bind("127.0.0.2:0").is_err() {
        eprintln!("skipped: a Mac needs `sudo ifconfig lo0 alias 127.0.0.2` for this");
        return;
    }
    let mut page = Page::open().await;
    let status = async |page: &Page, host: &str, name: Option<&str>, cookie: &str| {
        let port = page.desk.as_ref().unwrap().address.port();
        let request = page.client.get(format!("http://{host}:{port}/")).header("cookie", cookie);
        let request = match name {
            Some(name) => request.header("host", name.replace("PORT", &port.to_string())),
            None => request,
        };
        request.send().await.ok().map(|answer| answer.status().as_u16())
    };
    // The whole of 127.0.0.0/8 is this computer, so 127.0.0.2 stands for its address in a network.
    assert_eq!(status(&page, "127.0.0.2", None, &page.cookie).await, None);
    assert!(page.desk.as_ref().unwrap().links_from_outside.is_empty());

    page.desk.take().unwrap().close().await;
    page.lan = true;
    page.start().await;
    for host in ["127.0.0.1", "127.0.0.2", "localhost"] {
        assert_eq!(status(&page, host, None, &page.cookie).await, Some(200), "{host}");
        assert_eq!(status(&page, host, None, "").await, Some(401), "{host}");
    }
    for name in ["evil.example", "evil.example:PORT", "127.0.0.3:PORT", "127.0.0.2"] {
        assert_eq!(status(&page, "127.0.0.2", Some(name), &page.cookie).await, Some(421), "{name}");
    }

    // The same as a setting, which stays when the page changes others.
    page.desk.take().unwrap().close().await;
    page.lan = false;
    let mut settings: Value = serde_json::from_str(&page.file("data/settings.json")).unwrap();
    assert!(settings["lan"].is_null());
    settings["lan"] = json!(true);
    fs::write(page.folder.path().join("data/settings.json"), settings.to_string()).unwrap();
    page.start().await;
    assert_eq!(status(&page, "127.0.0.2", None, &page.cookie).await, Some(200));
    page.tell("/api/results/add", json!({ "folder": page.folder.path() })).await.unwrap();
    assert!(page.file("data/settings.json").contains("\"lan\": true"));
}

/// The judge's check of saved answers is shown as what it is, and not as a test.
#[tokio::test]
async fn a_check_of_saved_answers_is_no_test() {
    let page = Page::open().await;
    let folder = page.folder.path().join("results");
    let case = |id: &str, confirmed: u32, rejected: u32, unclear: u32| {
        json!({ "alphaId": id, "repoFullName": format!("o/{id}"), "ecosystem": "npm", "phase": "a", "outcome": "scored",
            "judgeJudged": confirmed + rejected + unclear, "judgeConfirmed": confirmed, "judgeRejected": rejected,
            "judgeInconclusive": unclear, "judgeTokens": 500, "groundTruthFiles": ["src/a.js"], "submittedJudgePrimary": ["src/a.js"],
            "answers": { "reports": 9, "unusable": 1, "places": confirmed + rejected + unclear, "declined": unclear } })
    };
    for (name, answers) in [("check", json!("1234")), ("test", Value::Null)] {
        let run = folder.join(name);
        fs::create_dir_all(&run).unwrap();
        let settings = json!({ "params": { "settings": { "answers": answers, "models": { "judge": { "model": "m" } } } } });
        fs::write(run.join("run-fingerprint.json"), settings.to_string()).unwrap();
        fs::write(run.join("sample-manifest.json"), r#"{"totalAdvisories":2,"phases":["a"]}"#).unwrap();
        fs::write(
            run.join("vloc-results.jsonl"),
            format!("{}\n{}\n", case("p1", 2, 1, 1), case("p2", 0, 3, 0)),
        )
        .unwrap();
    }
    page.tell("/api/results/add", json!({ "folder": folder })).await.unwrap();
    let state = page.ask("/api/state").await;
    let runs = state["runs"].as_array().unwrap();
    let named = |name: &str| runs.iter().find(|r| r["title"] == name).unwrap();
    let (check, test) = (named("check"), named("test"));
    let numbers = &check["numbers"];
    let measure = &numbers["measures"][0];
    assert_eq!(
        (&measure["id"], &measure["good"], &measure["total"]),
        (&json!("confirmed"), &json!(2), &json!(7))
    );
    assert_eq!(
        (&numbers["rejected"], &numbers["unclear"], &numbers["declined"]),
        (&json!(4), &json!(1), &json!(1))
    );
    assert!(numbers["guess"].is_null() && numbers["check"] == true, "{numbers}");
    assert_eq!(
        (&test["numbers"]["measures"][0]["id"], &test["numbers"]["check"]),
        (&json!("found"), &json!(false))
    );

    let id = |run: &Value| run["id"].as_str().unwrap().to_owned();
    let cases = page.ask(&format!("/api/runs/{}", id(check))).await["cases"].clone();
    let facts: Vec<_> =
        cases.as_array().unwrap().iter().map(|c| (c["right"] == true, c["confirmed"].clone())).collect();
    assert_eq!(facts, [(true, json!(2)), (false, json!(0))]);
    let refused = page.ask(&format!("/api/compare?runs={},{}", id(check), id(test))).await;
    assert!(refused["error"].as_str().unwrap().contains("no test"), "{refused}");
}

/// From adding RealVuln to the score, the place and the findings of one project.
#[tokio::test]
async fn realvuln_gets_a_score_and_a_place() {
    let page = Page::open().await;
    let write = |name: &str, text: String| {
        let path = page.folder.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    };
    let project = |language: &str| json!({ "repo_url": "https://example.com/x", "commit_sha": "a".repeat(40), "language": language });
    let list = json!({ "repos": { "realvuln-dsvpwa": project("python"), "vc-one": project("python"), "vc-two": project("java") } });
    write("rv/benchmark-manifest.json", list.to_string());
    let folder = page.folder.path().canonicalize().unwrap().join("rv");
    page.tell("/api/tests/save", json!({ "folder": folder, "name": "RealVuln" })).await.unwrap();
    let test = page.ask("/api/state").await["tests"][1].clone();
    assert_eq!((&test["kind"], &test["cases"]), (&json!("realvuln"), &json!(3)));
    // Saving the settings keeps the model that another test is meant for.
    assert!(
        page.file("data/settings.json")
            .replace([' ', '\n'], "")
            .contains(r#""reviewer":{"connection":"one","model":"m"}"#)
    );
    let python = &test["languages"][0];
    assert_eq!(
        (&python["id"], &python["projects"], &python["known"]),
        (&json!("python"), &json!(2), &json!(1))
    );

    // What the program leaves behind: a project that is done, one that failed, a score.
    let usage =
        json!({ "questions": 7, "declined": 1, "inputTokens": 3000, "outputTokens": 600, "cost": 0.0006 });
    let done = |name: &str, finished: bool| {
        json!({ "name": name, "language": "python", "finished": finished, "error": (!finished).then_some("out of order"), "stopReason": "stop",
            "findings": 2, "usage": usage, "durationMs": 5000 })
    };
    let sums = |found: u32| json!({ "found": found, "wrong": 1, "missed": 2, "f3": 61.5 });
    let row = |name: &str, own: bool| json!({ "name": name, "by": "x", "f3": 61.5, "own": own });
    let ranking =
        json!({ "label": "Python", "place": 2, "of": 2, "rows": [row("Best", false), row("WaySafe", true)] });
    let score = json!({ "matcher": "m", "rankingFrom": "2026-11-27", "all": sums(3), "fresh": sums(1),
        "projects": { "realvuln-dsvpwa": sums(2), "vc-one": sums(1) }, "rankings": [ranking] });
    write(
        "real/realvuln-results.jsonl",
        format!("{}\n{}\n", done("realvuln-dsvpwa", true), done("vc-one", false)),
    );
    write("real/sample-manifest.json", json!({ "projects": [{}, {}] }).to_string());
    write(
        "real/run-fingerprint.json",
        json!({ "params": { "settings": { "models": { "researcher": { "model": "m" } } } } }).to_string(),
    );
    write("real/usage.json", usage.to_string());
    let samples: Value =
        serde_json::from_str(include_str!("../../../tests/expected/reports/synthetic.json")).unwrap();
    let report = samples["judges minimum"]["report"].clone();
    write(
        "real/case-runs/realvuln-dsvpwa/research-2026-01-01T00-00-00-000Z-00000000.json",
        report.to_string(),
    );

    // It stops at the limit, which counts every answer, and has no score then.
    write("slow", String::new());
    let start = |judge: Value| {
        json!({ "test": "realvuln", "reviewer": { "connection": "one", "model": "m" }, "judge": judge, "language": "python", "trial": true,
            "parallel": 2, "tokenLimit": 3600 })
    };
    let judged = page.tell("/api/start/test", start(json!({ "connection": "one", "model": "m" }))).await;
    assert!(judged.unwrap_err().contains("has no judge"));
    let id =
        page.tell("/api/start/test", start(Value::Null)).await.unwrap()["id"].as_str().unwrap().to_owned();
    let run = page.until(&id, |r| r["status"] == "stopped").await;
    assert_eq!(run["note"], "Your limit of tokens was reached.");
    assert_eq!(run["title"], "RealVuln · Python, trial · Model <M>");
    assert!(run["numbers"]["score"].is_null(), "{run}");
    let args = page.file("args");
    let expected = format!(
        "realvuln --concurrency=2 --realvuln-dir={} --languages=python --trial --prices=0.1,0.5 -o ",
        folder.display()
    );
    assert!(args.starts_with(&expected) && !args.contains("judge"), "{args}");

    fs::remove_file(page.folder.path().join("slow")).unwrap();
    write("real/summary.json", json!({ "score": score }).to_string());
    page.tell(&format!("/api/runs/{id}/continue"), json!({})).await.unwrap();
    let run = page.until(&id, |r| r["status"] == "finished").await;
    let numbers = &run["numbers"];
    let facts =
        ["total", "done", "unfinished", "tokens", "questions", "declined", "cost"].map(|key| &numbers[key]);
    assert_eq!(json!(facts), json!([2, 1, 1, 3600, 7, 1, 0.0006]));
    assert_eq!(numbers["score"]["rankings"][0]["place"], 2);
    let cases = run["cases"].as_array().unwrap();
    assert_eq!((&cases[0]["known"], &cases[0]["score"]["found"]), (&json!(true), &json!(2)));
    assert_eq!((&cases[1]["finished"], &cases[1]["why"]), (&json!(false), &json!("out of order")));
    let case = page.ask(&format!("/api/runs/{id}/case?id=realvuln-dsvpwa")).await;
    assert_eq!(case["findings"].as_array().unwrap().len(), report["findings"].as_array().unwrap().len());
    let shared = page.get(&format!("/api/runs/{id}/share")).await;
    assert!(shared.contains("rankingFrom") && !shared.contains(page.folder.path().to_str().unwrap()));
    let refused = page.ask(&format!("/api/compare?runs={id},{id}")).await;
    assert!(refused["error"].as_str().unwrap().contains("Compare those"), "{refused}");
}
