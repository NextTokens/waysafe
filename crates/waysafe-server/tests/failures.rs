//! Plan §7: what happens when things go wrong.
#![cfg(unix)]

mod common;

use std::fs;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use common::{ADMIN, Answer, SECRET, Service};
use serde_json::{Value, json};
use waysafe_server::state::{NOT_USED_UP, NewJob, NoTrial, Stage, Store};

fn state(folder: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(folder.join("service-state.json")).unwrap()).unwrap()
}

fn open(folder: &Path) -> Result<std::sync::Arc<Store>, String> {
    Store::open(folder, Some(SECRET), false).map_err(|e| e.to_string())
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

const EMPTY: &str = r#"{"schemaVersion":2,"scans":{},"usedEmails":{},"usedIps":{},"usedTokens":{},"dailyCounts":{},"waitlist":[]}"#;

#[test]
fn never_overwrites_a_state_it_cannot_read() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("service-state.json");
    for (text, why) in [
        ("", "not valid JSON"),
        ("{\"schemaVersion\":2,", "not valid JSON"),
        ("[]", "schema version"),
        ("{}", "schema version null"),
        (r#"{"schemaVersion":3,"scans":{}}"#, "schema version 3"),
        (r#"{"schemaVersion":2,"scans":[]}"#, "not as expected"),
        (r#"{"schemaVersion":2,"scans":{"a":{"id":"a"}}}"#, "not as expected"),
        (r#"{"schemaVersion":2,"dailyCounts":{"2026-01-01":-1}}"#, "not as expected"),
    ] {
        fs::write(&path, text).unwrap();
        let error = open(folder.path()).err().unwrap();
        assert!(error.contains(why) && error.ends_with("Nothing was changed."), "{error}");
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
        assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 1);
    }
    fs::write(&path, EMPTY).unwrap();
    set_mode(&path, 0o000);
    assert!(open(folder.path()).err().unwrap().contains("Cannot read"));
    set_mode(&path, 0o600);
    assert!(open(folder.path()).is_ok());

    // An established deployment without its state: also not with permission to create one.
    fs::remove_file(&path).unwrap();
    fs::create_dir_all(folder.path().join("reports/scan-1")).unwrap();
    let error = Store::open(folder.path(), Some(SECRET), true).err().unwrap().to_string();
    assert!(error.contains("its folder has reports"), "{error}");
    // Nothing at all: maybe the volume is missing.
    for missing in [tempfile::tempdir().unwrap().path().join("none"), tempfile::tempdir().unwrap().keep()] {
        assert!(open(&missing).err().unwrap().contains("WAYSAFE_CREATE_STATE=true"));
        assert!(!missing.join("service-state.json").exists());
        Store::open(&missing, Some(SECRET), true).unwrap();
        assert!(open(&missing).is_ok());
        fs::remove_dir_all(missing).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn keeps_what_it_does_not_know() {
    let folder = tempfile::tempdir().unwrap();
    let at = "2026-01-01T00:00:00.000Z";
    let job = json!({
        "id": "scan-1", "createdAt": at, "updatedAt": at, "expiresAt": "2999-01-01T00:00:00.000Z", "repoUrl": "u", "owner": "o", "repo": "r", "emailHash": "e", "accessTokenHash": "a", "status": "completed",
        "events": [{ "at": at, "stage": "queued", "message": "m", "new": 1 }], "reportPaths": { "jsonPath": "j", "markdownPath": "m", "new": 2 }, "new": { "deep": [3] },
        "summary": { "runStatus": "complete", "manifestFiles": 1, "retainedFindings": 0, "rejectedFindings": 0, "judgeConfirmed": 0, "judgeRejected": 0, "judgeInconclusive": 0, "judgeSkipped": 0, "durationMs": 1, "new": 4 },
    });
    let mut before = json!({
        "schemaVersion": 2, "scans": { "scan-1": job }, "usedEmails": { "e": { "at": at, "new": 5 } }, "usedIps": {}, "usedTokens": {}, "dailyCounts": { "2998-01-01": 1 },
        "waitlist": [{ "id": "w", "createdAt": at, "email": "a@example.com", "source": "s", "new": 6 }], "newSection": { "x": [7] },
    });
    fs::write(folder.path().join("service-state.json"), before.to_string()).unwrap();
    let store = open(folder.path()).unwrap();
    assert!(store.join_waitlist("b@example.com", None, None, 10).await.unwrap());
    let mut after = state(folder.path());
    after["waitlist"].as_array_mut().unwrap().pop();
    assert_eq!(after, before);

    // Old daily counts leave the file, also if no scan does.
    before["dailyCounts"]["2020-01-01"] = json!(9);
    fs::write(folder.path().join("service-state.json"), before.to_string()).unwrap();
    assert_eq!(open(folder.path()).unwrap().delete_expired().await.unwrap(), 0);
    assert_eq!(state(folder.path())["dailyCounts"], json!({ "2998-01-01": 1 }));
}

fn new_job(
    store: &std::sync::Arc<Store>,
    email: &'static str,
    address: &str,
) -> Result<NewJob<'static>, NoTrial> {
    let trial = store.reserve_trial(email, address, None, 100)?;
    Ok(NewJob {
        repo_url: "u",
        owner: "o",
        repo: "r",
        git_ref: None,
        email,
        report_ttl_hours: 1,
        trial: Some(trial),
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_save_uses_nothing_up() {
    let folder = tempfile::tempdir().unwrap();
    let store = Store::open(folder.path(), Some(SECRET), true).unwrap();
    let before = state(folder.path());
    set_mode(folder.path(), 0o500);
    let job = new_job(&store, "a@example.com", "1.1.1.1").ok().unwrap();
    assert!(store.create(job).await.is_err());
    assert!(store.join_waitlist("a@example.com", None, None, 10).await.is_err());
    set_mode(folder.path(), 0o700);
    assert_eq!(state(folder.path()), before);
    assert_eq!((store.used_today(), store.numbers()["totalScans"].as_u64()), (0, Some(0)));
    // A failed save does not block the next ones, and the visitor can try again.
    let job = new_job(&store, "a@example.com", "1.1.1.1").ok().unwrap();
    let created = store.create(job).await.unwrap();
    assert!(new_job(&store, "a@example.com", "2.2.2.2").is_err_and(|e| e == NoTrial::Used));
    assert!(state(folder.path())["scans"].get(&created.id).is_some());
    assert_eq!(
        fs::metadata(folder.path().join("service-state.json")).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

/// Runs only as a child of the next test: saves until it is killed.
#[test]
fn child_that_saves() {
    let Ok(folder) = std::env::var("SAVE_IN") else { return };
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async {
        let store = Store::open(folder.as_ref(), Some(SECRET), true).unwrap();
        for i in 0..usize::MAX {
            store
                .join_waitlist(&format!("a{i}@example.com"), None, Some(&"n".repeat(400)), usize::MAX)
                .await
                .unwrap();
            println!("{i}");
        }
    });
}

#[test]
fn a_killed_process_leaves_a_whole_state() {
    let folder = tempfile::tempdir().unwrap();
    let mut saved = 0;
    for round in 0..12 {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "child_that_saves", "--nocapture"])
            .env("SAVE_IN", folder.path())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(60 + round * 7));
        child.kill().unwrap();
        let mut out = String::new();
        child.stdout.take().unwrap().read_to_string(&mut out).unwrap();
        child.wait().unwrap();
        // The numbers start again in every round, and those addresses are on the list.
        let confirmed = out.lines().rev().find_map(|l| l.parse::<usize>().ok()).map_or(0, |last| last + 1);
        if !folder.path().join("service-state.json").exists() {
            continue;
        }
        let count = state(folder.path())["waitlist"].as_array().unwrap().len();
        // Whatever was reported as saved is there.
        assert!(count >= confirmed && count >= saved, "{count} {confirmed} {saved}");
        saved = count;
    }
    assert!(saved > 0);
    open(folder.path()).unwrap();
    let names = fs::read_dir(folder.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap());
    assert!(names.into_iter().all(|name| !name.ends_with(".tmp")));
}

/// One replacement, recorded once, also over several restarts.
#[tokio::test(flavor = "multi_thread")]
async fn one_replacement_after_an_interruption() {
    let folder = tempfile::tempdir().unwrap();
    let mail = "a@example.com";
    let store = Store::open(folder.path(), Some(SECRET), true).unwrap();
    let first = store.create(new_job(&store, mail, "1.1.1.1").ok().unwrap()).await.unwrap();
    let cookie = first.trial_cookie.unwrap();
    assert!(store.reserve_trial("b@example.com", "2.2.2.2", Some(&cookie), 100).is_err());
    drop(store);

    let store = open(folder.path()).unwrap();
    let job = store.job(&first.id).unwrap();
    assert!(job.status == Stage::Failed && job.error.unwrap().ends_with(NOT_USED_UP));
    // The capacity of the day is used, though.
    assert_eq!(store.used_today(), 1);
    // The old cookie does not count any more either.
    drop(store.reserve_trial("b@example.com", "2.2.2.2", Some(&cookie), 100).ok().unwrap());
    // Of two tries at the same time one gets it.
    let place = new_job(&store, mail, "1.1.1.1").ok().unwrap();
    assert!(new_job(&store, mail, "1.1.1.1").is_err());
    let second = store.create(place).await.unwrap();
    drop(store);

    let once = state(folder.path());
    let store = open(folder.path()).unwrap();
    let job = store.job(&second.id).unwrap();
    assert_eq!(
        (job.status, job.error.as_deref()),
        (Stage::Failed, Some("Worker restarted before this scan completed."))
    );
    assert!(new_job(&store, mail, "1.1.1.1").is_err_and(|e| e == NoTrial::Used));
    // Another restart changes nothing.
    let twice = state(folder.path());
    drop(store);
    open(folder.path()).unwrap();
    assert_eq!(state(folder.path()), twice);
    assert_eq!(once["usedEmails"], twice["usedEmails"]);
}

fn body(repo: &str, email: &str) -> String {
    json!({ "repoUrl": format!("acme/{repo}"), "email": email }).to_string()
}

#[test]
fn our_failures_give_the_trial_back() {
    let folder = tempfile::tempdir().unwrap();
    let mut service = Service::start(folder.path(), json!({}));
    for (i, (repo, is_ours)) in
        [("crash", true), ("panic", true), ("wrong-branch", false), ("empty", false)].iter().enumerate()
    {
        let (mail, address) = (format!("u{i}@example.com"), format!("198.51.100.{i}"));
        let job = service.wait(&service.submit(repo, &mail, &address).json());
        assert_eq!(job["status"], "failed", "{repo}");
        assert_eq!(job["error"].as_str().unwrap().ends_with(NOT_USED_UP), *is_ours, "{job}");
        let again = service.submit("demo", &mail, &address);
        assert_eq!(again.status, if *is_ours { 202 } else { 429 }, "{repo}");
    }
    // The model service is down: no result, no used trial, and none of its error text.
    service.script.model_fails.store(true, Ordering::SeqCst);
    let job = service.wait(&service.submit("demo", "m@example.com", "198.51.100.50").json());
    assert!(job["status"] == "failed" && job["error"].as_str().unwrap().ends_with(NOT_USED_UP), "{job}");
    assert!(!job.to_string().contains("secret.example"));
    service.stop();
    assert!(service.script.checkouts.lock().unwrap().iter().all(|folder| !folder.exists()));
}

#[test]
fn stops_with_open_streams_and_a_stalled_scan() {
    let folder = tempfile::tempdir().unwrap();
    let env = json!({ "MAX_CONCURRENT_SCANS": "1", "WAYSAFE_SHUTDOWN_SECONDS": "0" });
    let mut service = Service::start(folder.path(), env);
    let running = service.submit("gate-1", "a@example.com", "198.51.100.1").json();
    let waiting = service.submit("demo", "b@example.com", "198.51.100.2").json();
    let streams: Vec<_> = [&running, &waiting]
        .map(|job| {
            let path = format!(
                "/api/scans/{}/events?token={}",
                job["id"].as_str().unwrap(),
                job["accessToken"].as_str().unwrap()
            );
            let stream = service.open("GET", &path, &[], None);
            stream.peek(&mut [0]).unwrap();
            stream
        })
        .into();
    // One that never asks for anything.
    let _silent = service.connect();
    let started = Instant::now();
    service.stop();
    assert!(started.elapsed() < Duration::from_secs(4), "{:?}", started.elapsed());
    for stream in streams {
        let last = Answer::read(stream).events().pop().unwrap();
        assert_eq!(last["status"], "failed", "{last}");
    }
    let saved = state(folder.path());
    for job in saved["scans"].as_object().unwrap().values() {
        assert_eq!((&job["status"], &job["trial"]["givenBack"]), (&json!("failed"), &json!(true)));
    }
    assert!(service.script.checkouts.lock().unwrap().iter().all(|folder| !folder.exists()));
    assert!(std::net::TcpStream::connect(service.address).is_err());
}

#[test]
fn waits_for_running_scans_and_checks_when_stopping() {
    let folder = tempfile::tempdir().unwrap();
    let mut service = Service::start(folder.path(), json!({ "WAYSAFE_SHUTDOWN_SECONDS": "10" }));
    let running = service.submit("gate-1", "a@example.com", "198.51.100.1").json();
    let checking = service.open(
        "POST",
        "/api/scans",
        &[("x-forwarded-for", "9.9.9.9")],
        Some(&body("slow-1", "b@example.com")),
    );
    while service.script.checks.load(Ordering::SeqCst) < 2 {
        std::thread::sleep(Duration::from_millis(5));
    }
    let script = service.script.clone();
    let opener = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        script.gate.send_replace(true);
        script.check_gate.send_replace(true);
    });
    let started = Instant::now();
    service.stop();
    opener.join().unwrap();
    assert!((Duration::from_millis(250)..Duration::from_secs(5)).contains(&started.elapsed()));
    // The running scan has finished. The other one came too late and is recorded.
    let saved = state(folder.path());
    assert_eq!(saved["scans"][running["id"].as_str().unwrap()]["status"], "completed");
    let late = Answer::read(checking);
    assert_eq!((late.status, &late.json()["status"]), (202, &json!("failed")));
    assert_eq!(saved["scans"][late.json()["id"].as_str().unwrap()]["trial"]["givenBack"], true);
}

/// A submission is finished even if its visitor has gone.
#[test]
fn a_visitor_who_leaves_during_the_check() {
    let folder = tempfile::tempdir().unwrap();
    let mut service = Service::start(folder.path(), json!({}));
    let stream = service.open(
        "POST",
        "/api/scans",
        &[("x-forwarded-for", "9.9.9.9")],
        Some(&body("slow-1", "a@example.com")),
    );
    while service.script.checks.load(Ordering::SeqCst) == 0 {
        std::thread::sleep(Duration::from_millis(5));
    }
    stream.shutdown(Shutdown::Both).unwrap();
    drop(stream);
    std::thread::sleep(Duration::from_millis(50));
    service.script.check_gate.send_replace(true);
    let started = Instant::now();
    let is_done = |n: Value| n["completedScans"] == 1 && n["queue"] == json!({ "active": 0, "queued": 0 });
    while !is_done(service.numbers()) {
        assert!(started.elapsed() < Duration::from_secs(10), "{}", service.numbers());
        std::thread::sleep(Duration::from_millis(10));
    }
    // One who leaves in the middle of the body has asked for nothing.
    let mut stream = service.connect();
    stream.write_all(b"POST /api/scans HTTP/1.1\r\nhost: x\r\nx-forwarded-for: 8.8.8.8\r\ncontent-length: 100\r\n\r\n{\"repo").unwrap();
    drop(stream);
    assert_eq!(service.submit("demo", "b@example.com", "8.8.8.8").status, 202);
    service.stop();
}

#[test]
fn many_requests_at_the_same_time() {
    let count = |service: &Service, requests: Vec<(String, String, String)>| {
        let before = service.script.checks.load(Ordering::SeqCst);
        let streams: Vec<_> = requests
            .iter()
            .map(|(repo, mail, address)| {
                service.open("POST", "/api/scans", &[("x-forwarded-for", address)], Some(&body(repo, mail)))
            })
            .collect();
        // All that were not refused at once are in the slow check now.
        std::thread::sleep(Duration::from_millis(300));
        assert!(service.script.checks.load(Ordering::SeqCst) > before);
        service.script.check_gate.send_replace(true);
        let mut statuses: Vec<u16> = streams.into_iter().map(|stream| Answer::read(stream).status).collect();
        statuses.sort_unstable();
        service.script.check_gate.send_replace(false);
        statuses
    };
    let folder = tempfile::tempdir().unwrap();
    let mut service = Service::start(folder.path(), json!({ "MAX_DAILY_TRIAL_SCANS": "2" }));
    let same = (0..5).map(|i| (format!("slow-{i}"), "a@example.com".into(), "203.0.113.50".into())).collect();
    assert_eq!(count(&service, same), [202, 429, 429, 429, 429]);
    let others = (0..4)
        .map(|i| (format!("slow-{i}"), format!("d{i}@example.com"), format!("203.0.113.6{i}")))
        .collect();
    assert_eq!(count(&service, others), [202, 429, 429, 429]);
    service.stop();

    // The queue has room for one running and one waiting scan, whatever the checks take.
    let folder = tempfile::tempdir().unwrap();
    let mut service = Service::start(
        folder.path(),
        json!({ "MAX_CONCURRENT_SCANS": "1", "MAX_QUEUED_SCANS": "1", "WAYSAFE_SHUTDOWN_SECONDS": "0" }),
    );
    let many = (0..6)
        .map(|i| (format!("slow-{i}"), format!("q{i}@example.com"), format!("203.0.113.{i}")))
        .collect();
    assert_eq!(count(&service, many), [202, 202, 503, 503, 503, 503]);
    service.stop();
}

#[test]
fn expired_reports() {
    let folder = tempfile::tempdir().unwrap();
    let mut service = Service::start(folder.path(), json!({}));
    let submitted = service.submit("demo", "a@example.com", "198.51.100.1").json();
    service.wait(&submitted);
    service.stop();
    let id = submitted["id"].as_str().unwrap();
    let report = folder.path().join("reports").join(id);
    assert!(report.is_dir());
    let mut saved = state(folder.path());
    // Expires while the service runs.
    let soon = waysafe_core::util::time::iso(waysafe_core::util::time::now_ms() + 700);
    saved["scans"][id]["expiresAt"] = json!(soon);
    fs::write(folder.path().join("service-state.json"), saved.to_string()).unwrap();
    let mut service = Service::start(folder.path(), json!({}));
    let token = submitted["accessToken"].as_str().unwrap();
    let read = |service: &Service| {
        service.send("GET", &format!("/api/scans/{id}"), &[("x-scan-token", token)], None).status
    };
    assert_eq!(read(&service), 200);
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(read(&service), 410);
    let store = service.server.as_ref().unwrap().store.clone();
    assert_eq!(service.runtime.block_on(store.delete_expired()).unwrap(), 1);
    assert_eq!(read(&service), 404);
    assert!(!report.exists());
    service.stop();
}

#[test]
fn connections() {
    let folder = tempfile::tempdir().unwrap();
    let mut service = Service::start(folder.path(), json!({}));
    // Two requests over one connection, which is closed 5 s after the last one.
    let mut stream = service.connect();
    for _ in 0..2 {
        stream.write_all(b"GET /health HTTP/1.1\r\nhost: x\r\n\r\n").unwrap();
        let mut buffer = [0; 4096];
        let size = stream.read(&mut buffer).unwrap();
        assert!(String::from_utf8_lossy(&buffer[..size]).ends_with(r#"{"ok":true,"configured":true}"#));
    }
    let started = Instant::now();
    assert_eq!(stream.read(&mut [0; 10]).unwrap(), 0);
    assert!((4..7).contains(&started.elapsed().as_secs()), "{:?}", started.elapsed());
    // Too much before the body.
    let long = "x".repeat(20_000);
    assert_eq!(service.send("GET", "/health", &[("x-long", &long)], None).status, 431);
    // A body that is far too large still gets its answer.
    let huge = "x".repeat(900_000);
    let answer = service.send("POST", "/api/waitlist", &[], Some(&huge));
    assert_eq!(
        (answer.status, answer.json()["error"].as_str()),
        (413, Some("Request body exceeds 64 KiB limit."))
    );
    // Names that are special elsewhere are just unknown jobs.
    let admin = format!("Bearer {ADMIN}");
    for id in ["constructor", "toString", "hasOwnProperty"] {
        assert_eq!(
            service.send("GET", &format!("/api/scans/{id}"), &[("authorization", &admin)], None).status,
            404
        );
    }
    service.stop();
}
