//! A whole session with `waysafe case` and `waysafe reproduce`.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use regex::Regex;
use serde_json::{Value, json};

/// Stands in for `node`, running `repro.js`.
const NODE: &str = r#"#!/bin/sh
mode=${2:-ok}
echo "mode $mode"
echo "to stderr" >&2
[ "$mode" = silent ] && exit 0
seen=true
[ "$mode" = no-effect ] && seen=false
echo "{\"effectObserved\":$seen,\"observed\":\"the effect $mode\",\"preconditions\":\"none\"}" > observation.json
[ "$mode" = exit ] && exit 3
exit 0
"#;
const REPRO: &str = "const fs = require('fs')\nconst mode = process.argv[2] ?? 'ok'\nconsole.log('mode', mode)\nconsole.error('to stderr')\nif (mode === 'silent') process.exit(0)\nif (mode === 'exit') process.exitCode = 3\nfs.writeFileSync('observation.json', JSON.stringify({ effectObserved: mode !== 'no-effect', observed: 'the effect ' + mode, preconditions: 'none' }))\n";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap()
}

struct Work {
    _temp: tempfile::TempDir,
    folder: PathBuf,
}

impl Work {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let folder = temp.path().canonicalize().unwrap().join("cases");
        let work = Self { _temp: temp, folder };
        for name in ["vulnerable.py", "vulnerable.ts"] {
            work.write(
                &format!("app/{name}"),
                &fs::read_to_string(root().join("tests/fixtures/sample-app").join(name)).unwrap(),
            );
        }
        work.write("app/repro.js", REPRO);
        work.program("node", NODE);
        work
    }

    fn write(&self, name: &str, body: &str) {
        let path = self.folder.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }

    fn program(&self, name: &str, body: &str) {
        self.write(&format!("../bin/{name}"), body);
        fs::set_permissions(self.folder.join("../bin").join(name), fs::Permissions::from_mode(0o755))
            .unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_waysafe"));
        let bin = self.folder.parent().unwrap().join("bin");
        let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
        command.args(args).current_dir(&self.folder).env_clear().env("PATH", path).env("HOME", "/nowhere");
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    /// Must succeed. Returns stdout.
    fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(out.status.success(), "{args:?}: {}", text(&out.stderr));
        text(&out.stdout).to_owned()
    }

    /// Scans the folder and returns the report.
    fn report(&self) -> Value {
        let out = self.ok(&["scan", "app", "-o", "reports"]);
        let path = out.lines().find_map(|l| l.strip_prefix("JSON report: ")).unwrap();
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
    }

    /// An approved case for the first finding, whose reproducer is `node repro.js`.
    fn approved(&self, reproducer: &str) -> String {
        let report = self.report();
        self.write("report.json", &report.to_string());
        let finding = report["findings"][0]["id"].as_str().unwrap();
        let out = self.ok(&["case", "create", "--report", "report.json", "--finding", finding]);
        let id = out.lines().next().unwrap().strip_prefix("Case: ").unwrap().to_owned();
        self.ok(&[
            "case",
            "update",
            &id,
            "--status",
            "approved",
            "--reproducer-command",
            reproducer,
            "--expected-effect",
            "e",
        ]);
        id
    }

    fn case(&self, id: &str) -> Value {
        serde_json::from_str(&self.ok(&["case", "show", id])).unwrap()
    }
}

fn has_python() -> bool {
    let found = Command::new("python3").arg("--version").output().is_ok();
    if !found {
        eprintln!("skipped: no python3 on this machine");
    }
    found
}

fn normalise(value: &mut Value) {
    match value {
        Value::Object(fields) => {
            for (key, value) in fields {
                match (key.as_str(), &value) {
                    ("at" | "createdAt" | "updatedAt" | "capturedAt", Value::String(_)) => {
                        *value = json!("<time>")
                    }
                    ("durationMs", _) => *value = json!("<duration>"),
                    _ => normalise(value),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(normalise),
        _ => {}
    }
}

#[test]
fn recorded_session() {
    if !has_python() {
        return;
    }
    let work = Work::new();
    for (name, body) in [
        ("old.json", r#"{"schemaVersion":"1.0","findings":[]}"#),
        ("broken.json", "{"),
        ("list.json", "[]"),
        ("null.json", "null"),
    ] {
        work.write(name, body);
    }
    let mut report = work.report();
    report["environment"] = json!({ "capturedAt": "2026-01-02T03:04:05.678Z", "platform": "linux x64", "waysafeVersion": "0.3.0", "pythonCommand": "python3", "pythonVersion": "3.11.2" });
    let mut rejected = report["findings"][0].clone();
    rejected["id"] = json!("rejected-one");
    let mut narrow = rejected.clone();
    rejected["status"] = json!("rejected");
    narrow["id"] = json!("narrow");
    narrow["evidence"] = json!([{ "kind": "source", "tool": "t", "detail": "d" }]);
    report["findings"].as_array_mut().unwrap().extend([rejected, narrow]);
    work.write("report.json", &serde_json::to_string_pretty(&report).unwrap());

    let patterns: Vec<(Regex, &str)> = [
        (r"scan-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d-\d{3}Z-[0-9a-f]{8}", "scan-<run>"),
        (r"case-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d-([0-9a-f]{8})[0-9a-f]{4}", "case-<time>-$1<random>"),
        (r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", "<time>"),
        // The operating system's words for a missing file.
        (r"written \(.*?\)\. Reproducers", "written (<detail>). Reproducers"),
    ]
    .map(|(pattern, by)| (Regex::new(pattern).unwrap(), by))
    .into();
    let work_root = work.folder.parent().unwrap().to_str().unwrap();
    let clean = |text: &str| {
        let mut text = text.replace(work_root, "<root:work>");
        for (pattern, by) in &patterns {
            text = pattern.replace_all(&text, *by).into_owned();
        }
        text
    };

    let steps = fs::read_to_string(root().join("tests/expected/cli/cases.json")).unwrap();
    let (steps, _) = waysafe_core::documents::parse_json(&steps).unwrap();
    let mut ids: Vec<String> = vec![];
    for step in steps.as_array().unwrap() {
        if let Some(command) = step["tokens"].as_str() {
            assert_eq!(work.case(&ids[0])["reproducer"], step["reproducer"], "{command}");
            continue;
        }
        let args: Vec<String> = step["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| {
                let arg = a.as_str().unwrap();
                let number = arg.strip_prefix("<case ").and_then(|n| n.strip_suffix('>'));
                number.map_or_else(|| arg.to_owned(), |n| ids[n.parse::<usize>().unwrap()].clone())
            })
            .collect();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        if args == ["case", "show", "odd"] {
            work.write("reports/cases/odd.json", r#"{"id":"odd"}"#);
            work.write("reports/cases/broken.json", "{");
            work.write("reports/cases/readme.txt", "x");
        }
        let thrown = step["thrown"].as_str();
        if thrown.is_some_and(|e| e.starts_with("Source drifted")) {
            work.write("app/vulnerable.py", "changed = 1\n");
        }

        let out = work.run(&args);
        let (stdout, stderr) = (text(&out.stdout), clean(text(&out.stderr)));
        assert_eq!(out.status.code(), step["code"].as_i64().map(|c| c as i32), "{args:?} {stderr}");
        if let Some(id) =
            stdout.lines().next().and_then(|l| l.strip_prefix("Case: ")).filter(|_| args[1] == "create")
        {
            ids.push(id.to_owned());
        }
        if step["json"].is_object() {
            let mut got: Value = serde_json::from_str(&clean(stdout)).unwrap();
            let mut expected: Value = serde_json::from_str(&clean(&step["json"].to_string())).unwrap();
            normalise(&mut got);
            normalise(&mut expected);
            assert_eq!(got, expected, "{args:?}");
            continue;
        }
        assert_eq!(clean(stdout), clean(step["stdout"].as_str().unwrap()), "{args:?}");
        match thrown {
            None => assert_eq!(stderr, "", "{args:?}"),
            Some(e) => assert_eq!(stderr, format!("Error: {e}\n"), "{args:?}"),
        }
    }
    assert_eq!(ids.len(), 3);
    let leftovers = fs::read_dir(work.folder.join("reports/cases")).unwrap().flatten();
    assert!(leftovers.map(|f| f.file_name()).all(|n| !n.to_str().unwrap().ends_with(".tmp")));
}

/// Neither a person, nor a reproducer, nor a saved file can say that something is proven.
#[test]
fn nobody_can_claim_a_proof() {
    if !has_python() {
        return;
    }
    let work = Work::new();
    let id = work.approved("node repro.js");
    let path = work.folder.join("reports/cases").join(format!("{id}.json"));
    let by_hand = |status: &str| {
        let out = work.run(&["case", "update", &id, "--status", status]);
        (out.status.success(), text(&out.stderr).to_owned())
    };
    for status in ["validated", "unproven"] {
        let expected = format!("Error: Invalid case transition: approved -> {status}\n");
        assert_eq!(by_hand(status), (false, expected));
    }

    // It touches nothing of the program and only says yes.
    work.program(
        "node",
        "#!/bin/sh\necho '{\"effectObserved\":true,\"observed\":\"I say so.\"}' > observation.json\n",
    );
    let out = work.ok(&["reproduce", &id]);
    assert!(out.contains("Status: unproven\n") && out.contains("Advanced: no\n"), "{out}");
    let case = work.case(&id);
    assert_eq!(
        (&case["finding"]["status"], case["attempts"].as_array().unwrap().len()),
        (&json!("triaged"), 2)
    );
    assert!(!by_hand("validated").0);

    // A case that an earlier version validated, or that somebody has edited.
    let mut claimed = case.clone();
    claimed["status"] = json!("validated");
    claimed["finding"]["status"] = json!("validated");
    let evidence = json!({ "kind": "reproduction", "tool": "reproduction-worker", "detail": "d", "provenance": "reproduction-worker" });
    claimed["finding"]["evidence"].as_array_mut().unwrap().push(evidence);
    fs::write(&path, claimed.to_string()).unwrap();
    let case = work.case(&id);
    assert_eq!((&case["status"], &case["finding"]["status"]), (&json!("unproven"), &json!("triaged")));
    let last = case["notes"].as_array().unwrap().last().unwrap();
    assert!(last["note"].as_str().unwrap().contains("has to verify it"), "{last}");
    assert!(work.ok(&["case", "list"]).contains("  unproven  "));
    // It does not help to run it again.
    work.ok(&["case", "update", &id, "--status", "approved"]);
    assert!(work.ok(&["reproduce", &id]).contains("Status: unproven\n"));

    // Nor a case from a report that says so.
    let mut report = work.report();
    report["findings"][0]["status"] = json!("validated");
    work.write("report.json", &report.to_string());
    let finding = report["findings"][0]["id"].as_str().unwrap();
    let out = work.ok(&["case", "create", "--report", "report.json", "--finding", finding]);
    let id = out.lines().next().unwrap().strip_prefix("Case: ").unwrap();
    assert_eq!(work.case(id)["finding"]["status"], "triaged");
}

#[test]
fn refuses_what_an_untrusted_case_or_reproducer_may_try() {
    if !has_python() {
        return;
    }
    let work = Work::new();
    let id = work.approved("node repro.js");
    let path = work.folder.join("reports/cases").join(format!("{id}.json"));
    let saved = fs::read_to_string(&path).unwrap();
    let mut case: Value = serde_json::from_str(&saved).unwrap();
    case["manifest"]["files"][0]["relativePath"] = json!("../../outside.js");
    fs::write(&path, case.to_string()).unwrap();
    let out = work.run(&["reproduce", &id]);
    assert!(text(&out.stderr).contains("unsafe relative path (../../outside.js)"), "{}", text(&out.stderr));

    let check = |script: &str, reason: &str| {
        fs::write(&path, &saved).unwrap();
        work.program("node", script);
        let out = work.ok(&["reproduce", &id, "--timeout-seconds", "3"]);
        assert!(out.contains("Status: failed\n") && out.contains(reason), "{out}");
    };
    check("#!/bin/sh\nln -s /etc/hostname observation.json\n", "must be a regular file");
    check("#!/bin/sh\nmkfifo observation.json\n", "must be a regular file");
    check("#!/bin/sh\nhead -c 70000 /dev/zero > observation.json\n", "exceeds the 65536-byte limit");
    check(
        "#!/bin/sh\necho '{\"effectObserved\":\"yes\",\"observed\":\"x\"}' > observation.json\n",
        "missing the boolean",
    );
    check(
        "#!/bin/sh\necho '{\"effectObserved\":true,\"observed\":\" \"}' > observation.json\n",
        "missing a non-empty",
    );
    check(
        "#!/bin/sh\necho '{\"effectObserved\":true,\"observed\":\"x\"}' > observation.json\nsleep 30\n",
        "primary: timed out",
    );
    // It sees neither secrets nor the home folder.
    check(
        "#!/bin/sh\necho \"{\\\"effectObserved\\\":false,\\\"observed\\\":\\\"$(env | cut -d= -f1 | sort | tr '\\n' ' ')\\\"}\" > observation.json\n",
        "effect was not observed",
    );
    let seen = work.case(&id)["attempts"][0]["observation"]["observed"].as_str().unwrap().to_owned();
    assert!(!seen.contains("HOME") && seen.contains("PATH"), "{seen}");
    // Every attempt starts from the scanned files.
    check(
        "#!/bin/sh\n[ -e touched ] || seen=true\ntouch touched\necho \"{\\\"effectObserved\\\":${seen:-false},\\\"observed\\\":\\\"x\\\"}\" > observation.json\nexit 4\n",
        "primary: exit 4; replay: exit 4",
    );
    assert!(
        work.case(&id)["attempts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["observation"]["effectObserved"] == true)
    );
}

#[test]
fn docker_arguments() {
    if !has_python() {
        return;
    }
    let work = Work::new();
    let log = work.folder.join("docker.log");
    let script = format!(
        "#!/bin/sh\nfor a; do echo \"$a\"; done >> {0}\necho -- >> {0}\n[ \"$1\" = rm ] && exit 0\nexec sleep 30\n",
        log.display()
    );
    work.program("docker", &script);
    let id = work.approved("node repro.js a b");
    let out = work.run(&["reproduce", &id, "--environment", "docker"]);
    assert!(text(&out.stderr).starts_with("Error: --environment docker needs --image "));
    assert!(!log.exists());

    let out = work.ok(&[
        "reproduce",
        &id,
        "--environment",
        "docker",
        "--image",
        "img:1",
        "--timeout-seconds",
        "0.3",
    ]);
    assert!(!out.contains("WARNING") && out.contains("primary: timed out; replay: timed out"), "{out}");
    let log = fs::read_to_string(log).unwrap();
    let calls: Vec<Vec<&str>> =
        log.split("--\n").filter(|c| !c.is_empty()).map(|c| c.lines().collect()).collect();
    // Each container that was cut off is removed by name.
    assert_eq!(calls.len(), 4);
    let user = format!(
        "{}:{}",
        text(&Command::new("id").arg("-u").output().unwrap().stdout).trim(),
        text(&Command::new("id").arg("-g").output().unwrap().stdout).trim()
    );
    for pair in calls.chunks(2) {
        let (run, remove) = (&pair[0], &pair[1]);
        let name = run[3];
        assert!(name.starts_with("waysafe-repro-"));
        assert_eq!(*remove, ["rm", "--force", name]);
        let mount = run[run.iter().position(|a| *a == "-v").unwrap() + 1];
        assert!(mount.contains("/waysafe-repro-") && mount.ends_with("/:/case"), "{mount}");
        assert_eq!(
            *run,
            [
                "run",
                "--rm",
                "--name",
                name,
                "--network",
                "none",
                "--memory",
                "512m",
                "--cpus",
                "1",
                "--pids-limit",
                "128",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--read-only",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,size=64m",
                "--user",
                &user,
                "-v",
                mount,
                "-w",
                "/case",
                "img:1",
                "node",
                "repro.js",
                "a",
                "b"
            ]
        );
    }
}

/// With real containers, where Docker and the image are there. It never downloads one.
#[test]
fn docker_containers() {
    const IMAGE: &str = "node:22-slim";
    let docker = |args: &[&str]| Command::new("docker").args(args).output();
    if !has_python() || !docker(&["image", "inspect", IMAGE]).is_ok_and(|o| o.status.success()) {
        eprintln!("skipped: no Docker or no {IMAGE} on this machine");
        return;
    }
    let work = Work::new();
    let id = work.approved("node repro.js");
    let out =
        work.ok(&["reproduce", &id, "--environment", "docker", "--image", IMAGE, "--timeout-seconds", "60"]);
    assert!(out.contains("Status: unproven\n"), "{out}");
    assert_eq!(work.case(&id)["attempts"][1]["environment"], "docker");

    work.write("app/hang.js", "process.on('SIGTERM', () => {})\nsetInterval(() => {}, 1000)\n");
    let id = work.approved("node hang.js");
    let left = || {
        text(&docker(&["ps", "--all", "--quiet", "--filter", "name=waysafe-repro-"]).unwrap().stdout)
            .to_owned()
    };
    let out =
        work.ok(&["reproduce", &id, "--environment", "docker", "--image", IMAGE, "--timeout-seconds", "2"]);
    assert!(out.contains("primary: timed out"), "{out}");
    assert_eq!(left(), "");

    // The same when the user gives up.
    work.ok(&["case", "update", &id, "--status", "approved"]);
    let mut child =
        work.command(&["reproduce", &id, "--environment", "docker", "--image", IMAGE]).spawn().unwrap();
    let started = Instant::now();
    while left().is_empty() && started.elapsed() < Duration::from_secs(20) {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(Command::new("kill").args(["-INT", &child.id().to_string()]).status().unwrap().success());
    assert_eq!(child.wait().unwrap().code(), Some(1));
    assert_eq!(left(), "");
    assert_eq!(work.case(&id)["status"], "approved");
}
