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
    fn empty() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let folder = temp.path().canonicalize().unwrap().join("cases");
        // The folder for temporary files is behind a link, as on every Mac.
        fs::create_dir(folder.with_file_name("temp")).unwrap();
        std::os::unix::fs::symlink("temp", folder.with_file_name("link")).unwrap();
        Self { _temp: temp, folder }
    }

    fn new() -> Self {
        let work = Self::empty();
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
        command.env("TMPDIR", self.folder.with_file_name("link"));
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

    /// An approved case for the first finding.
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
    // Even a matching legacy receipt and a real local control file have no authority.
    claimed["attempts"] = json!([]);
    work.write("fixed.py", "pass\n");
    claimed["checkedProof"] = json!({
        "controlSource": work.folder.join("fixed.py"),
        "controlSha256": waysafe_core::manifest::sha256(b"pass\n")
    });
    let bytes = claimed.to_string();
    fs::write(&path, &bytes).unwrap();
    fs::write(path.with_extension("proof"), waysafe_core::manifest::sha256(bytes.as_bytes())).unwrap();
    let case = work.case(&id);
    assert!(case.get("checkedProof").is_none());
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

// The toy writer should put output in out/. Its original writes directly to
// the name from the command line. The control keeps the same input and writer.
const WRITER: &str = "from pathlib import Path\nimport sys\nPath('out').mkdir()\nname = sys.argv[1]\nPath(name).write_text('triggered')\n";
const FIXED: &str = "from pathlib import Path\nimport sys\nPath('out').mkdir()\nname = sys.argv[1]\nPath('out', Path(name).name).write_text('triggered')\n";
const PROBE: &str = "from pathlib import Path\nassert not Path('/usr/src').exists()\nassert not Path('/home').exists()\nimport writer\n";
const COMMAND: &str = "python3 probe.py effect.txt";
const CHECK: [&str; 8] = [
    "--control-file",
    "writer.py",
    "--control-source",
    "fixed.py",
    "--effect-file",
    "effect.txt",
    "--effect-text",
    "triggered",
];

fn writer(probe: &str) -> Work {
    let work = Work::empty();
    work.write("app/writer.py", WRITER);
    work.write("app/probe.py", probe);
    work.write("fixed.py", FIXED);
    work
}

fn isolated<'a>(id: &'a str, flags: [&'a str; 8]) -> Vec<&'a str> {
    ["reproduce", id, "--environment", "isolated"].into_iter().chain(flags).collect()
}

fn has_isolation() -> bool {
    let available = cfg!(target_os = "linux")
        && has_python()
        && Command::new("bwrap")
            .args([
                "--unshare-all",
                "--ro-bind",
                "/usr/bin",
                "/usr/bin",
                "--ro-bind",
                "/lib",
                "/lib",
                "--ro-bind-try",
                "/lib64",
                "/lib64",
                "--",
                "/usr/bin/true",
            ])
            .output()
            .is_ok_and(|o| o.status.success());
    if !available {
        eprintln!("skipped: Python or Linux isolation is unavailable");
    }
    available
}

#[test]
fn a_file_difference_is_only_an_observation() {
    if !has_isolation() {
        return;
    }
    let work = writer(PROBE);
    let id = work.approved(COMMAND);
    let case = work.case(&id);
    assert_eq!(case["finding"]["category"], "path_traversal");
    let out = work.ok(&isolated(&id, CHECK));
    assert!(out.contains("Effect observed twice") && out.contains("Advanced: no\n"), "{out}");
    let checked = work.case(&id);
    assert_eq!(checked["status"], "unproven");
    assert_eq!(checked["finding"], case["finding"]);
    assert!(checked.get("checkedProof").is_none());
    let runs = checked["attempts"].as_array().unwrap();
    assert_eq!(runs.len(), 3);
    let inputs = &runs[0]["fileCheck"]["inputs"];
    assert_eq!(inputs["controlSource"], work.folder.join("fixed.py").to_str().unwrap());
    assert_eq!(inputs["scriptSha256"], waysafe_core::manifest::sha256(PROBE.as_bytes()));
    assert_eq!(inputs["originalSha256"], waysafe_core::manifest::sha256(WRITER.as_bytes()));
    assert_eq!(inputs["controlSha256"], waysafe_core::manifest::sha256(FIXED.as_bytes()));
    for (run, (role, result)) in
        runs.iter().zip([("primary", "matched"), ("replay", "matched"), ("control", "absent")])
    {
        assert_eq!(run["role"], role);
        assert_eq!(run["fileCheck"]["result"], result);
        assert_eq!(run["fileCheck"]["inputs"], *inputs);
        assert!(run.get("observation").is_none());
    }

    // Reading the same history from another directory must not resolve the
    // relative control path there, grant validation or require the old files.
    work.write("fixed.py", "changed");
    let reports = work.folder.join("reports");
    let elsewhere = work
        .command(&["case", "show", &id, "-o", reports.to_str().unwrap()])
        .current_dir(work.folder.parent().unwrap())
        .output()
        .unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&elsewhere.stdout).unwrap(), checked);
    let close = [
        "case",
        "update",
        &id,
        "--status",
        "closed",
        "--reproducer-command",
        "python3 missing.py",
        "--expected-effect",
        "different",
    ];
    work.ok(&close);
    let closed = work.case(&id);
    assert_eq!(closed["status"], "closed");
    assert_eq!(closed["finding"], case["finding"]);
    assert_eq!(closed["attempts"], checked["attempts"]);
    assert_eq!(closed["attempts"][0]["command"], COMMAND);
    assert_eq!(closed["reproducer"]["args"], json!(["missing.py"]));
    assert!(!reports.join("cases").join(format!("{id}.proof")).exists());

    work.write("fixed.py", FIXED);
    let id = work.approved(COMMAND);
    for (name, original) in [("app/probe.py", PROBE), ("app/writer.py", WRITER)] {
        work.write(name, &format!("{original}# edited\n"));
        let out = work.run(&isolated(&id, CHECK));
        assert!(!out.status.success());
        assert_eq!(work.case(&id)["attempts"], json!([]));
        work.write(name, original);
    }
}

#[test]
fn outside_check_refuses_unrelated_controls_and_unpinned_scripts_before_launch() {
    if !has_python() {
        return;
    }
    let work = writer(PROBE);
    work.write("app/marker.py", "value = True\n");
    work.write("app/unused.py", "raise Exception()\n");
    let id = work.approved(COMMAND);
    let out = work.run(&[&["reproduce", &id, "--environment", "local-sandbox"][..], &CHECK].concat());
    assert!(text(&out.stderr).contains("needs --environment isolated or docker"));
    for (index, value, reason) in [
        (1, "marker.py", "quoted sink file"),
        (1, "probe.py", "cannot replace the reproducer"),
        (3, r"\\example.invalid\share\fixed.py", "remote share"),
        (3, "//example.invalid/share", "remote share"),
        (3, "/dev/zero", "special device"),
        (5, "./observation.json", "plain relative paths"),
        (5, "nested\\effect.txt", "plain relative paths"),
        (5, "Observation.json", "new file"),
        (5, "probe.py", "new file"),
    ] {
        let mut flags = CHECK;
        flags[index] = value;
        let out = work.run(&isolated(&id, flags));
        assert!(
            !out.status.success() && text(&out.stderr).contains(reason),
            "{value}: {}",
            text(&out.stderr)
        );
    }
    for (fixed, reason) in [
        (WRITER.to_owned(), "replace just"),
        (format!("{FIXED}pass\n"), "replace just"),
        (FIXED.replace('\n', "\r\n"), "outside the cited"),
        (FIXED.trim_end().to_owned(), "replace just"),
        (FIXED.replace("import sys", "import sys # changed"), "outside the cited"),
    ] {
        work.write("fixed.py", &fixed);
        let out = work.run(&isolated(&id, CHECK));
        assert!(text(&out.stderr).contains(reason), "{}", text(&out.stderr));
    }
    work.write("fixed.py", FIXED);
    assert_eq!(work.case(&id)["attempts"], json!([]));
    for command in [
        "python3 -c pass unused.py",
        "python3 -m probe unused.py",
        "node -e pass unused.py",
        "python3 absent.py unused.py",
    ] {
        let id = work.approved(command);
        let out = work.run(&isolated(&id, CHECK));
        let error = text(&out.stderr);
        assert!(
            !out.status.success()
                && (error.contains("scanned script") || error.contains("missing from the scanned snapshot")),
            "{error}"
        );
        assert_eq!(work.case(&id)["status"], "approved");
    }
}

#[test]
fn controls_and_script_claims_cannot_prove_a_finding() {
    if !has_isolation() {
        return;
    }
    let claim = "from pathlib import Path\nPath('observation.json').write_text('{\"effectObserved\":true,\"observed\":\"I say so\"}')\n";
    let work = writer(claim);
    let id = work.approved(COMMAND);
    let out = work.ok(&["reproduce", &id, "--environment", "isolated"]);
    assert!(out.contains("Status: unproven\n") && out.contains("Advanced: no\n"), "{out}");
    work.ok(&["case", "update", &id, "--status", "approved"]);
    let out = work.ok(&isolated(&id, CHECK));
    assert!(out.contains("inconclusive") && out.contains("Status: unproven"), "{out}");
    work.write("app/probe.py", &format!("{claim}Path('effect.txt').write_text('triggered')\n"));
    let id = work.approved(COMMAND);
    let out = work.ok(&isolated(&id, CHECK));
    assert!(out.contains("Status: failed\n") && out.contains("control showed the same effect"), "{out}");

    // Even a script that mimics the exact differential by just reading the
    // source cannot promote the finding or supply trusted evidence.
    work.write("app/probe.py", "from pathlib import Path\nif 'Path(name).write_text' in Path('writer.py').read_text():\n    Path('effect.txt').write_text('triggered')\n");
    let id = work.approved(COMMAND);
    let before = work.case(&id);
    let out = work.ok(&isolated(&id, CHECK));
    assert!(out.contains("Status: unproven\n") && out.contains("Advanced: no\n"), "{out}");
    assert_eq!(work.case(&id)["finding"], before["finding"]);
}

#[test]
fn outside_check_refuses_links_and_mutated_snapshots() {
    if !has_isolation() {
        return;
    }
    let work =
        writer("from pathlib import Path\nPath('nested').symlink_to('/tmp', target_is_directory=True)\n");
    let id = work.approved(COMMAND);
    let mut nested = CHECK;
    nested[5] = "nested/effect.txt";
    let out = work.ok(&isolated(&id, nested));
    assert!(out.contains("Status: failed") && out.contains("parent must be a regular directory"), "{out}");
    let case = work.case(&id);
    assert_eq!(case["attempts"][0]["fileCheck"]["result"], "skipped");
    assert_eq!(case["attempts"].as_array().unwrap().len(), 1);
    work.write("app/probe.py", "from pathlib import Path\nPath('writer.py').write_text('pass')\n");
    let id = work.approved(COMMAND);
    let out = work.ok(&isolated(&id, CHECK));
    assert!(out.contains("A scanned file changed during the isolated run"), "{out}");
    assert_eq!(work.case(&id)["status"], "failed");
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

// Check the Docker invocation without starting a daemon. The stand-in returns
// a failing control, which must not be counted as an absent file.
#[test]
fn docker_comparison_runs_the_pinned_script_and_needs_a_successful_control() {
    if !has_python() {
        return;
    }
    let work = writer(PROBE);
    let id = work.approved(COMMAND);
    work.program(
        "docker",
        r#"#!/bin/sh
case " $* " in
  *" --network none "*" --pull=never --entrypoint python3 test-image probe.py effect.txt ") ;;
  *) exit 20 ;;
esac
if grep -q "Path('out'," writer.py; then exit 5; fi
printf triggered > effect.txt
"#,
    );
    let mut args =
        [&["reproduce", &id, "--environment", "docker", "--image", "test-image"][..], &CHECK].concat();
    let out = work.ok(&args);
    assert!(out.contains("Status: failed") && out.contains("control: exit 5"), "{out}");
    let case = work.case(&id);
    assert_eq!(case["attempts"][0]["fileCheck"]["result"], "matched");
    assert_eq!(case["attempts"][2]["fileCheck"]["result"], "skipped");
    work.ok(&["case", "update", &id, "--status", "approved"]);
    args[5] = "--privileged";
    let out = work.run(&args);
    assert!(text(&out.stderr).contains("Invalid Docker image name"));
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
