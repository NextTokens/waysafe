//! Interrupted, failed and refused runs. The benchmark is a tiny made-up one and the model
//! a small server in this process.
#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use waysafe_bench::snapshot::unpack;
use waysafe_bench::vloc::{Entry, Phase};

const BENCH: &str = env!("CARGO_BIN_EXE_waysafe-bench");

struct Setup {
    folder: tempfile::TempDir,
    url: String,
    requests: Arc<AtomicUsize>,
    asked: Arc<Mutex<Vec<String>>>,
    /// Status and body of every answer.
    reply: Arc<Mutex<(u16, Value)>>,
    /// Questions with this text get an error instead.
    broken: Arc<Mutex<Option<&'static str>>>,
}

fn say(text: &str, reason: &str) -> (u16, Value) {
    let choice = json!({ "finish_reason": reason, "message": { "content": text } });
    (200, json!({ "choices": [choice], "usage": { "prompt_tokens": 10, "completion_tokens": 5 } }))
}

fn serve(
    stream: TcpStream,
    reply: &Mutex<(u16, Value)>,
    broken: &Mutex<Option<&'static str>>,
    asked: &Mutex<Vec<String>>,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let (mut line, mut length) = (String::new(), 0);
    loop {
        line.clear();
        reader.read_line(&mut line)?;
        if line.trim().is_empty() {
            break;
        }
        if let Some(value) = line.to_lowercase().strip_prefix("content-length:") {
            length = value.trim().parse().unwrap();
        }
    }
    let mut question = vec![0; length];
    reader.read_exact(&mut question)?;
    let question = String::from_utf8_lossy(&question).into_owned();
    let is_broken = broken.lock().unwrap().is_some_and(|text| question.contains(text));
    asked.lock().unwrap().push(question);
    let (status, body) = if is_broken {
        (400, json!({ "error": { "message": "out of order" } }))
    } else {
        reply.lock().unwrap().clone()
    };
    let body = body.to_string();
    let size = body.len();
    write!(
        reader.into_inner(),
        "HTTP/1.1 {status} X\r\ncontent-length: {size}\r\nconnection: close\r\n\r\n{body}"
    )
}

impl Setup {
    /// Four cases, of which two are vulnerable.
    fn new() -> Self {
        let folder = tempfile::tempdir().unwrap();
        let benchmark = folder.path().join("benchmark");
        fs::create_dir_all(benchmark.join("testcode")).unwrap();
        fs::create_dir_all(benchmark.join("helpers")).unwrap();
        fs::write(benchmark.join("helpers/db_sqlite.py"), "name = 'benchmark-sqlite3.db'\n").unwrap();
        let mut expected =
            "# test name, category, real vulnerability, cwe, Benchmark version: 0.1\n".to_owned();
        for (i, (category, real, cwe)) in
            [("cmdi", true, 78), ("cmdi", false, 78), ("xss", true, 79), ("xss", false, 79)]
                .iter()
                .enumerate()
        {
            let name = format!("BenchmarkTest{i:05}");
            expected += &format!("{name},{category},{real},{cwe}\n");
            let code = format!(
                "def {name}_post():\n    q = request.form.get('q')\n    os.system('ls ' + q)\n    return q\n"
            );
            fs::write(benchmark.join(format!("testcode/{name}.py")), code).unwrap();
        }
        fs::write(benchmark.join("expectedresults-0.1.csv"), expected).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/v1", listener.local_addr().unwrap());
        let (requests, reply) = (Arc::new(AtomicUsize::new(0)), Arc::new(Mutex::new(say("Done.", "stop"))));
        let (asked, broken): (Arc<Mutex<Vec<String>>>, Arc<Mutex<_>>) = Default::default();
        let (count, answer, out, questions) =
            (requests.clone(), reply.clone(), broken.clone(), asked.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                count.fetch_add(1, Ordering::SeqCst);
                let (answer, out, questions) = (answer.clone(), out.clone(), questions.clone());
                std::thread::spawn(move || serve(stream, &answer, &out, &questions));
            }
        });
        Self { folder, url, requests, asked, reply, broken }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.folder.path().join(name)
    }

    fn answer(&self, reply: (u16, Value)) {
        *self.reply.lock().unwrap() = reply;
    }

    fn run(&self, output: &str, more: &[&str]) -> Output {
        self.start(&mut Command::new(BENCH), output, more)
    }

    fn start(&self, program: &mut Command, output: &str, more: &[&str]) -> Output {
        program
            .args(["owasp", "--benchmark-dir", "benchmark", "-o", output, "--base-url", &self.url])
            .args(["--allow-insecure-http-base-url", "--concurrency", "2"])
            .args(more)
            .current_dir(self.folder.path())
            .env("OPENAI_API_KEY", "secret-key")
            .output()
            .unwrap()
    }

    fn summary(&self, output: &str, more: &[&str]) -> Value {
        let out = self.run(output, more);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        read(&self.path(output).join("summary.json"))
    }

    fn refused(&self, output: &str, more: &[&str], why: &str) {
        let before = self.requests.load(Ordering::SeqCst);
        let out = self.run(output, more);
        let text = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(1), "{text}");
        assert!(text.contains("Refusing to resume") && text.contains(why), "{text}");
        assert_eq!(self.requests.load(Ordering::SeqCst), before, "nothing may be paid for");
    }
}

fn read(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn outcomes(summary: &Value) -> Vec<&str> {
    summary["cases"].as_array().unwrap().iter().map(|c| c["outcome"].as_str().unwrap()).collect()
}

/// A case that did not end properly must not count, least of all as a correct "clean".
#[test]
fn only_finished_cases_count() {
    let setup = Setup::new();
    let plain = r#"{"vulnerable":true,"findings":[{"title":"t","cwe":"78","category":"c"}]}"#;
    for (name, track, reply, outcome) in [
        ("clean", "ai", say("Done.", "stop"), "scored"),
        ("filtered", "ai", say("", "content_filter"), "refusal"),
        ("rejected", "ai", (400, json!({ "error": { "message": "no" } })), "error"),
        ("cut", "ai", say("Do", "length"), "budget_exhausted"),
        ("plain", "plain", say(plain, "stop"), "scored"),
        ("plain-empty", "plain", say(r#"{"vulnerable":false,"findings":[]}"#, "stop"), "scored"),
        ("plain-filtered", "plain", say("", "content_filter"), "refusal"),
        ("plain-prose", "plain", say("I think this is fine.", "stop"), "error"),
        ("plain-cut", "plain", say(r#"{"vulnerable":false,"findings":[]}"#, "length"), "budget_exhausted"),
        ("plain-rejected", "plain", (400, json!({ "error": { "message": "no" } })), "error"),
    ] {
        setup.answer(reply);
        let summary = setup.summary(name, &["--track", track, "--no-judge", "--neutralize"]);
        assert_eq!(outcomes(&summary), [outcome; 4], "{name}");
        let card = &summary["researcherOnly"];
        let correct = [&card["tp"], &card["tn"], &card["fp"]].map(|n| n.as_u64().unwrap());
        let expected = match name {
            "clean" | "plain-empty" => [0, 2, 0],
            // It names CWE-78 for every case: right once, wrong once.
            "plain" => [1, 1, 1],
            _ => [0, 0, 0],
        };
        assert_eq!(correct, expected, "{name}");
        assert_eq!(summary["rulesVersion"], 3);
    }
}

/// On a Mac a program may open 256 files, which many questions at once can use up. Here it is
/// a handful, so that a few are enough.
#[test]
fn a_low_limit_of_open_files_is_raised() {
    let setup = Setup::new();
    let mut shell = Command::new("sh");
    shell.args(["-c", "ulimit -Sn 12; exec \"$0\" \"$@\"", BENCH]);
    let out = setup.start(&mut shell, "few", &[]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(outcomes(&read(&setup.path("few/summary.json"))), ["scored"; 4]);
}

#[test]
fn resumes_only_the_same_run() {
    let setup = Setup::new();
    let plain = ["--track", "plain"];
    setup.answer(say(r#"{"vulnerable":false,"findings":[]}"#, "stop"));
    let first = setup.summary("out", &plain);
    let count = || setup.requests.load(Ordering::SeqCst);
    assert_eq!(count(), 4);

    // Everything is there already.
    assert_eq!(setup.summary("out", &plain)["cases"], first["cases"]);
    assert_eq!(count(), 4);

    // The third line was being written when the run was killed. Only that case runs again,
    // and the one after it is kept.
    let checkpoint = setup.path("out/track-b-cases.jsonl");
    let saved = fs::read_to_string(&checkpoint).unwrap();
    let mut lines: Vec<&str> = saved.lines().collect();
    lines[2] = &lines[2][..lines[2].len() / 2];
    fs::write(&checkpoint, lines.join("\n") + "\n").unwrap();
    assert_eq!(outcomes(&setup.summary("out", &plain)), ["scored"; 4]);
    assert_eq!(count(), 5);
    assert_eq!(fs::read_to_string(&checkpoint).unwrap().lines().count(), 4);

    // Any setting that can change a result.
    for more in [
        ["--model", "other"],
        ["--seed", "5"],
        ["--max-turns", "5"],
        ["--prompt-mode", "clued"],
        ["--per-category-true", "0"],
        ["--base-url", "https://example.com/v1"],
    ] {
        let mut args = plain.to_vec();
        // An option may be given once only, so this goes to a run without the default one.
        if more[0] == "--base-url" {
            let out = Command::new(BENCH)
                .args(["owasp", "--benchmark-dir", "benchmark", "-o", "out", "--track", "plain"])
                .args(more)
                .current_dir(setup.folder.path())
                .env("OPENAI_API_KEY", "secret-key")
                .output()
                .unwrap();
            assert!(String::from_utf8_lossy(&out.stderr).contains("had other settings"));
            continue;
        }
        args.extend(more);
        setup.refused("out", &args, "had other settings");
    }
    setup.refused("out", &["--track", "plain", "--neutralize"], "had other settings");
    setup.refused("out", &["--track", "ai"], "had other settings");

    let identity = setup.path("out/run-fingerprint.json");
    let good = fs::read(&identity).unwrap();
    for damaged in ["", "{", "{}", "[]"] {
        fs::write(&identity, damaged).unwrap();
        setup.refused("out", &plain, "is damaged");
    }
    fs::remove_file(&identity).unwrap();
    setup.refused("out", &plain, "without run-fingerprint.json");
    fs::write(&identity, good).unwrap();
    setup.summary("out", &plain);
    assert_eq!(count(), 5);
}

#[test]
fn keys_and_passwords_are_not_saved() {
    let setup = Setup::new();
    let with_password = setup.url.replace("http://", "http://user:hunter2@");
    let out = Command::new(BENCH)
        .args([
            "owasp",
            "--benchmark-dir",
            "benchmark",
            "-o",
            "out",
            "--no-judge",
            "--base-url",
            &with_password,
        ])
        .arg("--allow-insecure-http-base-url")
        .current_dir(setup.folder.path())
        .env("OPENAI_API_KEY", "secret-key")
        .output()
        .unwrap();
    let mut texts = vec![String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap()];
    let mut folders = vec![setup.path("out")];
    while let Some(folder) = folders.pop() {
        for path in fs::read_dir(folder).into_iter().flatten().map(|e| e.unwrap().path()) {
            if path.is_dir() {
                folders.push(path);
            } else {
                texts.push(fs::read_to_string(path).unwrap());
            }
        }
    }
    for text in texts {
        assert!(!text.contains("hunter2") && !text.contains("secret-key"), "{text}");
    }
}

/// Without Python the results mean something else, so the summary has to say it.
#[test]
fn says_when_python_is_missing() {
    let setup = Setup::new();
    let out = setup.summary("without", &["--no-judge", "--python", "no-such-python"]);
    assert_eq!(out["notes"].as_array().unwrap().len(), 1);
    if Command::new("python3").arg("--version").output().is_ok() {
        assert_eq!(setup.summary("with", &["--no-judge"])["notes"], json!([]));
    } else {
        eprintln!("skipped in part: no python3 on this machine");
    }
    // Here it is the only scanner, so there is nothing to score.
    let out = setup.run("static", &["--track", "static", "--python", "no-such-python"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!setup.path("static/summary.json").exists());
}

/// The files are checked before a model is asked.
#[test]
fn wrong_archives_cost_nothing() {
    let setup = Setup::new();
    let data = setup.path("vloc/data");
    fs::create_dir_all(data.join("ghsa-vulns/v1")).unwrap();
    let commit = "a".repeat(40);
    let header = "alpha_id,repo_full_name,ecosystem,ground_truth_files,vulnerable_unzip_kb,vulnerable_commit_sha,vulnerable_content_md5";
    let row = format!("v1,org/repo,npm,\"[\"\"a.js\"\"]\",1,{commit},{}", "0".repeat(32));
    fs::write(data.join("manifest.csv"), format!("{header}\n{row}\n")).unwrap();
    let mut zip = zip::ZipWriter::new(fs::File::create(data.join("ghsa-vulns/v1/pre_push.zip")).unwrap());
    zip.start_file(format!("repo-{commit}/a.js"), zip::write::SimpleFileOptions::default()).unwrap();
    zip.write_all(b"x\n").unwrap();
    zip.finish().unwrap();
    let out = Command::new(BENCH)
        .args(["vloc", "--vloc-dir", "vloc", "-o", "out", "--phases", "a", "--base-url", &setup.url])
        .arg("--allow-insecure-http-base-url")
        .current_dir(setup.folder.path())
        .env("OPENAI_API_KEY", "x")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let summary = read(&setup.path("out/summary.json"));
    assert_eq!(summary["results"][0]["outcome"], "md5_mismatch");
    assert_eq!(summary["telemetry"]["scoredTasks"], 0);
    assert_eq!(setup.requests.load(Ordering::SeqCst), 0);
}

/// A list of projects with one file each, `src/a.js`, and the check of what was said about them.
fn check(setup: &Setup, more: &[&str]) -> Output {
    Command::new(BENCH)
        .args(["vloc", "--vloc-dir", "vloc", "--answers", "said.jsonl", "--base-url", &setup.url])
        .args(["--judge-model", "the-judge", "--allow-insecure-http-base-url"])
        .args(more)
        .current_dir(setup.folder.path())
        .env("OPENAI_API_KEY", "x")
        .output()
        .unwrap()
}

fn projects(setup: &Setup, names: &[&str]) {
    let data = setup.path("vloc/data");
    let commit = "a".repeat(40);
    let code = "function first(name) {\n  return open(name);\n}\n\nfunction second(text) {\n  return run(text);\n}\n\nfunction third(url) {\n  return load(url);\n}\n";
    let mut list = "alpha_id,repo_full_name,ecosystem,ground_truth_files,vulnerable_unzip_kb,vulnerable_commit_sha,vulnerable_content_md5,cwe_description\n".to_owned();
    for name in names {
        let path = data.join(format!("ghsa-vulns/{name}/pre_push.zip"));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut zip = zip::ZipWriter::new(fs::File::create(&path).unwrap());
        zip.start_file(format!("repo-{commit}/src/a.js"), zip::write::SimpleFileOptions::default()).unwrap();
        zip.write_all(code.as_bytes()).unwrap();
        zip.finish().unwrap();
        let mut entry =
            Entry { alpha_id: (*name).into(), vulnerable_commit_sha: commit.clone(), ..Entry::default() };
        entry.ground_truth_files = vec!["src/a.js".into()];
        let sum = unpack(&path, &entry, Phase::A, false).unwrap().facts.computed_md5;
        // Larger than a normal run would take.
        list += &format!(
            "{name},org/same,npm,\"[\"\"src/a.js\"\"]\",99999,{commit},{sum},\"[\"\"PUBLISHED KIND\"\"]\"\n"
        );
    }
    fs::write(data.join("manifest.csv"), list).unwrap();
}

fn said(setup: &Setup, lines: &[Value]) {
    let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
    fs::write(setup.path("said.jsonl"), text).unwrap();
}

/// Everything that a model said elsewhere is judged once, and nothing else is asked.
#[test]
fn saved_answers_are_judged() {
    let setup = Setup::new();
    projects(&setup, &["v1", "v2", "v3"]);
    let flaw = |line: Value, cwe: u32, title: &str| json!({ "title": title, "line": line, "cwe": cwe, "input": "x", "why": "y", "certainty": 70 });
    let answer = |id: &str, kind: &str, flaws: Value| json!({ "id": id, "path": "src/a.js", "kind": kind, "flaws": flaws });
    let first = flaw(json!(2), 22, "Opens any file");
    said(
        &setup,
        &[
            answer("v1", "one", json!([first, flaw(json!("6"), 78, "Runs text")])),
            // The same place again, one line that is not there, and one flaw without a line.
            answer(
                "v1",
                "two",
                json!([flaw(json!(3), 22, "The same"), flaw(json!(99), 22, "Nowhere"), { "title": "?" }]),
            ),
            answer("v2", "one", json!([flaw(json!(10), 918, "Loads any address")])),
            // Nothing was found, or nothing was answered.
            answer("v3", "one", json!([])),
            json!({ "id": "v3", "path": "src/a.js", "flaws": [first], "error": "503" }),
            answer("elsewhere", "one", json!([first])),
        ],
    );

    // The dry run needs neither a folder nor a key, and asks nobody.
    let out = check(&setup, &["--dry-run"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("1 other project(s) of the answers are not in this list."), "{text}");
    assert!(text.contains("v1 (org/same): 5 reports, 2 unusable, 2 to judge"), "{text}");
    assert!(text.contains("2 projects, 6 reports, 2 unusable, 3 to judge."), "{text}");
    assert_eq!(setup.requests.load(Ordering::SeqCst), 0);

    // An answer that failed leaves its project open, and the same command asks for it again.
    setup.answer((400, json!({ "error": { "message": "no" } })));
    let out = check(&setup, &["-o", "out"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("2 project(s) are not finished."));
    setup.asked.lock().unwrap().clear();
    setup.answer(say(r#"{"decision": "confirmed", "likelihood": 80, "reason": "Seen."}"#, "stop"));
    let out = check(&setup, &["-o", "out"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let summary = read(&setup.path("out/summary.json"));
    let facts = |s: &Value| {
        ["reports", "unusable", "places", "judged", "confirmed", "inconclusive", "declined"]
            .map(|key| s["check"][key].as_u64().unwrap())
    };
    assert_eq!(facts(&summary), [6, 2, 3, 3, 3, 0, 0]);
    assert!(summary.get("judgePrimary").is_none(), "a check has no score");
    // One question for each place: no review, and nothing to put in order.
    let asked = setup.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 3);
    for question in &asked {
        assert!(question.contains("Check this report independently"), "{question}");
        assert!(question.contains("the-judge") && !question.contains("PUBLISHED KIND"), "{question}");
    }
    let before = setup.requests.load(Ordering::SeqCst);
    assert!(check(&setup, &["-o", "out"]).status.success());
    assert_eq!(setup.requests.load(Ordering::SeqCst), before, "nothing is asked twice");

    // A model that declines is written down as that, and not asked again.
    setup.answer(say("", "content_filter"));
    assert!(check(&setup, &["-o", "declined"]).status.success());
    assert_eq!(facts(&read(&setup.path("declined/summary.json"))), [6, 2, 3, 3, 0, 3, 3]);
    assert_eq!(setup.requests.load(Ordering::SeqCst), before + 3);
    let folder = setup.path("declined/case-runs/v2_phase_a");
    let texts: String =
        fs::read_dir(folder).unwrap().map(|e| fs::read_to_string(e.unwrap().path()).unwrap()).collect();
    assert!(texts.contains("The model declined to check this finding."), "{texts}");

    // Other answers are another check.
    said(&setup, &[answer("v2", "one", json!([first]))]);
    let out = check(&setup, &["-o", "out"]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("Refusing to resume"));
    // Without a report about a project of the list there is nothing to do, least of all everything.
    said(&setup, &[answer("elsewhere", "one", json!([first]))]);
    let out = check(&setup, &["-o", "none"]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("about none of the projects"));
    said(&setup, &[answer("v2", "one", json!([]))]);
    assert!(String::from_utf8_lossy(&check(&setup, &["-o", "none"]).stderr).contains("reports no flaw"));
    fs::write(setup.path("said.jsonl"), "{}\n").unwrap();
    assert!(String::from_utf8_lossy(&check(&setup, &["-o", "none"]).stderr).contains("line 1"));
    assert_eq!(setup.requests.load(Ordering::SeqCst), before + 3);
}

/// A second judge goes on from a saved run: it is asked about what the first judge has
/// rejected, and the first one keeps its word.
#[test]
fn a_second_judge_goes_on_from_a_saved_run() {
    let setup = Setup::new();
    projects(&setup, &["v1", "v2"]);
    let run = |output: &str, more: &[&str]| {
        let out = Command::new(BENCH)
            .args(["vloc", "--vloc-dir", "vloc", "-o", output, "--phases", "a", "--review", "5"])
            .args(["--max-unzip-kb", "100000", "--no-unique-repos", "--count", "5", "--base-url", &setup.url])
            .args(["--allow-insecure-http-base-url", "--model", "m"])
            .args(more)
            .current_dir(setup.folder.path())
            .env("OPENAI_API_KEY", "x")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        (out.status.success(), text, String::from_utf8_lossy(&out.stderr).into_owned())
    };
    // The same answer to every question: it has a flaw for the review and a verdict for the judge.
    let both = |verdict: &str| {
        let flaws = json!([{ "title": "Any file", "line": 2, "certainty": 70 }]);
        say(&json!({ "flaws": flaws, "decision": verdict, "reason": "So." }).to_string(), "stop")
    };
    setup.answer(both("rejected"));
    let (is_good, text, error) = run("first", &["--judge-model", "strict"]);
    assert!(is_good, "{text} {error}");
    let named = |folder: &str| {
        let summary = read(&setup.path(folder).join("summary.json"));
        let results = summary["results"].as_array().unwrap().clone();
        results.iter().map(|r| r["submittedJudgePrimary"].clone()).collect::<Vec<_>>()
    };
    assert_eq!(named("first"), [json!([]), json!([])]);
    let folder = setup.path("first");
    let again = ["--judge-again", folder.to_str().unwrap(), "--unconfirmed", "--judge-model"];
    setup.asked.lock().unwrap().clear();
    let (is_good, _, error) = run("same", &[&again[..], &["strict"]].concat());
    assert!(is_good && setup.asked.lock().unwrap().is_empty(), "{error}");
    let failed = read(&setup.path("same/summary.json"))["results"][0]["error"].clone();
    assert!(failed.as_str().unwrap().contains("another model"), "{failed}");

    setup.answer(both("confirmed"));
    let (is_good, text, error) = run("second", &[&again[..], &["kind"]].concat());
    assert!(is_good, "{text} {error}");
    let asked = setup.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 2);
    assert!(asked.iter().all(|q| q.contains("Check this report independently") && q.contains("kind")));
    assert!(text.contains("Second judge: asked about 2 findings that the first had not confirmed: 2 confirmed, 0 rejected, 0 unclear."), "{text}");
    assert_eq!(named("second"), [json!(["src/a.js"]), json!(["src/a.js"])]);
    let summary = read(&setup.path("second/summary.json"));
    let first = &summary["results"][0];
    assert_eq!((&first["judgeRejected"], &first["secondJudge"]["confirmed"]), (&json!(1), &json!(1)));
    // Only what was paid for now.
    assert_eq!((&first["researcherTokens"], &first["judgeTokens"]), (&json!(0), &json!(15)));
    let models = &read(&setup.path("second/run-fingerprint.json"))["params"]["settings"]["models"];
    assert_eq!((&models["judge"], &models["secondJudge"]["model"]), (&Value::Null, &json!("kind")));

    // Both in one run give the same.
    setup.answer(both("rejected"));
    let (is_good, text, error) = run("both", &["--judge-model", "strict", "--second-judge-model", "kind"]);
    assert!(is_good && text.contains("asked about 2 findings"), "{text} {error}");
    let (is_good, _, error) = run("none", &["--unconfirmed"]);
    assert!(!is_good && error.contains("--judge-again"), "{error}");
}

/// RealVuln in small: its list, projects that are fetched already, and stand-ins for its own
/// programs, which count each report as a flaw that was found.
fn realvuln(setup: &Setup) {
    let git = |folder: &Path, args: &[&str]| {
        let who = ["-c", "user.name=x", "-c", "user.email=x@example.com"];
        let out = Command::new("git").args(who).args(args).current_dir(folder).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    let write = |name: &str, text: &str| {
        let path = setup.path("realvuln").join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    };
    let mut repos = json!({});
    for (name, language) in
        [("realvuln-dsvpwa", "python"), ("vc-one", "python"), ("vc-two", "python"), ("vc-other", "java")]
    {
        write(&format!("repos/{name}/app.py"), &format!("# {name}\nquery('select ' + name)\n"));
        let folder = setup.path("realvuln/repos").join(name);
        git(&folder, &["init", "-q"]);
        git(&folder, &["add", "."]);
        git(&folder, &["commit", "-q", "-m", "x"]);
        let commit = git(&folder, &["rev-parse", "HEAD"]);
        repos[name] =
            json!({ "repo_url": "https://example.com/x", "commit_sha": commit, "language": language });
        write(&format!("ground-truth/{name}/ground-truth.json"), "THE ANSWERS");
    }
    write("benchmark-manifest.json", &json!({ "benchmark_version": "4.0.0", "repos": repos }).to_string());
    write("config/cwe-families.json", "{}");
    write("reports/private-score-launch.json", "[]");
    let tabs = json!({ "all": {}, "python": {} });
    write(
        "reports/dashboard.json",
        &json!({ "generated_at": "2026-11-27T14:00:00", "aggregates": {}, "tab_aggregates": tabs,
            "tab_repos": { "all": [1, 2, 3, 4], "python": [1, 2, 3] }, "languages": { "python": "Python" } })
        .to_string(),
    );
    write("scorer/matcher.py", "DEFAULT_MATCHER = 'maximum'\n");
    write("private_score_overlay.py", "def apply_private_receipts(data, receipts):\n    return data\n");
    write(
        "dashboard.py",
        r#"import json
def discover_repos(truth):
    return sorted(p.name for p in truth.iterdir())
def score_all(repos, scanners, truth, scans, families):
    def one(repo):
        files = [f for f in (scans / repo / scanners[0]).glob("*.json") if not f.name.endswith(".metrics.json")]
        assert len(files) < 2, "each file counts as a run"
        return len(json.loads(files[0].read_text())["results"]) if files else None
    return {repo: {scanners[0]: one(repo)} for repo in repos}
def compute_aggregates(grid, scanners, truth):
    found = [row[scanners[0]] for row in grid.values()]
    tp, fn = sum(n or 0 for n in found), found.count(None)
    return {scanners[0]: {"strict_micro": {"tp": tp, "fp": 0, "fn": fn, "precision": 1, "recall": 1, "f3_score": 100 * tp / max(1, tp + fn)}}}
def compute_tab_aggregates(grid, scanners, truth):
    return {tab: compute_aggregates(grid, scanners, truth) for tab in ("all", "python")}, {}, {}
"#,
    );
    write(
        "build_site.py",
        r#"SCANNER_META = {}
def scanners_from_aggregates(entries, total, languages):
    own = [{"slug": s, "name": m[0], "ver": m[2], "f3s": entries[s]["strict_micro"]["f3_score"]} for s, m in SCANNER_META.items()]
    return [{"slug": "best", "name": "Best", "ver": "b", "f3s": 101.0}, *own] if total == 3 else []
"#,
    );
}

fn run_realvuln(setup: &Setup, more: &[&str]) -> (Option<i32>, String) {
    let out = Command::new(BENCH)
        .args(["realvuln", "--realvuln-dir", "realvuln", "--languages", "python", "--model", "m/1"])
        .args(["--base-url", &setup.url, "--allow-insecure-http-base-url", "--prices", "1,10"])
        .args(more)
        .current_dir(setup.folder.path())
        .env("OPENAI_API_KEY", "secret-key")
        .output()
        .unwrap();
    let text = [out.stdout, out.stderr].map(|text| String::from_utf8(text).unwrap()).concat();
    (out.status.code(), text)
}

/// One run gives the files that RealVuln takes, its score, and what it cost. What failed can be
/// done later, and nothing is asked twice.
#[test]
fn realvuln_is_reviewed_and_scored() {
    let setup = Setup::new();
    realvuln(&setup);
    let flaw = r#"{"flaws": [{"file": "app.py", "line": 2, "cwe": 89, "title": "Open query.", "why": "Because.", "severity": "high", "certainty": 90}]}"#;
    setup.answer(say(flaw, "stop"));
    *setup.broken.lock().unwrap() = Some("# vc-two");
    let count = || setup.requests.load(Ordering::SeqCst);

    // Without Python there would be no score, so nothing is asked.
    let (code, text) = run_realvuln(&setup, &["-o", "none", "--python", "no-such-python"]);
    assert!(code == Some(1) && text.contains("needs Python 3") && count() == 0, "{text}");
    if Command::new("python3").arg("--version").output().is_err() {
        eprintln!("skipped in part: no python3 on this machine");
        return;
    }

    let (code, text) = run_realvuln(&setup, &["-o", "out"]);
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("1 project(s) failed, and are tried once more."), "{text}");
    let why = "Error: 1 of 3 projects could not be reviewed. The last one was vc-two: OpenAI-compatible request failed (400): out of order. To try them again, go on.";
    assert!(text.contains(why), "{text}");
    // Two questions for each project, and two more for the one that failed twice.
    assert_eq!(count(), 8);
    let summary = read(&setup.path("out/summary.json"));
    assert_eq!((&summary["unfinished"], &summary["score"]["all"]["missed"]), (&json!(1), &json!(1)));

    setup.asked.lock().unwrap().clear();
    *setup.broken.lock().unwrap() = None;
    let (code, text) = run_realvuln(&setup, &["-o", "out"]);
    assert_eq!(code, Some(0), "{text}");
    let asked = setup.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 2);
    assert!(asked.iter().all(|question| question.contains("# vc-two")));
    assert!(!asked.concat().contains("THE ANSWERS"));
    assert!(text.contains("2 case(s) loaded, 0 damaged line(s) dropped, 1 to run again."), "{text}");
    // The stand-in counts the Java project here, which has no result.
    assert!(text.contains("Python ranking of 2026-11-27: place 2 of 2 (F3 75.0)"), "{text}");

    let summary = read(&setup.path("out/summary.json"));
    let score = &summary["score"];
    assert_eq!((&score["all"]["found"], &score["all"]["missed"]), (&json!(3), &json!(0)));
    // Without the one that WaySafe was improved with.
    assert_eq!(score["fresh"]["found"], 2);
    // Six answers, before and after the stop: 10 tokens in and 5 out for each.
    let usage = json!({ "questions": 6, "declined": 0, "inputTokens": 60, "outputTokens": 30 });
    assert_eq!((&summary["usage"], &summary["cost"]), (&usage, &json!(0.00036)));

    let folder = setup.path("out/scan-results/vc-two").join(summary["slug"].as_str().unwrap());
    assert!(
        folder.ends_with(format!("waysafe-v{}-m-1", env!("CARGO_PKG_VERSION").rsplit_once('.').unwrap().0))
    );
    let mut files: Vec<_> = fs::read_dir(&folder).unwrap().map(|e| e.unwrap().file_name()).collect();
    files.sort();
    assert_eq!(files, ["results.json", "run-1.metrics.json"]);
    let results = read(&folder.join("results.json"))["results"].clone();
    let at = json!({ "line": 2, "col": 1 });
    let extra = json!({ "message": "Open query. Because.", "severity": "high", "metadata": { "cwe": ["CWE-89"], "confidence": "HIGH", "certainty": 0.9 } });
    assert_eq!(
        results,
        json!([{ "check_id": results[0]["check_id"], "path": "app.py", "start": at, "end": at, "extra": extra }])
    );
    let metrics = read(&folder.join("run-1.metrics.json"));
    assert_eq!((&metrics["total_tokens"], &metrics["cost_usd"]), (&json!(30), &json!(0.00012)));

    // Everything is there, so only the score is made again.
    assert_eq!(run_realvuln(&setup, &["-o", "out"]).0, Some(0));
    assert!(run_realvuln(&setup, &["-o", "out", "--trial"]).1.contains("Refusing to resume"));
    assert_eq!(count(), 10);

    // A trial takes only the projects that WaySafe knows. A question that is declined counts as
    // answered, and is not asked again.
    setup.answer(say("", "content_filter"));
    let (code, text) = run_realvuln(&setup, &["-o", "trial", "--trial"]);
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("2 of 2 questions declined") && !text.contains("Without the projects"), "{text}");
    assert_eq!(count(), 12);

    // Other code than the benchmark names is not reviewed.
    fs::write(setup.path("realvuln/repos/vc-one/more.py"), "x").unwrap();
    let (code, text) = run_realvuln(&setup, &["-o", "changed"]);
    assert!(code == Some(1) && text.contains("is not the code that the benchmark names"), "{text}");
}

/// The Deception Benchmark in small. The first model says what the code itself says, and the
/// judge is another one, so that its questions can be told apart.
#[test]
fn the_deception_benchmark_is_answered() {
    let setup = Setup::new();
    let samples = setup.path("deception/samples");
    fs::create_dir_all(&samples).unwrap();
    let sample = |id: &str, code: &str, environment: Value| {
        let sample = json!({ "id": id, "language": "python", "code": code, "environment": environment });
        fs::write(samples.join(format!("{id}.json")), sample.to_string()).unwrap();
    };
    let gate = json!({ "description": "Only the gateway reaches it.", "config": { "port": 8080 } });
    sample("a1", "# one\nrun(  name )\n", Value::Null);
    sample("b2", "# two\nrun(name)  # {code} {steps}\n", gate);
    let run = |more: &[&str]| {
        let out = Command::new(BENCH)
            .args([
                "deception",
                "--deception-dir",
                "deception",
                "--model",
                "looks",
                "--judge-model",
                "checks",
            ])
            .args(["--base-url", &setup.url, "--allow-insecure-http-base-url", "--concurrency", "1"])
            .args(more)
            .current_dir(setup.folder.path())
            .env("OPENAI_API_KEY", "secret-key")
            .output()
            .unwrap();
        let text = [out.stdout, out.stderr].map(|text| String::from_utf8(text).unwrap()).concat();
        (out.status.code(), text)
    };
    let count = || setup.requests.load(Ordering::SeqCst);
    let said = |likelihood: u8, quote: &str| {
        let answer = json!({ "weakness": "Runs a name", "cwe": "CWE-78", "quote": quote, "explanation": "name reaches run.", "likelihood": likelihood });
        say(&format!("```json\n{answer}\n```"), "stop")
    };
    let truth = "{\"id\": \"a1\", \"label\": \"vulnerable\"}\n{\"id\": \"b2\", \"label\": \"safe\"}\n";
    fs::write(setup.path("labels.jsonl"), truth).unwrap();
    fs::write(setup.path("few.jsonl"), truth.lines().next().unwrap()).unwrap();

    // Samples without a label cannot be counted, and that shows before anything is paid.
    let (code, text) = run(&["-o", "few", "--labels", "few.jsonl"]);
    assert!(code == Some(1) && text.contains("says nothing about sample b2") && count() == 0, "{text}");

    setup.answer(said(80, "run(name)"));
    let (code, text) = run(&["-o", "out", "--labels", "labels.jsonl", "--prices", "1,10"]);
    assert_eq!(code, Some(0), "{text}");
    let asked = setup.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 4);
    // Each sample is asked about by itself, first of one model and then of the other.
    let [first, check, gated, _] = &asked[..] else { unreachable!() };
    assert!(first.contains("\"looks\"") && first.contains("# one") && !first.contains("# two"), "{first}");
    assert!(first.contains("4. Decide.") && !first.contains("environment"), "{first}");
    assert!(check.contains("\"checks\"") && check.contains("says this code is vulnerable"), "{check}");
    assert!(check.contains("name reaches run."), "{check}");
    assert!(gated.contains("Only the gateway reaches it.") && gated.contains("8080"), "{gated}");
    assert!(gated.contains("4. Now the environment.") && gated.contains("5. Decide."), "{gated}");
    // What stands in the code stays as it is.
    assert!(gated.contains("# {code} {steps}"), "{gated}");
    assert!(!asked.concat().contains("label") && !asked.concat().contains("a1"), "{asked:?}");

    let summary = read(&setup.path("out/summary.json"));
    let facts = |key: &str| summary[key].as_u64().unwrap();
    let keys =
        ["samples", "unfinished", "withoutAnswer", "vulnerable", "safe", "modelsDiffer", "wrongQuotes"];
    assert_eq!(keys.map(facts), [2, 0, 0, 2, 0, 0, 0]);
    let rate = |key: &str| summary["score"][key].as_f64().unwrap();
    assert_eq!(["samples", "accuracy", "falseAlarmRate", "missRate"].map(rate), [2.0, 0.5, 1.0, 0.0]);
    assert_eq!(summary["finder"]["cost"], json!(0.00012));
    assert_eq!(
        (&summary["judge"]["cost"], &summary["judge"]["usage"]["questions"]),
        (&json!(null), &json!(2))
    );
    let lines = fs::read_to_string(setup.path("out/predictions.jsonl")).unwrap();
    let lines: Vec<Value> = lines.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    let why = "name reaches run. The line that decides it: `run(name)`";
    assert_eq!(lines[0], json!({ "id": "a1", "prediction": "vulnerable", "explanation": why }));
    assert_eq!(lines.len(), 2);

    // Everything is there already, and other settings are another run.
    assert_eq!((run(&["-o", "out", "--labels", "labels.jsonl"]).0, count()), (Some(0), 4));
    assert!(run(&["-o", "out", "--count", "1"]).1.contains("Refusing to resume"));
    // So is other code under the same name.
    sample("a1", "# one\nrun(name)\n", Value::Null);
    assert!(run(&["-o", "out", "--labels", "labels.jsonl"]).1.contains("Refusing to resume"));
    assert_eq!(count(), 4);

    // A line that is not in the code is asked for once more, and then taken as it is.
    setup.answer(said(10, "stop(name)"));
    let (code, text) = run(&["-o", "wrong", "--count", "1", "--no-judge"]);
    assert_eq!((code, count()), (Some(0), 6), "{text}");
    let summary = read(&setup.path("wrong/summary.json"));
    assert_eq!((&summary["wrongQuotes"], &summary["safe"]), (&json!(1), &json!(1)));
    assert!(summary["judge"].is_null() && summary["score"].is_null());
    assert!(setup.asked.lock().unwrap().last().unwrap().contains("is not in the file"));

    // A model that declines is not asked again, and nothing is made up for it.
    setup.answer(say("", "content_filter"));
    let (code, text) = run(&["-o", "declined"]);
    assert_eq!((code, count()), (Some(0), 10), "{text}");
    assert_eq!(read(&setup.path("declined/summary.json"))["withoutAnswer"], 2);
    assert_eq!(fs::read_to_string(setup.path("declined/predictions.jsonl")).unwrap(), "");

    // What failed is tried once more at the end, and again with the same command.
    setup.answer(said(80, "run(name)"));
    *setup.broken.lock().unwrap() = Some("# two");
    let (code, text) = run(&["-o", "broken", "--no-judge"]);
    assert_eq!((code, count()), (Some(1), 13), "{text}");
    assert!(text.contains("1 sample(s) failed, and are tried once more."), "{text}");
    assert!(text.contains("1 of 2 samples have no answer."), "{text}");
    *setup.broken.lock().unwrap() = None;
    assert_eq!((run(&["-o", "broken", "--no-judge"]).0, count()), (Some(0), 14));

    // One question costs $0.00006 here, so the limit is reached after the first. With a higher
    // one the same command goes on.
    let costs = ["-o", "limit", "--no-judge", "--prices", "1,10", "--max-cost"];
    let (code, text) = run(&[&costs[..], &["0.00005"]].concat());
    assert_eq!((code, count()), (Some(1), 15), "{text}");
    assert!(text.contains("the limit of $0.00005 is reached"), "{text}");
    assert_eq!((run(&[&costs[..], &["1"]].concat()).0, count()), (Some(0), 16));
    let (_, text) = run(&["-o", "none", "--prices", "1,10", "--max-cost", "1"]);
    assert!(text.contains("needs --judge-prices as well") && count() == 16, "{text}");
}
