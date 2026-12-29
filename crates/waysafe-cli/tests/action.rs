//! `waysafe action` as a step of GitHub Actions runs it, and what `action.yml` hands over.

mod common;

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use common::Asked;
use regex::Regex;
use serde_json::{Value, json};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

/// Finds each line with `danger`, and wants to keep all of it. The model `strict` rejects what it
/// is asked to judge.
fn answer(model: &str, question: &str) -> Value {
    let count = |pattern: &str| Regex::new(pattern).unwrap().find_iter(question).count();
    let numbers =
        |name: &str, n: usize| json!({ name: (1..=n).map(|n| json!({ "report": n })).collect::<Vec<_>>() });
    if question.contains("Another reviewer reports this flaw") {
        let decision = if model == "strict" { "rejected" } else { "confirmed" };
        return json!({ "decision": decision, "likelihood": 90, "reason": "Seen." });
    }
    if question.contains(r#"{"keep""#) {
        return numbers("keep", count(r"(?m)^\d+\. CWE"));
    }
    if question.contains(r#"{"order""#) {
        return numbers("order", count(r"(?m)^\d+\. "));
    }
    let (mut file, mut flaws) = (String::new(), vec![]);
    for line in question.split("Files under review:").nth(1).unwrap_or_default().lines() {
        if let Some(name) = line.strip_prefix("=== ") {
            file = name.to_owned();
        } else if let Some((number, code)) = line.split_once(": ").filter(|(_, code)| code.contains("danger"))
            && let Ok(number) = number.parse::<u32>()
        {
            let severity = if code.contains("very") { "high" } else { "low" };
            flaws.push(json!({ "file": file, "line": number, "cwe": 89, "severity": severity, "certainty": 80,
                "title": "The [name](http://x) | goes in", "input": "A visitor", "why": "Because.", "fix": "So." }));
        }
    }
    json!({ "flaws": flaws })
}

/// A project on a machine of GitHub, with a pull request that changes two files in `server`.
struct Setup {
    _temp: tempfile::TempDir,
    folder: PathBuf,
    service: String,
    asked: Arc<Mutex<Vec<(String, String, String)>>>,
    merged: String,
}

struct Done {
    code: Option<i32>,
    log: String,
    summary: String,
    outputs: HashMap<String, String>,
    sarif: Value,
    /// The key, the model and the question.
    asked: Vec<(String, String, String)>,
}

fn git(folder: &Path, args: &[&str]) -> String {
    let own = [
        "user.name=t",
        "user.email=t@example.com",
        "commit.gpgsign=false",
        "init.defaultBranch=main",
        "protocol.file.allow=always",
    ];
    let out = Command::new("git")
        .args(own.iter().flat_map(|own| ["-c", own]))
        .args(args)
        .current_dir(folder)
        .output();
    let out = out.unwrap();
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

impl Setup {
    fn new(status: u16) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let folder = temp.path().to_owned();
        let project = folder.join("project");
        let write = |name: &str, text: &str| {
            fs::create_dir_all(project.join(name).parent().unwrap()).unwrap();
            fs::write(project.join(name), text).unwrap();
        };
        write("server/old.js", "danger(1);\n");
        write("server/app.js", "one();\n");
        write("web/page.js", "danger(2);\n");
        write("README.md", "danger\n");
        git(&project, &["init", "-q"]);
        git(&project, &["add", "."]);
        git(&project, &["commit", "-q", "-m", "First"]);
        git(&project, &["checkout", "-q", "-b", "topic"]);
        write("server/app.js", "one();\nvery_danger(name);\n");
        write("server/a [b].js", "danger(name);\n");
        git(&project, &["add", "."]);
        git(&project, &["commit", "-q", "-m", "Second"]);
        git(&project, &["checkout", "-q", "main"]);
        git(&project, &["merge", "-q", "--no-ff", "-m", "Merge", "topic"]);
        let merged = git(&project, &["rev-parse", "HEAD"]);
        let asked = Arc::new(Mutex::new(vec![]));
        let seen = Arc::clone(&asked);
        let service = common::serve(move |Asked { path, headers, body }| {
            assert_eq!(path, "/v1/messages");
            let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
            let (model, question) = (text(&body["model"]), text(&body["messages"][0]["content"][0]["text"]));
            seen.lock().unwrap().push((headers["x-api-key"].clone(), model.clone(), question.clone()));
            if status != 200 || model == "missing" {
                let status = if status == 200 { 404 } else { status };
                return (status, json!({ "error": { "message": "invalid x-api-key\n::error::100% wrong" } }));
            }
            let answer = answer(&model, &question).to_string();
            (
                200,
                json!({ "content": [{ "type": "text", "text": answer }], "stop_reason": "end_turn", "usage": { "input_tokens": 1000, "output_tokens": 5 } }),
            )
        });
        Self { folder, _temp: temp, service, asked, merged }
    }

    /// `event` is what GitHub writes about it, and `inputs` are variables.
    fn run(&self, name: &str, event: Value, inputs: &[(&str, &str)]) -> Done {
        self.asked.lock().unwrap().clear();
        let machine = self.folder.join("machine");
        let _ = fs::remove_dir_all(&machine);
        fs::create_dir(&machine).unwrap();
        let file = |name: &str| machine.join(name);
        fs::write(file("event.json"), event.to_string()).unwrap();
        // Variables of the job are nothing for WaySafe, and must not cost money.
        let out = Command::new(env!("CARGO_BIN_EXE_waysafe"))
            .arg("action")
            .current_dir(self.folder.join("project"))
            .env_remove("ANTHROPIC_BASE_URL")
            .env("ANTHROPIC_API_KEY", "for something else")
            .envs([
                ("GITHUB_EVENT_NAME", name),
                ("GITHUB_SHA", &self.merged),
                ("GITHUB_REF_NAME", "main"),
                ("GITHUB_REF_TYPE", "branch"),
            ])
            .envs([("GITHUB_SERVER_URL", "https://github.com"), ("GITHUB_REPOSITORY", "o/r")])
            .envs([
                ("GITHUB_EVENT_PATH", file("event.json")),
                ("GITHUB_OUTPUT", file("output")),
                ("GITHUB_STEP_SUMMARY", file("summary")),
                ("RUNNER_TEMP", machine.clone()),
            ])
            .envs(inputs.iter().copied())
            .output()
            .unwrap();
        let read = |name: &str| fs::read_to_string(file(name)).unwrap_or_default();
        let outputs: HashMap<String, String> = read("output")
            .lines()
            .map(|l| l.split_once('=').unwrap())
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        let sarif = outputs
            .get("sarif")
            .map_or(Value::Null, |path| serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap());
        Done {
            code: out.status.code(),
            log: format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)),
            summary: read("summary"),
            outputs,
            sarif,
            asked: self.asked.lock().unwrap().clone(),
        }
    }

    fn address(&self) -> String {
        format!("http://{}", self.service)
    }
}

fn pull_request(is_private: bool) -> Value {
    let repo = json!({ "full_name": "o/r" });
    json!({ "repository": { "private": is_private }, "pull_request": { "number": 7, "head": { "repo": repo }, "base": { "repo": repo } } })
}

fn places(sarif: &Value) -> Vec<String> {
    let place = |r: &Value| {
        let place = &r["locations"][0]["physicalLocation"];
        format!("{}:{}", place["artifactLocation"]["uri"].as_str().unwrap(), place["region"]["startLine"])
    };
    sarif["runs"][0]["results"].as_array().unwrap().iter().map(place).collect()
}

#[test]
fn a_pull_request_is_read_and_not_more() {
    let setup = Setup::new(200);
    let address = setup.address();
    let model = [("WAYSAFE_API_KEY", " k\n"), ("WAYSAFE_BASE_URL", &*address)];
    let run =
        |event: Value, more: &[(&str, &str)]| setup.run("pull_request", event, &[&model[..], more].concat());

    let done = run(pull_request(false), &[]);
    assert_eq!(done.code, Some(0), "{}", done.log);
    // Two questions about both files and one for the final list, with the key that was given.
    assert_eq!(done.asked.len(), 3, "{}", done.log);
    assert!(done.asked.iter().all(|(key, model, _)| (&**key, &**model) == ("k", "claude-haiku-5-5")));
    let (tree, read) = done.asked[0].2.split_once("Files under review:").unwrap();
    for name in ["server/app.js", "server/a [b].js"] {
        assert!(tree.contains(name) && read.contains(&format!("=== {name}\n")), "{name}");
    }
    assert!(
        tree.contains("server/old.js")
            && !read.contains("=== server/old.js")
            && !read.contains("=== web/page.js")
    );
    assert_eq!(places(&done.sarif), ["server/a%20%5Bb%5D.js:1", "server/app.js:2"]);
    let expected = json!({ "findings": "2", "upload": "true", "category": "waysafe" });
    for (name, value) in expected.as_object().unwrap() {
        assert_eq!(done.outputs[name], value.as_str().unwrap());
    }
    assert!(done.outputs["root"].ends_with("project") && done.outputs["report"].ends_with(".json"));
    // Everybody can read this, so it says how many there are, and not where.
    assert_eq!(
        done.summary,
        "### WaySafe: 2 findings (1 high, 1 low)\n\n\
         Whoever can write to this repository sees [the findings under Security](https://github.com/o/r/security/code-scanning?query=is%3Aopen%20tool%3Awaysafe%20pr%3A7).\n\n\
         - Read: 2 files that this pull request changes.\n- Model: `claude-haiku-5-5`\n- Tokens: 3,015\n\n\
         An AI model has found this, and no person has confirmed it yet. WaySafe has only checked that the quoted lines are in the code. Look at each finding before you change anything.\n\n"
    );
    assert!(!done.log.contains("app.js") && !done.log.contains("goes in"), "{}", done.log);

    // In a private project the summary shows them, as plain text.
    let done = run(pull_request(true), &[("WAYSAFE_FAIL_ON", "medium"), ("WAYSAFE_PATH", "server")]);
    assert_eq!(done.code, Some(1));
    assert!(
        done.log.contains("::error title=WaySafe::Findings that are medium or worse: 1."),
        "{}",
        done.log
    );
    assert!(
        done.summary
            .contains("| high | The \\[name\\]\\(http\\:\\/\\/x\\) \\| goes in | `server/app.js:2` |"),
        "{}",
        done.summary
    );
    assert!(!done.summary.contains("Security]"));
    assert_eq!((&*done.outputs["upload"], &*done.outputs["category"]), ("false", "waysafe/server"));
    // From the top of the project, although only a folder was read.
    assert_eq!(places(&done.sarif), ["server/a%20%5Bb%5D.js:1", "server/app.js:2"]);

    // With a judge only what it confirms, and it is asked no more often than allowed.
    let judged = run(pull_request(false), &[("WAYSAFE_JUDGE_MODEL", "kind"), ("WAYSAFE_MAX_JUDGED", "1")]);
    assert_eq!((judged.asked.last().unwrap().1.as_str(), &*judged.outputs["findings"]), ("kind", "1"));
    assert!(
        judged.summary.contains(
            "- Judge: `kind` confirmed 1 of 1, 1 less important ones were not judged (`max-judged`)"
        ),
        "{}",
        judged.summary
    );
    let judged = run(pull_request(false), &[("WAYSAFE_JUDGE_MODEL", "strict"), ("WAYSAFE_FAIL_ON", "low")]);
    assert_eq!((judged.code, places(&judged.sarif).len()), (Some(0), 0), "{}", judged.log);
    assert!(
        judged.summary.contains("### WaySafe: nothing found") && judged.summary.contains("does not prove")
    );

    // A judge that cannot be reached must not make the findings disappear.
    let lost = run(pull_request(false), &[("WAYSAFE_JUDGE_MODEL", "missing")]);
    assert_eq!((lost.code, lost.outputs.len()), (Some(1), 0), "{}", lost.log);
    assert!(
        lost.log
            .contains("WaySafe::The judge could not check 2 of 2 findings. Anthropic request failed (404)"),
        "{}",
        lost.log
    );

    // The most likely file only.
    let one = run(pull_request(false), &[("WAYSAFE_MAX_FILES", "1")]);
    assert!(
        one.summary
            .contains("- Read: 1 file that this pull request changes, the most likely ones (`max-files`)."),
        "{}",
        one.summary
    );

    // Everything else is about the whole project.
    let all = setup.run("schedule", json!({ "repository": { "private": false } }), &model);
    assert_eq!(all.outputs["findings"], "4");
    assert!(
        all.summary.contains("- Read: 4 of 4 files.") && all.summary.contains("branch%3Amain"),
        "{}",
        all.summary
    );
}

/// `actions/checkout` gets no history. What cannot be fetched either must not look like nothing.
#[test]
fn a_change_that_cannot_be_seen_is_an_error() {
    let setup = Setup::new(200);
    let (project, copy) = (setup.folder.join("project"), setup.folder.join("copy"));
    let address =
        format!("file://{}{}", if cfg!(windows) { "/" } else { "" }, project.display()).replace('\\', "/");
    git(&setup.folder, &["clone", "-q", "--depth=1", &address, "copy"]);
    fs::rename(&project, setup.folder.join("away")).unwrap();
    fs::rename(&copy, &project).unwrap();
    let model = [("WAYSAFE_API_KEY", "k"), ("WAYSAFE_BASE_URL", &*setup.address())];
    let done = setup.run("pull_request", pull_request(false), &model);
    assert_eq!((done.code, done.asked.len()), (Some(1), 0));
    assert!(done.log.contains("fetch-depth: 2"), "{}", done.log);
}

#[test]
fn without_a_key_only_the_scan_runs() {
    let setup = Setup::new(200);
    fs::write(
        setup.folder.join("project/run.js"),
        "const { exec } = require('child_process');\nmodule.exports = (req) => exec('ls ' + req.query.name);\n",
    )
    .unwrap();
    let mut event = pull_request(false);
    event["pull_request"]["head"]["repo"]["full_name"] = json!("stranger/r");
    let done = setup.run("pull_request", event, &[("WAYSAFE_API_KEY", ""), ("WAYSAFE_MODEL", "")]);
    assert_eq!((done.code, done.asked.len()), (Some(0), 0), "{}", done.log);
    assert_eq!(places(&done.sarif), ["run.js:2"]);
    assert!(
        done.summary
            .contains("only the scan without AI. Pull requests from forks get none. It knows some patterns"),
        "{}",
        done.summary
    );
}

/// With an upload of half a check, GitHub would close alerts that nobody has looked at.
#[test]
fn a_service_that_fails_leaves_nothing_to_upload() {
    let setup = Setup::new(401);
    let done =
        setup.run("push", json!({}), &[("WAYSAFE_API_KEY", "k"), ("WAYSAFE_BASE_URL", &setup.address())]);
    assert_eq!((done.code, done.outputs.len(), &*done.summary), (Some(1), 0, ""), "{}", done.log);
    let error = done.log.lines().find(|l| l.starts_with("::error")).unwrap();
    assert!(
        error.contains("The model could not finish the check.") && error.contains("invalid x-api-key"),
        "{error}"
    );
    // What the service says cannot give GitHub commands.
    assert!(
        !done.log.lines().any(|l| l.starts_with("::error::")) && error.contains("100%25 wrong"),
        "{}",
        done.log
    );
}

#[test]
fn wrong_settings_cost_nothing() {
    let setup = Setup::new(200);
    fs::create_dir(setup.folder.join("project/empty")).unwrap();
    let address = setup.address();
    for (event, name, value, expected) in [
        ("push", "WAYSAFE_PROVIDER", "someone", "The input provider has to be one of: anthropic, "),
        ("push", "WAYSAFE_PROVIDER", "openai", "The input model is missing."),
        (
            "push",
            "WAYSAFE_FAIL_ON",
            "bad",
            "The input fail-on has to be one of: never, low, medium, high, critical.",
        ),
        (
            "push",
            "WAYSAFE_CODE_SCANNING",
            "maybe",
            "The input code-scanning has to be one of: auto, true, false.",
        ),
        ("push", "WAYSAFE_MAX_FILES", "many", "The input max-files must be a positive number."),
        ("push", "WAYSAFE_REASONING", "much", "low, medium, high"),
        ("push", "WAYSAFE_BASE_URL", "http://example.com", "would be sent unencrypted"),
        ("push", "WAYSAFE_PATH", "empty", "a step with actions/checkout before WaySafe"),
        ("push", "WAYSAFE_PATH", "none", "a step with actions/checkout before WaySafe"),
        ("pull_request", "WAYSAFE_PATH", "//server/share", "refused before filesystem access"),
        ("pull_request_target", "WAYSAFE_MODEL", "m", "does not run on pull_request_target"),
    ] {
        let done = setup.run(
            event,
            json!({}),
            &[("WAYSAFE_API_KEY", "k"), ("WAYSAFE_BASE_URL", &address), (name, value)],
        );
        assert_eq!((done.code, done.asked.len()), (Some(1), 0), "{name}={value}: {}", done.log);
        assert!(done.log.contains(expected), "{name}={value}: {}", done.log);
    }
}

/// A name that is spelled differently on one side would silently do nothing.
#[test]
fn the_action_and_the_program_know_the_same_settings() {
    let read = |name: &str| fs::read_to_string(root().join(name)).unwrap();
    let names = |text: &str, pattern: &str| -> BTreeSet<String> {
        Regex::new(pattern).unwrap().captures_iter(text).map(|c| c[1].to_owned()).collect()
    };
    let (action, program) = (read("action.yml"), read("crates/waysafe-cli/src/action.rs"));
    assert_eq!(names(&action, r"(?m)^ +(WAYSAFE_\w+): "), names(&program, r#""(WAYSAFE_\w+)""#));
    let inputs = action.split("\ninputs:\n").nth(1).unwrap().split("\noutputs:\n").next().unwrap();
    assert_eq!(names(inputs, r"(?m)^  ([\w-]+):$"), names(&action, r"\binputs\.([\w-]+)"));
    let outputs = action.split("\noutputs:\n").nth(1).unwrap().split("\nruns:\n").next().unwrap();
    for name in names(outputs, r"steps\.check\.outputs\.([\w-]+)")
        .iter()
        .chain(&names(&action, r"steps\.check\.outputs\.([\w-]+)"))
    {
        assert!(program.contains(&format!("(\"{name}\", ")), "{name}");
    }
    // Whoever copies the example gets the version that the page is about.
    let version = format!("NextTokens/waysafe@v{}", env!("CARGO_PKG_VERSION"));
    for name in ["README.md", "docs/GITHUB_ACTION.md"] {
        let used = names(&read(name), r"(NextTokens/waysafe@v[\w.-]+)");
        assert_eq!(used, BTreeSet::from([version.clone()]), "{name}");
    }
}
