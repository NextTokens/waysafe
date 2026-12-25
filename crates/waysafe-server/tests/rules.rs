//! The parts of the service that are plain functions.

mod common;

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use common::{environment, list, stored};
use serde_json::{Map, Value, json};
use waysafe_server::config::Config;
#[cfg(unix)]
use waysafe_server::github::Failure;
use waysafe_server::github::{Repository, check_ref, folder_size};
use waysafe_server::identity::{Signer, address_group, client_address, normal_email, token_hash};
use waysafe_server::limits::{RateLimiter, StreamLimiter};
use waysafe_server::outside::{Internet, Outside};
use waysafe_server::public::hide_paths;

fn result<T>(result: Result<T, String>, show: impl Fn(T) -> Value) -> Value {
    result.map_or_else(|error| json!({ "error": error }), |ok| json!({ "ok": show(ok) }))
}

#[test]
fn repositories_and_refs() {
    let g = stored("rules.json");
    for case in list(&g["urls"]) {
        let got = result(
            Repository::parse(case[0].as_str().unwrap()),
            |r| json!({ "owner": r.owner, "repo": r.name, "canonicalUrl": r.url(), "cloneUrl": r.clone_url() }),
        );
        assert_eq!(got, case[1], "{}", case[0]);
    }
    for case in list(&g["refs"]) {
        assert_eq!(result(check_ref(case[0].as_str().unwrap()), |r| json!(r)), case[1], "{}", case[0]);
    }
    for case in list(&g["scrubs"]) {
        let text = case[0].as_str().unwrap();
        assert_eq!(hide_paths(text, case[1].as_str(), "https://github.com/a/b"), case[2], "{text}");
    }
}

#[test]
fn identity() {
    let g = stored("rules.json");
    let signer = Signer::new(g["secret"].as_str().unwrap());
    for case in list(&g["mails"]) {
        let address = [&case["local"], &case["domain"]].map(|part| part.as_str().unwrap()).join("@");
        let normal: Vec<String> = serde_json::from_value(case["normal"].clone()).unwrap();
        assert_eq!(normal_email(&address), normal.join("@"));
        assert_eq!(signer.email_hash(&address), case["hash"]);
    }
    assert_eq!(signer.hash("ip", "1.2.3.4"), g["tokens"]["ip"]);
    assert_eq!(signer.trial_cookie("abc123"), g["tokens"]["signed"]);
    assert_eq!(token_hash("token"), g["tokens"]["access"]);
    for case in list(&g["cookies"]) {
        assert_eq!(json!(signer.read_trial_cookie(case[0].as_str().unwrap_or_default())), case[1], "{case}");
    }
    for case in list(&g["ips"]) {
        assert_eq!(address_group(case[0].as_str().unwrap()), case[1], "{case}");
    }
    for case in list(&g["forwarded"]) {
        let header = match &case["header"] {
            Value::Array(parts) => {
                Some(parts.iter().map(|p| p.as_str().unwrap()).collect::<Vec<_>>().join(","))
            }
            other => other.as_str().map(str::to_owned),
        };
        let hops = case["hops"].as_u64().unwrap() as usize;
        assert_eq!(client_address(header.as_deref(), hops, "9.9.9.9".parse().unwrap()), case["ip"], "{case}");
    }
}

#[test]
fn limits() {
    let g = stored("rules.json");
    let limiter = RateLimiter::new(2, 1000, 3);
    for case in list(&g["limiter"]) {
        let got = match limiter.count(case[0].as_str().unwrap(), case[1].as_i64().unwrap()) {
            Ok(()) => json!({ "allowed": true }),
            Err(seconds) => json!({ "allowed": false, "retryAfterSeconds": seconds }),
        };
        assert_eq!(got, case[2], "{case}");
    }
    let streams = StreamLimiter::new(2, 3);
    let mut held = HashMap::new();
    for case in list(&g["streams"]) {
        if case[0] == "take" {
            let place = streams.take(case[1].as_str().unwrap());
            assert_eq!(json!(place.is_some()), case[3], "{case}");
            place.map(|place| held.insert(case[2].as_u64().unwrap(), place));
        } else {
            held.remove(&case[1].as_u64().unwrap());
            assert_eq!(json!(streams.count()), case[3], "{case}");
        }
    }
}

fn load(env: &Map<String, Value>) -> Result<Config, String> {
    let mut values: HashMap<String, String> = HashMap::from([("DATA_DIR".into(), "/data/x".into())]);
    values.extend(env.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned())));
    Config::load(&environment(values)).map_err(|e| e.to_string())
}

fn show(c: Config) -> Value {
    let all = json!({
        "isProduction": c.is_production, "host": c.host, "port": c.port, "dataDir": c.data_dir, "publicBaseUrl": c.public_base_url, "trustProxyHops": c.trust_proxy_hops,
        "provider": c.provider.as_str(), "model": c.model, "baseUrl": c.base_url, "apiKey": c.api_key, "judgeEnabled": c.judge_enabled, "judgeProvider": c.judge_provider.map(|p| p.as_str()),
        "judgeModel": c.judge_model, "judgeBaseUrl": c.judge_base_url, "judgeApiKey": c.judge_api_key, "pythonCommand": c.python_command, "semgrepConfig": c.semgrep_config,
        "allowInsecureHttp": c.allow_insecure_http, "maxRepoKb": c.max_repo_kb, "maxCloneBytes": c.max_clone_bytes, "maxManifestFiles": c.max_manifest_files, "maxFileBytes": c.max_file_bytes,
        "maxConcurrentScans": c.max_concurrent_scans, "maxQueuedScans": c.max_queued_scans, "maxDailyTrialScans": c.max_daily_trial_scans, "maxWaitlistEntries": c.max_waitlist_entries,
        "trialMaxTurns": c.trial_max_turns, "trialMaxToolCalls": c.trial_max_tool_calls, "trialMaxTotalTokens": c.trial_max_total_tokens, "trialResearcherMaxTokens": c.trial_researcher_max_tokens,
        "trialMaxWallMinutes": c.trial_max_wall_minutes, "trialMaxJudgedFindings": c.trial_max_judged_findings, "reportTtlHours": c.report_ttl_hours, "cookieSecret": c.cookie_secret,
        "adminApiKey": c.admin_api_key, "githubToken": c.github_token, "turnstileSiteKey": c.turnstile_site_key, "turnstileSecretKey": c.turnstile_secret_key,
    });
    Value::Object(
        all.as_object()
            .unwrap()
            .iter()
            .filter(|(_, v)| !v.is_null())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    )
}

#[test]
fn configuration() {
    for case in list(&stored("rules.json")["config"]) {
        let env = case["env"].as_object().unwrap();
        let mut expected = case["result"].clone();
        // The launcher has another name on Windows.
        if cfg!(windows)
            && expected["ok"]["pythonCommand"] == "python3"
            && !env.contains_key("PYTHON_COMMAND")
        {
            expected["ok"]["pythonCommand"] = json!("py");
        }
        assert_eq!(result(load(env), show), expected, "{}", case["env"]);
    }
    let load = |env: Value| load(env.as_object().unwrap());
    let production = json!({ "WAYSAFE_ENV": "production" });
    assert!(load(production).err().unwrap().starts_with("COOKIE_SECRET must be set"));
    let production = json!({ "WAYSAFE_ENV": "production", "COOKIE_SECRET": common::SECRET });
    assert!(!load(production).ok().unwrap().may_create_state);
    assert!(load(json!({ "PORT": "65536" })).is_err());

    // A judge without a key is found at the start.
    let nothing = |_: &str| None;
    let judge = json!({ "WAYSAFE_API_KEY": "k", "WAYSAFE_JUDGE_BASE_URL": "https://judge.example/v1" });
    assert!(load(judge).ok().unwrap().check_models(&nothing).is_err());
    assert!(load(json!({ "WAYSAFE_API_KEY": "k" })).ok().unwrap().check_models(&nothing).is_ok());
    assert!(load(json!({})).ok().unwrap().check_models(&nothing).is_ok());
}

/// GitHub's answers and what a visitor reads, and that an answer is remembered.
#[tokio::test(flavor = "multi_thread")]
async fn repository_checks() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let next = Arc::new(Mutex::new((200, String::new())));
    let requests = Arc::new(Mutex::new(vec![]));
    let (answer, seen) = (next.clone(), requests.clone());
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut lines = vec![];
            for line in BufReader::new(stream.try_clone().unwrap()).lines() {
                let line = line.unwrap();
                if line.is_empty() {
                    break;
                }
                lines.push(line);
            }
            seen.lock().unwrap().push(lines);
            let (status, body) = answer.lock().unwrap().clone();
            let size = body.len();
            write!(
                stream,
                "HTTP/1.1 {status} X\r\ncontent-length: {size}\r\nconnection: close\r\n\r\n{body}"
            )
            .unwrap();
        }
    });
    let repository = Repository::parse("Acme/Demo").unwrap();
    for case in list(&stored("rules.json")["preflights"]) {
        let mut env = Map::new();
        if let Some(token) = case["token"].as_str() {
            env.insert("GITHUB_TOKEN".to_owned(), json!(token));
        }
        let mut internet = Internet::new(&load(&env).ok().unwrap()).unwrap();
        internet.github_api =
            if case["status"] == "down" { "http://127.0.0.1:1".to_owned() } else { address.clone() };
        *next.lock().unwrap() = (case["status"].as_u64().unwrap_or(0), case["body"].to_string());
        requests.lock().unwrap().clear();
        let first = internet.check_repository(&repository).await;
        let message = first.as_ref().err().map(|failure| failure.message().to_owned());
        assert_eq!(json!(message), case["result"]["error"], "{case}");
        assert_eq!(internet.check_repository(&repository).await, first);
        let requests = requests.lock().unwrap();
        if case["status"] == "down" {
            continue;
        }
        let has = |line: &str| requests[0].iter().any(|l| l.eq_ignore_ascii_case(line));
        assert!(has("GET /repos/Acme/Demo HTTP/1.1") && has("accept: application/vnd.github+json"));
        assert_eq!(has("authorization: Bearer tok"), case["token"] == "tok");
        // Answers about the repository are remembered, problems of GitHub are not.
        let is_final = matches!(case["status"].as_u64(), Some(200 | 404));
        assert_eq!(requests.len(), if is_final { 1 } else { 2 }, "{case}");
    }
}

#[test]
fn folder_sizes() {
    let folder = tempfile::tempdir().unwrap();
    fs::create_dir(folder.path().join("sub")).unwrap();
    fs::write(folder.path().join("a.bin"), [0; 600]).unwrap();
    fs::write(folder.path().join("sub/b.bin"), [0; 700]).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("/usr", folder.path().join("link")).unwrap();
    assert_eq!(folder_size(folder.path(), 10_000), 1300);
    assert!(folder_size(folder.path(), 500) > 500);
}

/// The arguments and variables that Git gets, and how its failures are told apart.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn cloning() {
    use std::os::unix::fs::PermissionsExt;
    use waysafe_server::github::clone;

    let folder = tempfile::tempdir().unwrap();
    let script = |name: &str, body: &str| {
        let path = folder.path().join(name);
        fs::write(&path, format!("#!/bin/sh\nfor last; do :; done\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path.to_str().unwrap().to_owned()
    };
    let repository = Repository::parse("acme/demo").unwrap();
    let log = folder.path().join("log");
    let good = script("good", &format!("mkdir \"$last\"; echo \"$@\" > {0}; env >> {0}", log.display()));
    let checkout = clone(&good, &repository, Some("v1"), 1000).await.ok().unwrap();
    assert!(checkout.path().is_dir());
    let parent = checkout.folder.path().to_owned();
    assert!(parent.file_name().unwrap().to_str().unwrap().starts_with("waysafe-clone-"));
    let seen = fs::read_to_string(&log).unwrap();
    let target = checkout.path();
    assert!(seen.starts_with(&format!("-c protocol.allow=never -c protocol.https.allow=always -c core.hooksPath=/dev/null -c core.symlinks=false -c core.fsmonitor=false clone --depth 1 --single-branch --no-tags --no-recurse-submodules --branch v1 -- https://github.com/acme/demo.git {}\n", target.display())), "{seen}");
    let mut names: Vec<&str> = seen.lines().skip(1).filter_map(|l| Some(l.split_once('=')?.0)).collect();
    // The shell adds some of its own.
    names.retain(|name| !["PWD", "SHLVL", "_", "OLDPWD"].contains(name));
    names.sort_unstable();
    assert_eq!(names, ["GIT_CONFIG_NOSYSTEM", "GIT_TERMINAL_PROMPT", "HOME", "PATH"]);
    drop(checkout);
    assert!(!parent.exists());

    let clone = |git: String, name: Option<&'static str>| {
        let repository = repository.clone();
        async move { clone(&git, &repository, name, 1000).await.err().unwrap() }
    };
    let missing =
        script("missing", "echo 'fatal: Remote branch nope not found in upstream origin' >&2; exit 128");
    let text =
        "Could not clone acme/demo. Verify the repository and branch/tag \"nope\" exist and are public.";
    assert_eq!(clone(missing, Some("nope")).await, Failure::Visitor(text.to_owned()));
    let offline = script("offline", "echo 'fatal: Could not resolve host: github.com' >&2; exit 128");
    let text = "Could not clone acme/demo. Verify the repository exist and are public.";
    assert_eq!(clone(offline, None).await, Failure::Service(text.to_owned()));
    assert!(matches!(clone("no-such-git".to_owned(), None).await, Failure::Service(_)));
    assert!(matches!(clone(good, Some("--upload-pack=x")).await, Failure::Visitor(_)));
    let text =
        Failure::Visitor("Repository unpacked size exceeded the free trial disk limit of 0 MB.".to_owned());
    // Too large at the end, and too large on the way, with a child that holds on.
    let large = script("large", "mkdir \"$last\"; head -c 5000 /dev/zero > \"$last/x\"");
    assert_eq!(clone(large, None).await, text);
    let started = std::time::Instant::now();
    let endless =
        script("endless", "mkdir \"$last\"; head -c 5000 /dev/zero > \"$last/x\"; sleep 50 & sleep 50");
    assert_eq!(clone(endless, None).await, text);
    assert!(started.elapsed().as_secs() < 10);
}
