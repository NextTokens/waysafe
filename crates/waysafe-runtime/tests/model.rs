//! The model layer in recorded conversations. Every service here is a stand-in; no request
//! leaves this process.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use regex::Regex;
use serde_json::{Value, json};
use tokio::time::Instant;
use waysafe_core::known::KnownFlaw;
use waysafe_core::report::main_findings;
use waysafe_core::types::*;
use waysafe_core::util::json::compact;
use waysafe_core::{inventory, manifest, paths};
use waysafe_runtime::ScanOptions;
use waysafe_runtime::model::agent_loop::{self, Conversation, MAX_OUTPUT_CHARS, Settings};
use waysafe_runtime::model::endpoint::{EndpointOptions, ProviderName, Reasoning, connect, resolve};
use waysafe_runtime::model::http::{Api, HttpProvider, HttpReply, Transport};
use waysafe_runtime::model::profile::{Limits, PROMPT_VERSION, Profile, RESEARCHER, VERIFIER};
use waysafe_runtime::model::tools::{Tool, Toolbox};
use waysafe_runtime::model::verifier::{self, read_decision, verify};
use waysafe_runtime::model::{Pending, Provider, Reply, Request, Usage, trim_window};
use waysafe_runtime::research::{JudgeOptions, Providers, ResearchOptions, WRAP_UP, research};
use waysafe_runtime::review::{ANY_WEAKNESS, Kept, Part, ReviewOptions};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn stored(name: &str) -> Value {
    let text = fs::read_to_string(root().join("tests/expected/model").join(name)).unwrap();
    waysafe_core::documents::parse_json(&text).unwrap().0
}

fn list(value: &Value) -> &Vec<Value> {
    value.as_array().unwrap()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn read<T: serde::de::DeserializeOwned>(value: &Value) -> T {
    serde_json::from_value(value.clone()).unwrap()
}

// --- a stand-in for a model ------------------------------------------------------------

#[derive(Default)]
struct Script {
    name: String,
    replies: Vec<Value>,
    requests: Arc<Mutex<Vec<Value>>>,
}

/// Requests without the system prompt and the tool descriptions, which change more often.
fn recorded(requests: &Value) -> Value {
    let mut requests = requests.clone();
    for request in requests.as_array_mut().unwrap() {
        request["systemPrompt"] = json!("<prompt>");
        if let Some(tools) = request["tools"].as_array_mut() {
            tools.iter_mut().for_each(|t| *t = t["name"].clone());
        }
    }
    requests
}

fn request_json(r: &Request) -> Value {
    let tools: Vec<Value> = r
        .tools
        .iter()
        .map(|t| json!({ "name": t.name, "description": t.description, "inputSchema": t.input_schema }))
        .collect();
    json!({ "model": r.model, "systemPrompt": r.system_prompt, "messages": r.messages, "tools": tools })
}

impl Provider for Script {
    fn name(&self) -> &str {
        &self.name
    }
    fn complete<'a>(&'a self, request: &'a Request) -> Pending<'a, Result<Reply, String>> {
        let mut requests = self.requests.lock().unwrap();
        requests.push(request_json(request));
        let reply = self.replies.get(requests.len() - 1).unwrap_or(self.replies.last().unwrap()).clone();
        Box::pin(async move {
            if let Some(wait) = reply["afterMs"].as_u64() {
                tokio::time::sleep(Duration::from_millis(wait)).await;
            }
            match reply["throws"].as_str() {
                Some(error) => Err(error.to_owned()),
                None => Ok(Reply {
                    content: read(&reply["content"]),
                    stop_reason: text(&reply["stopReason"]).to_owned(),
                    usage: reply.get("usage").map(|u| Usage {
                        input_tokens: u["inputTokens"].as_u64(),
                        output_tokens: u["outputTokens"].as_u64(),
                    }),
                }),
            }
        })
    }
}

fn script(name: &str, replies: &Value) -> (Script, Arc<Mutex<Vec<Value>>>) {
    let requests = Arc::default();
    (
        Script { name: name.to_owned(), replies: list(replies).clone(), requests: Arc::clone(&requests) },
        requests,
    )
}

// --- endpoints and adapters --------------------------------------------------------------

#[test]
fn endpoints_and_keys() {
    for case in list(&stored("endpoints.json")) {
        let get = |key: &str| case["options"][key].as_str().map(str::to_owned);
        let options = EndpointOptions {
            provider: ProviderName::parse(text(&case["options"]["provider"])).unwrap(),
            api_key: get("apiKey"),
            base_url: get("baseUrl"),
            allow_insecure_http: case["options"]["allowInsecureHttp"] == true,
            reasoning: None,
        };
        let env = |name: &str| case["env"][name].as_str().map(str::to_owned);
        let got = match resolve(&options, &env) {
            Err(e) => json!({ "error": e.to_string() }),
            Ok(e) => json!({ "ok": { "provider": e.provider.as_str(), "baseUrl": e.base_url, "host": e.host,
                "protocol": e.protocol(), "insecureHttp": e.insecure_http } }),
        };
        assert_eq!(got, case["endpoint"], "{case}");
        let got = match connect(&options, &env) {
            Err(e) => json!({ "error": e.to_string() }),
            Ok(p) => json!({ "ok": { "name": p.name(), "key": p.key(), "baseUrl": p.base_url() } }),
        };
        assert_eq!(got, case["create"], "{case}");
    }
}

struct FakeTransport {
    script: Vec<Value>,
    ok: String,
    sent: Arc<Mutex<Vec<(Instant, Value)>>>,
}

impl Transport for FakeTransport {
    fn post<'a>(
        &'a self,
        url: &'a str,
        headers: &'a [(&'static str, String)],
        body: &'a str,
    ) -> Pending<'a, Result<HttpReply, String>> {
        let mut sent = self.sent.lock().unwrap();
        let headers: serde_json::Map<_, _> = headers.iter().map(|(k, v)| (k.to_string(), json!(v))).collect();
        let step = self.script[sent.len()].clone();
        sent.push((
            Instant::now(),
            json!({ "url": url, "method": "POST", "headers": headers, "body": body }),
        ));
        let reply = |status, body: &str, retry_after: Option<&str>| {
            Ok(HttpReply {
                status,
                body: body.to_owned(),
                retry_after: retry_after.map(|v| v.trim().to_owned()),
            })
        };
        let result = match &step {
            Value::String(_) => reply(200, &self.ok, None),
            _ if step["network"].is_string() => Err(text(&step["network"]).to_owned()),
            _ if step["status"].is_u64() => {
                let status = step["status"].as_u64().unwrap() as u16;
                reply(
                    status,
                    if status == 204 { "" } else { text(&step["body"]) },
                    step["headers"]["retry-after"].as_str(),
                )
            }
            other => reply(200, &other.to_string(), None),
        };
        Box::pin(async move { result })
    }
}

/// Anthropic wants to know the workspace if a key is for a whole organization. Nobody else hears
/// of it.
#[tokio::test]
async fn a_claude_key_can_come_with_a_workspace() {
    let env = |name: &str| match name {
        "ANTHROPIC_API_KEY" | "OPENAI_API_KEY" => Some("key".to_owned()),
        "ANTHROPIC_WORKSPACE_ID" => Some("wrkspc_1".to_owned()),
        _ => None,
    };
    let workspace = |provider| {
        let base_url = Some("https://h.example".to_owned());
        let options = EndpointOptions {
            provider,
            api_key: None,
            base_url,
            allow_insecure_http: false,
            reasoning: None,
        };
        connect(&options, &env).unwrap().workspace
    };
    assert_eq!(workspace(ProviderName::Anthropic).as_deref(), Some("wrkspc_1"));
    assert_eq!(workspace(ProviderName::AnthropicCompatible), None);
    assert_eq!(workspace(ProviderName::OpenAiCompatible), None);

    let sent = Arc::default();
    let ok = json!({ "content": [], "stop_reason": "end_turn" }).to_string();
    let transport = FakeTransport { script: vec![json!("ok")], ok, sent: Arc::clone(&sent) };
    let mut provider = HttpProvider::with_transport(
        Api::Anthropic,
        "key".into(),
        "https://h.example".into(),
        Box::new(transport),
    );
    provider.workspace = Some("wrkspc_1".to_owned());
    let request =
        Request { model: "m".into(), system_prompt: String::new(), messages: vec![], tools: vec![] };
    provider.complete(&request).await.unwrap();
    assert_eq!(sent.lock().unwrap()[0].1["headers"]["anthropic-workspace-id"], "wrkspc_1");
}

#[tokio::test(start_paused = true)]
async fn adapters() {
    let call_id = Regex::new("call-[0-9a-f]{32}").unwrap();
    for case in list(&stored("adapters.json")) {
        let kind = text(&case["kind"]);
        let name = format!("{kind} {}", case["name"]);
        let (api, base_url, ok) = match kind {
            "anthropic" => (
                Api::Anthropic,
                "https://h.example/",
                json!({ "content": [{ "type": "text", "text": "hi" }], "stop_reason": "end_turn", "usage": { "input_tokens": 3, "output_tokens": 4 } }),
            ),
            "openai" => (
                Api::OpenAi,
                "https://h.example/v1/",
                json!({ "choices": [{ "finish_reason": "stop", "message": { "content": "hi" } }], "usage": { "prompt_tokens": 3, "completion_tokens": 4 } }),
            ),
            _ => (
                Api::Gemini,
                "https://h.example/v1beta//",
                json!({ "candidates": [{ "finishReason": "STOP", "content": { "parts": [{ "text": "hi" }] } }], "usageMetadata": { "promptTokenCount": 3, "candidatesTokenCount": 4 } }),
            ),
        };
        let sent = Arc::default();
        let transport = FakeTransport {
            script: list(&case["script"]).clone(),
            ok: ok.to_string(),
            sent: Arc::clone(&sent),
        };
        let provider = HttpProvider::with_transport(api, "key".into(), base_url.into(), Box::new(transport));
        let r = &case["request"];
        let request = Request {
            model: text(&r["model"]).into(),
            system_prompt: text(&r["systemPrompt"]).into(),
            messages: read(&r["messages"]),
            tools: list(&r["tools"])
                .iter()
                .map(|t| waysafe_runtime::model::ToolDefinition {
                    name: text(&t["name"]).into(),
                    description: text(&t["description"]).into(),
                    input_schema: t["inputSchema"].clone(),
                })
                .collect(),
        };
        let result = provider.complete(&request).await;

        let sent = sent.lock().unwrap();
        let requests: Vec<&Value> = sent.iter().map(|(_, r)| r).collect();
        assert_eq!(json!(requests), case["sent"], "{name}");
        let waits: Vec<u128> = sent.windows(2).map(|w| (w[1].0 - w[0].0).as_millis()).collect();
        let expected: Vec<u128> =
            list(&case["delays"]).iter().map(|d| d.as_f64().unwrap().max(0.0) as u128).collect();
        // Tokio's clock counts whole milliseconds and rounds up.
        assert_eq!(waits.len(), expected.len(), "{name}");
        assert!(
            waits.iter().zip(&expected).all(|(w, e)| w.abs_diff(*e) <= 1),
            "{name}: {waits:?} {expected:?}"
        );

        match result {
            Err(e) if e.contains("not valid JSON") => {
                assert!(text(&case["result"]["error"]).contains("JSON"), "{name}")
            }
            Err(e) => assert_eq!(json!({ "error": e }), case["result"], "{name}"),
            Ok(reply) => {
                let mut got = json!({ "content": reply.content, "stopReason": reply.stop_reason });
                if let Some(u) = reply.usage {
                    let mut usage = json!({});
                    if let Some(n) = u.input_tokens {
                        usage["inputTokens"] = json!(n);
                    }
                    if let Some(n) = u.output_tokens {
                        usage["outputTokens"] = json!(n);
                    }
                    got["usage"] = usage;
                }
                // The IDs are random.
                let mut n = 0;
                let got = call_id
                    .replace_all(&compact(&got), |_: &regex::Captures| {
                        n += 1;
                        format!("gemini-call-{n}")
                    })
                    .into_owned();
                assert_eq!(got, case["result"]["ok"].to_string(), "{name}");
            }
        }
    }
}

// --- tools and the loop --------------------------------------------------------------------

struct Work(tempfile::TempDir);

impl Work {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }
    fn path(&self) -> String {
        paths::text(&self.0.path().canonicalize().unwrap()).unwrap()
    }
    fn write(&self, name: &str, body: &str) {
        let path = Path::new(&self.path()).join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }
    fn tree(&self) {
        for (name, body) in stored("tools.json")["tree"].as_object().unwrap() {
            self.write(&format!("app-root/{name}"), text(body));
        }
    }
    fn options(&self) -> ScanOptions {
        ScanOptions {
            target: format!("{}/app-root", self.path()),
            output_dir: format!("{}/out", self.path()),
            python_command: format!("{}/no-python", self.path()),
            ..ScanOptions::default()
        }
    }
    fn toolbox(&self, options: ScanOptions) -> Toolbox {
        let inventory = inventory::build(&options.target, 1_000_000).unwrap();
        let manifest = manifest::build(&inventory).unwrap();
        Toolbox::new(Arc::new(inventory), Arc::new(manifest), Arc::new(options), RESEARCHER)
    }
    /// Without folders, durations and random names.
    fn stable(&self, value: Value) -> String {
        let text = value.to_string().replace(&self.path(), "<root:work>");
        let text =
            Regex::new(r#"(\\+"durationMs\\+":)\d+"#).unwrap().replace_all(&text, "${1}0").into_owned();
        Regex::new(r"(action-outputs/[\w-]+)-[0-9a-f]{8}\.json")
            .unwrap()
            .replace_all(&text, "$1-<random>.json")
            .into_owned()
    }
}

fn ledger_json(toolbox: &Toolbox) -> Value {
    let ledger = toolbox.ledger();
    let sorted = |set: &indexmap::IndexSet<String>| {
        let mut names: Vec<String> = set.iter().cloned().collect();
        names.sort();
        names
    };
    let summary = ledger.summarize(&toolbox.manifest);
    json!({ "listCalls": ledger.list_calls, "searchCalls": ledger.search_calls, "filesListed": sorted(&ledger.files_listed),
        "filesRead": sorted(&ledger.files_read), "scannerRuns": summary.scanner_runs, "toolFailures": summary.tool_failures })
}

const DEFAULT_INSTRUCTION: &str = "Final step reached. Do not invoke any tools. Emit your complete final response now based strictly on what you already inspected.";

async fn converse(provider: &Script, toolbox: &Toolbox, profile: &Profile, input: &Value) -> Conversation {
    let instruction = input["finalStepInstruction"].as_str().unwrap_or(DEFAULT_INSTRUCTION);
    let keeps_output = input["state"].get("options").is_none();
    let settings = Settings {
        profile,
        model: "m",
        prompt: "Go",
        deadline: Instant::now()
            + if input["cancelled"] == true { Duration::ZERO } else { Duration::from_secs(600) },
        final_instruction: (input["forceFinalResponseOnLastStep"] == true).then_some(instruction),
        wrap_up: None,
        max_output_chars: input["maxActionOutputChars"].as_u64().map_or(MAX_OUTPUT_CHARS, |n| n as usize),
        output_dir: keeps_output.then(|| Path::new(&toolbox.options.output_dir)),
        parallel: 6,
    };
    agent_loop::run(provider, toolbox, &settings).await
}

#[test]
fn tool_definitions() {
    for (agent, expected) in stored("tools.json")["definitions"].as_object().unwrap() {
        let tools = Tool::definitions(&Profile::load(agent).unwrap().capabilities);
        let got: Vec<Value> = tools
            .iter()
            .map(|t| json!({ "name": t.name, "description": t.description, "inputSchema": t.input_schema }))
            .collect();
        assert_eq!(json!(got), *expected, "{agent}");
    }
}

#[tokio::test]
async fn tool_calls() {
    let work = Work::new();
    work.tree();
    let profile = Profile::load(RESEARCHER).unwrap();
    let shared = work.toolbox(work.options());
    let cut = Regex::new(r#"(Python worker unavailable: )[^"\\]*"#).unwrap();
    for case in list(&stored("tools.json")["calls"]) {
        let name =
            format!("{} {}", case["name"], case["input"].to_string().chars().take(200).collect::<String>());
        let toolbox = Toolbox::new(
            shared.inventory.clone(),
            shared.manifest.clone(),
            shared.options.clone(),
            RESEARCHER,
        );
        let call = json!({ "type": "tool_call", "id": "c", "name": case["name"], "input": case["input"] });
        let replies = json!([{ "content": [call], "stopReason": "tool_use" }, { "content": [], "stopReason": "end_turn" }]);
        let talk = converse(&script("fake", &replies).0, &toolbox, &profile, &json!({})).await;
        let got = json!({ "block": talk.messages[2].content[0], "ledger": ledger_json(&toolbox), "findings": toolbox.take_submitted() });
        // The operating system's words for a missing program.
        let got = cut.replace_all(&work.stable(got), "$1").into_owned();
        let got: Value = serde_json::from_str(&got).unwrap();
        let expected =
            json!({ "block": case["block"], "ledger": case["ledger"], "findings": case["findings"] });
        assert_eq!(compact(&got), compact(&expected), "{name}");
    }
}

#[tokio::test]
async fn conversations() {
    let work = Work::new();
    work.tree();
    for case in list(&stored("loop.json")) {
        let (name, input) = (text(&case["name"]), &case["input"]);
        let mut profile = Profile::load(text(&input["agent"])).unwrap();
        let limit = |key: &str| input["budgets"][key].as_u64();
        profile = profile.with_limits(&Limits {
            max_turns: limit("maxSteps"),
            max_tool_calls: limit("maxActionCalls"),
            max_total_tokens: limit("maxTotalTokens"),
            max_wall_time_ms: None,
        });
        if let Some(chars) = limit("maxContextChars") {
            profile.budgets.max_context_chars = chars as usize;
        }
        let mut options = work.options();
        options.redact_tool_outputs = input["state"]["redactToolOutputs"] == true;
        let toolbox = work.toolbox(options);
        let (provider, requests) = script("fake", &input["script"]);
        let talk = converse(&provider, &toolbox, &profile, input).await;
        let requests = requests.lock().unwrap().clone();
        assert_eq!(work.stable(recorded(&json!(requests))), case["requests"].to_string(), "{name}");
        assert_eq!(work.stable(ledger_json(&toolbox)), case["ledger"].to_string(), "{name}");
        let run = match &talk.error {
            Some(e) => json!({ "error": e }),
            None => {
                json!({ "ok": { "finalText": talk.text(), "messages": talk.messages, "turns": talk.turns, "toolCalls": talk.tool_calls,
                "stopReason": talk.stop_reason, "totalTokens": talk.total_tokens, "submittedFindings": toolbox.take_submitted() } })
            }
        };
        assert_eq!(work.stable(run), case["run"].to_string(), "{name}");
    }
}

#[test]
fn windows() {
    for case in list(&stored("window.json")) {
        let messages: Vec<ModelMessage> = read(&case["messages"]);
        let got = trim_window(&messages, case["maxChars"].as_u64().unwrap() as usize);
        assert_eq!(json!(got).to_string(), case["result"].to_string());
    }
}

/// A service that never answers cannot hold up a run.
#[tokio::test(start_paused = true)]
async fn silence_ends_at_the_deadline() {
    struct Silent;
    impl Provider for Silent {
        fn name(&self) -> &str {
            "silent"
        }
        fn complete<'a>(&'a self, _: &'a Request) -> Pending<'a, Result<Reply, String>> {
            Box::pin(std::future::pending())
        }
    }
    let work = Work::new();
    work.tree();
    let toolbox = work.toolbox(work.options());
    let profile = Profile::load(RESEARCHER).unwrap();
    let settings = Settings {
        profile: &profile,
        model: "m",
        prompt: "Go",
        deadline: Instant::now() + Duration::from_secs(60),
        final_instruction: None,
        wrap_up: None,
        max_output_chars: MAX_OUTPUT_CHARS,
        output_dir: None,
        parallel: 6,
    };
    let talk = agent_loop::run(&Silent, &toolbox, &settings).await;
    assert_eq!((talk.stop_reason.as_str(), talk.turns), ("budget_exhausted:wall_time", 1));
}

// --- the verifier -------------------------------------------------------------------------

#[test]
fn decisions() {
    for case in list(&stored("decisions.json")) {
        let got = read_decision(text(&case["text"]));
        let got = json!({ "findingId": "f", "decision": got.verdict, "rationale": got.rationale });
        assert_eq!(got, case["result"], "{}", case["text"]);
    }
    let pending = read_decision(r#"{"decision":"pending","reason":"x"}"#);
    assert_eq!(pending.verdict, Verdict::Inconclusive);
}

#[tokio::test]
async fn verification() {
    let work = Work::new();
    work.tree();
    for case in list(&stored("verifier.json")) {
        let (name, input) = (text(&case["name"]), &case["input"]);
        let toolbox = work.toolbox(work.options());
        let (provider, requests) = script("fake", &input["script"]);
        let limit = |key: &str| input["budgetOverrides"][key].as_u64();
        let options = verifier::Options {
            is_second: false,
            model: "jm",
            limits: Limits {
                max_turns: limit("maxSteps"),
                max_tool_calls: limit("maxActionCalls"),
                max_total_tokens: limit("maxTotalTokens"),
                max_wall_time_ms: limit("maxWallTimeMs"),
            },
            max_findings: input["maxFindings"].as_u64().map(|n| n as usize),
            shared_tokens: input["sharedTokenBudget"].as_u64(),
            total_time: input["totalWallTimeMs"].as_u64().map(Duration::from_millis),
            output_dir: None,
            concurrency: input["concurrency"].as_u64().unwrap_or(3) as usize,
            in_order: false,
            reviewer: None,
            asks_again: false,
        };
        let (findings, summary) = verify(&provider, &toolbox, read(&input["findings"]), &options).await;
        let expected = &case["outcome"]["ok"];
        assert_eq!(json!(findings), expected["findings"], "{name}");
        assert_eq!(json!(summary), expected["summary"], "{name}");
        let mut requests = requests.lock().unwrap().clone();
        for request in &mut requests {
            request["tools"] = json!(list(&request["tools"]).len());
        }
        let requests = work.stable(recorded(&json!(requests)));
        assert_eq!(requests, case["requests"].to_string(), "{name}");
        assert_eq!(ledger_json(&toolbox)["filesRead"], case["filesRead"], "{name}");
    }
    assert_eq!(Profile::load(VERIFIER).unwrap().id, VERIFIER);
}

// --- whole runs -----------------------------------------------------------------------------

fn normalise(value: &mut Value) {
    match value {
        Value::Object(fields) => {
            for (key, value) in fields {
                match key.as_str() {
                    "startedAt" | "completedAt" | "capturedAt" => *value = json!("<time>"),
                    "durationMs" => *value = json!("<duration>"),
                    "runId" => *value = json!("research-<run>"),
                    _ => normalise(value),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(normalise),
        _ => {}
    }
}

#[tokio::test]
async fn research_runs() {
    if std::process::Command::new("python3").arg("--version").output().is_err() {
        eprintln!("skipped: no python3 on this machine");
        return;
    }
    let work = Work::new();
    for folder in ["sample", "mixed"] {
        for name in ["vulnerable.py", "vulnerable.ts"] {
            work.write(
                &format!("{folder}/{name}"),
                &fs::read_to_string(root().join("tests/fixtures/sample-app").join(name)).unwrap(),
            );
        }
    }
    for (name, body) in [
        ("a.go", "package a\n"),
        ("b.go", "package b\n"),
        ("c.yml", "a: 1\n"),
        ("d.rb", "puts 1\n"),
        ("e.html", "<p>\n"),
    ] {
        work.write(&format!("mixed/{name}"), body);
    }
    for i in 0..9 {
        work.write(&format!("mixed/r{i}.rs"), "fn a() {}\n");
    }

    // What a scanner says holds the time it took, so its length can differ by a digit.
    let length = Regex::new(r"(redacted: )\d+( characters)").unwrap();
    for (i, case) in list(&stored("research.json")).iter().enumerate() {
        let (name, input) = (text(&case["name"]), &case["input"]);
        let owned = |key: &str| input[key].as_str().map(str::to_owned);
        let limit = |key: &str| input["budgetOverrides"][key].as_u64();
        let options = ResearchOptions {
            wrap_up: None,
            map: None,
            review: None,
            scan: ScanOptions {
                target: text(&input["target"]).replace("<root:work>", &work.path()),
                output_dir: format!("{}/research-{i}", work.path()),
                max_file_bytes: 1_000_000,
                python_command: "python3".into(),
                sarif: input["sarif"] == true,
                sarif_confirmed_only: input["sarifConfirmedOnly"] == true,
                redact_tool_outputs: input["transcriptMode"] == "redacted",
                ..ScanOptions::default()
            },
            endpoint: EndpointOptions {
                provider: ProviderName::OpenAiCompatible,
                api_key: None,
                base_url: None,
                allow_insecure_http: false,
                reasoning: None,
            },
            model: "m".into(),
            agent: owned("agent"),
            prompt: owned("prompt"),
            limits: Limits {
                max_turns: limit("maxTurns"),
                max_tool_calls: limit("maxToolCalls"),
                max_total_tokens: limit("maxTotalTokens"),
                max_wall_time_ms: None,
            },
            judge: (input["judge"] == true || input["judgeModel"].is_string()).then(|| JudgeOptions {
                model: owned("judgeModel"),
                max_findings: input["judgeMaxFindings"].as_u64().map(|n| n as usize),
                ..JudgeOptions::default()
            }),
            second_judge: None,
            shared_max_total_tokens: input["sharedMaxTotalTokens"].as_u64(),
            total_wall_time: input["totalWallTimeMs"].as_u64().map(Duration::from_millis),
        };
        let (researcher, requests) = script("fake", &input["script"]);
        let judge = input.get("judgeScript").map(|s| script("fake-judge", s));
        let judge_requests = judge.as_ref().map(|(_, r)| Arc::clone(r)).unwrap_or_default();
        let providers = Providers {
            researcher: Box::new(researcher),
            judge: judge.map(|(p, _)| Box::new(p) as Box<dyn Provider>),
            second_judge: None,
        };
        let stages = Mutex::new(vec![]);
        let progress = |stage: &str, detail: &str| stages.lock().unwrap().push(json!([stage, detail]));
        let result = match research(&options, &providers, &progress).await {
            Err(e) => {
                assert_eq!(json!({ "error": e.to_string() }), case["outcome"], "{name}");
                continue;
            }
            Ok(result) => result,
        };

        let expected = &case["outcome"]["ok"];
        let load = |path: &Path| serde_json::from_str::<Value>(&fs::read_to_string(path).unwrap()).unwrap();
        let (mut report, mut transcript) = (load(&result.paths.json), load(&result.transcript));
        assert_eq!(
            report["model"].as_object_mut().unwrap().shift_remove("promptVersion"),
            Some(json!(PROMPT_VERSION))
        );
        // Facts about this program and this machine.
        for key in ["platform", "pythonVersion", "waysafeVersion", "pythonWorkerVersion"] {
            assert!(report["environment"].as_object_mut().unwrap().shift_remove(key).is_some());
        }
        let stages = json!(*stages.lock().unwrap());
        for value in [&mut report, &mut transcript] {
            normalise(value);
        }
        assert_eq!(stages, case["progress"], "{name}");
        let [got, wanted] = [work.stable(transcript), expected["transcript"].to_string()]
            .map(|text| length.replace_all(&text, "$1<n>$2").into_owned());
        assert_eq!(got, wanted, "{name}");
        assert_eq!(work.stable(report), expected["report"].to_string(), "{name}");
        assert_eq!(json!(result.read_files), expected["readFilePaths"], "{name}");
        assert_eq!(json!(result.sarif.is_some_and(|p| p.exists())), expected["sarif"], "{name}");
        for (got, expected) in [(requests, &case["requests"]), (judge_requests, &case["judgeRequests"])] {
            let got = got.lock().unwrap();
            let brief: Vec<Value> = got
                .iter()
                .map(|r| json!({ "model": r["model"], "tools": list(&r["tools"]).len(),
                    "system": text(&r["systemPrompt"]).chars().take(60).collect::<String>(), "messages": r["messages"] }))
                .collect();
            assert_eq!(work.stable(json!(brief)), expected.to_string(), "{name}");
        }
    }
}

/// The scripted model of the two tests below: calls one tool, then says it is done, or
/// never answers again. As the judge it confirms.
struct Researcher {
    call: Value,
    then_silent: bool,
}

impl Provider for Researcher {
    fn name(&self) -> &str {
        "fake"
    }
    fn complete<'a>(&'a self, request: &'a Request) -> Pending<'a, Result<Reply, String>> {
        Box::pin(async move {
            let is_judge = request.system_prompt.contains("red-team verification agent");
            let (stop_reason, content) = if is_judge {
                let verdict = json!({ "decision": "confirmed", "evidenceChecked": ["app.js:2-3"], "reason": "Verified." });
                ("end_turn", json!({ "type": "text", "text": verdict.to_string() }))
            } else if request.messages.len() == 1 {
                ("tool_use", self.call.clone())
            } else if self.then_silent {
                return std::future::pending().await;
            } else {
                ("end_turn", json!({ "type": "text", "text": "Done." }))
            };
            Ok(Reply { stop_reason: stop_reason.to_owned(), content: vec![read(&content)], usage: None })
        })
    }
}

async fn run_researcher(
    work: &Work,
    python: &str,
    wall_ms: Option<u64>,
    researcher: Researcher,
) -> ScanReport {
    let endpoint = EndpointOptions {
        provider: ProviderName::OpenAiCompatible,
        api_key: None,
        base_url: None,
        allow_insecure_http: false,
        reasoning: None,
    };
    let options = ResearchOptions {
        wrap_up: Some(WRAP_UP),
        map: None,
        review: None,
        scan: ScanOptions {
            target: format!("{}/target", work.path()),
            output_dir: format!("{}/out", work.path()),
            max_file_bytes: 1_000_000,
            python_command: python.into(),
            ..ScanOptions::default()
        },
        endpoint,
        model: "m".into(),
        agent: None,
        prompt: None,
        limits: Limits { max_wall_time_ms: wall_ms, ..Limits::default() },
        judge: Some(JudgeOptions::default()),
        second_judge: None,
        shared_max_total_tokens: None,
        total_wall_time: None,
    };
    let providers = Providers { researcher: Box::new(researcher), judge: None, second_judge: None };
    research(&options, &providers, &|_, _| {}).await.unwrap().report
}

/// A file is not covered by a scanner that did not run.
#[tokio::test]
async fn a_scanner_that_fails_covers_nothing() {
    let work = Work::new();
    work.write("target/app.py", "import os\nos.system(input())\n");
    let call = json!({ "type": "tool_call", "id": "a", "name": "scan_python-ast-taint-hunter", "input": {} });
    let report = run_researcher(&work, "no-such-python", None, Researcher { call, then_silent: false }).await;
    assert_eq!(report.run_status, RunStatus::Partial);
    assert!(report.run_status_reasons.iter().any(|r| r.contains("python-ast-taint-hunter failed")));
    let coverage = json!(report.model.unwrap().coverage.unwrap());
    assert_eq!(coverage["uninspectedFiles"], json!(["app.py"]));
    assert!(!list(&coverage["toolFailures"]).is_empty());
}

/// The judge has its own time.
#[tokio::test]
async fn the_judge_still_runs_when_the_researcher_is_out_of_time() {
    let work = Work::new();
    work.write(
        "target/app.js",
        "export function handler(req) {\n  const cmd = req.query.cmd\n  exec(cmd)\n}\n",
    );
    let evidence = [("source", 2, "const cmd = req.query.cmd"), ("sink", 3, "exec(cmd)")]
        .map(|(kind, line, code)| json!({ "kind": kind, "detail": code, "file": "app.js", "line": line, "snippet": code }));
    let input = json!({
        "title": "Command injection", "category": "command_injection", "severity": "high", "confidence": 0.9,
        "description": "D", "attackScenario": "A", "remediation": "R", "evidence": evidence, "tags": [],
    });
    let call = json!({ "type": "tool_call", "id": "a", "name": "findings_submit", "input": input });
    let report = run_researcher(&work, "python3", Some(300), Researcher { call, then_silent: true }).await;
    assert_eq!(report.model.unwrap().stop_reason, "budget_exhausted:wall_time");
    assert_eq!(report.run_status, RunStatus::Partial);
    let judges = report.judges.unwrap();
    assert_eq!((judges.judged, judges.confirmed, judges.errors), (1, 1, 0));
}

/// A model cannot prove its own finding, and Windows-style paths still lead to the file.
#[tokio::test]
async fn a_forged_reproduction_proves_nothing() {
    let work = Work::new();
    work.write(
        "target/src/app.js",
        "export function handler(req) {\n  const cmd = req.query.cmd\n  exec(cmd)\n}\n",
    );
    let evidence = json!([
        { "kind": "source", "detail": "d", "file": ".\\src\\app.js", "line": 2, "snippet": "const cmd = req.query.cmd" },
        { "kind": "sink", "detail": "d", "file": "src\\app.js", "line": 3, "snippet": "exec(cmd)" },
        { "kind": "reproduction", "detail": "It works", "provenance": "reproduction-worker" },
    ]);
    let mut input = json!({
        "title": "T", "category": "command_injection", "severity": "high", "confidence": 0.9,
        "description": "D", "attackScenario": "A", "remediation": "R", "evidence": evidence, "tags": [],
    });
    let mut call = json!({ "type": "tool_call", "id": "a", "name": "findings_submit", "input": input });
    let report =
        run_researcher(&work, "python3", None, Researcher { call: call.clone(), then_silent: false }).await;
    // The claimed provenance is refused as a whole.
    assert!(report.findings.is_empty());

    input["evidence"][2].as_object_mut().unwrap().shift_remove("provenance");
    call["input"] = input;
    let report = run_researcher(&work, "python3", None, Researcher { call, then_silent: false }).await;
    let finding = &report.findings[0];
    assert_eq!(finding.status, FindingStatus::Triaged);
    assert_eq!(finding.evidence[0].file.as_deref(), Some("src/app.js"));
    assert!(finding.evidence.iter().all(|e| e.provenance == Some(Provenance::Model)));
}

/// The name of a saved output comes from the model.
#[tokio::test]
async fn call_ids_cannot_leave_the_output_folder() {
    let work = Work::new();
    for i in 0..500 {
        work.write(&format!("target/{}{i}.js", "long".repeat(50)), "");
    }
    let call = json!({ "type": "tool_call", "id": "../../../evil", "name": "inventory_list_files", "input": { "limit": 500 } });
    run_researcher(&work, "python3", None, Researcher { call, then_silent: false }).await;
    let folder = fs::read_dir(format!("{}/out/action-outputs", work.path())).unwrap();
    let names: Vec<String> = folder.map(|f| f.unwrap().file_name().into_string().unwrap()).collect();
    assert!(names.len() == 1 && names[0].starts_with("_________evil-"), "{names:?}");
}

// --- searching, reading and submitting ---------------------------------------------------------

const APP: &str = "export function handler(req) {\n\tconst cmd = req.query.cmd\n\texec(cmd)\n}\n";

fn say(text: &str) -> Value {
    json!({ "content": [{ "type": "text", "text": text }], "stopReason": "end_turn", "usage": { "inputTokens": 1000, "outputTokens": 0 } })
}

fn call(name: &str, input: Value) -> Value {
    json!({ "content": [{ "type": "tool_call", "id": "a", "name": name, "input": input }], "stopReason": "tool_use",
        "usage": { "inputTokens": 1000, "outputTokens": 0 } })
}

fn look() -> Value {
    call("source_read_file", json!({ "path": "app.js" }))
}

fn submission(sink: &str) -> Value {
    let evidence = [("source", 2, "const cmd = req.query.cmd"), ("sink", 3, sink)]
        .map(|(kind, line, code)| json!({ "kind": kind, "detail": "d", "file": "app.js", "line": line, "snippet": code }));
    call(
        "findings_submit",
        json!({ "title": "T", "category": "command_injection", "severity": "high", "confidence": 0.9, "description": "D",
            "attackScenario": "THE SCENARIO", "remediation": "R", "evidence": evidence }),
    )
}

/// A guided run with this script, and what the model was sent.
async fn guided(
    limits: Limits,
    script_: Value,
    judge: Option<Value>,
) -> (ScanReport, Vec<Value>, Vec<Value>) {
    let work = Work::new();
    work.write("target/app.js", APP);
    let options = ResearchOptions {
        wrap_up: Some(WRAP_UP),
        map: None,
        review: None,
        scan: ScanOptions {
            target: format!("{}/target", work.path()),
            output_dir: format!("{}/out", work.path()),
            max_file_bytes: 1_000_000,
            python_command: "python3".into(),
            ..ScanOptions::default()
        },
        endpoint: EndpointOptions {
            provider: ProviderName::OpenAiCompatible,
            api_key: None,
            base_url: None,
            allow_insecure_http: false,
            reasoning: None,
        },
        model: "m".into(),
        agent: None,
        prompt: None,
        limits,
        judge: judge.as_ref().map(|_| JudgeOptions::default()),
        second_judge: None,
        shared_max_total_tokens: None,
        total_wall_time: None,
    };
    let (researcher, requests) = script("fake", &script_);
    let judge = judge.map(|s| script("judge", &s));
    let judge_requests = judge.as_ref().map(|(_, r)| Arc::clone(r)).unwrap_or_default();
    let providers = Providers {
        researcher: Box::new(researcher),
        judge: judge.map(|(p, _)| Box::new(p) as Box<dyn Provider>),
        second_judge: None,
    };
    let report = research(&options, &providers, &|_, _| {}).await.unwrap().report;
    let taken = |r: Arc<Mutex<Vec<Value>>>| r.lock().unwrap().clone();
    (report, taken(requests), taken(judge_requests))
}

fn last_message(request: &Value) -> String {
    list(&request["messages"]).last().unwrap().to_string()
}

#[tokio::test]
async fn a_run_near_a_limit_can_still_submit() {
    let turns = |n| Limits { max_turns: Some(n), ..Limits::default() };
    let calls = Limits { max_tool_calls: Some(3), ..Limits::default() };
    // The third request would leave no room for a correction.
    let tokens = Limits { max_total_tokens: Some(5500), ..Limits::default() };
    for (limits, limit) in [(turns(5), "max_turns"), (calls, "tool_calls"), (tokens, "tokens")] {
        let (report, requests, _) =
            guided(limits, json!([look(), look(), look(), submission("exec(cmd)")]), None).await;
        assert_eq!(report.findings[0].status, FindingStatus::Triaged, "{limit}");
        let model = report.model.unwrap();
        assert_eq!(model.stop_reason, format!("wrapped_up:{limit}"));
        // It stopped early, and the report says so.
        assert_eq!(report.run_status, RunStatus::Partial);
        assert!(report.run_status_reasons.iter().any(|r| r.contains("stopped early")));
        assert!(last_message(requests.last().unwrap()).contains("inspection ends here"));
        // The tools stay the same, so that services can reuse what they have processed.
        assert!(requests.iter().all(|r| r["tools"] == requests[0]["tools"]));
    }
}

#[tokio::test]
async fn at_the_end_only_submissions_run() {
    let limits = Limits { max_turns: Some(4), ..Limits::default() };
    let (report, requests, _) = guided(limits, json!([look()]), None).await;
    assert_eq!(report.model.unwrap().stop_reason, "wrapped_up:max_turns");
    assert_eq!(requests.len(), 4);
    assert!(last_message(&requests[3]).contains("this call was not run"));
}

#[tokio::test]
async fn a_wrong_quote_can_be_corrected() {
    // The model writes two characters where the file has a tab.
    let wrong = submission("}\\texec(cmd)");
    let (report, requests, _) =
        guided(Limits::default(), json!([wrong, submission("exec(cmd)"), say("Done.")]), None).await;
    let answer = last_message(&requests[1]);
    assert!(
        answer.contains("the quote is not at app.js:3, where the file has") && answer.contains("exec(cmd)"),
        "{answer}"
    );
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].status, FindingStatus::Triaged);

    // Without a correction it is rejected, and the report shows it.
    let (report, ..) = guided(Limits::default(), json!([wrong, say("Done.")]), None).await;
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].status, FindingStatus::Rejected);
}

#[tokio::test]
async fn nothing_found_ends_the_run() {
    let (report, requests, _) = guided(Limits::default(), json!([look(), say("Nothing.")]), None).await;
    assert_eq!((requests.len(), report.model.unwrap().stop_reason.as_str()), (2, "end_turn"));
    assert!(last_message(&requests[1]).contains("[Budget: turn 1 of 40"));
}

#[tokio::test]
async fn the_judge_is_asked_again() {
    let yes = say(r#"{"decision":"confirmed","reason":"Seen."}"#);
    let found = || json!([submission("exec(cmd)"), say("Done.")]);
    // Ended its turn without a decision.
    let (report, _, requests) =
        guided(Limits::default(), found(), Some(json!([look(), say("Hm."), yes]))).await;
    assert_eq!((requests.len(), report.judges.unwrap().confirmed), (3, 1));
    assert!(last_message(&requests[2]).contains("without a decision"));
    // Ended its turn before it had read anything. It starts again, with its tools.
    let (report, _, requests) =
        guided(Limits::default(), found(), Some(json!([say("I will read."), look(), yes]))).await;
    assert_eq!((requests.len(), report.judges.unwrap().confirmed), (3, 1));
    assert_eq!(requests[1], requests[0]);
    // It is not asked to decide on what it has not read.
    let (report, _, requests) = guided(Limits::default(), found(), Some(json!([say("I will read.")]))).await;
    assert_eq!((requests.len(), report.judges.unwrap().inconclusive), (3, 1));
    assert!(requests.iter().all(|r| !list(&r["tools"]).is_empty()));
    // Blocked by the service.
    let (report, _, requests) =
        guided(Limits::default(), found(), Some(json!([{ "throws": "blocked" }, yes]))).await;
    let judges = report.judges.unwrap();
    assert_eq!((requests.len(), judges.confirmed, judges.errors), (2, 1, 0));
    assert!(
        requests[0].to_string().contains("THE SCENARIO") && !requests[1].to_string().contains("THE SCENARIO")
    );
    // Read until its tokens were used up. The decision has its own share.
    let mut long = look();
    long["usage"]["inputTokens"] = json!(300_000);
    let (report, _, requests) = guided(Limits::default(), found(), Some(json!([long, yes]))).await;
    assert_eq!((requests.len(), report.judges.unwrap().confirmed), (2, 1));
    assert_eq!(list(&requests[1]["tools"]).len(), 0);
    // A model that declines is left alone.
    let no = json!({ "content": [], "stopReason": "refusal" });
    let (report, _, requests) = guided(Limits::default(), found(), Some(json!([no, yes]))).await;
    assert_eq!((requests.len(), report.judges.unwrap().refusals), (1, 1));
}

#[tokio::test]
async fn a_search_can_ask_for_several_things() {
    let work = Work::new();
    work.tree();
    work.write("app-root/z.js", "one\nalpha()\nthree\nbeta(1)\nfive\n");
    let toolbox = work.toolbox(work.options());
    let run = async |input: Value| {
        let capabilities = Profile::load(RESEARCHER).unwrap().capabilities;
        let tool = Tool::find("source_search_code", &capabilities).unwrap();
        let input = tool.check(input.as_object().unwrap())?;
        toolbox.run(tool, input, Instant::now() + Duration::from_secs(60)).await
    };
    let got = run(json!({ "queries": ["alpha(", "beta("], "contextLines": 1 })).await.unwrap();
    assert_eq!(
        got["matches"],
        json!([
            { "path": "z.js", "line": 2, "query": "alpha(", "text": "1: one\n2: alpha()\n3: three" },
            { "path": "z.js", "line": 4, "query": "beta(", "text": "3: three\n4: beta(1)\n5: five" },
        ])
    );
    let got = run(json!({ "query": r"^(alpha|beta)\(\d", "regex": true })).await.unwrap();
    assert_eq!((list(&got["matches"]).len(), &got["matches"][0]["line"]), (1, &json!(4)));
    // A common word does not hide the rare one, and the rest is announced.
    let got = run(json!({ "queries": ["find", "beta("], "maxResults": 4 })).await.unwrap();
    assert!(list(&got["matches"]).iter().any(|m| m["query"] == "beta("));
    assert_eq!((&got["truncated"], &got["moreMatches"]["fileCount"]), (&json!(true), &json!(12)));
    assert!(run(json!({ "query": "(", "regex": true })).await.unwrap_err().contains("Invalid pattern"));
    assert!(run(json!({})).await.unwrap_err().contains("give `query` or `queries`"));
}

#[tokio::test]
async fn one_read_can_cover_several_places() {
    let work = Work::new();
    work.write("app-root/a.js", &(1..=30).map(|n| format!("line {n}\n")).collect::<String>());
    work.write("app-root/long.js", &format!("{}\n", "x".repeat(200)).repeat(400));
    let toolbox = work.toolbox(work.options());
    let run = async |input: Value| {
        let capabilities = Profile::load(RESEARCHER).unwrap().capabilities;
        let tool = Tool::find("source_read_file", &capabilities).unwrap();
        let input = tool.check(input.as_object().unwrap())?;
        toolbox.run(tool, input, Instant::now() + Duration::from_secs(60)).await
    };
    let part = |first: u64, last: u64| json!({ "path": "a.js", "startLine": first, "endLine": last });
    // One that is wrong does not spoil the others.
    let got = run(json!({ "ranges": [part(2, 3), { "path": "none.js" }, part(29, 40)] })).await.unwrap();
    let excerpts = list(&got["excerpts"]);
    assert_eq!(excerpts[0]["content"], "2: line 2\n3: line 3");
    assert!(text(&excerpts[1]["error"]).contains("not in the authorized"));
    assert_eq!(excerpts[2]["content"], "29: line 29\n30: line 30\n31: ");
    assert!(text(&got["note"]).starts_with("[UNTRUSTED SOURCE CONTENT]"));
    assert_eq!(ledger_json(&toolbox)["filesRead"], json!(["a.js"]));
    // The whole answer has a limit, and what did not fit is named.
    let long = json!({ "path": "long.js", "endLine": 400 });
    let got = run(json!({ "ranges": vec![long; 6] })).await.unwrap();
    let has_text: Vec<bool> = list(&got["excerpts"]).iter().map(|e| e.get("content").is_some()).collect();
    assert_eq!(has_text, [true, true, true, false, false, false]);
    assert!(run(json!({})).await.unwrap_err().contains("give `path` or `ranges`"));
    assert!(run(json!({ "ranges": [{ "path": "none.js" }] })).await.is_err());
}

#[tokio::test]
async fn the_researcher_gets_a_map() {
    let work = Work::new();
    work.write("target/lib/archive.js", "const unzip = (entry, folder) => {\n  const file = path.join(folder, entry.name);\n  fs.writeFileSync(file, entry.data);\n};\n");
    for name in ["colors", "dates", "money", "names", "sizes", "units"] {
        work.write(&format!("target/lib/{name}.js"), "exports.show = value => {\n  return `${value}`;\n};\n");
    }
    work.write("target/test/archive.test.js", "path.join(a, b)\n");
    let sent = async |map: Option<Vec<u32>>| {
        let (researcher, requests) = script("fake", &json!([say("Nothing.")]));
        let options = ResearchOptions {
            wrap_up: Some(WRAP_UP),
            map,
            review: None,
            scan: ScanOptions {
                target: format!("{}/target", work.path()),
                output_dir: format!("{}/out", work.path()),
                max_file_bytes: 1_000_000,
                python_command: "python3".into(),
                ..ScanOptions::default()
            },
            endpoint: EndpointOptions {
                provider: ProviderName::OpenAiCompatible,
                api_key: None,
                base_url: None,
                allow_insecure_http: false,
                reasoning: None,
            },
            model: "m".into(),
            agent: None,
            prompt: Some("Look.".into()),
            limits: Limits::default(),
            judge: None,
            second_judge: None,
            shared_max_total_tokens: None,
            total_wall_time: None,
        };
        let providers = Providers { researcher: Box::new(researcher), judge: None, second_judge: None };
        research(&options, &providers, &|_, _| {}).await.unwrap();
        let request = requests.lock().unwrap()[0].clone();
        text(&request["messages"][0]["content"][0]["text"]).to_owned()
    };
    assert_eq!(sent(None).await, "Look.");
    for cwes in [vec![22], vec![]] {
        let prompt = sent(Some(cwes)).await;
        assert!(prompt.starts_with("Look.\n\n[Map, made by WaySafe"), "{prompt}");
        assert!(prompt.contains("\n1. lib/archive.js (4 lines)\n   unzip 1-4: 2, 3\n"), "{prompt}");
        assert!(!prompt.contains("archive.test.js"), "{prompt}");
    }
}

/// Sends one request and returns the bodies that went out.
async fn bodies(api: Api, reasoning: Option<Reasoning>, script: Vec<Value>) -> (bool, Vec<Value>) {
    let sent = Arc::default();
    let transport = FakeTransport { script, ok: "{}".to_owned(), sent: Arc::clone(&sent) };
    let mut provider =
        HttpProvider::with_transport(api, "k".into(), "https://h.example".into(), Box::new(transport));
    provider.reasoning = reasoning;
    let request = Request { model: "m".into(), system_prompt: "s".into(), messages: vec![], tools: vec![] };
    let is_good = provider.complete(&request).await.is_ok();
    let sent = sent.lock().unwrap();
    (is_good, sent.iter().map(|(_, r)| serde_json::from_str(text(&r["body"])).unwrap()).collect())
}

/// An answer that is cut off costs the same and says nothing.
#[tokio::test]
async fn answers_have_no_limit_of_ours() {
    for api in [Api::OpenAi, Api::Gemini] {
        let (_, sent) = bodies(api, None, vec![json!("ok")]).await;
        assert!(!sent[0].to_string().to_lowercase().contains("tokens"), "{}", sent[0]);
    }
    let too_long = json!({ "status": 400, "body": "max_tokens: 128000 > 32000, the maximum for this model" });
    let other = json!({ "status": 400, "body": "no such model" });
    for (script, good, limits) in [
        (vec![json!("ok")], true, vec![128_000]),
        (vec![too_long.clone(), too_long.clone(), json!("ok")], true, vec![128_000, 64_000, 32_000]),
        (vec![too_long; 4], false, vec![128_000, 64_000, 32_000, 8_000]),
        (vec![other], false, vec![128_000]),
    ] {
        let (is_good, sent) = bodies(Api::Anthropic, None, script).await;
        let asked: Vec<u64> = sent.iter().map(|b| b["max_tokens"].as_u64().unwrap()).collect();
        assert_eq!((is_good, asked), (good, limits));
    }
}

/// A busy service charges nothing for what it refuses, so WaySafe comes back when it is told to.
#[tokio::test(start_paused = true)]
async fn waits_for_a_busy_service() {
    let no = |status: u16, after: &[&str]| {
        let headers: serde_json::Map<_, _> =
            after.iter().map(|time| ("retry-after".to_owned(), json!(time))).collect();
        json!({ "status": status, "body": "busy", "headers": headers })
    };
    for (refusal, times, good, asked, seconds) in [
        (no(429, &["30"]), 8, true, 9, 240),
        (no(529, &[]), 6, true, 7, 31),
        // It may be the limit of a month, which no waiting ends.
        (no(429, &[]), 3, false, 3, 1),
        (no(500, &["30"]), 3, false, 3, 60),
        (no(429, &["60"]), 20, false, 11, 600),
    ] {
        let mut script = vec![refusal.clone(); times];
        script.push(json!("ok"));
        let began = Instant::now();
        let (is_good, sent) = bodies(Api::Anthropic, None, script).await;
        assert_eq!((is_good, sent.len()), (good, asked), "{refusal}");
        assert_eq!(began.elapsed().as_secs(), seconds, "{refusal}");
    }
}

/// Services drop long answers that are asked for in one piece, so they come in parts.
#[tokio::test]
async fn an_answer_in_parts_is_put_together() {
    let part = |delta: Value| format!("data: {}\n\n", json!({ "choices": [{ "delta": delta }] }));
    let call = |more: Value| json!({ "tool_calls": [more] });
    let parts = [
        ": keep-alive\n\n".to_owned(),
        part(json!({ "role": "assistant", "content": null, "reasoning_content": "Hm." })),
        part(json!({ "content": "He" })),
        part(json!({ "content": "llo" })),
        part(call(json!({ "index": 0, "id": "c1", "function": { "name": "look", "arguments": "" } }))),
        part(call(json!({ "index": 0, "id": "", "function": { "arguments": "{\"a\"" } }))),
        part(call(json!({ "index": 0, "function": { "arguments": ":1}" } }))),
    ]
    .concat();
    let end = "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":4}}\n\ndata: [DONE]\n\n";
    let get = async |body: String| {
        let step = json!({ "status": 200, "body": body });
        let transport = FakeTransport { script: vec![step], ok: String::new(), sent: Arc::default() };
        let address = "https://h.example".into();
        let provider = HttpProvider::with_transport(Api::OpenAi, "k".into(), address, Box::new(transport));
        let request =
            Request { model: "m".into(), system_prompt: "s".into(), messages: vec![], tools: vec![] };
        provider.complete(&request).await
    };
    let reply = get(parts.clone() + end).await.unwrap();
    assert_eq!(
        json!(reply.content),
        json!([{ "type": "text", "text": "Hello" }, { "type": "tool_call", "id": "c1", "name": "look", "input": { "a": 1 } }])
    );
    assert_eq!(reply.stop_reason, "tool_calls");
    assert_eq!(reply.usage, Some(Usage { input_tokens: Some(3), output_tokens: Some(4) }));
    // Half an answer is none.
    assert!(get(parts).await.unwrap_err().contains("broke off"));
    let refused = "data: {\"error\":{\"message\":\"too busy\"}}\n\n".to_owned();
    assert!(get(refused).await.unwrap_err().contains("too busy"));
    let no = json!({ "status": 400, "body": "stream_options is not permitted" });
    let (_, sent) = bodies(Api::OpenAi, None, vec![no, json!("ok")]).await;
    assert!(sent[1]["stream"] == true && sent[1].get("stream_options").is_none());
}

#[tokio::test]
async fn each_service_gets_the_reasoning_in_its_own_words() {
    for (api, place) in [
        (Api::OpenAi, "/reasoning_effort"),
        (Api::Anthropic, "/output_config/effort"),
        (Api::Gemini, "/generationConfig/thinkingConfig/thinkingLevel"),
    ] {
        let (_, sent) = bodies(api, Some(Reasoning::Low), vec![json!("ok")]).await;
        assert_eq!(sent[0].pointer(place), Some(&json!("low")), "{}", sent[0]);
        let (_, sent) = bodies(api, None, vec![json!("ok")]).await;
        assert_eq!(sent[0].pointer(place), None);
    }
    assert!(Reasoning::parse("lots").is_err());
}

/// Counts how many checks run at the same time.
struct Busy {
    now: std::sync::atomic::AtomicUsize,
    most: Arc<std::sync::atomic::AtomicUsize>,
}

impl Provider for Busy {
    fn name(&self) -> &str {
        "busy"
    }

    fn complete<'a>(&'a self, _: &'a Request) -> Pending<'a, Result<Reply, String>> {
        use std::sync::atomic::Ordering::SeqCst;
        Box::pin(async move {
            self.most.fetch_max(self.now.fetch_add(1, SeqCst) + 1, SeqCst);
            tokio::time::sleep(Duration::from_millis(30)).await;
            self.now.fetch_sub(1, SeqCst);
            let content = json!({ "type": "text", "text": r#"{"decision":"confirmed","reason":"Seen."}"# });
            Ok(Reply { stop_reason: "end_turn".into(), content: vec![read(&content)], usage: None })
        })
    }
}

#[tokio::test]
async fn findings_are_checked_together_as_far_as_the_tokens_go() {
    let work = Work::new();
    work.write("app-root/app.js", APP);
    let toolbox = work.toolbox(work.options());
    let finding = |n: usize| -> Finding {
        let mut finding = json!({ "id": format!("f{n}"), "title": format!("T{n}"), "category": "c", "severity": "high",
            "confidence": 0.9, "status": "triaged", "description": "D", "attackScenario": "A", "remediation": "R",
            "source": "s", "evidence": [], "validation": [], "tags": [] });
        finding["novelty"] = json!(NoveltyRecord::default());
        serde_json::from_value(finding).unwrap()
    };
    let share = Profile::load(VERIFIER).unwrap().budgets.max_total_tokens;
    for (shared, most) in [(None, 3), (Some(share * 10), 3), (Some(share * 2 + 1), 2), (Some(share / 2), 1)] {
        let seen = Arc::default();
        let provider = Busy { now: Default::default(), most: Arc::clone(&seen) };
        let options = verifier::Options {
            is_second: false,
            model: "m",
            limits: Limits::default(),
            max_findings: None,
            shared_tokens: shared,
            total_time: None,
            output_dir: None,
            concurrency: 3,
            in_order: false,
            reviewer: None,
            asks_again: false,
        };
        let (_, summary) =
            verifier::verify(&provider, &toolbox, (0..6).map(finding).collect(), &options).await;
        assert_eq!(
            (summary.confirmed, seen.load(std::sync::atomic::Ordering::SeqCst)),
            (6, most),
            "{shared:?}"
        );
    }
}

/// A review of two files, with a judge.
fn review_options(work: &Work) -> ResearchOptions {
    ResearchOptions {
        wrap_up: Some(WRAP_UP),
        map: None,
        review: Some(ReviewOptions {
            audit: false,
            part: Part::default(),
            files: 2,
            large: false,
            weakness: "CWE-22: Path Traversal".into(),
            cwes: vec![22],
            earlier: None,
            kept: None,
            hunt: false,
            known_flaws: vec![],
        }),
        scan: ScanOptions {
            target: format!("{}/target", work.path()),
            output_dir: format!("{}/out", work.path()),
            max_file_bytes: 1_000_000,
            python_command: "python3".into(),
            ..ScanOptions::default()
        },
        endpoint: EndpointOptions {
            provider: ProviderName::OpenAiCompatible,
            api_key: None,
            base_url: None,
            allow_insecure_http: false,
            reasoning: None,
        },
        model: "m".into(),
        agent: None,
        prompt: None,
        limits: Limits::default(),
        judge: Some(JudgeOptions::default()),
        second_judge: None,
        shared_max_total_tokens: Some(1_000_000),
        total_wall_time: None,
    }
}

/// A review of two of three files with these answers, and what the model was asked after it
/// had chosen the files.
async fn reviewed(answers: Value, judge: Value) -> (ScanReport, Vec<Value>, Vec<Value>) {
    let choice = say(r#"{"choose": [{"file": 1, "why": "Writes."}, {"file": 2, "why": "Path."}]}"#);
    let answers = [vec![choice], list(&answers).to_vec()].concat();
    let (report, mut questions, checks) = reviewed_from_the_start(json!(answers), judge).await;
    questions.remove(0);
    (report, questions, checks)
}

async fn reviewed_from_the_start(answers: Value, judge: Value) -> (ScanReport, Vec<Value>, Vec<Value>) {
    reviewed_with(answers, judge, |_| {}).await
}

async fn reviewed_with(
    answers: Value,
    judge: Value,
    change: impl FnOnce(&mut ResearchOptions),
) -> (ScanReport, Vec<Value>, Vec<Value>) {
    let (report, questions, [checks, _]) = reviewed_by(answers, [judge, json!([])], change).await;
    (report, questions, checks)
}

/// The same with two judges.
async fn reviewed_by(
    answers: Value,
    judges: [Value; 2],
    change: impl FnOnce(&mut ResearchOptions),
) -> (ScanReport, Vec<Value>, [Vec<Value>; 2]) {
    let work = Work::new();
    work.write("target/CHANGES.md", "- Fix path traversal through the name of an entry\n");
    work.write(
        "target/lib/archive.js",
        "const { target } = require('./place');\n\nfunction unzip(entry, folder) {\n  const file = target(folder, entry.name);\n  fs.writeFileSync(file, entry.data);\n}\n",
    );
    work.write(
        "target/lib/place.js",
        "function target(folder, name) {\n  return path.join(folder, clean(name));\n}\n",
    );
    work.write("target/lib/names.js", "function clean(name) {\n  return name;\n}\n");
    let mut options = review_options(&work);
    change(&mut options);
    let (researcher, questions) = script("fake", &answers);
    let [(judge, checks), (second_judge, second_checks)] = judges.map(|judge| script("judge", &judge));
    let providers = Providers {
        researcher: Box::new(researcher),
        judge: Some(Box::new(judge)),
        second_judge: Some(Box::new(second_judge)),
    };
    let report = research(&options, &providers, &|_, _| {}).await.unwrap().report;
    let taken = |r: Arc<Mutex<Vec<Value>>>| r.lock().unwrap().clone();
    (report, taken(questions), [checks, second_checks].map(taken))
}

#[tokio::test]
async fn files_are_reviewed_one_by_one() {
    let flaw = json!({ "title": "Name leaves the folder", "line": 5, "entry": "3", "input": "../../x", "why": "No check.",
        "fix": "Check it.", "severity": "High", "certainty": 80 });
    // A line that is not there cannot be a finding.
    let flaws = json!({ "flaws": [{ "line": 500, "certainty": 99 }, flaw] });
    let answers =
        json!([say(&format!("```json\n{flaws}\n```")), say("Nothing here."), say(r#"{"flaws": []}"#)]);
    let judge = json!([
        say(r#"{"decision": "inconclusive", "reason": "Not shown.", "see": ["clean()", "none"]}"#),
        say(r#"{"decision": "confirmed", "reason": "Line 5 writes there."}"#),
    ]);
    let (report, questions, checks) = reviewed(answers, judge).await;
    assert_eq!(report.findings.len(), 1);
    let finding = &report.findings[0];
    assert_eq!((finding.status, finding.cwe.as_deref()), (FindingStatus::Triaged, Some("CWE-22")));
    assert_eq!((finding.severity, finding.confidence, &*finding.category), (Severity::High, 0.8, "path"));
    // The program copies the quotes itself.
    let sink = finding.evidence.iter().find(|e| e.kind == EvidenceKind::Sink).unwrap();
    assert_eq!(sink.snippet.as_deref(), Some("fs.writeFileSync(file, entry.data);"));
    assert_eq!(finding.validation.last().unwrap().verdict, Verdict::Confirmed);

    // Each file has its own conversation, with the code that it calls, and without tools.
    let asked = |n: usize| list(&questions[n]["messages"]);
    assert_eq!((questions.len(), asked(0).len(), asked(1).len(), asked(2).len()), (3, 1, 1, 3));
    let first = asked(0)[0].to_string();
    assert!(first.contains("File under review: lib/archive.js\\n1: const"), "{first}");
    assert!(first.contains("// lib/place.js\\n1: function target"), "{first}");
    assert!(questions.iter().chain(&checks).all(|q| list(&q["tools"]).is_empty()));
    let check = checks[0]["messages"][0].to_string();
    assert!(check.contains("in lib/archive.js, line 5") && check.contains("../../x"), "{check}");
    // The judge is shown what it asks for.
    let more = list(&checks[1]["messages"])[2].to_string();
    assert!(more.contains("// lib/names.js\\n1: function clean") && more.contains("Decide now"), "{more}");
    let model = report.model.unwrap();
    assert_eq!((&*model.agent, model.turns, &*model.stop_reason), ("file-reviewer", 4, "stop"));
    assert_eq!(model.coverage.unwrap().uninspected_files, ["lib/names.js"]);
}

/// A hunt asks two questions about each file, and says what to check and what was fixed.
#[tokio::test]
async fn a_hunt_looks_twice_at_each_file() {
    let plan = say(
        r#"{"choose": [{"file": "lib/place.js", "check": "A name never leaves the folder."}, {"file": 1}]}"#,
    );
    let flaw = |line: u32, cwe: Value, title: &str| json!({ "title": title, "line": line, "cwe": cwe, "certainty": 60 });
    let found = |flaws: Value| say(&json!({ "protects": ["2: the name"], "flaws": flaws }).to_string());
    // The first two are about one file. Both name the same flaw, the second one more.
    let answers = json!([
        plan,
        found(json!([flaw(2, json!("CWE-22"), "Name")])),
        found(json!([flaw(1, json!(22), "Same name"), flaw(2, json!(59), "Link")])),
        found(json!([])),
        found(json!([])),
        say(r#"{"order": [{"report": 2}, {"report": 1}]}"#),
    ]);
    let yes = say(r#"{"decision": "confirmed", "reason": "Yes."}"#);
    let known = KnownFlaw { id: "GHSA-1".into(), title: "Link in an archive".into(), ..Default::default() };
    let (report, questions, checks) = reviewed_with(answers, json!([yes, yes]), |options| {
        let review = options.review.as_mut().unwrap();
        review.hunt = true;
        review.weakness = ANY_WEAKNESS.into();
        review.cwes = vec![];
        review.known_flaws = vec![known];
    })
    .await;
    let got: Vec<_> = report.findings.iter().map(|f| (&*f.title, f.cwe.as_deref())).collect();
    assert_eq!(got, [("Link", Some("CWE-59")), ("Name", Some("CWE-22"))]);
    assert_eq!((report.run_status, questions.len(), checks.len()), (RunStatus::Partial, 6, 2));
    let asked: Vec<String> = questions.iter().map(|q| q["messages"][0].to_string()).collect();
    for hint in ["- GHSA-1 Link in an archive.", "- Fix path traversal through the name of an entry"] {
        assert!(asked[0].contains(hint) && asked[2].contains(hint) && !asked[1].contains(hint), "{hint}");
    }
    for question in &asked[1..3] {
        assert!(question.contains("File under review: lib/place.js"), "{question}");
        assert!(question.contains("among other things: A name never leaves the folder."), "{question}");
    }
    assert!(!asked[3].contains("among other things"), "{}", asked[3]);

    // Without one of the two answers the file does not count as reviewed.
    let answers = json!([plan, found(json!([])), { "throws": "gone" }, found(json!([])), found(json!([]))]);
    let (report, ..) = reviewed_with(answers, json!([yes]), |options| {
        options.review.as_mut().unwrap().hunt = true;
    })
    .await;
    let model = report.model.unwrap();
    assert_eq!((report.run_status, &*model.stop_reason), (RunStatus::Failed, "error: gone"));
    assert_eq!(model.coverage.unwrap().uninspected_files, ["lib/names.js", "lib/place.js"]);
}

/// The model chooses among the files that the program found likely.
#[tokio::test]
async fn the_model_chooses_the_files() {
    let none = say(r#"{"flaws": []}"#);
    let left_out = async |answers: Vec<Value>| {
        let answers = [answers, vec![none.clone()]].concat();
        let (report, questions, _) = reviewed_from_the_start(json!(answers), json!([none])).await;
        let model = report.model.unwrap();
        (model.coverage.unwrap().uninspected_files, report.run_status, questions)
    };
    let (files, status, questions) = left_out(vec![say(
        r#"{"choose": [{"file": "lib/names.js", "why": "Cleans."}, {"file": 1}, {"file": 2}]}"#,
    )])
    .await;
    // Two of them, in the order of the answer. The third was not looked at, and the report
    // says so.
    assert_eq!((files, status, questions.len()), (vec!["lib/place.js".to_owned()], RunStatus::Partial, 3));
    let question = questions[0]["messages"][0].to_string();
    assert!(
        question.contains("only 2 of its files") && question.contains("1. lib/archive.js ("),
        "{question}"
    );
    assert!(question.contains("   5: fs.writeFileSync(file, entry.data);"), "{question}");
    assert!(questions[1].to_string().contains("File under review: lib/names.js"));

    // Without reasons, as text, twice, and a number that does not exist: the first one of
    // the program's order fills the gap.
    let (files, ..) = left_out(vec![say(r#"{"choose": ["3", 3, 77, "elsewhere.js"]}"#)]).await;
    assert_eq!(files, ["lib/place.js"]);
    // No usable answer, or a refusal: the program's order.
    let refused = json!({ "content": [], "stopReason": "refusal" });
    for (answers, asked) in [(vec![say("All."), say("All.")], 4), (vec![refused], 3)] {
        let (files, status, questions) = left_out(answers).await;
        assert_eq!((files, status), (vec!["lib/names.js".to_owned()], RunStatus::Partial));
        assert_eq!(questions.len(), asked);
    }
    // No answer at all ends the run.
    let (files, status, questions) = left_out(vec![json!({ "throws": "gone" })]).await;
    assert_eq!((files.len(), status, questions.len()), (3, RunStatus::Failed, 1));
}

/// Answers a review by what it is asked, and notes each question it has answered. After `most`
/// answers it is silent, or gives an error.
struct Answers {
    answered: Arc<Mutex<Vec<String>>>,
    most: usize,
    /// Tells that it is silent now.
    silent: Option<Arc<tokio::sync::Notify>>,
    /// About this file it says nothing that can be read.
    unclear: Option<usize>,
}

impl Provider for Answers {
    fn name(&self) -> &str {
        "answers"
    }

    fn complete<'a>(&'a self, request: &'a Request) -> Pending<'a, Result<Reply, String>> {
        Box::pin(async move {
            let ContentBlock::Text { text: question, .. } = &request.messages[0].content[0] else { panic!() };
            let number = |before: &str| {
                let at = question.split_once(before)?.1;
                at.split(|c: char| !c.is_ascii_digit()).next()?.parse::<usize>().ok()
            };
            let answer = if let Some(count) = number("but only ") {
                // Every second file.
                json!({ "choose": (1..=count).map(|n| 2 * n).collect::<Vec<_>>() })
            } else if let Some(file) = number("File under review: lib/f") {
                if self.unclear == Some(file) {
                    let content = vec![read(&say("Hm.")["content"][0])];
                    return Ok(Reply { stop_reason: "end_turn".into(), content, usage: None });
                }
                json!({ "flaws": [{ "title": "Any file", "line": 2, "certainty": 60 }] })
            } else {
                let n = number("in lib/f").unwrap();
                json!({ "decision": if n % 3 == 0 { "confirmed" } else { "rejected" }, "likelihood": n % 100, "reason": "So." })
            };
            if self.answered.lock().unwrap().len() >= self.most {
                let Some(silent) = &self.silent else { return Err("gone".to_owned()) };
                silent.notify_one();
                return std::future::pending().await;
            }
            self.answered.lock().unwrap().push(question.clone());
            let content = vec![read(&json!({ "type": "text", "text": answer.to_string() }))];
            let usage = Some(Usage { input_tokens: Some(100), output_tokens: Some(10) });
            Ok(Reply { stop_reason: "end_turn".into(), content, usage })
        })
    }
}

/// In a large project the model chooses in rounds, every finding is judged, and a run that was
/// interrupted goes on without asking anything twice.
#[tokio::test]
async fn a_large_project_is_reviewed_in_rounds() {
    let work = Work::new();
    for n in 0..130 {
        let code = format!("function f{n:03}(name) {{\n  return fs.readFileSync(name);\n}}\n");
        work.write(&format!("target/lib/f{n:03}.js"), &code);
    }
    let mut options = review_options(&work);
    let review = options.review.as_mut().unwrap();
    (review.files, review.large) = (70, true);
    options.shared_max_total_tokens = None;
    let limited = ResearchOptions { shared_max_total_tokens: Some(10_000), ..options.clone() };
    let run = async |answered: &Arc<Mutex<Vec<String>>>, most: usize, is_silent: bool, unclear| {
        // 9,999 stands for a run with a limit of tokens.
        let options = if most == 9_999 { &limited } else { &options };
        let silent = Arc::new(tokio::sync::Notify::new());
        let model = || {
            let silent = is_silent.then(|| silent.clone());
            Box::new(Answers { answered: answered.clone(), most, silent, unclear }) as Box<dyn Provider>
        };
        let providers = Providers { researcher: model(), judge: Some(model()), second_judge: None };
        tokio::select! {
            done = research(options, &providers, &|_, _| {}) => Some(done.unwrap()),
            () = silent.notified() => None,
        }
    };
    let kept = Path::new(&options.scan.output_dir).join("answers-so-far.jsonl");
    let questions = |answered: &Arc<Mutex<Vec<String>>>| answered.lock().unwrap().clone();

    let asked = Arc::default();
    let done = run(&asked, usize::MAX, false, None).await.unwrap();
    let asked = questions(&asked);
    // Three rounds, 70 files and 70 checks. No question compares all findings.
    assert_eq!((asked.len(), done.can_go_on, kept.exists()), (3 + 70 + 70, false, false));
    let counts = ["only 33 of its", "only 32 of its", "only 5 of its"];
    for (question, count) in asked.iter().zip(counts) {
        assert!(question.contains(count) && !question.contains("only by name"), "{question}");
        // Each round begins with 1.
        assert!(question.contains("\n1. lib/f") && !question.contains("\n61. "), "{question}");
    }
    let reviewed = done.report.model.as_ref().unwrap().coverage.as_ref().unwrap();
    assert_eq!((done.read_files.len(), reviewed.uninspected_files.len()), (70, 60));
    // What the judge finds most likely comes first.
    let judges = done.report.judges.as_ref().unwrap();
    assert_eq!((judges.judged, judges.skipped), (70, Some(0)));
    let told = |f: &Finding| {
        let judge = f.validation.last().unwrap();
        let percent = judge.rationale.split_once("Likelihood ").unwrap().1.split_once('%').unwrap().0;
        (judge.verdict == Verdict::Confirmed, percent.parse::<u32>().unwrap())
    };
    let order: Vec<_> = done.report.findings.iter().map(told).collect();
    assert!(order.is_sorted_by(|a, b| a >= b) && order[0].0 && !order[69].0, "{order:?}");
    let places: Vec<_> = done.report.findings.iter().filter_map(Finding::priority).collect();
    assert_eq!(places, (1..=70).collect::<Vec<_>>());

    // Ended from outside in the middle of an answer, first in the review and then at the judge.
    let answered = Arc::default();
    for most in [40, 100] {
        assert!(run(&answered, most, true, None).await.is_none());
        assert_eq!(questions(&answered).len(), most);
        let cut = fs::read_to_string(&kept).unwrap() + "{\"question\":\"12";
        fs::write(&kept, cut).unwrap();
    }
    // The service fails: the report has a gap, and the run can go on.
    let failed = run(&answered, 120, false, None).await.unwrap();
    assert_eq!((failed.can_go_on, failed.report.judges.unwrap().errors), (true, 23));
    // A limit of 10,000 tokens holds for the judge too. The 73 answers of the review take
    // 8,030, so there is room for 17 checks of 110 and the beginning of another one. The
    // others can be done later.
    let cut = run(&Arc::default(), 9_999, false, None).await.unwrap();
    let judges = cut.report.judges.unwrap();
    assert_eq!((cut.can_go_on, judges.judged, judges.skipped), (true, 18, Some(52)));
    let end = run(&answered, usize::MAX, false, None).await.unwrap();
    assert_eq!((end.can_go_on, kept.exists()), (false, false));
    let mut all = questions(&answered);
    all.sort_unstable();
    let mut expected = asked;
    expected.sort_unstable();
    assert_eq!(all, expected);
    let findings = |r: &ScanReport| -> Vec<_> { r.findings.iter().map(|f| f.id.clone()).collect() };
    assert_eq!(findings(&end.report), findings(&done.report));
    assert_eq!(end.report.model.unwrap().total_tokens, done.report.model.unwrap().total_tokens);

    // An answer that cannot be read leaves a gap too, but asking again would not close it.
    let reviewed = asked_about(&expected);
    let unclear = run(&Arc::default(), usize::MAX, false, Some(reviewed)).await.unwrap();
    assert_eq!((unclear.report.run_status, unclear.report.findings.len()), (RunStatus::Failed, 69));
    assert_eq!((unclear.can_go_on, kept.exists()), (false, false));
}

/// The limit of a large project holds for the second judge too, and its answers are kept.
#[tokio::test]
async fn a_second_judge_of_a_large_project_can_go_on() {
    let work = Work::new();
    for n in 0..20 {
        let code = format!("function f{n:03}(name) {{\n  return fs.readFileSync(name);\n}}\n");
        work.write(&format!("target/lib/f{n:03}.js"), &code);
    }
    let mut options = review_options(&work);
    let review = options.review.as_mut().unwrap();
    (review.files, review.large) = (20, true);
    options.second_judge = Some(JudgeOptions { model: Some("other".into()), ..JudgeOptions::default() });
    let run = async |answered: &Arc<Mutex<Vec<String>>>, limit: Option<u64>| {
        let model = || {
            Box::new(Answers { answered: answered.clone(), most: usize::MAX, silent: None, unclear: None })
                as Box<dyn Provider>
        };
        let providers = Providers { researcher: model(), judge: Some(model()), second_judge: Some(model()) };
        let options = ResearchOptions { shared_max_total_tokens: limit, ..options.clone() };
        research(&options, &providers, &|_, _| {}).await.unwrap()
    };
    let numbers = |j: &Option<JudgeSummary>| {
        let j = j.as_ref().unwrap();
        (j.judged, j.confirmed, j.rejected, j.skipped)
    };
    // 20 files and 20 checks take 4,400 tokens. The first judge confirms every third file, so
    // 13 are left, and there is room for five of them and the beginning of a sixth.
    let answered = Arc::default();
    let cut = run(&answered, Some(5_000)).await;
    assert_eq!(numbers(&cut.report.judges), (20, 7, 13, Some(0)));
    let second = numbers(&cut.report.second_judge);
    assert!(
        cut.can_go_on && second.0 >= 5 && second.0 <= 6 && second.0 + second.3.unwrap() == 13,
        "{second:?}"
    );
    let done = run(&answered, None).await;
    assert_eq!((numbers(&done.report.second_judge), done.can_go_on), ((13, 0, 13, Some(0)), false));
    // Nothing was asked twice.
    assert_eq!(answered.lock().unwrap().len(), 20 + 20 + 13);
    let places: Vec<_> = done.report.findings.iter().filter_map(Finding::priority).collect();
    assert_eq!(places, (1..=20).collect::<Vec<_>>());
}

/// A file that was reviewed, by the number in its name.
fn asked_about(questions: &[String]) -> usize {
    let name = questions.iter().find_map(|q| Some(q.split_once("File under review: lib/f")?.1));
    name.unwrap()[..3].parse().unwrap()
}

/// All findings are compared, and the judge checks the first ones.
#[tokio::test]
async fn findings_are_put_in_order_before_they_are_checked() {
    let flaws: Vec<Value> = [(3, 90), (4, 80), (5, 70)]
        .iter()
        .map(|(line, certainty)| json!({ "title": format!("T{line}"), "line": line, "certainty": certainty }))
        .collect();
    // One place is named twice and one number does not exist.
    let order = r#"{"order": [{"report": 3, "why": "A stranger."}, {"report": 3}, {"report": 9}]}"#;
    let answers = json!([say(&json!({ "flaws": flaws }).to_string()), say(r#"{"flaws": []}"#), say(order)]);
    let yes = say(r#"{"decision": "confirmed", "likelihood": 90, "reason": "Yes."}"#);
    let (report, questions, checks) = reviewed(answers, json!([yes])).await;
    let titles: Vec<&str> = report.findings.iter().map(|f| f.title.as_str()).collect();
    assert_eq!(titles, ["T5", "T3", "T4"]);
    assert_eq!(report.findings[0].tags, ["priority-1"]);
    let notes: Vec<&str> = report.findings[0].validation.iter().map(|v| v.rationale.as_str()).collect();
    assert!(
        notes[1].contains("Place 1 of 3. A stranger.") && notes[2].contains("Likelihood 90%"),
        "{notes:?}"
    );
    let question = questions[2]["messages"][0].to_string();
    assert!(
        question.contains("1. T3 (lib/archive.js:3") && question.contains("3. T5 (lib/archive.js:5"),
        "{question}"
    );
    assert!(checks[0].to_string().contains("T5"));
    // Without an answer the run says so, and the findings stay.
    let answers =
        json!([say(&json!({ "flaws": flaws }).to_string()), say(r#"{"flaws": []}"#), { "throws": "gone" }]);
    let (report, ..) = reviewed(answers, json!([yes])).await;
    assert_eq!((report.findings.len(), report.run_status), (3, RunStatus::Failed));
}

/// The second judge gets what the first one has rejected or not reached, and nothing else. It
/// can also go on from a report that is there already.
#[tokio::test]
async fn a_second_judge_looks_at_the_rest() {
    let flaws: Vec<Value> = [(3, 90), (4, 80), (5, 70)]
        .iter()
        .map(|(line, certainty)| json!({ "title": format!("T{line}"), "line": line, "certainty": certainty }))
        .collect();
    let choice = say(r#"{"choose": [{"file": 1}, {"file": 2}]}"#);
    let flaws = say(&json!({ "flaws": flaws }).to_string());
    // T5, T3, T4.
    let order = say(r#"{"order": [{"report": 3}, {"report": 1}, {"report": 2}]}"#);
    let answers = json!([choice, flaws, say(r#"{"flaws": []}"#), order]);
    let verdict = |verdict: &str| say(&json!({ "decision": verdict, "reason": "So." }).to_string());
    let (yes, no) = (verdict("confirmed"), verdict("rejected"));
    let second = JudgeOptions { model: Some("other".into()), ..JudgeOptions::default() };
    let first = JudgeOptions { max_findings: Some(2), ..JudgeOptions::default() };
    let (report, questions, [checks, again]) =
        reviewed_by(answers.clone(), [json!([no, yes]), json!([yes, no])], |options| {
            (options.judge, options.second_judge) = (Some(first.clone()), Some(second.clone()));
        })
        .await;
    assert_eq!((questions.len(), checks.len(), again.len()), (4, 2, 2));
    // The very same question, for another model.
    assert_eq!(checks[0]["messages"], again[0]["messages"]);
    assert_eq!((&checks[0]["model"], &again[0]["model"]), (&json!("m"), &json!("other")));
    assert!(again[0].to_string().contains("T5") && again[1].to_string().contains("T4"));
    let said = |j: &Option<JudgeSummary>| {
        let j = j.as_ref().unwrap();
        (j.model.clone().unwrap(), j.judged, j.confirmed, j.rejected, j.skipped)
    };
    assert_eq!(said(&report.judges), ("m".into(), 2, 1, 1, Some(1)));
    assert_eq!(said(&report.second_judge), ("other".into(), 2, 1, 1, Some(0)));
    let main = |report: &ScanReport| -> Vec<String> {
        main_findings(&report.findings, true).unwrap().iter().map(|f| f.title.clone()).collect()
    };
    assert_eq!(main(&report), ["T3", "T5"]);
    assert!(report.limitations.iter().any(|l| l.contains("got only what the first one had not confirmed")));

    // Later, with the report of a run that had only one judge.
    let (alone, ..) = reviewed_by(answers.clone(), [json!([no, yes]), json!([])], |options| {
        options.judge = Some(first.clone());
    })
    .await;
    assert_eq!((main(&alone), &alone.second_judge), (vec!["T3".to_owned()], &None));
    let kept = Kept::of(alone.findings.clone(), alone.judges.clone(), alone.model.clone()).unwrap();
    let submitted = alone.agents[0].findings.clone();
    let (later, questions, [checks, again]) =
        reviewed_by(json!([]), [json!([]), json!([yes, no])], |options| {
            let review = options.review.as_mut().unwrap();
            (review.earlier, review.kept) = (Some(submitted), Some(kept));
            (options.judge, options.second_judge) = (None, Some(second.clone()));
        })
        .await;
    assert_eq!((questions.len(), checks.len(), again.len()), (0, 0, 2));
    assert_eq!(
        (said(&later.judges), said(&later.second_judge)),
        (said(&report.judges), said(&report.second_judge))
    );
    assert_eq!(json!(later.findings), json!(report.findings));
    // What the first judge took was paid for then, and the files count as looked at.
    let tokens = |j: &Option<JudgeSummary>| j.as_ref().unwrap().total_tokens;
    assert_eq!((tokens(&later.judges), tokens(&later.second_judge)), (None, Some(2000)));
    let unread =
        |r: &ScanReport| r.model.as_ref().unwrap().coverage.as_ref().unwrap().uninspected_files.clone();
    assert_eq!((unread(&later), later.run_status), (unread(&alone), alone.run_status));

    // Nothing is left for it, so nobody is asked.
    let (report, _, [checks, again]) = reviewed_by(answers, [json!([yes]), json!([no])], |options| {
        options.second_judge = Some(second.clone());
    })
    .await;
    assert_eq!((checks.len(), again.len(), report.second_judge), (3, 0, None));
}

/// Two judges of the same kind would only cost twice.
#[test]
fn the_second_judge_is_another_model() {
    let work = Work::new();
    let judge = |model: &str, base_url: Option<&str>| {
        Some(JudgeOptions {
            model: Some(model.into()),
            base_url: base_url.map(str::to_owned),
            api_key: Some("k2".into()),
            ..JudgeOptions::default()
        })
    };
    let env = |name: &str| (name == "OPENAI_API_KEY").then(|| "k".to_owned());
    let connect = |first: Option<JudgeOptions>, second: Option<JudgeOptions>| {
        let mut options = review_options(&work);
        options.endpoint.base_url = Some("https://one.example/v1".into());
        (options.judge, options.second_judge) = (first, second);
        Providers::connect(&options, &env).map(|p| (p.judge.is_some(), p.second_judge.is_some()))
    };
    let (one, two) = (Some("https://one.example/v1"), Some("https://two.example/v1"));
    // The model of the review is `m`.
    for same in [judge("m", None), judge("m", one)] {
        let refused = connect(Some(JudgeOptions::default()), same).unwrap_err().to_string();
        assert!(refused.contains("another model"), "{refused}");
    }
    assert_eq!(connect(judge("a", None), judge("b", None)).unwrap(), (false, false));
    assert_eq!(connect(judge("a", None), judge("a", two)).unwrap(), (false, true));
    assert_eq!(connect(judge("a", two), judge("b", None)).unwrap(), (true, false));
}

/// A file without an answer must not look like a file without a flaw.
#[tokio::test]
async fn a_review_with_a_gap_is_not_complete() {
    let none = say(r#"{"flaws": []}"#);
    let (report, ..) = reviewed(json!([none, { "throws": "the plan is used up" }]), json!([none])).await;
    assert_eq!(report.run_status, RunStatus::Failed);
    assert_eq!(report.model.unwrap().stop_reason, "error: the plan is used up");
    let (report, ..) = reviewed(json!([none, say("Hm."), say("Hm.")]), json!([none])).await;
    assert_eq!(report.run_status, RunStatus::Failed);
    let no = json!({ "content": [], "stopReason": "refusal" });
    let (report, ..) = reviewed(json!([none, no]), json!([none])).await;
    assert_eq!(
        (report.run_status, &*report.model.unwrap().stop_reason),
        (RunStatus::Partial, "refused:provider")
    );
}

/// An answer that is cut off is not bought again: it would end in the same place.
#[tokio::test]
async fn a_cut_off_answer_is_asked_for_once() {
    let none = say(r#"{"flaws": []}"#);
    for reason in ["length", "max_tokens"] {
        let cut = json!({ "content": [], "stopReason": reason });
        let (report, questions, _) = reviewed(json!([none, cut]), json!([none])).await;
        assert_eq!((report.run_status, questions.len()), (RunStatus::Failed, 2));
        let stop = report.model.unwrap().stop_reason;
        assert!(stop.contains("cut the answer off") && stop.contains("Less reasoning"), "{stop}");
    }
}

/// What is asked before the time is up is paid for, so its answer counts.
#[tokio::test]
async fn an_answer_on_its_way_may_come_late() {
    let choice = say(r#"{"choose": [{"file": 1}, {"file": 2}]}"#);
    let mut late = say(r#"{"flaws": [{ "title": "Name leaves the folder", "line": 5, "certainty": 80 }]}"#);
    late["afterMs"] = json!(3500);
    let answers = json!([choice, late, late]);
    let (report, ..) = reviewed_with(answers, json!([say("{}")]), |options| {
        options.limits.max_wall_time_ms = Some(3000);
    })
    .await;
    assert!(!report.findings.is_empty());
    assert_eq!(report.model.unwrap().stop_reason, "stop");
}

/// Every file is reviewed, twice with another focus, and the same finding is reported once.
#[tokio::test]
async fn an_audit_covers_every_file() {
    let work = Work::new();
    work.write(
        "target/app/login.js",
        "const secret = 'abc';\napp.post('/login', (req, res) => {\n  db.query('… ' + req.body.name);\n});\n",
    );
    work.write("target/app/view.html", "<p>{{{ name }}}</p>\n");
    work.write("target/config/app.yml", "debug: true\n");
    work.write("target/test/login.test.js", "login();\n");
    // Two bundles and a half.
    work.write("target/lib/long.js", &"call(value);\n".repeat(6000));
    let flaw = |file: &str, line: u32, cwe: Value| json!({ "file": file, "line": line, "cwe": cwe, "title": format!("T{line}"), "certainty": 70 });
    let found = json!({ "flaws": [
        flaw("app/login.js", 1, json!(798)), flaw("app/login.js", 3, json!("CWE-89")), flaw("./app/view.html", 1, json!(79)),
        flaw("app/login.js", 77, json!(1)), flaw("elsewhere.js", 1, json!(1)),
    ] });
    let (researcher, requests) = script(
        "fake",
        &json!([
            say(&found.to_string()),
            say(&found.to_string()),
            say(
                r#"{"flaws": [], "keep": [{"report": 3, "cwe": 80}, {"report": 1, "certainty": 95}, {"report": 9}]}"#
            )
        ]),
    );
    let options = ResearchOptions {
        wrap_up: Some(WRAP_UP),
        map: None,
        review: Some(ReviewOptions {
            audit: true,
            part: Part::default(),
            files: 1,
            large: false,
            weakness: String::new(),
            cwes: vec![],
            earlier: None,
            kept: None,
            hunt: false,
            known_flaws: vec![],
        }),
        scan: ScanOptions {
            target: format!("{}/target", work.path()),
            output_dir: format!("{}/out", work.path()),
            max_file_bytes: 1_000_000,
            python_command: "python3".into(),
            ..ScanOptions::default()
        },
        endpoint: EndpointOptions {
            provider: ProviderName::OpenAiCompatible,
            api_key: None,
            base_url: None,
            allow_insecure_http: false,
            reasoning: None,
        },
        model: "m".into(),
        agent: None,
        prompt: None,
        limits: Limits::default(),
        judge: None,
        second_judge: None,
        shared_max_total_tokens: None,
        total_wall_time: None,
    };
    let providers = Providers { researcher: Box::new(researcher), judge: None, second_judge: None };
    let report = research(&options, &providers, &|_, _| {}).await.unwrap().report;
    let got: Vec<(Option<&str>, Option<&str>)> =
        report.findings.iter().map(|f| (f.evidence[1].file.as_deref(), f.cwe.as_deref())).collect();
    // The last question was about the final list, where one report was left out.
    assert_eq!(got, [(Some("app/login.js"), Some("CWE-798")), (Some("app/view.html"), Some("CWE-80"))]);
    assert_eq!(report.findings[0].confidence, 0.95);
    assert!(report.findings.iter().all(|f| f.status == FindingStatus::Triaged));
    let requests = requests.lock().unwrap();
    let asked: Vec<String> = requests.iter().map(|r| r["messages"][0].to_string()).collect();
    assert!(asked.len() >= 7 && !asked.len().is_multiple_of(2), "{}", asked.len());
    assert!(asked[0].contains("=== app/login.js") && asked[0].contains("=== config/app.yml"), "{}", asked[0]);
    assert!(asked.iter().any(|q| q.contains("=== lib/long.js (continued)")));
    assert!(asked.iter().all(|q| !q.contains("login.test.js") && q.len() < 80_000));
    let last = asked.last().unwrap();
    assert!(
        last.contains("CWE-79 app/view.html:1 `<p>{{{ name }}}</p>`") && !last.contains("elsewhere.js"),
        "{last}"
    );
    // Only the test file was not looked at.
    assert_eq!(report.model.unwrap().coverage.unwrap().uninspected_files, ["test/login.test.js"]);
}

/// For a pull request, or for a project that is too large to be read as a whole. The model still
/// sees the names of all files, and the report says that this was only a part.
#[tokio::test]
async fn an_audit_can_read_a_part() {
    let work = Work::new();
    work.write("target/a/plain.js", "function add(a, b) {\n  return a + b;\n}\n");
    work.write(
        "target/b/run.js",
        "const { exec } = require('child_process');\nfunction run(req) {\n  exec('ls ' + req.query.name);\n}\n",
    );
    work.write("target/c/other.js", "function name(user) {\n  return user.name;\n}\n");
    work.write("target/settings.yml", "debug: true\n");
    let only = |names: &[&str]| Some(names.iter().map(|n| n.to_string()).collect());
    for (part, expected) in [
        (
            Part { only: only(&["c/other.js", "settings.yml", "gone.js"]), most: None },
            vec!["c/other.js", "settings.yml"],
        ),
        (Part { only: None, most: Some(1) }, vec!["b/run.js"]),
        // In the old order, and settings come after the code.
        (Part { only: None, most: Some(3) }, vec!["a/plain.js", "b/run.js", "c/other.js"]),
        (Part { only: only(&["b/run.js", "a/plain.js"]), most: Some(1) }, vec!["b/run.js"]),
        (Part { only: only(&["README.md"]), most: None }, vec![]),
    ] {
        let (researcher, requests) =
            script("fake", &json!([say(r#"{"flaws": []}"#), say(r#"{"flaws": []}"#)]));
        let options = ResearchOptions {
            review: Some(ReviewOptions::audit(part)),
            judge: None,
            ..review_options(&work)
        };
        let providers = Providers { researcher: Box::new(researcher), judge: None, second_judge: None };
        let report = research(&options, &providers, &|_, _| {}).await.unwrap().report;
        let requests = requests.lock().unwrap();
        // Two questions, or none if there is nothing to read.
        assert_eq!(requests.len(), if expected.is_empty() { 0 } else { 2 }, "{expected:?}");
        for request in requests.iter() {
            let question = request["messages"][0]["content"][0]["text"].as_str().unwrap();
            let (tree, read) = question.split_once("Files under review:").unwrap();
            let shown: Vec<&str> = read.lines().filter_map(|l| l.strip_prefix("=== ")).collect();
            assert_eq!(shown, expected);
            assert!(tree.contains("a/plain.js\nb/run.js\nc/other.js\nsettings.yml\n"), "{tree}");
        }
        assert_eq!(report.run_status, RunStatus::Partial);
        assert!(report.limitations.iter().any(|l| l.contains("only a part of the project")));
    }
}
