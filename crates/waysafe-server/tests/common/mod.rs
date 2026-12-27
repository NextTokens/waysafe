//! A service with a scripted model, invented repositories, and a plain HTTP client.
#![allow(dead_code)]

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::runtime::Runtime;
use tokio::sync::watch;
use waysafe_core::Result;
use waysafe_core::types::{ContentBlock, Extra};
use waysafe_runtime::model::{Pending, Provider, Reply, Request, Usage};
use waysafe_runtime::research::{Providers, ResearchOptions};
use waysafe_server::config::Config;
use waysafe_server::github::{Checkout, Failure, Repository};
use waysafe_server::http::{Limits, Server};
use waysafe_server::outside::Outside;

pub const SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef";
pub const ADMIN: &str = "admin-token-0123456789abcdef0123456789";

pub fn stored(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/expected/service").join(name);
    let text = fs::read_to_string(path).unwrap();
    serde_json::from_str(&text.replace("<version>", waysafe_core::TOOL_VERSION)).unwrap()
}

pub fn list(value: &Value) -> &Vec<Value> {
    value.as_array().unwrap()
}

pub fn environment(values: HashMap<String, String>) -> impl Fn(&str) -> Option<String> {
    move |name| values.get(name).cloned()
}

fn text(text: String) -> ContentBlock {
    ContentBlock::Text { text, extra: Extra::new() }
}

/// Reads the file, submits one finding, and confirms it when asked as the judge.
struct Model {
    is_judge: bool,
    fails: bool,
}

impl Provider for Model {
    fn name(&self) -> &str {
        "openai"
    }

    fn complete<'a>(&'a self, request: &'a Request) -> Pending<'a, std::result::Result<Reply, String>> {
        Box::pin(async move {
            if self.fails {
                return Err("HTTP 500 from https://secret.example/v1 with key abc".to_owned());
            }
            if self.is_judge {
                let verdict = json!({ "decision": "confirmed", "evidenceChecked": ["src/app.js:2-3"], "reason": "Verified." });
                return Ok(Reply {
                    stop_reason: "end_turn".to_owned(),
                    content: vec![text(verdict.to_string())],
                    usage: Some(Usage { input_tokens: Some(7), output_tokens: Some(3) }),
                });
            }
            let usage = Some(Usage { input_tokens: Some(10), output_tokens: Some(5) });
            if request.messages.len() > 1 {
                return Ok(Reply {
                    stop_reason: "end_turn".to_owned(),
                    content: vec![text("Audit complete.".to_owned())],
                    usage,
                });
            }
            let evidence = [("source", 2, "const cmd = req.query.cmd"), ("sink", 3, "exec(cmd)")].map(|(kind, line, snippet)| {
                json!({ "kind": kind, "file": "src/app.js", "line": line, "snippet": snippet, "detail": snippet })
            });
            let input = json!({
                "title": "Command injection in handler", "category": "command_injection", "cwe": "CWE-78", "severity": "high", "confidence": 0.92,
                "description": "Request query flows into exec.", "attackScenario": "Attacker injects shell syntax.",
                "remediation": "Use execFile with a fixed binary.", "evidence": evidence, "tags": ["rce"],
            });
            let call = |id: &str, name: &str, input: Value| ContentBlock::ToolCall {
                id: id.to_owned(),
                name: name.to_owned(),
                input: input.as_object().unwrap().clone(),
                extra: Extra::new(),
            };
            let content = vec![
                call("c-read", "source_read_file", json!({ "path": "src/app.js" })),
                call("c-submit", "findings_submit", input),
            ];
            Ok(Reply { stop_reason: "tool_use".to_owned(), content, usage })
        })
    }
}

/// The names of repositories say what happens with them.
pub struct Script {
    pub repos: Value,
    pub gate: watch::Sender<bool>,
    /// Holds up the check of repositories that start with `slow`.
    pub check_gate: watch::Sender<bool>,
    pub checks: AtomicUsize,
    pub model_fails: AtomicBool,
    pub checkouts: Mutex<Vec<PathBuf>>,
}

async fn pass(gate: &watch::Sender<bool>) {
    gate.subscribe().wait_for(|open| *open).await.unwrap();
}

impl Outside for Script {
    fn check_repository<'a>(
        &'a self,
        repository: &'a Repository,
    ) -> Pending<'a, std::result::Result<(), Failure>> {
        Box::pin(async move {
            self.checks.fetch_add(1, Ordering::SeqCst);
            if repository.name.starts_with("slow") {
                pass(&self.check_gate).await;
            }
            match repository.name.as_str() {
                "private" => {
                    Err(Failure::Visitor("Private repositories are not supported in the free trial.".into()))
                }
                "broken" => Err(Failure::Service(
                    "Repository verification failed. Please check the URL and try again.".into(),
                )),
                _ => Ok(()),
            }
        })
    }

    fn is_human<'a>(&'a self, token: &'a str, _: &'a str) -> Pending<'a, bool> {
        Box::pin(async move { token == "valid" })
    }

    fn fetch<'a>(
        &'a self,
        repository: &'a Repository,
        _: Option<&'a str>,
    ) -> Pending<'a, std::result::Result<Checkout, Failure>> {
        Box::pin(async move {
            let checkout = Checkout::new().unwrap();
            self.checkouts.lock().unwrap().push(checkout.folder.path().to_owned());
            let name = repository.name.as_str();
            if name.starts_with("gate") {
                pass(&self.gate).await;
            }
            match name {
                "wrong-branch" => return Err(Failure::Visitor("Could not clone.".into())),
                "crash" => return Err(Failure::internal()),
                "panic" => panic!("on purpose"),
                _ => {}
            }
            let files = self.repos.get(name).unwrap_or(&self.repos["demo"]).as_object().unwrap();
            for (file, content) in files {
                let path = checkout.path().join(file);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, content.as_str().unwrap()).unwrap();
            }
            Ok(checkout)
        })
    }

    fn providers(&self, _: &ResearchOptions) -> Result<Providers> {
        let fails = self.model_fails.load(Ordering::SeqCst);
        Ok(Providers {
            researcher: Box::new(Model { is_judge: false, fails }),
            judge: Some(Box::new(Model { is_judge: true, fails })),
            second_judge: None,
        })
    }
}

pub const NO_LIMITS: Limits =
    Limits { scans_per_minute: 1000, waitlist_per_minute: 1000, streams_per_group: 5, streams: 50 };

pub struct Service {
    pub runtime: Runtime,
    pub server: Option<Server>,
    pub address: SocketAddr,
    pub script: Arc<Script>,
}

impl Service {
    pub fn try_start(folder: &Path, env: &Value, limits: Limits) -> Result<Self> {
        let mut values: HashMap<String, String> = [
            ("WAYSAFE_ENV", "test"),
            ("DATA_DIR", folder.to_str().unwrap()),
            ("COOKIE_SECRET", SECRET),
            ("ADMIN_API_KEY", ADMIN),
            ("WAYSAFE_JUDGE_MODEL", "gpt-4.1"),
            ("OPENAI_API_KEY", "test-key"),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .into();
        values.extend(
            env.as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned())),
        );
        let mut config = Config::load(&environment(values))?;
        (config.host, config.port) = ("127.0.0.1".to_owned(), 0);
        let script = Arc::new(Script {
            repos: stored("sessions.json")["repos"].clone(),
            gate: watch::Sender::new(false),
            check_gate: watch::Sender::new(false),
            checks: AtomicUsize::new(0),
            model_fails: AtomicBool::new(false),
            checkouts: Mutex::default(),
        });
        let runtime = Runtime::new().unwrap();
        let server = runtime.block_on(Server::start(config, script.clone(), limits))?;
        Ok(Self { runtime, address: server.address, server: Some(server), script })
    }

    pub fn start(folder: &Path, env: Value) -> Self {
        Self::try_start(folder, &env, NO_LIMITS).unwrap()
    }

    pub fn stop(&mut self) {
        self.runtime.block_on(self.server.take().unwrap().stop());
    }

    pub fn connect(&self) -> TcpStream {
        let stream = TcpStream::connect(self.address).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        stream
    }

    pub fn send(&self, method: &str, path: &str, headers: &[(&str, &str)], body: Option<&str>) -> Answer {
        Answer::read(self.open(method, path, headers, body))
    }

    /// Sends a request and leaves the answer to the caller.
    pub fn open(&self, method: &str, path: &str, headers: &[(&str, &str)], body: Option<&str>) -> TcpStream {
        let mut request =
            format!("{method} {path} HTTP/1.1\r\nhost: {}\r\nconnection: close\r\n", self.address);
        for (name, value) in headers {
            request += &format!("{name}: {value}\r\n");
        }
        if let Some(body) = body {
            request += &format!("content-length: {}\r\n", body.len());
        }
        let mut stream = self.connect();
        stream.write_all(format!("{request}\r\n{}", body.unwrap_or_default()).as_bytes()).unwrap();
        stream
    }

    pub fn submit(&self, repo: &str, email: &str, address: &str) -> Answer {
        let body =
            json!({ "repoUrl": format!("https://github.com/acme/{repo}"), "email": email }).to_string();
        self.send("POST", "/api/scans", &[("x-forwarded-for", address)], Some(&body))
    }

    pub fn job(&self, submitted: &Value) -> Value {
        let path = format!("/api/scans/{}", submitted["id"].as_str().unwrap());
        self.send("GET", &path, &[("x-scan-token", submitted["accessToken"].as_str().unwrap())], None).json()
    }

    pub fn wait(&self, submitted: &Value) -> Value {
        for _ in 0..1000 {
            let job = self.job(submitted);
            if job["status"] == "completed" || job["status"] == "failed" {
                return job;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("the job does not end");
    }

    /// Waits until no job is worked on.
    pub fn rest(&self) {
        for _ in 0..1000 {
            if self.numbers()["queue"]["active"] == 0 {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("the service does not come to rest: {}", self.numbers());
    }

    pub fn numbers(&self) -> Value {
        self.send("GET", "/api/admin/stats", &[("authorization", &format!("Bearer {ADMIN}"))], None).json()
    }
}

#[derive(Debug)]
pub struct Answer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl Answer {
    pub fn read(stream: TcpStream) -> Self {
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let status = line.split(' ').nth(1).unwrap_or_else(|| panic!("no answer: {line:?}")).parse().unwrap();
        let mut headers = vec![];
        loop {
            line.clear();
            reader.read_line(&mut line).unwrap();
            let Some((name, value)) = line.trim_end().split_once(": ") else { break };
            headers.push((name.to_lowercase(), value.to_owned()));
        }
        let mut body = vec![];
        if headers.iter().any(|(name, value)| name == "transfer-encoding" && value == "chunked") {
            loop {
                line.clear();
                reader.read_line(&mut line).unwrap();
                let size =
                    usize::from_str_radix(line.trim(), 16).unwrap_or_else(|_| panic!("bad chunk {line:?}"));
                let mut chunk = vec![0; size + 2];
                reader.read_exact(&mut chunk).unwrap();
                body.extend(&chunk[..size]);
                if size == 0 {
                    break;
                }
            }
        } else if let Err(e) = reader.read_to_end(&mut body) {
            // If the service has not read all of a request that it refuses, a Mac says after the
            // answer that the connection was reset.
            assert!(cfg!(target_os = "macos") && e.kind() == std::io::ErrorKind::ConnectionReset, "{e}");
        }
        Self { status, headers, body: String::from_utf8(body).unwrap() }
    }

    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("{e}: {}", self.body))
    }

    pub fn all(&self, name: &str) -> Vec<&str> {
        self.headers.iter().filter(|(n, _)| n == name).map(|(_, value)| value.as_str()).collect()
    }

    pub fn events(&self) -> Vec<Value> {
        let events = self.body.split("\n\n").filter(|event| !event.is_empty() && !event.starts_with(':'));
        events.map(|event| serde_json::from_str(event.strip_prefix("data: ").unwrap()).unwrap()).collect()
    }
}
