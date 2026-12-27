//! The page and what it asks for.

use std::collections::HashMap;
use std::convert::Infallible;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderMap, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use indexmap::IndexMap;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use waysafe_bench::realvuln::{self, Benchmark, Language};
use waysafe_core::known::KnownFlaw;
use waysafe_core::manifest::sha256;
use waysafe_core::paths;
use waysafe_core::util::json::{compact, document};
use waysafe_core::util::text::decode_utf8;
use waysafe_core::util::time::{iso, now_iso};
use waysafe_core::{Error, Result, TOOL_VERSION};
use waysafe_runtime::advisories::{self, GITHUB};
use waysafe_runtime::environment::{fetch_commit, file_in_commit, file_of_project};
use waysafe_runtime::model::endpoint::ProviderName;

use crate::log::{Entry, Origin, State};
use crate::ready::{Current, POLICIES, Step, has_code, place_for_report};
use crate::results;
use crate::runs::{Kind, NewRun, Programs, Run, Runs, Status, Who, lock, steps, tail};
use crate::settings::{Connection, Settings, TestKind, TestSet, is_key_name, replace, save_key};

const PAGE: &str = include_str!("../assets/index.html");
const STYLE: &str = include_str!("../assets/desk.css");
const SCRIPT: &str = include_str!("../assets/desk.js");
const LOCKED: &str = "<!doctype html><meta charset=utf-8><title>WaySafe</title><p style=\"font:16px system-ui;margin:3em\">This page is locked. Open it with the link that <code>waysafe ui</code> prints.";
const MAX_BODY: usize = 256 * 1024;

type Answer = Response<Full<Bytes>>;
type Stamp = Option<(u64, SystemTime)>;

pub struct Desk {
    pub address: SocketAddr,
    /// The link that opens the page. It holds the secret.
    pub link: String,
    /// The same for other devices in the own network, if they may open it.
    pub links_from_outside: Vec<String>,
    runs: Arc<Runs>,
    work: JoinHandle<()>,
}

struct Page {
    runs: Arc<Runs>,
    token: String,
    port: u16,
    /// Read results, until their files change.
    seen: Mutex<HashMap<PathBuf, (Stamp, Value)>>,
}

impl Desk {
    pub async fn start(
        data: &Path,
        programs: Programs,
        port: u16,
        more_results: Vec<PathBuf>,
        lan: bool,
    ) -> Result<Self> {
        fs::create_dir_all(data).map_err(|e| Error::new(format!("Cannot use {}: {e}", data.display())))?;
        let data = &paths::full_name(data.to_owned());
        let runs = Runs::open(data, programs)?;
        lock(&runs.settings).results.extend(more_results);
        let lan = lan || lock(&runs.settings).lan;
        let from = if lan { Ipv4Addr::UNSPECIFIED } else { Ipv4Addr::LOCALHOST };
        let listener = TcpListener::bind((from, port)).await.map_err(|e| {
            Error::new(format!("Cannot open port {port}: {e}. Is WaySafe open already? Another one: --port"))
        })?;
        let port = listener.local_addr().map_err(|e| Error::new(e.to_string()))?.port();
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let token = secret(data)?;
        let link = |host: Ipv4Addr| format!("http://{host}:{port}/open?key={token}");
        let links_from_outside = own_addresses().into_iter().filter(|_| lan).map(link).collect();
        let link = link(Ipv4Addr::LOCALHOST);
        let page = Page { runs: Arc::clone(&runs), token, port, seen: Mutex::default() };
        let work = tokio::spawn(accept(listener, Arc::new(page)));
        Ok(Self { address, link, links_from_outside, runs, work })
    }

    /// Stops what is running. Tests keep what they have finished.
    pub async fn close(self) {
        self.work.abort();
        self.runs.close().await;
    }
}

/// The same after every start, so that a bookmark and an open page stay valid.
fn secret(data: &Path) -> Result<String> {
    let path = data.join("page-key");
    if let Ok(saved) = fs::read_to_string(&path)
        && saved.trim().len() == 48
    {
        return Ok(saved.trim().to_owned());
    }
    let mut random = [0; 24];
    getrandom::fill(&mut random).map_err(|e| Error::new(format!("No random numbers: {e}")))?;
    let token: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    replace(&path, &token, true)?;
    Ok(token)
}

/// This computer in its network, and in a VPN such as Tailscale. Asks the system which way it
/// would go there, and sends nothing.
fn own_addresses() -> Vec<Ipv4Addr> {
    let towards = |place: Ipv4Addr| {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
        socket.connect((place, 9)).ok()?;
        match socket.local_addr().ok()? {
            SocketAddr::V4(own) if is_near(*own.ip()) && !own.ip().is_loopback() => Some(*own.ip()),
            _ => None,
        }
    };
    let places = [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(100, 100, 100, 100)];
    let mut own: Vec<Ipv4Addr> = places.into_iter().filter_map(towards).collect();
    own.dedup();
    own
}

/// Whether an address belongs to this computer, a private network or a VPN such as Tailscale
/// (100.64.0.0/10). Everybody else is refused, also if a router lets them through.
fn is_near(address: Ipv4Addr) -> bool {
    let [a, b, ..] = address.octets();
    address.is_loopback()
        || address.is_private()
        || address.is_link_local()
        || (a == 100 && (64..128).contains(&b))
}

async fn accept(listener: TcpListener, page: Arc<Page>) {
    loop {
        let Ok((stream, from)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let (SocketAddr::V4(from), Ok(here)) = (from, stream.local_addr()) else { continue };
        if !is_near(*from.ip()) {
            continue;
        }
        let page = Arc::clone(&page);
        tokio::spawn(async move {
            let answer = service_fn(|request| {
                let page = Arc::clone(&page);
                async move { Ok::<_, Infallible>(page.answer(request, here).await) }
            });
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(30))
                .serve_connection(TokioIo::new(stream), answer)
                .await;
        });
    }
}

fn reply(status: StatusCode, kind: &'static str, body: impl Into<Bytes>) -> Answer {
    let mut answer = Response::new(Full::new(body.into()));
    *answer.status_mut() = status;
    let mut set = |name, value| answer.headers_mut().insert(name, HeaderValue::from_static(value));
    set("content-type", kind);
    set("cache-control", "no-store");
    set("x-content-type-options", "nosniff");
    set("referrer-policy", "no-referrer");
    set(
        "content-security-policy",
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; form-action 'none'; frame-ancestors 'none'; base-uri 'none'",
    );
    answer
}

fn reply_json(value: &Value) -> Answer {
    reply(StatusCode::OK, "application/json", compact(value))
}

fn wrong(status: StatusCode, message: &str) -> Answer {
    reply(status, "application/json", compact(&json!({ "error": message })))
}

fn download(mut answer: Answer, name: &str) -> Answer {
    let name: String =
        name.chars().map(|c| if c.is_ascii_alphanumeric() || ".-_".contains(c) { c } else { '-' }).collect();
    if let Ok(value) = HeaderValue::try_from(format!("attachment; filename=\"{name}\"")) {
        answer.headers_mut().insert("content-disposition", value);
    }
    answer
}

fn text<'h>(headers: &'h HeaderMap, name: &str) -> Option<&'h str> {
    headers.get(name)?.to_str().ok()
}

fn is_same(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

fn read<T: DeserializeOwned>(body: Value) -> Result<T> {
    serde_json::from_value(body).map_err(|e| Error::new(format!("Something is missing: {e}")))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NewScan {
    folder: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NewReview {
    folder: String,
    reviewer: Who,
    judge: Option<Who>,
    /// Another model, for what the judge does not confirm.
    second_judge: Option<Who>,
    /// None reviews every file.
    files: Option<u32>,
    #[serde(default)]
    cwes: Vec<u32>,
    #[serde(default)]
    wish: String,
    token_limit: Option<u64>,
    /// Hundreds of files, chosen in rounds, and every finding judged.
    #[serde(default)]
    large: bool,
    /// Looks for flaws that nobody has reported.
    #[serde(default)]
    hunt: bool,
    /// Asks GitHub which flaws of this project are public, as a hint for that.
    advisories: Option<String>,
}

#[derive(Deserialize)]
struct NewEntry {
    run: String,
    /// Of a test.
    case: Option<String>,
    finding: String,
}

#[derive(Deserialize)]
struct NewOpinion {
    entries: Vec<String>,
    judge: Who,
}

/// Lets another model look at what the judge of a review has not confirmed.
#[derive(Deserialize)]
struct NewSecond {
    run: String,
    judge: Who,
}

#[derive(Deserialize)]
struct NewNote {
    state: Option<State>,
    #[serde(default)]
    note: String,
}

/// What a person says before a finding may be reported.
#[derive(Deserialize)]
struct NewCheck {
    step: Step,
    #[serde(default)]
    who: String,
    #[serde(default)]
    text: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NewTest {
    test: String,
    reviewer: Who,
    judge: Option<Who>,
    #[serde(default)]
    cases: usize,
    #[serde(default)]
    files: u32,
    #[serde(default)]
    fixed_too: bool,
    /// Of RealVuln. None takes all of them.
    language: Option<Language>,
    /// Only the projects of RealVuln that WaySafe was improved with.
    #[serde(default)]
    trial: bool,
    parallel: usize,
    token_limit: Option<u64>,
}

impl Page {
    /// `here` is the address that the browser has reached.
    async fn answer(&self, request: Request<Incoming>, here: SocketAddr) -> Answer {
        let headers = request.headers();
        // Another site can make a name of its own point to this computer.
        let host = text(headers, "host").unwrap_or_default().to_owned();
        if host != here.to_string() && host != format!("localhost:{}", self.port) {
            return wrong(StatusCode::MISDIRECTED_REQUEST, "Unknown address.");
        }
        let cookie = format!("waysafe_{}", self.port);
        let path = request.uri().path().to_owned();
        if path == "/open" {
            let key = request.uri().query().and_then(|q| q.strip_prefix("key=")).unwrap_or_default();
            if !is_same(key, &self.token) {
                return reply(StatusCode::UNAUTHORIZED, "text/html; charset=utf-8", LOCKED);
            }
            let mut answer = reply(StatusCode::SEE_OTHER, "text/plain", "");
            answer.headers_mut().insert("location", HeaderValue::from_static("/"));
            let set = format!("{cookie}={}; Path=/; HttpOnly; SameSite=Strict; Max-Age=31536000", self.token);
            if let Ok(set) = HeaderValue::try_from(set) {
                answer.headers_mut().insert("set-cookie", set);
            }
            return answer;
        }
        let cookies = headers.get_all("cookie").iter().filter_map(|v| v.to_str().ok());
        let mut own = cookies.flat_map(|v| v.split(';')).filter_map(|c| c.trim().split_once('='));
        if !own.any(|(name, value)| name == cookie && is_same(value, &self.token)) {
            return reply(StatusCode::UNAUTHORIZED, "text/html; charset=utf-8", LOCKED);
        }
        let method = request.method().clone();
        if method == Method::GET {
            let query = request.uri().query().unwrap_or_default().to_owned();
            return self.get(&path, &query).await;
        }
        let is_ours = text(headers, "origin").is_none_or(|origin| origin == format!("http://{host}"));
        let is_json = text(headers, "content-type").is_some_and(|kind| kind.starts_with("application/json"));
        if method != Method::POST || !is_ours || !is_json {
            return wrong(StatusCode::FORBIDDEN, "Not allowed.");
        }
        let Ok(body) = Limited::new(request.into_body(), MAX_BODY).collect().await else {
            return wrong(StatusCode::PAYLOAD_TOO_LARGE, "Too much text.");
        };
        let Ok(body) = serde_json::from_slice(&body.to_bytes()) else {
            return wrong(StatusCode::BAD_REQUEST, "Not valid JSON.");
        };
        match self.post(&path, body).await {
            Ok(value) => reply_json(&value),
            Err(e) => wrong(StatusCode::BAD_REQUEST, &e.to_string()),
        }
    }

    async fn get(&self, path: &str, query: &str) -> Answer {
        let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
        let query: HashMap<String, String> =
            url::form_urlencoded::parse(query.as_bytes()).into_owned().collect();
        let word = |name: &str| query.get(name).map_or("", String::as_str);
        let found = match parts.as_slice() {
            [""] => return reply(StatusCode::OK, "text/html; charset=utf-8", PAGE),
            ["desk.css"] => return reply(StatusCode::OK, "text/css; charset=utf-8", STYLE),
            ["desk.js"] => return reply(StatusCode::OK, "text/javascript; charset=utf-8", SCRIPT),
            ["api", "state"] => Ok(reply_json(&self.state())),
            ["api", "origin"] => {
                Ok(reply_json(&json!({ "repository": advisories::origin(Path::new(word("path"))) })))
            }
            ["api", "folders"] => folders(word("path")).map(|v| reply_json(&v)),
            ["api", "compare"] => self.compare(word("runs")).map(|v| reply_json(&v)),
            ["api", "runs", id] => self.detail(id).map(|v| reply_json(&v)),
            ["api", "runs", id, "case"] => {
                self.place(id).and_then(|folder| results::case(&folder, word("id"))).map(|v| reply_json(&v))
            }
            ["api", "runs", id, "log"] => {
                let known = self.runs.get(id).map(|run| self.runs.folder(&run.id).join("log.txt"));
                known.map(|log| reply_json(&json!({ "text": tail(&log, 60_000) })))
            }
            ["api", "runs", id, "share"] => self.share(id),
            ["api", "runs", id, "report", form] => self.report(id, form),
            ["api", "log", id] => self.runs.log.get(id).map(|entry| reply_json(&entry.full())),
            ["api", "log", id, "report"] => self.runs.log.get(id).map(|entry| {
                let draft = reply(StatusCode::OK, "text/markdown; charset=utf-8", entry.draft());
                let is_locked = !entry.is_ready() && !entry.is_sent();
                download(draft, &format!("{}report-{id}.md", if is_locked { "NOT-READY-" } else { "" }))
            }),
            _ => Err(Error::new("There is no such page.")),
        };
        found.unwrap_or_else(|e| wrong(StatusCode::NOT_FOUND, &e.to_string()))
    }

    async fn post(&self, path: &str, body: Value) -> Result<Value> {
        let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
        match parts.as_slice() {
            ["api", "start", "scan"] => self.scan(read(body)?),
            ["api", "start", "review"] => self.review(read(body)?).await,
            ["api", "start", "second"] => self.second_judge(&read(body)?),
            ["api", "start", "test"] => self.test(read(body)?),
            ["api", "runs", id, "stop"] => self.runs.stop(id).map(|()| json!({})),
            ["api", "runs", id, "continue"] => {
                self.runs.go_on(id, body["tokenLimit"].as_u64()).map(|()| json!({}))
            }
            ["api", "runs", id, "remove"] => match self.runs.get(id) {
                Ok(_) => self.runs.remove(id).map(|()| json!({})),
                Err(_) => self.label(id, |label| label.hidden = true),
            },
            ["api", "runs", id, "rename"] => {
                let title: String =
                    body["title"].as_str().unwrap_or_default().trim().chars().take(120).collect();
                if title.is_empty() {
                    return Err(Error::new("Enter a name."));
                }
                match self.runs.get(id) {
                    Ok(_) => {
                        self.runs.rename(id, &title);
                        Ok(json!({}))
                    }
                    Err(_) => self.label(id, |label| label.title = Some(title)),
                }
            }
            ["api", "log", "add"] => self.follow_up(&read(body)?),
            ["api", "log", "opinion"] => self.second_opinion(read(body)?),
            ["api", "log", "prepare"] => {
                let entries: Vec<String> = read(body["entries"].clone())?;
                self.prepare(&entries).await
            }
            ["api", "log", id, "update"] => {
                let NewNote { state, note } = read(body)?;
                self.runs.log.update(id, state, &note).map(|()| json!({}))
            }
            ["api", "log", id, "compare"] => {
                self.runs.log.get(id)?;
                let (repository, flaws) =
                    self.published(body["repository"].as_str().unwrap_or_default()).await?;
                self.runs.log.compare(id, &repository, &flaws).map(|()| json!({}))
            }
            ["api", "log", id, "check"] => {
                let NewCheck { step, who, text } = read(body)?;
                self.runs.log.say(id, step, &who, &text).map(|()| json!({}))
            }
            ["api", "log", id, "current"] => {
                self.is_current(id, body["version"].as_str().unwrap_or_default()).await
            }
            ["api", "log", id, "remove"] => self.runs.log.remove(id).map(|()| json!({})),
            ["api", "models", "save"] => self.save_connection(read(body)?),
            ["api", "models", "key"] => {
                let part = |name: &str| body[name].as_str().unwrap_or_default().to_owned();
                let name = part("name");
                // It would never be used, and nobody would see why.
                if let Some(place) = lock(&self.runs.settings).place_of(&name) {
                    return Err(Error::new(format!(
                        "WaySafe takes {name} from {place}. Change it there, or use another name."
                    )));
                }
                save_key(&self.runs.data, &name, &part("key")).map(|()| json!({}))
            }
            ["api", "models", id, "remove"] => self.change(|s| s.connections.retain(|c| c.id != *id)),
            ["api", "models", id, "check"] => {
                let service = lock(&self.runs.settings).connection(id)?.clone();
                Ok(json!({ "models": self.runs.models(&service).await? }))
            }
            ["api", "tests", "save"] => self.save_test(read(body)?),
            ["api", "tests", id, "remove"] => self.change(|s| s.tests.retain(|t| t.id != *id)),
            ["api", "results", "add"] => {
                let folder = existing(body["folder"].as_str().unwrap_or_default())?;
                self.change(|s| {
                    if !s.results.contains(&folder) {
                        s.results.push(folder);
                    }
                })
            }
            _ => Err(Error::new("There is no such action.")),
        }
    }

    fn change(&self, change: impl FnOnce(&mut Settings)) -> Result<Value> {
        let mut settings = lock(&self.runs.settings);
        change(&mut settings);
        settings.save(&self.runs.data)?;
        Ok(json!({}))
    }

    fn label(&self, id: &str, change: impl FnOnce(&mut crate::settings::Label)) -> Result<Value> {
        self.place(id)?;
        self.change(|s| change(s.names.entry(id.to_owned()).or_default()))
    }

    // --- what there is ------------------------------------------------------------------------

    /// The folders of earlier test runs, by an ID made of their path.
    fn earlier(&self) -> Vec<(String, PathBuf)> {
        let roots = lock(&self.runs.settings).results.clone();
        let inside = |root: &PathBuf| fs::read_dir(root).into_iter().flatten().flatten().map(|e| e.path());
        let is_run = |p: &PathBuf| p.join("run-fingerprint.json").is_file() && results::kind_of(p).is_some();
        let id = |p: PathBuf| (format!("x{}", &sha256(p.to_string_lossy().as_bytes())[..14]), p);
        roots.iter().flat_map(inside).filter(is_run).map(id).collect()
    }

    /// The folder with the results of a run.
    fn place(&self, id: &str) -> Result<PathBuf> {
        if self.runs.get(id).is_ok() {
            return Ok(self.runs.output(id));
        }
        let found = self.earlier().into_iter().find(|(own, _)| own == id);
        found.map(|(_, folder)| folder).ok_or_else(|| Error::new("There is no such run."))
    }

    fn remember(&self, key: &Path, stamp: Stamp, read: impl FnOnce() -> Value) -> Value {
        if let Some((_, value)) =
            lock(&self.seen).get(key).filter(|(seen, _)| *seen == stamp && stamp.is_some())
        {
            return value.clone();
        }
        let value = read();
        lock(&self.seen).insert(key.to_owned(), (stamp, value.clone()));
        value
    }

    fn numbers(&self, folder: &Path) -> Value {
        self.remember(folder, results::stamp(folder), || results::summary(folder).unwrap_or_default())
    }

    fn findings(&self, folder: &Path) -> Value {
        let Some(file) = results::report_file(folder) else { return Value::Null };
        let stamp = fs::metadata(&file).ok().and_then(|m| Some((m.len(), m.modified().ok()?)));
        self.remember(&file, stamp, || {
            let Ok(report) = results::report(folder) else { return Value::Null };
            let all = report["findings"].as_array().cloned().unwrap_or_default();
            let count = |test: &dyn Fn(&Value) -> bool| all.iter().filter(|f| test(f)).count();
            let spent =
                ["model", "judge", "secondJudge"].map(|who| report[who]["tokens"].as_u64().unwrap_or(0));
            json!({ "main": count(&|f| f["main"] == true), "all": count(&|f| f["status"] != "rejected"),
                "tokens": spent.iter().sum::<u64>() })
        })
    }

    /// The languages of RealVuln, with the number of projects and what one usually takes.
    fn languages(&self, folder: &Path) -> Value {
        let list = folder.join(realvuln::LIST);
        let stamp = fs::metadata(&list).ok().and_then(|m| Some((m.len(), m.modified().ok()?)));
        self.remember(&list, stamp, || {
            let Ok(benchmark) = Benchmark::read(folder) else { return json!([]) };
            let facts = Language::ALL.map(|language| {
                let count = |is_trial| benchmark.choose(&[language], is_trial).len();
                let (tokens, seconds) = language.usual();
                json!({ "id": language, "name": language.label(), "projects": count(false), "known": count(true),
                    "tokens": tokens, "seconds": seconds })
            });
            json!(facts)
        })
    }

    fn show_run(&self, run: &Run) -> Value {
        let mut out = json!(run);
        for private in ["args", "program"] {
            out.as_object_mut().map(|o| o.shift_remove(private));
        }
        let output = self.runs.output(&run.id);
        out["numbers"] = if run.kind == Kind::Test { self.numbers(&output) } else { self.findings(&output) };
        if run.status == Status::Running && run.kind != Kind::Test {
            out["steps"] = steps(&self.runs.folder(&run.id).join("log.txt"));
        }
        out
    }

    fn show_earlier(&self, id: &str, folder: &Path) -> Value {
        let label = lock(&self.runs.settings).names.get(id).cloned().unwrap_or_default();
        let time = |name: &str| {
            let at = fs::metadata(folder.join(name)).ok()?.modified().ok()?;
            Some(iso(at.duration_since(SystemTime::UNIX_EPOCH).ok()?.as_millis() as i64))
        };
        let name = folder.file_name().map(|n| n.to_string_lossy().into_owned());
        let (began, ended) = (time("run-fingerprint.json"), time("summary.json"));
        let numbers = self.numbers(folder);
        json!({
            "id": id, "kind": "test", "title": label.title.or(name), "status": if ended.is_some() { "finished" } else { "stopped" },
            "createdAt": began, "startedAt": began, "endedAt": ended, "earlier": true, "hidden": label.hidden,
            "folder": folder, "reviewer": { "model": numbers["reviewer"] }, "judge": { "model": numbers["judge"] }, "numbers": numbers,
        })
    }

    fn state(&self) -> Value {
        let settings = lock(&self.runs.settings).clone();
        let mut runs: Vec<Value> = self.runs.list().iter().map(|run| self.show_run(run)).collect();
        let earlier = self.earlier();
        runs.extend(
            earlier.iter().map(|(id, folder)| self.show_earlier(id, folder)).filter(|r| r["hidden"] != true),
        );
        runs.sort_by(|a, b| b["createdAt"].as_str().cmp(&a["createdAt"].as_str()));
        let service = |c: &Connection| {
            let mut out = json!(c);
            out["hasKey"] =
                json!(c.key_name.as_ref().is_none_or(|name| settings.key(&self.runs.data, name).is_some()));
            out["isLocal"] = json!(c.is_local());
            out["helper"] = json!(c.helper.is_some());
            out
        };
        let test = |t: &TestSet| {
            let mut out = json!(t);
            out["ids"] = json!(t.ids.len());
            out["isThere"] = json!(t.folder.is_dir());
            if t.kind == TestKind::Realvuln {
                out["languages"] = self.languages(&t.folder);
            }
            out
        };
        json!({
            "version": TOOL_VERSION,
            "connections": settings.connections.iter().map(service).collect::<Vec<_>>(),
            "tests": settings.tests.iter().map(test).collect::<Vec<_>>(),
            "canTest": self.runs.programs.bench.is_some(),
            "typical": typical(&runs),
            "log": self.runs.log.all().iter().rev().map(Entry::short).collect::<Vec<_>>(),
            "runs": runs,
        })
    }

    fn detail(&self, id: &str) -> Result<Value> {
        let folder = self.place(id)?;
        let mut out = match self.runs.get(id) {
            Ok(run) => self.show_run(&run),
            Err(_) => self.show_earlier(id, &folder),
        };
        if out["kind"] == "test" {
            out["cases"] = json!(results::cases(&folder));
        } else {
            out["report"] = results::report(&folder).unwrap_or_default();
        }
        Ok(out)
    }

    fn compare(&self, ids: &str) -> Result<Value> {
        let ids: Vec<&str> = ids.split(',').filter(|id| !id.is_empty()).take(6).collect();
        let folders = ids.iter().map(|id| self.place(id)).collect::<Result<Vec<_>>>()?;
        results::compare(&folders)
    }

    fn report(&self, id: &str, form: &str) -> Result<Answer> {
        let json =
            results::report_file(&self.place(id)?).ok_or_else(|| Error::new("There is no report yet."))?;
        let (ending, kind) = match form {
            "json" => ("json", "application/json"),
            "markdown" => ("md", "text/markdown; charset=utf-8"),
            "sarif" => ("sarif", "application/json"),
            _ => return Err(Error::new("There is no such form.")),
        };
        let file = json.with_extension(ending);
        let text = fs::read(&file).map_err(|_| Error::new("This form was not written."))?;
        Ok(download(reply(StatusCode::OK, kind, text), &format!("waysafe-{id}.{ending}")))
    }

    /// One file that shows the results without this program.
    fn share(&self, id: &str) -> Result<Answer> {
        let mut run = self.detail(id)?;
        let folder = self.place(id)?;
        let ids: Vec<String> = run["cases"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|c| c["id"].as_str().map(str::to_owned))
            .collect();
        let mut opened = json!({});
        for case in ids {
            opened[&case] = results::case(&folder, &case).unwrap_or_default();
        }
        if !run["cases"].is_null() {
            run["opened"] = opened;
        }
        for who in ["reviewer", "judge", "secondJudge"] {
            if let Ok(known) = serde_json::from_value::<Who>(run[who].clone()) {
                run[who]["label"] = json!(self.label_of(&known));
            } else if let Some(model) = run[who]["model"].as_str().map(str::to_owned) {
                let all = lock(&self.runs.settings).connections.clone();
                let label = all.iter().flat_map(|c| &c.models).find(|m| m.name == model);
                run[who]["label"] = json!(label.map(|m| &m.label));
            }
        }
        // Folders of this computer are nobody else's business.
        for private in ["folder", "choices"] {
            run.as_object_mut().map(|o| o.shift_remove(private));
        }
        let data = compact(&json!({ "version": TOOL_VERSION, "run": run })).replace('<', "\\u003c");
        let title = run["title"].as_str().unwrap_or("WaySafe").replace('&', "&amp;").replace('<', "&lt;");
        let page = PAGE
            .replace("<title>WaySafe</title>", &format!("<title>{title}</title>"))
            .replace("<link rel=\"stylesheet\" href=\"desk.css\">", &format!("<style>{STYLE}</style>"))
            .replace(
                "<script src=\"desk.js\" defer></script>",
                &format!("<script type=\"application/json\" id=\"shared\">{data}</script>"),
            )
            .replace("</body>", &format!("<script>{SCRIPT}</script></body>"));
        let name = format!("waysafe-{}.html", run["title"].as_str().unwrap_or(id).to_lowercase());
        Ok(download(reply(StatusCode::OK, "text/html; charset=utf-8", page), &name))
    }

    // --- what the owner starts ----------------------------------------------------------------

    fn scan(&self, new: NewScan) -> Result<Value> {
        let folder = existing(&new.folder)?;
        let args = vec!["scan".to_owned(), folder.to_string_lossy().into_owned(), "--sarif".to_owned()];
        let run = self.runs.add(NewRun {
            kind: Kind::Scan,
            title: name_of(&folder),
            reviewer: None,
            judge: None,
            second_judge: None,
            test: None,
            choices: json!({ "folder": folder }),
            token_limit: None,
            args,
        })?;
        Ok(json!({ "id": run.id }))
    }

    /// A finding that the owner wants to follow up, of a review or of a test.
    fn follow_up(&self, new: &NewEntry) -> Result<Value> {
        let folder = self.place(&new.run)?;
        let its = |all: &Value| {
            let finding = all["findings"].as_array()?.iter().find(|f| f["id"] == new.finding);
            finding.cloned()
        };
        let missing = || Error::new("There is no such finding.");
        let id = match &new.case {
            Some(case) => {
                let case = results::case(&folder, case)?;
                let project = case["project"].as_str().unwrap_or_default().to_owned();
                let repository = advisories::repository(&project);
                let origin = Origin { project, repository, run: new.run.clone(), ..Origin::default() };
                self.runs.log.add(&origin, &its(&case).ok_or_else(missing)?)?
            }
            None => {
                let report = results::report(&folder)?;
                let run = self.runs.get(&new.run)?;
                self.runs.keep(&run, &report, &its(&report).ok_or_else(missing)?)?
            }
        };
        Ok(json!({ "id": id }))
    }

    /// Another model looks at what the judge of a review has not confirmed. The new report has
    /// both opinions.
    fn second_judge(&self, new: &NewSecond) -> Result<Value> {
        self.check_who(&new.judge, false)?;
        let first = self.runs.get(&new.run)?;
        if first.judge.as_ref().is_some_and(|judge| judge.model == new.judge.model) {
            return Err(Error::new("This model was the first judge. Choose another one."));
        }
        let output = self.runs.output(&first.id);
        let report = results::report_file(&output).ok_or_else(|| Error::new("There is no report."))?;
        let folder = existing(first.choices["folder"].as_str().unwrap_or_default())?;
        let mut args = vec!["research".to_owned(), folder.to_string_lossy().into_owned()];
        args.extend(["--sarif", "--progress", "--unconfirmed"].map(str::to_owned));
        args.push(format!("--recheck={}", report.display()));
        args.extend(asked_for(&first));
        let mut choices = first.choices.clone();
        choices["secondOf"] = json!(first.id);
        // It asks about some findings, so it is no large review that goes on where it was.
        choices["large"] = json!(false);
        let run = self.runs.add(NewRun {
            kind: Kind::Review,
            title: format!("{}, second judge", first.title),
            choices,
            reviewer: Some(new.judge.clone()),
            judge: None,
            second_judge: None,
            test: None,
            token_limit: None,
            args,
        })?;
        Ok(json!({ "id": run.id }))
    }

    /// Lets another model judge findings of the log. Those of the same run go together.
    fn second_opinion(&self, new: NewOpinion) -> Result<Value> {
        self.check_who(&new.judge, false)?;
        let mut by_run: IndexMap<String, Vec<Entry>> = IndexMap::new();
        for id in &new.entries {
            let entry = self.runs.log.get(id)?;
            by_run.entry(entry.run.clone()).or_default().push(entry);
        }
        let model = self.label_of(&new.judge);
        let mut all = vec![];
        for (found_in, entries) in by_run {
            let title = entries[0].finding["title"].as_str().unwrap_or_default();
            let gone = |what: &str| Error::new(format!("No second opinion about \"{title}\": {what}"));
            let run = self
                .runs
                .get(&found_in)
                .map_err(|_| gone("it comes from a test, or its result was removed."))?;
            let folder = entries[0].folder.as_ref().filter(|folder| folder.is_dir());
            let folder = folder.ok_or_else(|| gone("the code is not on this computer any more."))?;
            let report = results::report_file(&self.runs.output(&found_in));
            let report = report.ok_or_else(|| gone("its report is missing."))?;
            let mut args = vec!["research".to_owned(), folder.to_string_lossy().into_owned()];
            args.extend(["--progress".to_owned(), format!("--recheck={}", report.display())]);
            let mut opinion_for = json!({});
            for entry in &entries {
                let finding = entry.finding["id"].as_str().unwrap_or_default();
                args.push(format!("--finding={finding}"));
                opinion_for[finding] = json!(entry.id);
            }
            args.extend(asked_for(&run));
            let run = self.runs.add(NewRun {
                kind: Kind::Review,
                title: format!("Second opinion: {}", run.title),
                choices: json!({ "folder": folder, "opinionFor": opinion_for, "model": model, "repository": entries[0].repository }),
                reviewer: Some(new.judge.clone()),
                judge: None,
                second_judge: None,
                test: None,
                token_limit: None,
                args,
            })?;
            all.push(run.id);
        }
        Ok(json!({ "runs": all }))
    }

    /// Sends the name of the project to GitHub, and nothing else.
    async fn published(&self, project: &str) -> Result<(String, Vec<KnownFlaw>)> {
        let name = advisories::repository(project)
            .ok_or_else(|| Error::new("Give the project on GitHub as owner/name."))?;
        let flaws = advisories::published(&self.github().0, &name).await?;
        Ok((name, flaws))
    }

    /// The address of GitHub's questions, and that of its projects.
    fn github(&self) -> (String, String) {
        match lock(&self.runs.settings).github.clone() {
            Some(other) => (other.clone(), other),
            None => (GITHUB.to_owned(), "https://github.com".to_owned()),
        }
    }

    /// Whether the quoted code of a finding is in a commit, or in the folder as it is.
    async fn look_for_code(&self, entry: &Entry, commit: Option<&str>, version: &str) -> Result<()> {
        let folder = entry.folder.as_deref().filter(|folder| folder.is_dir()).ok_or_else(|| {
            Error::new(
                "The folder of this project is not on this computer any more. Check the project again.",
            )
        })?;
        let quotes = entry.quotes();
        if quotes.is_empty() {
            return Err(Error::new("This finding quotes no code, so WaySafe cannot look for it."));
        }
        for (file, code) in &quotes {
            let source = match commit {
                Some(commit) => file_in_commit(folder, commit, file).await,
                None => paths::safe_child(&folder.to_string_lossy(), file)
                    .ok()
                    .and_then(|path| fs::read(path).ok())
                    .map(|bytes| decode_utf8(&bytes)),
            };
            if !source.is_some_and(|source| has_code(&source, code)) {
                // What was said before does not hold any more.
                let why = format!(
                    "The newest version does not have the quoted code in {file} any more. It may be fixed. Check the project again."
                );
                self.runs.log.set_current(&entry.id, Err(why.clone()))?;
                return Err(Error::new(why));
            }
        }
        let text = commit.map_or_else(|| version.to_owned(), |commit| format!("Commit {}", &commit[..10]));
        let commit = commit.map(str::to_owned);
        self.runs.log.set_current(&entry.id, Ok(Current { at: now_iso(), commit, text }))
    }

    /// For a project that is not on GitHub: somebody says which version the folder has.
    async fn is_current(&self, id: &str, version: &str) -> Result<Value> {
        let entry = self.runs.log.get(id)?;
        let version: String = version.trim().chars().take(200).collect();
        if entry.repository.is_some() {
            return self.prepare(&[id.to_owned()]).await;
        }
        if !version.chars().any(char::is_alphanumeric) {
            return Err(Error::new(
                "Write which version the folder has, and how you know that it is the newest.",
            ));
        }
        self.look_for_code(&entry, None, &version).await.map(|()| json!({}))
    }

    /// Does all steps before a report that need nobody: the newest version, the published flaws
    /// and the rules of the project. GitHub learns the names of the projects and nothing else,
    /// and each question is asked once for each project.
    async fn prepare(&self, entries: &[String]) -> Result<Value> {
        let (api, site) = self.github();
        let mut projects: HashMap<String, (String, Vec<KnownFlaw>, bool)> = HashMap::new();
        let mut problems = vec![];
        for id in entries {
            let entry = self.runs.log.get(id)?;
            // An approval would not hold after new answers.
            if !entry.is_open() || entry.is_ready() {
                continue;
            }
            let [judge, _] = self.runs.get(&entry.run).map(|run| self.runs.judges(&run)).unwrap_or_default();
            self.runs.log.set_judge(id, judge)?;
            let title = entry.finding["title"].as_str().unwrap_or_default();
            let mut problem = |why: String| problems.push(json!({ "id": id, "title": title, "why": why }));
            let Some(repository) = entry.repository.clone() else {
                problem("WaySafe does not know this project on GitHub.".to_owned());
                continue;
            };
            if !projects.contains_key(&repository) {
                let newest = advisories::newest_commit(&api, &repository).await?;
                let flaws = advisories::published(&api, &repository).await?;
                let has_form = advisories::has_private_form(&api, &repository).await?;
                projects.insert(repository.clone(), (newest, flaws, has_form));
            }
            let (newest, flaws, has_form) = &projects[&repository];
            self.runs.log.compare(id, &repository, flaws)?;
            let folder = entry.folder.as_deref().filter(|folder| folder.is_dir());
            let Some(folder) = folder else {
                problem("The folder of this project is not on this computer any more.".to_owned());
                continue;
            };
            if !fetch_commit(folder, &format!("{site}/{repository}.git"), newest).await {
                problem(format!(
                    "WaySafe could not get the newest version ({}). The folder has to come from `git clone`.",
                    &newest[..10]
                ));
                continue;
            }
            if let Err(e) = self.look_for_code(&entry, Some(newest), "").await {
                problem(e.to_string());
            }
            let mut rules = None;
            for name in POLICIES {
                rules = file_of_project(folder, newest, name).await;
                if rules.is_some() {
                    break;
                }
            }
            let form = has_form.then(|| format!("https://github.com/{repository}/security/advisories/new"));
            self.runs.log.set_rules(id, place_for_report(rules.as_deref(), form))?;
        }
        Ok(json!({ "problems": problems }))
    }

    async fn review(&self, new: NewReview) -> Result<Value> {
        let folder = existing(&new.folder)?;
        self.check_who(&new.reviewer, false)?;
        for judge in [&new.judge, &new.second_judge].into_iter().flatten() {
            self.check_who(judge, false)?;
        }
        if let Some(second) = &new.second_judge {
            let first = new.judge.as_ref().ok_or_else(|| Error::new("A second judge needs a first one."))?;
            if first.model == second.model {
                return Err(Error::new("Choose another model for the second judge than for the first one."));
            }
        }
        let is_large = new.large && new.files.is_some();
        let mut args = vec!["research".to_owned(), folder.to_string_lossy().into_owned()];
        args.extend(["--sarif", "--progress"].map(str::to_owned));
        if !is_large {
            args.push("--max-wall-minutes=120".to_owned());
        }
        match new.files {
            None => args.push("--audit".to_owned()),
            Some(files) => {
                args.push(format!("--review={}", files.clamp(1, if is_large { 5000 } else { 100 })));
                if is_large {
                    args.push("--large".to_owned());
                }
                if !new.cwes.is_empty() {
                    let list: Vec<String> = new.cwes.iter().map(u32::to_string).collect();
                    args.push(format!("--cwe={}", list.join(",")));
                }
                if new.hunt {
                    args.push("--hunt".to_owned());
                }
            }
        }
        let mut repository = None;
        if let Some(project) = new.advisories.as_deref().filter(|_| new.hunt && new.files.is_some()) {
            let (name, flaws) = self.published(project).await?;
            let folder = self.runs.data.join("published");
            let file = folder.join(format!("{}.json", name.replace('/', "--")));
            fs::create_dir_all(&folder)
                .map_err(|e| Error::new(format!("Cannot create {}: {e}", folder.display())))?;
            replace(&file, &document(&flaws), false)?;
            args.push(format!("--earlier-flaws={}", file.display()));
            repository = Some(name);
        }
        let wish = new.wish.trim();
        if !wish.is_empty() {
            args.push(format!("--prompt={}", wish.chars().take(2000).collect::<String>()));
        }
        if new.judge.is_some() {
            args.push("--judge".to_owned());
        }
        // A large review ends when it is done, or at the limit that the owner sets.
        if let Some(limit) = new.token_limit.or((!is_large).then_some(20_000_000)) {
            args.push(format!("--max-total-tokens={}", limit.max(10_000)));
        }
        let run = self.runs.add(NewRun {
            kind: Kind::Review,
            title: name_of(&folder),
            choices: json!({ "folder": folder, "files": new.files, "large": is_large, "cwes": new.cwes, "wish": wish, "hunt": new.hunt, "repository": repository }),
            reviewer: Some(new.reviewer),
            judge: new.judge,
            second_judge: new.second_judge,
            test: None,
            token_limit: new.token_limit,
            args,
        })?;
        Ok(json!({ "id": run.id }))
    }

    fn test(&self, new: NewTest) -> Result<Value> {
        self.check_who(&new.reviewer, true)?;
        new.judge.as_ref().map(|judge| self.check_who(judge, true)).transpose()?;
        let tests = lock(&self.runs.settings).tests.clone();
        let test =
            tests.into_iter().find(|t| t.id == new.test).ok_or_else(|| Error::new("Choose a test."))?;
        if !test.folder.is_dir() {
            return Err(Error::new(format!("The folder of this test is missing: {}", test.folder.display())));
        }
        let parallel = new.parallel.clamp(1, 8);
        let mut args = vec![test.kind.as_str().to_owned(), format!("--concurrency={parallel}")];
        let mut title = test.name.clone();
        let mut choices = json!({ "cases": new.cases, "files": new.files, "fixedToo": new.fixed_too, "parallel": parallel });
        let folder = test.folder.to_string_lossy();
        match test.kind {
            TestKind::Vloc => {
                args.extend([
                    format!("--vloc-dir={folder}"),
                    format!("--count={}", new.cases.max(1)),
                    format!("--max-unzip-kb={}", test.max_unzip_kb),
                    format!("--phases={}", if new.fixed_too { "ab" } else { "a" }),
                    format!("--review={}", new.files.clamp(1, 100)),
                    "--seed=1111".to_owned(),
                    "--hide-tests".to_owned(),
                    "--max-wall-seconds=1200".to_owned(),
                    "--judge-max-wall-seconds=900".to_owned(),
                ]);
                if !test.ids.is_empty() {
                    args.push(format!("--only-ids={}", test.ids.join(",")));
                }
            }
            TestKind::Owasp => args.extend([
                format!("--benchmark-dir={folder}"),
                "--neutralize".to_owned(),
                format!("--per-category-true={}", new.cases.clamp(1, 20)),
                format!("--per-category-false={}", new.cases.clamp(1, 20)),
            ]),
            TestKind::Realvuln => {
                if new.judge.is_some() {
                    return Err(Error::new("A test with RealVuln has no judge."));
                }
                args.push(format!("--realvuln-dir={folder}"));
                args.extend(new.language.map(|language| format!("--languages={}", language.as_str())));
                args.extend(new.trial.then(|| "--trial".to_owned()));
                args.extend(self.prices(&new.reviewer).map(|(i, o)| format!("--prices={i},{o}")));
                title = format!("{title} · {}", new.language.map_or("all languages", Language::label));
                title.push_str(if new.trial { ", trial" } else { "" });
                choices = json!({ "language": new.language, "trial": new.trial, "parallel": parallel });
            }
        }
        if new.judge.is_none() && test.kind != TestKind::Realvuln {
            args.push("--no-judge".to_owned());
        }
        let run = self.runs.add(NewRun {
            kind: Kind::Test,
            title: format!("{title} · {}", self.label_of(&new.reviewer)),
            choices,
            reviewer: Some(new.reviewer),
            judge: new.judge,
            second_judge: None,
            test: Some(test.id),
            token_limit: new.token_limit,
            args,
        })?;
        Ok(json!({ "id": run.id }))
    }

    fn label_of(&self, who: &Who) -> String {
        self.runs.label_of(who)
    }

    /// Dollars for a million tokens in and out, if the owner has entered them.
    fn prices(&self, who: &Who) -> Option<(f64, f64)> {
        let settings = lock(&self.runs.settings);
        let model = settings.connection(&who.connection).ok()?.models.iter().find(|m| m.name == who.model)?;
        model.input.zip(model.output)
    }

    fn check_who(&self, who: &Who, is_test: bool) -> Result<()> {
        let settings = lock(&self.runs.settings);
        let service = settings.connection(&who.connection)?;
        service.check()?;
        if who.model.is_empty() || who.model.contains(char::is_control) {
            return Err(Error::new("Choose a model."));
        }
        if is_test && service.by_hand_only {
            return Err(Error::new(format!(
                "\"{}\" is only for work that you do by hand. Its terms forbid scripts, and a test is one.",
                service.name
            )));
        }
        let has_key =
            service.key_name.as_ref().is_none_or(|name| settings.key(&self.runs.data, name).is_some());
        if has_key {
            Ok(())
        } else {
            Err(Error::new(format!("The key for \"{}\" is missing.", service.name)))
        }
    }

    fn save_connection(&self, mut new: Connection) -> Result<Value> {
        new.name = new.name.trim().chars().take(80).collect();
        new.base_url = new.base_url.map(|url| url.trim().to_owned()).filter(|url| !url.is_empty());
        new.key_name = new.key_name.filter(|name| !name.is_empty());
        let is_claude = new.is_claude();
        new.workspace = new.workspace.map(|id| id.trim().to_owned()).filter(|id| is_claude && !id.is_empty());
        new.reasoning = new.reasoning.filter(|level| !level.is_empty());
        if new.name.is_empty() {
            return Err(Error::new("Give it a name."));
        }
        if new.key_name.as_deref().is_some_and(|name| !is_key_name(name)) {
            return Err(Error::new("The name of a key has only capital letters, digits and _."));
        }
        if ProviderName::parse(&new.provider).is_some() && new.key_name.is_none() && !new.is_local() {
            return Err(Error::new("This service needs a key."));
        }
        new.check()?;
        new.models.retain(|m| !m.name.trim().is_empty());
        let mut settings = lock(&self.runs.settings);
        let id = if new.id.is_empty() {
            free_id(&new.name, |id| settings.connection(id).is_ok())
        } else {
            new.id.clone()
        };
        // A program to start can only be named in the settings file.
        new.helper = settings.connection(&id).ok().and_then(|old| old.helper.clone());
        new.id.clone_from(&id);
        match settings.connections.iter_mut().find(|c| c.id == id) {
            Some(old) => *old = new,
            None => settings.connections.push(new),
        }
        settings.save(&self.runs.data)?;
        Ok(json!({ "id": id }))
    }

    fn save_test(&self, new: Value) -> Result<Value> {
        let folder = existing(new["folder"].as_str().unwrap_or_default())?;
        let kind = if folder.join("data/manifest.csv").is_file() {
            TestKind::Vloc
        } else if folder.join("expectedresults-0.1.csv").is_file() {
            TestKind::Owasp
        } else if folder.join(realvuln::LIST).is_file() {
            TestKind::Realvuln
        } else {
            return Err(Error::new(
                "This folder holds no test that WaySafe knows. It needs data/manifest.csv (VLoc Bench), expectedresults-0.1.csv (OWASP BenchmarkPython) or benchmark-manifest.json (RealVuln).",
            ));
        };
        let cases = match kind {
            TestKind::Vloc => {
                let list = fs::read_to_string(folder.join("data/manifest.csv")).unwrap_or_default();
                let entries = waysafe_bench::vloc::read_manifest(&list);
                let projects: std::collections::HashSet<String> =
                    entries.iter().map(|e| e.repo_full_name.to_lowercase()).collect();
                projects.len()
            }
            TestKind::Owasp => 20,
            TestKind::Realvuln => Benchmark::read(&folder)?.projects.len(),
        };
        let name = new["name"].as_str().map(str::trim).filter(|n| !n.is_empty());
        let name = name.map_or_else(|| name_of(&folder), str::to_owned);
        let mut settings = lock(&self.runs.settings);
        let id = free_id(&name, |id| settings.tests.iter().any(|t| t.id == id));
        settings.tests.push(TestSet {
            id: id.clone(),
            name,
            about: match kind {
                TestKind::Realvuln => "Projects that are vulnerable on purpose, with a public ranking of what tools find in them.",
                _ => "",
            }
            .to_owned(),
            kind,
            folder,
            ids: vec![],
            cases,
            max_unzip_kb: 200_000,
            reviewer: None,
        });
        settings.save(&self.runs.data)?;
        Ok(json!({ "id": id }))
    }
}

/// What one case of each kind of test usually takes, from the latest runs.
fn typical(runs: &[Value]) -> Value {
    let mut out = json!({});
    for kind in ["vloc", "owasp"] {
        let is_like = |r: &&Value| {
            let numbers = &r["numbers"];
            numbers["kind"] == kind
                && numbers["done"].as_u64() >= Some(5)
                && numbers["judgedAgain"] == false
                && (kind == "owasp" || numbers["files"].is_u64())
        };
        let (mut cases, mut tokens, mut seconds) = (0u64, 0u64, 0u64);
        for numbers in runs.iter().filter(is_like).take(4).map(|r| &r["numbers"]) {
            cases += numbers["done"].as_u64().unwrap_or(0);
            tokens += numbers["tokens"].as_u64().unwrap_or(0);
            seconds += numbers["work"].as_u64().unwrap_or(0);
        }
        if let (Some(tokens), Some(seconds)) = (tokens.checked_div(cases), seconds.checked_div(cases)) {
            out[kind] = json!({ "tokens": tokens, "seconds": seconds });
        }
    }
    out
}

fn free_id(name: &str, is_taken: impl Fn(&str) -> bool) -> String {
    let plain: String =
        name.to_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    let words: Vec<&str> = plain.split('-').filter(|w| !w.is_empty()).take(6).collect();
    let base = if words.is_empty() { "x".to_owned() } else { words.join("-") };
    (1..)
        .map(|n| if n == 1 { base.clone() } else { format!("{base}-{n}") })
        .find(|id| !is_taken(id))
        .unwrap_or(base)
}

fn name_of(folder: &Path) -> String {
    folder.file_name().map_or_else(|| "Project".to_owned(), |n| n.to_string_lossy().into_owned())
}

/// What the owner wanted a review to look for, so that every judge gets the same question.
fn asked_for(run: &Run) -> Vec<String> {
    let cwes = run.choices["cwes"].as_array().into_iter().flatten();
    let cwes: Vec<String> = cwes.filter_map(Value::as_u64).map(|cwe| cwe.to_string()).collect();
    let wish = run.choices["wish"].as_str().filter(|wish| !wish.is_empty());
    let cwes = (!cwes.is_empty()).then(|| format!("--cwe={}", cwes.join(",")));
    cwes.into_iter().chain(wish.map(|wish| format!("--prompt={wish}"))).collect()
}

fn existing(folder: &str) -> Result<PathBuf> {
    let folder = folder.trim();
    let missing = || Error::new("This folder does not exist. Give its full path, such as /home/me/project.");
    if !Path::new(folder).is_absolute() {
        return Err(missing());
    }
    let found = fs::canonicalize(folder).map_err(|_| missing())?;
    let found = paths::text(&found).map(PathBuf::from).ok_or_else(missing)?;
    if found.is_dir() { Ok(found) } else { Err(missing()) }
}

/// The folders inside a folder, to choose one.
fn folders(path: &str) -> Result<Value> {
    let home =
        std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")).unwrap_or_else(|_| "/".to_owned());
    let folder = existing(if path.is_empty() { &home } else { path })?;
    let mut names: Vec<String> = fs::read_dir(&folder)
        .map_err(|e| Error::new(format!("Cannot open {}: {e}", folder.display())))?
        .flatten()
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| !name.starts_with('.'))
        .collect();
    names.sort_by_key(|name| name.to_lowercase());
    names.truncate(500);
    Ok(json!({ "path": folder, "parent": folder.parent(), "folders": names }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_own_network_is_near() {
        let is_near = |text: &str| is_near(text.parse().unwrap());
        for near in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.1.7",
            "172.31.255.1",
            "169.254.3.4",
            "100.64.0.1",
            "100.127.9.9",
        ] {
            assert!(is_near(near), "{near}");
        }
        for far in
            ["8.8.8.8", "203.0.113.5", "172.32.0.1", "100.63.0.1", "100.128.0.1", "192.169.0.1", "0.0.0.0"]
        {
            assert!(!is_near(far), "{far}");
        }
        assert!(own_addresses().into_iter().all(|own| super::is_near(own) && !own.is_loopback()));
    }
}
