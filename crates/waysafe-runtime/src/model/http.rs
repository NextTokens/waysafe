//! Sends requests, and tries again when a service is busy.

use std::error::Error as _;
use std::time::{Duration, SystemTime};

use serde_json::{Value, json as value};
use tokio::time::{Instant, timeout};
use uuid::Uuid;
use waysafe_core::documents::parse_json;
use waysafe_core::util::{json, number};
use waysafe_core::{Error, Result};

use super::endpoint::Reasoning;
use super::{Pending, Provider, Reply, Request, anthropic, gemini, openai};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long an answer that comes in one piece may take.
const ONE_PIECE: Duration = Duration::from_secs(900);
/// How long an answer that comes in parts may pause. Thinking sends parts as well.
const BETWEEN_PARTS: Duration = Duration::from_secs(180);
/// For an answer that failed.
const ATTEMPTS: u32 = 3;
/// A service that is busy refuses before it does anything, and charges nothing. So it is asked
/// again for as long as this, at the times that it names.
const PATIENCE: Duration = Duration::from_secs(600);
const LONGEST_WAIT: Duration = Duration::from_secs(120);
/// What broke off after this time was most likely paid for, and would cost the same again.
const TOO_LONG_TO_REPEAT: Duration = Duration::from_secs(60);
pub const WORKSPACE_HEADER: &str = "anthropic-workspace-id";

pub struct HttpReply {
    pub status: u16,
    pub retry_after: Option<String>,
    pub body: String,
}

/// One POST. A failure to get an answer is an error; an HTTP error status is not.
pub trait Transport: Send + Sync {
    fn post<'a>(
        &'a self,
        url: &'a str,
        headers: &'a [(&'static str, String)],
        body: &'a str,
    ) -> Pending<'a, std::result::Result<HttpReply, String>>;
}

struct Client(reqwest::Client);

impl Transport for Client {
    fn post<'a>(
        &'a self,
        url: &'a str,
        headers: &'a [(&'static str, String)],
        body: &'a str,
    ) -> Pending<'a, std::result::Result<HttpReply, String>> {
        Box::pin(async move {
            let mut request = self.0.post(url).body(body.to_owned());
            for (name, value) in headers {
                request = request.header(*name, value);
            }
            let silent = |_| "the service stopped sending".to_owned();
            let mut reply = timeout(ONE_PIECE, request.send()).await.map_err(silent)?.map_err(describe)?;
            let status = reply.status().as_u16();
            let retry_after = reply.headers().get("retry-after");
            let retry_after = retry_after.and_then(|v| v.to_str().ok()).map(str::to_owned);
            let kind = reply.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or_default();
            let pause = if kind.starts_with("text/event-stream") { BETWEEN_PARTS } else { ONE_PIECE };
            let mut body = vec![];
            while let Some(part) = timeout(pause, reply.chunk()).await.map_err(silent)?.map_err(describe)? {
                body.extend_from_slice(&part);
            }
            Ok(HttpReply { status, retry_after, body: String::from_utf8_lossy(&body).into_owned() })
        })
    }
}

/// The error with its causes, but without the address, which can contain a key.
fn describe(error: reqwest::Error) -> String {
    let error = error.without_url();
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(inner) = cause {
        text.push_str(&format!(": {inner}"));
        cause = inner.source();
    }
    text
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Api {
    Anthropic,
    OpenAi,
    Gemini,
}

pub struct HttpProvider {
    api: Api,
    key: String,
    base_url: String,
    /// Without it the service decides how much a model thinks.
    pub reasoning: Option<Reasoning>,
    /// Only for Anthropic.
    pub workspace: Option<String>,
    transport: Box<dyn Transport>,
    /// Up to this part longer waits, at random. Otherwise questions that were refused together
    /// come back together.
    spread: f64,
}

impl HttpProvider {
    pub fn new(api: Api, key: String, base_url: String) -> Result<Self> {
        let client = reqwest::Client::builder()
            .no_proxy()
            // A redirect could take the key and the source to another host.
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .build()
            .map_err(|e| Error::new(format!("Cannot prepare the HTTP client: {}", describe(e))))?;
        Ok(Self { spread: 0.25, ..Self::with_transport(api, key, base_url, Box::new(Client(client))) })
    }

    pub fn with_transport(api: Api, key: String, base_url: String, transport: Box<dyn Transport>) -> Self {
        Self { api, key, base_url, reasoning: None, workspace: None, transport, spread: 0.0 }
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// The service's name in error messages.
    fn label(&self) -> &'static str {
        match self.api {
            Api::Anthropic => "Anthropic",
            Api::OpenAi => "OpenAI-compatible",
            Api::Gemini => "Gemini",
        }
    }

    async fn send(&self, path: &str, body: &Value) -> std::result::Result<HttpReply, String> {
        let url = format!("{}/{path}", self.base_url.strip_suffix('/').unwrap_or(&self.base_url));
        let mut headers = vec![("content-type", "application/json".to_owned())];
        match self.api {
            Api::Anthropic => {
                headers.push(("x-api-key", self.key.clone()));
                headers.push(("anthropic-version", "2023-06-01".to_owned()));
                headers.extend(self.workspace.iter().map(|id| (WORKSPACE_HEADER, id.clone())));
            }
            Api::OpenAi => headers.push(("authorization", format!("Bearer {}", self.key))),
            Api::Gemini => headers.push(("x-goog-api-key", self.key.clone())),
        }
        let body = json::compact(body);
        let (mut tries, mut failures, mut waited) = (0, 0, Duration::ZERO);
        loop {
            let began = Instant::now();
            let reply = self.transport.post(&url, &headers, &body).await;
            let (asked, is_busy) = match &reply {
                Ok(r) if !matches!(r.status, 408 | 409 | 429 | 500..) => return reply,
                Ok(r) => {
                    let asked = r.retry_after.as_deref().and_then(requested_wait);
                    // A limit without a time can last until the end of the month.
                    (asked, matches!(r.status, 503 | 529) || r.status == 429 && asked.is_some())
                }
                Err(_) if began.elapsed() > TOO_LONG_TO_REPEAT => return reply,
                Err(_) => (None, false),
            };
            tries += 1;
            // Half a second, then a second, up to a minute.
            let wait = asked.unwrap_or(Duration::from_millis(250 << tries.min(8)));
            waited += wait;
            failures += u32::from(!is_busy);
            if failures == ATTEMPTS || waited > PATIENCE {
                return reply;
            }
            let more = self.spread * f64::from(Uuid::new_v4().as_bytes()[0]) / 255.0;
            tokio::time::sleep(wait.mul_f64(1.0 + more)).await;
        }
    }
}

/// The answers have no limit of ours: one that is cut off costs the same and says nothing.
/// Anthropic wants a number, and these are the most that its models can write, new ones first.
const LONGEST_ANSWERS: [u64; 4] = [128_000, 64_000, 32_000, 8_000];

impl HttpProvider {
    async fn ask(&self, request: &Request) -> std::result::Result<HttpReply, String> {
        let level = self.reasoning.map(Reasoning::as_str);
        match self.api {
            Api::Anthropic => {
                let mut reply = Err("no request was sent".to_owned());
                for longest in LONGEST_ANSWERS {
                    let mut body = anthropic::body(request, longest);
                    if let Some(level) = level {
                        body["output_config"] = value!({ "effort": level });
                    }
                    reply = self.send("v1/messages", &body).await;
                    let is_too_much =
                        reply.as_ref().is_ok_and(|r| r.status == 400 && r.body.contains("max_tokens"));
                    if !is_too_much {
                        break;
                    }
                }
                reply
            }
            Api::Gemini => {
                let mut body = gemini::body(request);
                if let Some(level) = level {
                    body["generationConfig"] = value!({ "thinkingConfig": { "thinkingLevel": level } });
                }
                self.send(&gemini::path(&request.model), &body).await
            }
            Api::OpenAi => {
                let mut body = openai::body(request);
                if let Some(level) = level {
                    body["reasoning_effort"] = value!(level);
                }
                // Services drop a long answer that is asked for in one piece.
                body["stream"] = value!(true);
                body["stream_options"] = value!({ "include_usage": true });
                let reply = self.send("chat/completions", &body).await?;
                // Some count the tokens without being asked, and refuse the question.
                if matches!(reply.status, 400 | 422) && reply.body.contains("stream_options") {
                    body.as_object_mut().expect("an object").shift_remove("stream_options");
                    return self.send("chat/completions", &body).await;
                }
                Ok(reply)
            }
        }
    }
}

impl Provider for HttpProvider {
    fn name(&self) -> &str {
        match self.api {
            Api::Anthropic => "anthropic",
            // Also for `openai`, as in all saved reports.
            Api::OpenAi => "openai-compatible",
            Api::Gemini => "gemini",
        }
    }

    fn complete<'a>(&'a self, request: &'a Request) -> Pending<'a, std::result::Result<Reply, String>> {
        Box::pin(async move {
            let reply = self.ask(request).await?;
            if !(200..300).contains(&reply.status) {
                return Err(format!("{} request failed ({}): {}", self.label(), reply.status, reply.body));
            }
            let data = match openai::join_parts(&reply.body) {
                Some(data) if self.api == Api::OpenAi => {
                    data.map_err(|e| format!("{} request failed: {e}", self.label()))?
                }
                _ => {
                    let read = parse_json(&reply.body);
                    read.map_err(|e| format!("{} sent an answer that is not valid JSON: {e}", self.label()))?
                        .0
                }
            };
            Ok(match self.api {
                Api::Anthropic => anthropic::read(&data),
                Api::OpenAi => openai::read(&data),
                Api::Gemini => gemini::read(&data),
            })
        })
    }
}

/// `Retry-After` in seconds or as a date, but never more than `LONGEST_WAIT`.
fn requested_wait(value: &str) -> Option<Duration> {
    if value.is_empty() {
        return None;
    }
    let seconds = number::parse(value);
    if seconds.is_finite() {
        return Some(Duration::from_secs_f64(seconds.clamp(0.0, LONGEST_WAIT.as_secs_f64())));
    }
    let date = httpdate::parse_http_date(value).ok()?;
    Some(date.duration_since(SystemTime::now()).unwrap_or_default().min(LONGEST_WAIT))
}
