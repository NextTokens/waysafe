//! Routes, connections, start and stop.

use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::stream;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Body as HttpBody, Bytes, Frame, Incoming, SizeHint};
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use regex::Regex;
use serde_json::{Map, Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, interval, interval_at, sleep, sleep_until, timeout};
use url::Url;
use waysafe_core::documents::parse_json;
use waysafe_core::util::json::compact;
use waysafe_core::util::text::trim_space;
use waysafe_core::util::time::now_ms;
use waysafe_core::{Error, Result};
use waysafe_runtime::model::schema::kind;

use crate::config::Config;
use crate::github::{Repository, check_ref};
use crate::identity::{address_group, client_address, is_same};
use crate::limits::{RateLimiter, StreamLimiter, StreamPlace, lock};
use crate::log;
use crate::outside::Outside;
use crate::public::{Format, download, page_report};
use crate::queue::Queue;
use crate::state::{Access, Job, NewJob, NoTrial, Store};

const PAGE: &str = include_str!("../assets/index.html");
const SCRIPT: &str = include_str!("../assets/app.js");
const TRIAL_COOKIE: &str = "waysafe_trial";
const SCAN_COOKIE: &str = "waysafe_scan";

const MAX_BODY: usize = 64 * 1024;
/// So much of a body that is too large is still read, or the visitor would see a broken
/// connection and not the answer.
const MAX_DRAIN: usize = 1 << 20;
const KEEPALIVE: Duration = Duration::from_secs(15);

const HEADER_TIMEOUT: Duration = Duration::from_secs(60);
const STALL_TIMEOUT: Duration = Duration::from_secs(300);
const IDLE_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_CHECK: Duration = Duration::from_millis(500);
const MAX_HEADERS: usize = 16 * 1024;

type Body = UnsyncBoxBody<Bytes, Infallible>;

/// How often one address group may ask, and how many streams may be open.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub scans_per_minute: u32,
    pub waitlist_per_minute: u32,
    pub streams_per_group: usize,
    pub streams: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { scans_per_minute: 6, waitlist_per_minute: 5, streams_per_group: 5, streams: 50 }
    }
}

struct Service {
    config: Arc<Config>,
    store: Arc<Store>,
    queue: Arc<Queue>,
    outside: Arc<dyn Outside>,
    scans: RateLimiter,
    waitlist: RateLimiter,
    streams: Arc<StreamLimiter>,
}

/// An answer that ends a request early.
struct Refusal(StatusCode, Value);

fn refuse(status: StatusCode, message: impl Into<String>) -> Refusal {
    Refusal(status, json!({ "error": message.into() }))
}

fn refuse_with(status: StatusCode, message: &str, code: &str) -> Refusal {
    Refusal(status, json!({ "error": message, "code": code }))
}

/// A mistake of ours. The details are only in the log.
fn broken(what: impl std::fmt::Display) -> Refusal {
    log(format_args!("[http] {what}"));
    refuse(StatusCode::INTERNAL_SERVER_ERROR, "Internal server error.")
}

fn reply(
    status: StatusCode,
    content_type: &'static str,
    cache: &'static str,
    body: impl Into<Bytes>,
) -> Response<Body> {
    let mut response = Response::new(Full::new(body.into()).boxed_unsync());
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert("content-type", HeaderValue::from_static(content_type));
    headers.insert("cache-control", HeaderValue::from_static(cache));
    response
}

fn reply_json(status: StatusCode, value: &Value) -> Response<Body> {
    reply(status, "application/json; charset=utf-8", "no-store", compact(value))
}

fn header<'h>(headers: &'h HeaderMap, name: &str) -> Option<&'h str> {
    headers.get(name)?.to_str().ok()
}

/// The last cookie of this name.
fn cookie<'h>(headers: &'h HeaderMap, name: &str) -> Option<&'h str> {
    let all = headers.get_all("cookie").iter().filter_map(|value| value.to_str().ok());
    all.flat_map(|header| header.split(';'))
        .filter_map(|part| part.split_once('='))
        .rfind(|(own, _)| trim_space(own) == name)
        .map(|(_, value)| trim_space(value))
}

impl Service {
    async fn handle(self: Arc<Self>, request: Request<Incoming>, peer: IpAddr) -> Response<Body> {
        let host = header(request.headers(), "host").unwrap_or("localhost");
        let target = request.uri().path_and_query().map_or("/", |target| target.as_str());
        // Resolves `..` and the like.
        let url = Url::parse(&format!("http://{host}")).and_then(|base| base.join(target));
        let url = match url {
            Ok(url) => url,
            Err(e) => {
                let Refusal(status, body) = broken(format_args!("invalid address in a request: {e}"));
                return reply_json(status, &body);
            }
        };
        let path = url.path().to_owned();
        let mut response = match self.route(request, &url, peer).await {
            Ok(response) => response,
            Err(Refusal(status, body)) => reply_json(status, &body),
        };
        self.add_security_headers(response.headers_mut(), &path);
        response
    }

    async fn route(
        self: &Arc<Self>,
        request: Request<Incoming>,
        url: &Url,
        peer: IpAddr,
    ) -> std::result::Result<Response<Body>, Refusal> {
        static SCAN: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"\A/api/scans/([A-Za-z0-9-]+)(?:/(events)|/download/(sarif|markdown|json))?\z")
                .expect("a valid pattern")
        });
        static SCAN_PAGE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"\A/scan/[A-Za-z0-9-]+\z").expect("a valid pattern"));
        let path = url.path();
        let headers = request.headers();
        // Anything else is "not found", also a known path with another method.
        if request.method() == Method::GET {
            match path {
                "/health" => {
                    return Ok(reply_json(
                        StatusCode::OK,
                        &json!({ "ok": true, "configured": self.config.api_key.is_some() }),
                    ));
                }
                "/api/config" => return Ok(reply_json(StatusCode::OK, &self.public_config())),
                "/app.js" => {
                    return Ok(reply(
                        StatusCode::OK,
                        "application/javascript; charset=utf-8",
                        "public, max-age=300",
                        SCRIPT,
                    ));
                }
                "/api/admin/stats" => return self.numbers(headers),
                _ if path == "/" || SCAN_PAGE.is_match(path) => {
                    return Ok(reply(StatusCode::OK, "text/html; charset=utf-8", "no-store", PAGE));
                }
                _ => {}
            }
            if let Some(found) = SCAN.captures(path) {
                let job = self.authorize(headers, url, &found[1])?;
                return match (found.get(2), found.get(3)) {
                    (Some(_), _) => self.stream(job, headers, peer),
                    (_, Some(format)) => self.download(job, format.as_str()).await,
                    _ => Ok(self.show(job).await),
                };
            }
        }
        if request.method() == Method::POST {
            match path {
                "/api/scans" => return self.submit(request, peer).await,
                "/api/waitlist" => return self.join_waitlist(request, peer).await,
                _ => {}
            }
        }
        Err(refuse(StatusCode::NOT_FOUND, "Not found."))
    }

    fn public_config(&self) -> Value {
        let c = &self.config;
        let mut out = json!({
            "configured": c.api_key.is_some(),
            "maxRepoKb": c.max_repo_kb,
            "maxManifestFiles": c.max_manifest_files,
            "maxDailyTrialScans": c.max_daily_trial_scans,
            "remainingDailyTrials": c.max_daily_trial_scans.saturating_sub(self.store.used_today()),
            "reportTtlHours": c.report_ttl_hours,
        });
        if let Some(key) = &c.turnstile_site_key {
            out["turnstileSiteKey"] = json!(key);
        }
        out
    }

    fn add_security_headers(&self, headers: &mut HeaderMap, path: &str) {
        let mut set = |name: &'static str, value: &'static str| {
            headers.insert(HeaderName::from_static(name), HeaderValue::from_static(value));
        };
        let is_private = path.starts_with("/scan/") || path.starts_with("/api/");
        set("x-content-type-options", "nosniff");
        set("x-frame-options", "DENY");
        set("referrer-policy", if is_private { "no-referrer" } else { "strict-origin-when-cross-origin" });
        if self.config.is_production {
            set("strict-transport-security", "max-age=31536000; includeSubDomains");
        }
        if is_private {
            set("x-robots-tag", "noindex, nofollow");
        }
        set(
            "content-security-policy",
            if self.config.turnstile_site_key.is_some() {
                "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; img-src 'self' data:; connect-src 'self' https://challenges.cloudflare.com; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
            } else {
                "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
            },
        );
    }

    fn is_admin(&self, headers: &HeaderMap) -> bool {
        static BEARER: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"\A(?i-u:Bearer)\s+(.+)\z").expect("a valid pattern"));
        let given = header(headers, "authorization").and_then(|value| BEARER.captures(value));
        self.config.admin_api_key.as_ref().zip(given).is_some_and(|(key, given)| is_same(key, &given[1]))
    }

    fn address(&self, headers: &HeaderMap, peer: IpAddr) -> String {
        let forwarded: Vec<&str> =
            headers.get_all("x-forwarded-for").iter().filter_map(|value| value.to_str().ok()).collect();
        client_address(Some(&forwarded.join(",")), self.config.trust_proxy_hops, peer)
    }

    fn numbers(&self, headers: &HeaderMap) -> std::result::Result<Response<Body>, Refusal> {
        if !self.is_admin(headers) {
            return Err(refuse(StatusCode::UNAUTHORIZED, "Unauthorized."));
        }
        let mut out = self.store.numbers();
        let (active, queued) = self.queue.depth();
        out["queue"] = json!({ "active": active, "queued": queued });
        Ok(reply_json(StatusCode::OK, &out))
    }

    // --- submitting -----------------------------------------------------------------------------

    async fn submit(
        self: &Arc<Self>,
        request: Request<Incoming>,
        peer: IpAddr,
    ) -> std::result::Result<Response<Body>, Refusal> {
        if self.config.api_key.is_none() {
            let text = "The service API key is not configured yet. Please check back shortly.";
            return Err(refuse(StatusCode::SERVICE_UNAVAILABLE, text));
        }
        let is_admin = self.is_admin(request.headers());
        let address = self.address(request.headers(), peer);
        let group = address_group(&address);
        if !is_admin && let Err(seconds) = self.scans.count(&group, now_ms()) {
            return Ok(too_many(seconds, true));
        }
        let trial_cookie = cookie(request.headers(), TRIAL_COOKIE).map(str::to_owned);
        let mut fields = Fields::read(request).await?;
        let repo_url = fields.text("repoUrl", Rule { required: true, min: 3, max: 300, ..Rule::default() });
        let email = fields.text("email", Rule::EMAIL);
        let git_ref = fields.text("ref", Rule { trim: true, max: 150, ..Rule::default() });
        let token = fields.text("turnstileToken", Rule { trim: true, max: 4096, ..Rule::default() });
        fields.finish()?;
        let wrong = |message: String| refuse(StatusCode::BAD_REQUEST, message);
        let repository = Repository::parse(&repo_url.unwrap_or_default()).map_err(wrong)?;
        let git_ref = git_ref.filter(|name| !name.is_empty());
        let git_ref = git_ref.map(|name| check_ref(&name).map(str::to_owned)).transpose().map_err(wrong)?;
        let wish = Wish {
            repository,
            git_ref,
            email: email.unwrap_or_default(),
            token,
            address,
            group,
            trial_cookie,
            is_admin,
        };

        // To the end, also if the visitor goes away: there would be a trial without a job,
        // or a job that never runs.
        let service = self.clone();
        let work = tokio::spawn(async move { service.accept(wish).await });
        work.await.unwrap_or_else(|e| Err(broken(format_args!("submitting failed: {e}"))))
    }

    async fn accept(self: Arc<Self>, wish: Wish) -> std::result::Result<Response<Body>, Refusal> {
        // Both places are free again if this ends early.
        let place = self.queue.reserve().ok_or_else(|| {
            let text = "The scan queue is currently full. Please try again in a few minutes.";
            refuse_with(StatusCode::SERVICE_UNAVAILABLE, text, "queue_full")
        })?;
        let trial = if wish.is_admin {
            None
        } else {
            let max = self.config.max_daily_trial_scans;
            let place = self.store.reserve_trial(&wish.email, &wish.group, wish.trial_cookie.as_deref(), max).map_err(|why| match why {
                NoTrial::DailyCap => refuse_with(
                    StatusCode::TOO_MANY_REQUESTS,
                    "Today’s free trial scan capacity is full. Join the early-access waitlist to be notified when slots reopen.",
                    "daily_cap_reached",
                ),
                // The same text for address, e-mail and cookie, so nobody can find out
                // which of them we know.
                NoTrial::Used => refuse_with(
                    StatusCode::TOO_MANY_REQUESTS,
                    "Your free trial scan limit has already been used. Join the early-access waitlist for unlimited repository scans and BYOK access.",
                    "trial_used",
                ),
            })?;
            Some(place)
        };
        if !wish.is_admin && self.config.turnstile_secret_key.is_some() {
            let is_human = match wish.token.as_deref().filter(|token| !token.is_empty()) {
                Some(token) => self.outside.is_human(token, &wish.address).await,
                None => false,
            };
            if !is_human {
                let text = "Human verification failed. Please complete the challenge and retry.";
                return Err(refuse_with(StatusCode::FORBIDDEN, text, "captcha_failed"));
            }
        }
        if let Err(failure) = self.outside.check_repository(&wish.repository).await {
            return Err(refuse(StatusCode::BAD_REQUEST, failure.message()));
        }

        let Repository { owner, name } = &wish.repository;
        let created = self
            .store
            .create(NewJob {
                repo_url: &wish.repository.url(),
                owner,
                repo: name,
                git_ref: wish.git_ref.as_deref(),
                email: &wish.email,
                report_ttl_hours: self.config.report_ttl_hours,
                trial,
            })
            .await
            .map_err(broken)?;
        self.queue.add(place, created.id.clone(), wish.repository);

        let job = self.store.job(&created.id).ok_or_else(|| broken("a new job is missing"))?;
        let mut body = job.public();
        body["accessToken"] = json!(created.access_token);
        let mut response = reply_json(StatusCode::ACCEPTED, &body);
        let mut set_cookie = |name: &str, value: &str, seconds: u64| -> std::result::Result<(), Refusal> {
            let secure = if self.config.uses_https() { "; Secure" } else { "" };
            let cookie = format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={seconds}{secure}");
            response.headers_mut().append("set-cookie", HeaderValue::try_from(cookie).map_err(broken)?);
            Ok(())
        };
        let scan = format!("{}.{}", created.id, created.access_token);
        set_cookie(SCAN_COOKIE, &scan, self.config.report_ttl_hours * 3600)?;
        if let Some(cookie) = &created.trial_cookie {
            set_cookie(TRIAL_COOKIE, cookie, 31_536_000)?;
        }
        Ok(response)
    }

    async fn join_waitlist(
        &self,
        request: Request<Incoming>,
        peer: IpAddr,
    ) -> std::result::Result<Response<Body>, Refusal> {
        let group = address_group(&self.address(request.headers(), peer));
        if let Err(seconds) = self.waitlist.count(&group, now_ms()) {
            return Ok(too_many(seconds, false));
        }
        let mut fields = Fields::read(request).await?;
        let email = fields.text("email", Rule::EMAIL);
        let org = fields.text("githubOrg", Rule { trim: true, max: 120, ..Rule::default() });
        let note = fields.text("note", Rule { trim: true, max: 500, ..Rule::default() });
        fields.finish()?;
        let max = self.config.max_waitlist_entries;
        let email = email.unwrap_or_default();
        let joined = self.store.join_waitlist(&email, org.as_deref(), note.as_deref(), max);
        if joined.await.map_err(broken)? {
            // Also if the address was on it, so nobody can find out who is.
            Ok(reply_json(StatusCode::OK, &json!({ "ok": true })))
        } else {
            let text = "Waitlist is temporarily full. Please try again later.";
            Err(refuse(StatusCode::SERVICE_UNAVAILABLE, text))
        }
    }

    // --- results --------------------------------------------------------------------------------

    /// Header, then address, then cookie. The first one there is counts, even if it is
    /// wrong. A wrong token and an unknown scan look the same.
    fn authorize(&self, headers: &HeaderMap, url: &Url, id: &str) -> std::result::Result<Job, Refusal> {
        let not_found = || refuse(StatusCode::NOT_FOUND, "Scan not found.");
        if self.is_admin(headers) {
            return self.store.job(id).ok_or_else(not_found);
        }
        let in_header = header(headers, "x-scan-token").map(|token| trim_space(token).to_owned());
        let in_url = || {
            let token = url.query_pairs().find(|(name, _)| name == "token")?.1;
            Some(trim_space(&token).to_owned()).filter(|token| !token.is_empty())
        };
        let in_cookie = || {
            let (scan, token) = cookie(headers, SCAN_COOKIE)?.split_once('.')?;
            (scan == id).then(|| token.to_owned())
        };
        let token = in_header.or_else(in_url).or_else(in_cookie);
        match self.store.open_job(id, token.as_deref()) {
            Access::Allowed(job) => Ok(*job),
            Access::Expired => {
                Err(refuse(StatusCode::GONE, "This scan report has expired and been removed."))
            }
            Access::Unknown => Err(not_found()),
        }
    }

    async fn show(&self, job: Job) -> Response<Body> {
        let mut body = job.public();
        if job.status == crate::state::Stage::Completed
            && let Some(paths) = job.report_paths
        {
            let report = tokio::task::spawn_blocking(move || page_report(&paths, &job.repo_url)).await;
            if let Ok(Some(report)) = report {
                body["report"] = report;
            }
        }
        reply_json(StatusCode::OK, &body)
    }

    async fn download(&self, job: Job, format: &str) -> std::result::Result<Response<Body>, Refusal> {
        let not_found = |text: &str| refuse(StatusCode::NOT_FOUND, text);
        let Some(paths) = job.report_paths.filter(|_| job.status == crate::state::Stage::Completed) else {
            return Err(not_found("Completed report artifact not found."));
        };
        let (format, extension, content_type) = match format {
            "sarif" => (Format::Sarif, "sarif", "application/sarif+json; charset=utf-8"),
            "markdown" => (Format::Markdown, "md", "text/markdown; charset=utf-8"),
            _ => (Format::Json, "json", "application/json; charset=utf-8"),
        };
        if format == Format::Sarif && paths.sarif_path.is_none() {
            return Err(not_found("Format sarif is not available for this scan."));
        }
        let text = tokio::task::spawn_blocking(move || download(&paths, format, &job.repo_url)).await;
        let text = text
            .ok()
            .flatten()
            .ok_or_else(|| broken(format_args!("the report of {} is unreadable", job.id)))?;
        let mut response = reply(StatusCode::OK, content_type, "no-store", text);
        let name = format!("attachment; filename=\"{}.{extension}\"", job.id);
        response.headers_mut().insert("content-disposition", HeaderValue::try_from(name).map_err(broken)?);
        Ok(response)
    }

    /// The job as it is now, then again after every change, until it has ended. Each event
    /// has all of it, so a slow visitor who gets only the newest one misses nothing.
    fn stream(
        &self,
        job: Job,
        headers: &HeaderMap,
        peer: IpAddr,
    ) -> std::result::Result<Response<Body>, Refusal> {
        let group = address_group(&self.address(headers, peer));
        let place = self.streams.take(&group).ok_or_else(|| {
            let text = "Too many active progress streams. Please close extra tabs and retry.";
            refuse(StatusCode::TOO_MANY_REQUESTS, text)
        })?;
        let mut keepalive = interval_at(Instant::now() + KEEPALIVE, KEEPALIVE);
        keepalive.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // Watching before reading the job, so that no change is missed.
        let progress = Progress {
            changes: self.store.watch(),
            store: self.store.clone(),
            id: job.id,
            sent: 0,
            is_over: false,
            keepalive,
            _place: place,
        };
        let body = stream::unfold(progress, |mut progress| async {
            let text = progress.next().await?;
            Some((Ok(Frame::data(Bytes::from(text))), progress))
        });
        let mut response =
            reply(StatusCode::OK, "text/event-stream; charset=utf-8", "no-cache, no-transform", "");
        *response.body_mut() = StreamBody::new(body).boxed_unsync();
        Ok(response)
    }
}

/// What a visitor has asked for, already checked as far as it goes without the network.
struct Wish {
    repository: Repository,
    git_ref: Option<String>,
    email: String,
    token: Option<String>,
    address: String,
    group: String,
    trial_cookie: Option<String>,
    is_admin: bool,
}

struct Progress {
    changes: watch::Receiver<()>,
    store: Arc<Store>,
    id: String,
    /// How many of the job's events the visitor knows.
    sent: usize,
    is_over: bool,
    keepalive: tokio::time::Interval,
    _place: StreamPlace,
}

impl Progress {
    async fn next(&mut self) -> Option<String> {
        if self.is_over {
            return None;
        }
        loop {
            self.changes.borrow_and_update();
            let job = self.store.job(&self.id)?;
            if job.events.len() > self.sent {
                self.sent = job.events.len();
                self.is_over = job.status.is_final();
                return Some(format!("data: {}\n\n", compact(&job.public())));
            }
            tokio::select! {
                changed = self.changes.changed() => changed.ok()?,
                _ = self.keepalive.tick() => return Some(": keepalive\n\n".to_owned()),
            }
        }
    }
}

fn too_many(seconds: i64, with_code: bool) -> Response<Body> {
    let mut body = json!({ "error": "Too many requests. Please wait a moment and try again." });
    if with_code {
        body["code"] = json!("rate_limited");
    }
    let mut response = reply_json(StatusCode::TOO_MANY_REQUESTS, &body);
    response.headers_mut().insert("retry-after", HeaderValue::from(seconds));
    response
}

// --- request bodies ----------------------------------------------------------------------------

#[derive(Clone, Copy, Default)]
struct Rule {
    required: bool,
    trim: bool,
    is_email: bool,
    min: usize,
    max: usize,
}

impl Rule {
    const EMAIL: Self = Self { required: true, trim: true, is_email: true, min: 0, max: 200 };
}

/// The fields of a JSON body and what is wrong with them.
struct Fields {
    fields: Map<String, Value>,
    issues: Vec<String>,
}

impl Fields {
    async fn read(request: Request<Incoming>) -> std::result::Result<Self, Refusal> {
        let mut body = request.into_body();
        let (mut bytes, mut size) = (vec![], 0);
        while let Some(frame) = body.frame().await {
            let frame =
                frame.map_err(|_| refuse(StatusCode::BAD_REQUEST, "The request was not complete."))?;
            let Ok(data) = frame.into_data() else { continue };
            size += data.len();
            if size > MAX_DRAIN {
                break;
            }
            if size <= MAX_BODY {
                bytes.extend_from_slice(&data);
            }
        }
        if size > MAX_BODY {
            return Err(refuse(StatusCode::PAYLOAD_TOO_LARGE, "Request body exceeds 64 KiB limit."));
        }
        let text = String::from_utf8_lossy(&bytes);
        let text = trim_space(&text);
        let value = if text.is_empty() {
            json!({})
        } else {
            let parsed = parse_json(text);
            parsed.map_err(|_| refuse(StatusCode::BAD_REQUEST, "Request body must be valid JSON."))?.0
        };
        match value {
            Value::Object(fields) => Ok(Self { fields, issues: vec![] }),
            other => {
                let text = format!("Needs an object, got {}.", kind(Some(&other)));
                Err(refuse(StatusCode::BAD_REQUEST, text))
            }
        }
    }

    fn text(&mut self, name: &str, rule: Rule) -> Option<String> {
        static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
            let pattern = r"\A(?:[A-Za-z0-9_'+\-]+\.)*[A-Za-z0-9_'+\-]*[A-Za-z0-9_+-]@(?:[A-Za-z0-9][A-Za-z0-9\-]*\.)+[A-Za-z]{2,}\z";
            Regex::new(pattern).expect("a valid pattern")
        });
        let text = match self.fields.shift_remove(name) {
            None if !rule.required => return None,
            Some(Value::String(text)) => text,
            other => {
                self.issues.push(format!("Needs a string, got {}.", kind(other.as_ref())));
                return None;
            }
        };
        let text = if rule.trim { trim_space(&text).to_owned() } else { text };
        if rule.is_email && !EMAIL.is_match(&text) {
            self.issues.push("Please enter a valid email address.".to_owned());
        }
        let length = text.chars().count();
        if length < rule.min {
            self.issues.push(format!("Needs at least {} characters.", rule.min));
        }
        if length > rule.max {
            self.issues.push(format!("Needs at most {} characters.", rule.max));
        }
        Some(text)
    }

    /// Fields that nobody has asked for are refused.
    fn finish(mut self) -> std::result::Result<(), Refusal> {
        if !self.fields.is_empty() {
            let names: Vec<String> = self.fields.keys().map(|name| json!(name).to_string()).collect();
            let plural = if names.len() > 1 { "s" } else { "" };
            self.issues.push(format!("Unknown field{plural}: {}.", names.join(", ")));
        }
        if self.issues.is_empty() {
            Ok(())
        } else {
            Err(refuse(StatusCode::BAD_REQUEST, self.issues.join(" ")))
        }
    }
}

// --- connections -------------------------------------------------------------------------------

/// Whether a connection is doing something, and since when nothing has moved.
struct Activity {
    is_busy: bool,
    since: Instant,
}

type Shared = Arc<Mutex<Activity>>;

fn mark(activity: &Shared, is_busy: bool) {
    *lock(activity) = Activity { is_busy, since: Instant::now() };
}

/// A body that reports when a part of it is sent and when it has ended.
struct Watched<B> {
    body: B,
    activity: Shared,
    is_answer: bool,
}

impl<B: HttpBody<Data = Bytes> + Unpin> HttpBody for Watched<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context,
    ) -> Poll<Option<std::result::Result<Frame<Bytes>, B::Error>>> {
        let polled = Pin::new(&mut self.body).poll_frame(cx);
        if polled.is_ready() {
            mark(&self.activity, true);
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

impl<B> Drop for Watched<B> {
    fn drop(&mut self) {
        if self.is_answer {
            mark(&self.activity, false);
        }
    }
}

/// Ends when nothing has moved for too long: 5 s between requests, 300 s during one.
/// `true` means that no request is lost.
async fn wait_for_stall(activity: &Shared) -> bool {
    loop {
        let (is_busy, until) = {
            let activity = lock(activity);
            let limit = if activity.is_busy { STALL_TIMEOUT } else { IDLE_TIMEOUT };
            (activity.is_busy, activity.since + limit)
        };
        if until <= Instant::now() {
            return !is_busy;
        }
        // While this waits for the end of a request, the request can end, and from then on
        // the shorter limit counts.
        sleep_until(until.min(Instant::now() + IDLE_CHECK)).await;
    }
}

/// Waits until the value is true.
async fn is_set(signal: &mut watch::Receiver<bool>) {
    let _ = signal.wait_for(|is_set| *is_set).await;
}

async fn serve(service: Arc<Service>, stream: TcpStream, peer: IpAddr, mut stop: watch::Receiver<bool>) {
    // A new connection has 60 s for its first request, which hyper checks.
    let activity: Shared = Arc::new(Mutex::new(Activity { is_busy: true, since: Instant::now() }));
    let handler = service_fn(|request: Request<Incoming>| {
        mark(&activity, true);
        let (service, activity) = (service.clone(), activity.clone());
        async move {
            let response = service.handle(request, peer).await;
            Ok::<_, Infallible>(response.map(|body| Watched { body, activity, is_answer: true }))
        }
    });
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_buf_size(MAX_HEADERS)
        .serve_connection(TokioIo::new(stream), handler);
    tokio::pin!(connection);
    let mut is_closing = false;
    loop {
        tokio::select! {
            // Visitors go away all the time, so an error here is not worth a line.
            _ = connection.as_mut() => return,
            is_idle = wait_for_stall(&activity) => {
                if !is_idle {
                    return;
                }
                connection.as_mut().graceful_shutdown();
                mark(&activity, true);
            }
            () = is_set(&mut stop), if !is_closing => {
                is_closing = true;
                connection.as_mut().graceful_shutdown();
            }
        }
    }
}

pub struct Server {
    pub address: SocketAddr,
    pub store: Arc<Store>,
    queue: Arc<Queue>,
    grace: Duration,
    /// No new connections.
    no_more: watch::Sender<bool>,
    /// The open ones end after their current answer.
    stop: watch::Sender<bool>,
    work: tokio::task::JoinHandle<()>,
}

impl Server {
    pub async fn start(config: Config, outside: Arc<dyn Outside>, limits: Limits) -> Result<Self> {
        let config = Arc::new(config);
        let store = {
            let config = config.clone();
            let open = move || {
                Store::open(
                    config.data_dir.as_ref(),
                    config.cookie_secret.as_deref(),
                    config.may_create_state,
                )
            };
            tokio::task::spawn_blocking(open).await.map_err(|e| Error::new(e.to_string()))??
        };
        store.delete_expired().await?;
        let listener = TcpListener::bind((config.host.as_str(), config.port)).await;
        let refused =
            |e: io::Error| Error::new(format!("Cannot listen on {}:{}: {e}", config.host, config.port));
        let listener = listener.map_err(refused)?;
        let address = listener.local_addr().map_err(refused)?;
        let queue = Queue::new(config.clone(), store.clone(), outside.clone());
        let grace = config.shutdown_grace;
        let service = Arc::new(Service {
            config,
            store: store.clone(),
            queue: queue.clone(),
            outside,
            scans: RateLimiter::new(limits.scans_per_minute, 60_000, 10_000),
            waitlist: RateLimiter::new(limits.waitlist_per_minute, 60_000, 10_000),
            streams: StreamLimiter::new(limits.streams_per_group, limits.streams),
        });
        let (no_more, stop) = (watch::Sender::new(false), watch::Sender::new(false));
        let work = tokio::spawn(accept(service, listener, no_more.subscribe(), stop.subscribe()));
        Ok(Self { address, store, queue, grace, no_more, stop, work })
    }

    /// Ends in a bounded time, with every job and trial accounted for and saved. Streams get
    /// the end of their job before they are closed.
    pub async fn stop(mut self) {
        self.no_more.send_replace(true);
        self.queue.close(self.grace).await;
        self.stop.send_replace(true);
        if timeout(Duration::from_secs(2), &mut self.work).await.is_err() {
            self.work.abort();
        }
    }
}

async fn accept(
    service: Arc<Service>,
    listener: TcpListener,
    mut no_more: watch::Receiver<bool>,
    stop: watch::Receiver<bool>,
) {
    let mut listener = Some(listener);
    let mut open = JoinSet::new();
    let mut hourly = interval(Duration::from_secs(3600));
    hourly.tick().await;
    while let Some(waiting) = &listener {
        tokio::select! {
            accepted = waiting.accept() => match accepted {
                Ok((stream, peer)) => {
                    let _ = stream.set_nodelay(true);
                    open.spawn(serve(service.clone(), stream, peer.ip(), stop.clone()));
                }
                // Too many open files, for example. It can only get better later.
                Err(e) => {
                    log(format_args!("[http] cannot accept a connection: {e}"));
                    sleep(Duration::from_millis(100)).await;
                }
            },
            Some(_) = open.join_next() => {}
            _ = hourly.tick() => {
                if let Err(e) = service.store.delete_expired().await {
                    log(format_args!("[state] {e}"));
                }
                service.scans.forget_old(now_ms());
                service.waitlist.forget_old(now_ms());
            }
            () = is_set(&mut no_more) => listener = None,
        }
    }
    while open.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn stalled_connections_end() {
        let activity: Shared = Arc::new(Mutex::new(Activity { is_busy: true, since: Instant::now() }));
        let started = Instant::now();
        // Something moves after 200 s, so the 300 s start again.
        let (is_idle, ()) = tokio::join!(wait_for_stall(&activity), async {
            sleep(Duration::from_secs(200)).await;
            mark(&activity, true);
        });
        assert!(!is_idle && started.elapsed().as_secs() == 500);
        mark(&activity, false);
        let started = Instant::now();
        assert!(wait_for_stall(&activity).await && started.elapsed().as_secs() == 5);
        // The request ends while somebody already waits. The connection does not stay open
        // for the rest of the 300 s.
        mark(&activity, true);
        let started = Instant::now();
        let (is_idle, ()) = tokio::join!(wait_for_stall(&activity), async {
            sleep(Duration::from_secs(1)).await;
            mark(&activity, false);
        });
        assert!(is_idle && started.elapsed().as_secs() == 6);
    }
}
