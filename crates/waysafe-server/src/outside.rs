//! What the service needs from other computers. Tests put something else in its place.

use std::sync::Mutex;
use std::time::Duration;

use indexmap::IndexMap;
use reqwest::Client;
use serde_json::Value;
use waysafe_core::util::number::to_fixed;
use waysafe_core::util::time::now_ms;
use waysafe_core::{Error, Result, TOOL_NAME, TOOL_VERSION};
use waysafe_runtime::model::Pending;
use waysafe_runtime::model::endpoint::process_environment;
use waysafe_runtime::research::{Providers, ResearchOptions};

use crate::config::Config;
use crate::github::{Checkout, Failure, Repository, clone};
use crate::limits::lock;
use crate::log;

pub trait Outside: Send + Sync {
    /// Whether the repository is public and small enough. Costs no tokens.
    fn check_repository<'a>(
        &'a self,
        repository: &'a Repository,
    ) -> Pending<'a, std::result::Result<(), Failure>>;
    fn is_human<'a>(&'a self, token: &'a str, address: &'a str) -> Pending<'a, bool>;
    fn fetch<'a>(
        &'a self,
        repository: &'a Repository,
        git_ref: Option<&'a str>,
    ) -> Pending<'a, std::result::Result<Checkout, Failure>>;
    fn providers(&self, options: &ResearchOptions) -> Result<Providers>;
}

const REMEMBER_GOOD_MS: i64 = 5 * 60_000;
const REMEMBER_BAD_MS: i64 = 2 * 60_000;
const MAX_REMEMBERED: usize = 1000;

/// The size in KB, or why the repository is refused, and until when to believe it.
type Answers = IndexMap<String, (std::result::Result<u64, String>, i64)>;

pub struct Internet {
    client: Client,
    max_repo_kb: u64,
    max_clone_bytes: u64,
    github_token: Option<String>,
    turnstile_secret: Option<String>,
    answers: Mutex<Answers>,
    pub github_api: String,
}

impl Internet {
    pub fn new(config: &Config) -> Result<Self> {
        // As with model services: no proxy from the environment.
        let client = Client::builder().no_proxy().user_agent(format!("{TOOL_NAME}/{TOOL_VERSION}")).build();
        Ok(Self {
            client: client.map_err(|e| Error::new(format!("Cannot set up HTTPS: {e}")))?,
            max_repo_kb: config.max_repo_kb,
            max_clone_bytes: config.max_clone_bytes,
            github_token: config.github_token.clone(),
            turnstile_secret: config.turnstile_secret_key.clone(),
            answers: Mutex::default(),
            github_api: "https://api.github.com".to_owned(),
        })
    }

    fn check_size(&self, kb: u64) -> std::result::Result<(), Failure> {
        if kb <= self.max_repo_kb {
            return Ok(());
        }
        let mb = |kb: u64| to_fixed(kb as f64 / 1024.0, 1);
        Err(Failure::Visitor(format!(
            "Repository is {} MB, which exceeds the free trial limit of {} MB. Try a smaller repository or package.",
            mb(kb),
            mb(self.max_repo_kb)
        )))
    }

    fn remember(&self, key: String, answer: std::result::Result<u64, String>) {
        let mut answers = lock(&self.answers);
        if answers.len() >= MAX_REMEMBERED {
            answers.shift_remove_index(0);
        }
        let time = if answer.is_ok() { REMEMBER_GOOD_MS } else { REMEMBER_BAD_MS };
        answers.insert(key, (answer, now_ms() + time));
    }

    async fn ask_github(&self, repository: &Repository) -> std::result::Result<(), Failure> {
        let key = repository.key();
        let known = lock(&self.answers).get(&key).filter(|(_, until)| *until > now_ms()).cloned();
        match known {
            Some((Ok(kb), _)) => return self.check_size(kb),
            Some((Err(message), _)) => return Err(Failure::Visitor(message)),
            None => {}
        }
        let Repository { owner, name } = repository;
        // Both consist of characters that need no escaping.
        let mut request = self
            .client
            .get(format!("{}/repos/{owner}/{name}", self.github_api))
            .header("accept", "application/vnd.github+json")
            .timeout(Duration::from_secs(15));
        if let Some(token) = &self.github_token {
            request = request.bearer_auth(token);
        }
        let unclear = |e: reqwest::Error| {
            log(format_args!("[github] preflight network error for {owner}/{name}: {e}"));
            Failure::Service(
                "Could not verify repository with GitHub right now. Please try again shortly.".to_owned(),
            )
        };
        let refuse = |message: String| {
            self.remember(key.clone(), Err(message.clone()));
            Err(Failure::Visitor(message))
        };
        let reply = request.send().await.map_err(unclear)?;
        match reply.status().as_u16() {
            200..=299 => {}
            404 => {
                return refuse(format!(
                    "Repository {owner}/{name} was not found or is private. Only public GitHub repositories are supported in the free trial."
                ));
            }
            403 => {
                let message =
                    "GitHub API rate limit reached while verifying the repository. Please retry shortly.";
                return Err(Failure::Service(message.to_owned()));
            }
            status => {
                let message = format!("GitHub API returned HTTP {status} while verifying the repository.");
                return Err(Failure::Service(message));
            }
        }
        let body = reply.bytes().await.map_err(unclear)?;
        let facts: Value = serde_json::from_slice(&body).map_err(|e| {
            log(format_args!("[github] unreadable answer for {owner}/{name}: {e}"));
            Failure::Service("Repository verification failed. Please check the URL and try again.".to_owned())
        })?;
        if facts["private"] == true {
            return refuse("Private repositories are not supported in the free trial.".to_owned());
        }
        let kb = facts["size"].as_f64().unwrap_or(0.0).max(0.0) as u64;
        self.remember(key.clone(), Ok(kb));
        self.check_size(kb)
    }

    async fn ask_turnstile(&self, token: &str, address: &str) -> Option<bool> {
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("secret", self.turnstile_secret.as_ref()?)
            .append_pair("response", token)
            .append_pair("remoteip", address)
            .finish();
        let reply = self
            .client
            .post("https://challenges.cloudflare.com/turnstile/v0/siteverify")
            .header("content-type", "application/x-www-form-urlencoded")
            .timeout(Duration::from_secs(10))
            .body(form)
            .send()
            .await
            .ok()?;
        let answer: Value =
            serde_json::from_slice(&reply.error_for_status().ok()?.bytes().await.ok()?).ok()?;
        answer["success"].as_bool()
    }
}

impl Outside for Internet {
    fn check_repository<'a>(
        &'a self,
        repository: &'a Repository,
    ) -> Pending<'a, std::result::Result<(), Failure>> {
        Box::pin(self.ask_github(repository))
    }

    fn is_human<'a>(&'a self, token: &'a str, address: &'a str) -> Pending<'a, bool> {
        Box::pin(async move { self.ask_turnstile(token, address).await.unwrap_or(false) })
    }

    fn fetch<'a>(
        &'a self,
        repository: &'a Repository,
        git_ref: Option<&'a str>,
    ) -> Pending<'a, std::result::Result<Checkout, Failure>> {
        Box::pin(clone("git", repository, git_ref, self.max_clone_bytes))
    }

    fn providers(&self, options: &ResearchOptions) -> Result<Providers> {
        Providers::connect(options, &process_environment)
    }
}
