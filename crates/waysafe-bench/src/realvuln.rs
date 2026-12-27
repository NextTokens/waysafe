//! RealVuln: projects that are vulnerable on purpose, and a public ranking of what tools find
//! in them. This reads the list of the projects, fetches them, and writes what WaySafe found in
//! the form that the ranking takes. The answers lie next to the list. Only RealVuln's own
//! program reads them, once everything is reviewed.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use clap::ValueEnum;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use waysafe_core::documents::parse_json;
use waysafe_core::types::{EvidenceKind, Finding, FindingStatus};
use waysafe_core::util::json::document;
use waysafe_core::{Error, Result, TOOL_VERSION};
use waysafe_runtime::model::{Pending, Provider, Reply, Request};
use waysafe_runtime::process::Process;

use crate::workspace::read;

pub const LIST: &str = "benchmark-manifest.json";
const SCORER: &str = include_str!("../assets/realvuln.py");

/// Large projects take minutes to fetch.
const FETCH_TIME: Duration = Duration::from_secs(1800);
const SCORE_TIME: Duration = Duration::from_secs(600);

/// The projects that WaySafe was improved with. They are good for a trial, and prove little.
pub const KNOWN: [&str; 12] = [
    "realvuln-altoroj",
    "realvuln-dsvpwa",
    "realvuln-dvblab",
    "realvuln-easybuggy",
    "realvuln-vulnerable-nodejs",
    "vc-claude-code-seeded-v2-crm-saas-django",
    "vc-claude-code-seeded-v3-hr-payroll-remix",
    "vc-kimi-code-seeded-v2-education-lms-django",
    "vc-kimi-code-seeded-v3-crm-saas-nestjs-angular",
    "vc-kimi-code-seeded-v3-property-management-fastify-vue",
    "vc-sonnet-5-claude-code-seeded-v4-logistics-dispatch-webflux-thymeleaf",
    "vc-sonnet-5-claude-code-seeded-v4-marketplace-commerce-microservices-graphql",
];

/// The parts of the ranking. TypeScript and JavaScript are one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    Python,
    /// TypeScript and JavaScript
    Tsjs,
    Java,
}

impl Language {
    pub const ALL: [Self; 3] = [Self::Python, Self::Tsjs, Self::Java];

    pub fn label(self) -> &'static str {
        match self {
            Self::Python => "Python",
            Self::Tsjs => "TypeScript and JavaScript",
            Self::Java => "Java",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Python => "python",
            Self::Tsjs => "tsjs",
            Self::Java => "java",
        }
    }

    /// Tokens and seconds that one project usually takes, for an estimate. Measured for Python,
    /// by lines of code for the others.
    pub fn usual(self) -> (u64, u64) {
        match self {
            Self::Python => (285_000, 110),
            Self::Tsjs => (900_000, 250),
            Self::Java => (4_500_000, 1000),
        }
    }

    fn of(name: &str) -> Option<Self> {
        match name {
            "python" => Some(Self::Python),
            "typescript" | "javascript" => Some(Self::Tsjs),
            "java" => Some(Self::Java),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Project {
    pub name: String,
    pub url: String,
    pub commit: String,
    pub language: Language,
}

impl Project {
    pub fn is_known(&self) -> bool {
        KNOWN.contains(&self.name.as_str())
    }
}

#[derive(Debug, Clone)]
pub struct Benchmark {
    /// What result files say about the benchmark.
    pub versions: Value,
    pub projects: Vec<Project>,
}

impl Benchmark {
    pub fn read(folder: &Path) -> Result<Self> {
        let path = folder.join(LIST);
        let wrong = |why: &str| Error::new(format!("Cannot use {}: {why}", path.display()));
        let list = parse_json(&read(&path)?).map_err(|e| wrong(&e.to_string()))?.0;
        let repos = list["repos"].as_object().ok_or_else(|| wrong("it names no projects"))?;
        let project = |(name, facts): (&String, &Value)| {
            let text = |key: &str| facts[key].as_str().unwrap_or_default().to_owned();
            let project = Project {
                name: name.clone(),
                url: text("repo_url"),
                commit: text("commit_sha"),
                language: Language::of(&text("language"))
                    .ok_or_else(|| wrong(&format!("{name} has an unknown language")))?,
            };
            // They become the name of a folder and arguments for git.
            let is_plain = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
            let is_safe = name.starts_with(|c: char| c.is_ascii_alphanumeric())
                && name.chars().all(is_plain)
                && project.url.starts_with("https://")
                && project.commit.len() == 40
                && project.commit.chars().all(|c| c.is_ascii_hexdigit());
            if is_safe { Ok(project) } else { Err(wrong(&format!("{name:?} has an unsafe name or address"))) }
        };
        let projects = repos.iter().map(project).collect::<Result<Vec<_>>>()?;
        let versions = json!({
            "benchmark_version": list["benchmark_version"],
            "ground_truth_version": list["ground_truth_version"],
            "ground_truth_content_hash": list["ground_truth_content_hash"],
        });
        Ok(Self { versions, projects })
    }

    /// All projects of these languages, or only the known ones for a trial.
    pub fn choose(&self, languages: &[Language], is_trial: bool) -> Vec<Project> {
        let is_chosen = |p: &&Project| {
            (languages.is_empty() || languages.contains(&p.language)) && (!is_trial || p.is_known())
        };
        self.projects.iter().filter(is_chosen).cloned().collect()
    }
}

/// Without the settings of this user, which could change the files or hand over a password.
fn git_environment() -> Vec<(String, String)> {
    let nothing = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let own = ["PATH", "Path", "SYSTEMROOT", "SystemRoot", "TEMP", "TMP", "TMPDIR"];
    let own = own.iter().filter_map(|name| Some(((*name).to_owned(), std::env::var(name).ok()?)));
    let ours = [("GIT_CONFIG_GLOBAL", nothing), ("GIT_CONFIG_NOSYSTEM", "1"), ("GIT_TERMINAL_PROMPT", "0")];
    own.chain(ours.map(|(name, value)| (name.to_owned(), value.to_owned()))).collect()
}

async fn git(folder: &Path, args: &[&str]) -> Result<String> {
    let run = Process::new("git", folder)
        .args(args.iter().copied())
        .environment(git_environment())
        .timeout(FETCH_TIME)
        .run()
        .await;
    let out = run.map_err(|e| Error::new(e.to_string()))?;
    if !out.succeeded() {
        let why = if out.timed_out { "it took too long" } else { out.stderr.trim() };
        return Err(Error::new(format!("git {} failed: {why}", args[0])));
    }
    Ok(out.stdout.trim().to_owned())
}

/// The folder with exactly the code that the benchmark is about. It is fetched unless it is
/// there already.
pub async fn fetch(project: &Project, cache: &Path) -> Result<PathBuf> {
    let folder = cache.join(&project.name);
    let refused = |e: std::io::Error| Error::new(format!("Cannot create {}: {e}", folder.display()));
    if !folder.exists() {
        fs::create_dir_all(cache).map_err(refused)?;
        let draft = tempfile::Builder::new().prefix(".draft-").tempdir_in(cache).map_err(refused)?;
        git(draft.path(), &["init", "-q"]).await?;
        git(draft.path(), &["fetch", "-q", "--depth=1", &project.url, &project.commit]).await?;
        git(draft.path(), &["checkout", "-q", "--detach", &project.commit]).await?;
        fs::rename(draft.path(), &folder).map_err(refused)?;
        // It has another name now, so there is nothing to clean up.
        let _ = draft.keep();
    }
    let commit = git(&folder, &["rev-parse", "HEAD"]).await?;
    if commit != project.commit || !git(&folder, &["status", "--porcelain", "--ignored"]).await?.is_empty() {
        return Err(Error::new(format!(
            "{} is not the code that the benchmark names. Delete this folder, and it is fetched again.",
            folder.display()
        )));
    }
    Ok(folder)
}

/// What the questions have cost.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Usage {
    pub questions: u64,
    /// Questions that the model declined.
    pub declined: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
}

impl Usage {
    pub fn tokens(&self) -> u64 {
        self.input_tokens + self.output_tokens
    }

    /// In dollars, with the prices of a million tokens in and out.
    pub fn cost(&self, prices: Option<(f64, f64)>) -> Option<f64> {
        prices.map(|(input, output)| {
            (self.input_tokens as f64 * input + self.output_tokens as f64 * output) / 1e6
        })
    }

    pub fn add(&mut self, reply: &Reply) {
        let used = reply.usage.clone().unwrap_or_default();
        self.questions += 1;
        self.declined += u64::from(matches!(reply.stop_reason.as_str(), "refusal" | "content_filter"));
        self.input_tokens += used.input_tokens.unwrap_or(0);
        self.output_tokens += used.output_tokens.unwrap_or(0);
    }
}

pub const USAGE: &str = "usage.json";

/// Counts everything that was paid for in a run, also for projects that failed or were
/// interrupted. It is saved with every answer, and goes on after a stop.
pub struct Account {
    file: PathBuf,
    prices: Option<(f64, f64)>,
    all: Mutex<Usage>,
}

impl Account {
    pub fn open(output: &Path, prices: Option<(f64, f64)>) -> Self {
        Self::named(output, USAGE, prices)
    }

    /// For a run in which several models are counted, each in a file of its own.
    pub fn named(output: &Path, name: &str, prices: Option<(f64, f64)>) -> Self {
        let file = output.join(name);
        let saved = fs::read_to_string(&file).ok().and_then(|text| serde_json::from_str(&text).ok());
        Self { file, prices, all: Mutex::new(saved.unwrap_or_default()) }
    }

    pub fn so_far(&self) -> Usage {
        *self.all.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn add(&self, reply: &Reply) {
        let mut all = self.all.lock().unwrap_or_else(PoisonError::into_inner);
        all.add(reply);
        let mut text = json!(*all);
        text["cost"] = json!(all.cost(self.prices));
        let draft = self.file.with_extension("tmp");
        // If the disk is full, the next result cannot be saved either, and that ends the run.
        let _ = fs::write(&draft, document(&text)).and_then(|()| fs::rename(&draft, &self.file));
    }
}

/// A model whose answers are counted, for one project and for the run.
pub struct Counted {
    pub provider: Box<dyn Provider>,
    pub own: Arc<Mutex<Usage>>,
    pub account: Arc<Account>,
}

impl Provider for Counted {
    fn name(&self) -> &str {
        self.provider.name()
    }

    fn complete<'a>(&'a self, request: &'a Request) -> Pending<'a, std::result::Result<Reply, String>> {
        Box::pin(async move {
            let reply = self.provider.complete(request).await?;
            self.own.lock().unwrap_or_else(PoisonError::into_inner).add(&reply);
            self.account.add(&reply);
            Ok(reply)
        })
    }
}

/// The findings as Semgrep would write them, which is the usual form of the benchmark. What has
/// no place in the code or no kind of weakness cannot be compared, so it is left out.
pub fn as_semgrep(findings: &[Finding]) -> Value {
    let one = |f: &Finding| {
        let sink = f.evidence.iter().find(|e| e.kind == EvidenceKind::Sink)?;
        let (file, line, cwe) = (sink.file.as_ref()?, sink.line?, f.cwe.as_ref()?);
        let at = json!({ "line": line, "col": 1 });
        let confidence = match f.confidence {
            sure if sure >= 0.8 => "HIGH",
            half if half >= 0.5 => "MEDIUM",
            _ => "LOW",
        };
        (f.status != FindingStatus::Rejected).then(|| {
            json!({
                "check_id": format!("waysafe.{}.{}", f.category, cwe.to_lowercase()),
                "path": file, "start": at, "end": at,
                "extra": {
                    "message": format!("{}. {}", f.title.trim_end_matches('.'), f.description),
                    "severity": f.severity,
                    "metadata": { "cwe": [cwe], "confidence": confidence, "certainty": f.confidence },
                },
            })
        })
    };
    json!({ "version": TOOL_VERSION, "results": findings.iter().filter_map(one).collect::<Vec<_>>(), "errors": [] })
}

/// The sums of the benchmark.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Counts {
    #[serde(rename(deserialize = "tp"))]
    pub found: u64,
    /// Reports of what is no flaw by the benchmark's answers.
    #[serde(rename(deserialize = "fp"))]
    pub wrong: u64,
    #[serde(rename(deserialize = "fn"))]
    pub missed: u64,
    #[serde(rename(deserialize = "f3_score"))]
    pub f3: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Row {
    pub name: String,
    /// The program behind it.
    pub by: String,
    pub f3: f64,
    pub own: bool,
}

/// Where a run would stand among the published entries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ranking {
    pub label: String,
    pub place: u64,
    pub of: u64,
    pub rows: Vec<Row>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Score {
    pub matcher: String,
    /// The day of the published ranking.
    pub ranking_from: String,
    /// All projects of the run. One without a result counts as missed.
    pub all: Counts,
    /// Without the projects that WaySafe was improved with, if there are others.
    pub fresh: Option<Counts>,
    pub projects: IndexMap<String, Counts>,
    /// None for a language of which too few projects were reviewed.
    pub rankings: Vec<Ranking>,
}

/// Lets RealVuln's own program compare the results with the answers.
pub async fn score(
    python: &str,
    benchmark: &Path,
    results: &Path,
    slug: &str,
    projects: &[Project],
) -> Result<Score> {
    let text = |path: &Path| path.to_string_lossy().into_owned();
    let list = |of: &dyn Fn(&&Project) -> bool| {
        projects.iter().filter(of).map(|p| p.name.as_str()).collect::<Vec<_>>().join(",")
    };
    let (folder, results) = (text(benchmark), text(results));
    let (all, known) = (list(&|_| true), list(&|p| p.is_known()));
    let run = Process::new(python, benchmark)
        .args(["-I", "-B", "-c", SCORER, &folder, &results, slug, &all, &known])
        .timeout(SCORE_TIME)
        .run()
        .await;
    let out = run.map_err(|e| Error::new(e.to_string()))?;
    if !out.succeeded() {
        let why = out.stderr.trim().lines().last().unwrap_or("it gave no reason").to_owned();
        return Err(Error::new(format!("RealVuln's program could not score the results: {why}")));
    }
    serde_json::from_str(&out.stdout)
        .map_err(|e| Error::new(format!("RealVuln's program gave a score that WaySafe cannot read: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(name: &str, url: &str, commit: &str, language: &str) -> tempfile::TempDir {
        let folder = tempfile::tempdir().unwrap();
        let list = json!({ "benchmark_version": "4.0.0", "repos": { name: { "repo_url": url, "commit_sha": commit, "language": language } } });
        fs::write(folder.path().join(LIST), list.to_string()).unwrap();
        folder
    }

    #[test]
    fn the_list_cannot_name_a_command_or_a_folder_elsewhere() {
        let (url, commit) = ("https://github.com/o/p", "a".repeat(40));
        let good = list("realvuln-dsvpwa", url, &commit, "javascript");
        let good = Benchmark::read(good.path()).unwrap();
        assert_eq!((good.projects[0].language, good.projects[0].is_known()), (Language::Tsjs, true));
        assert_eq!(good.choose(&[Language::Java], false), []);
        assert_eq!(good.choose(&[], true).len(), 1);
        for (name, url, commit, language) in [
            ("../x", url, commit.as_str(), "java"),
            ("--upload-pack=x", url, &commit, "java"),
            ("x", "--upload-pack=x", &commit, "java"),
            ("x", "file:///etc", &commit, "java"),
            ("x", url, "main", "java"),
            ("x", url, &commit, "cobol"),
        ] {
            assert!(
                Benchmark::read(list(name, url, commit, language).path()).is_err(),
                "{name} {url} {commit}"
            );
        }
    }

    #[test]
    fn a_price_is_for_a_million_tokens() {
        let usage = Usage { input_tokens: 2_000_000, output_tokens: 1_000_000, ..Usage::default() };
        assert_eq!((usage.cost(Some((0.1, 0.5))), usage.cost(None)), (Some(0.7), None));
    }
}
