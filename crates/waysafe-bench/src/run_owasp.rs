//! Runs WaySafe, or only a model, on the OWASP benchmark.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use clap::ValueEnum;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use waysafe_core::documents::parse_json;
use waysafe_core::report::write_sarif;
use waysafe_core::types::*;
use waysafe_core::{Error, Result, paths};
use waysafe_runtime::model::endpoint::{connect, process_environment};
use waysafe_runtime::model::profile::{Limits, PROMPT_VERSION};
use waysafe_runtime::model::{Provider, Request};
use waysafe_runtime::research::{JudgeOptions, Providers, ResearchOptions, research};
use waysafe_runtime::{ScanOptions, pipeline};

use crate::owasp::{
    self, Case, Category, Outcome, PredictedFinding, Prediction, SCANNER_CATEGORIES, SafeKind, SampleSize,
    Scorecard, categories_of, normalize_cwe,
};
use crate::replay::print_score;
use crate::runs::{
    Checkpoint, ModelArgs, PYTHON, RULES_VERSION, classify, describe_model, digest, fingerprint, git_commit,
    notes, now, write_json,
};
use crate::workspace::{Workspace, load_expected, prepare, read, source_path};

const PLAIN_SYSTEM_PROMPT: &str = include_str!("../assets/owasp-plain-system.txt");
const PLAIN_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_FILE_BYTES: u64 = 2 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Track {
    /// The scanners, on all cases at once
    Static,
    /// Researcher and judge, one case at a time
    Ai,
    /// The model alone with one prompt and no tools
    Plain,
    /// `static` and `ai`
    Both,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PromptMode {
    Neutral,
    Clued,
}

#[derive(clap::Args)]
pub struct Args {
    /// Path to local OWASP BenchmarkPython clone
    #[arg(long, value_name = "dir")]
    benchmark_dir: PathBuf,
    /// Fresh output directory for benchmark artifacts
    #[arg(short, long, value_name = "dir")]
    output_dir: PathBuf,
    #[arg(long, value_enum, default_value_t = Track::Ai)]
    track: Track,
    /// Strip OWASP headers, category routes, and BenchmarkTest names
    #[arg(long)]
    neutralize: bool,
    #[arg(long, value_enum, default_value_t = PromptMode::Neutral)]
    prompt_mode: PromptMode,
    /// JSON manifest of testNames to exclude (for strict held-out split)
    #[arg(long, value_name = "path")]
    exclude_manifest: Option<PathBuf>,
    /// Use an explicit fixed sample-manifest.json instead of resampling
    #[arg(long, value_name = "path")]
    sample_manifest: Option<PathBuf>,
    /// Stratified vulnerable cases per CWE
    #[arg(long, value_name = "n", default_value_t = 2)]
    per_category_true: usize,
    /// Stratified safe control cases per CWE
    #[arg(long, value_name = "n", default_value_t = 2)]
    per_category_false: usize,
    /// Deterministic seed for stratified sampling
    #[arg(long, value_name = "n", default_value_t = 1337)]
    seed: i64,
    #[command(flatten)]
    models: ModelArgs,
    /// Parallel isolated case workers
    #[arg(long, value_name = "n", default_value_t = 4)]
    concurrency: usize,
    /// Max researcher turns per isolated case
    #[arg(long, value_name = "n", default_value_t = 6)]
    max_turns: u64,
    /// Max judge turns per finding
    #[arg(long, value_name = "n", default_value_t = 4)]
    judge_max_turns: u64,
    /// Python command
    #[arg(long, value_name = "cmd", default_value = PYTHON)]
    python: String,
    /// Optional local Semgrep ruleset for the static track
    #[arg(long, value_name = "path")]
    semgrep_config: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseResult {
    pub test_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    pub target_relative_path: String,
    pub category: Category,
    pub cwe: String,
    pub real_vulnerability: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safe_difficulty: Option<SafeKind>,
    pub outcome: Outcome,
    pub duration_ms: u64,
    pub run_status: String,
    pub stop_reason: String,
    pub researcher_turns: u64,
    pub researcher_tool_calls: u64,
    pub researcher_tokens: u64,
    pub judge_judged: u64,
    pub judge_confirmed: u64,
    pub judge_rejected: u64,
    pub judge_inconclusive: u64,
    pub judge_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub prediction: Prediction,
    pub raw_findings: Vec<Finding>,
}

struct Runner {
    benchmark: PathBuf,
    runs: PathBuf,
    neutralize: bool,
    track: Track,
    prompt_mode: PromptMode,
    /// Everything but the target, the output folder and the prompt.
    research: ResearchOptions,
}

fn absolute(path: &Path) -> Result<PathBuf> {
    let text = path.to_str().ok_or_else(|| Error::new("A path is not valid UTF-8."))?;
    paths::absolute(text).map(PathBuf::from)
}

fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// The names or cases in a saved `sample-manifest.json`.
fn read_cases<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Vec<T>> {
    #[derive(Deserialize)]
    struct Manifest<T> {
        cases: Vec<T>,
    }
    let refused = |e: serde_json::Error| Error::new(format!("Cannot use {}: {e}", path.display()));
    let (value, _) = parse_json(&read(path)?).map_err(refused)?;
    Ok(serde_json::from_value::<Manifest<T>>(value).map_err(refused)?.cases)
}

pub async fn run(args: Args) -> Result<()> {
    let endpoint = args.models.researcher.endpoint()?;
    let judge = args.models.judge()?;
    let (benchmark, output) = (absolute(&args.benchmark_dir)?, absolute(&args.output_dir)?);
    let (version, cases) = load_expected(&benchmark)?;
    let commit = git_commit(&benchmark);
    println!("Loaded OWASP BenchmarkPython ({version}, commit {commit:.12}): {} cases.", cases.len());

    let track_a = match args.track {
        Track::Static | Track::Both => Some(run_static(&args, &benchmark, &output, &cases).await?),
        _ => None,
    };
    if args.track == Track::Static {
        return write_json(
            &output.join("summary.json"),
            &json!({ "generatedAt": now(), "rulesVersion": RULES_VERSION, "trackA": track_a }),
        );
    }

    let sample: Vec<Case> = if let Some(path) = &args.sample_manifest {
        read_cases(path)?
    } else {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Name {
            test_name: String,
        }
        let exclude =
            args.exclude_manifest.as_deref().map(read_cases::<Name>).transpose()?.unwrap_or_default();
        let exclude: HashSet<String> = exclude.into_iter().map(|name| name.test_name).collect();
        let size =
            SampleSize { vulnerable: args.per_category_true, safe: args.per_category_false, seed: args.seed };
        owasp::sample(&cases, size, &exclude)
    };
    // The names become file names.
    if let Some(case) = sample.iter().find(|c| !c.test_name.chars().all(|c| c.is_ascii_alphanumeric())) {
        return Err(Error::new(format!("The sample has an unsafe case name: {}", case.test_name)));
    }

    // The model alone has no judge.
    let judge = judge.filter(|_| args.track != Track::Plain).map(|judge| JudgeOptions {
        limits: Limits {
            max_turns: Some(args.judge_max_turns.max(2)),
            max_tool_calls: Some(16),
            max_total_tokens: Some(200_000),
            max_wall_time_ms: Some(120_000),
        },
        max_findings: Some(4),
        ..judge
    });
    let options = ResearchOptions {
        wrap_up: Some(waysafe_runtime::research::WRAP_UP),
        map: None,
        review: None,
        scan: ScanOptions {
            max_file_bytes: MAX_FILE_BYTES,
            python_command: args.python.clone(),
            ..ScanOptions::default()
        },
        endpoint,
        model: args.models.researcher.model.clone(),
        agent: None,
        prompt: None,
        limits: Limits {
            max_turns: Some(args.max_turns.max(2)),
            max_tool_calls: Some(30),
            max_total_tokens: Some(350_000),
            max_wall_time_ms: Some(180_000),
        },
        judge,
        second_judge: None,
        shared_max_total_tokens: Some(550_000),
        total_wall_time: Some(Duration::from_secs(240)),
    };
    let settings = json!({
        "track": args.track,
        "neutralize": args.neutralize,
        "promptMode": args.prompt_mode,
        "seed": args.seed,
        "sample": digest(sample.iter().map(|c| c.test_name.as_str())),
        "models": describe_models(&options)?,
        "limits": describe_limits(&options),
    });
    let identity = fingerprint(&commit, &args.python, settings).await?;
    // Finds a missing key now and not in the middle of the run.
    Providers::connect(&options, &process_environment)?;
    fs::create_dir_all(&output)
        .map_err(|e| Error::new(format!("Cannot create {}: {e}", output.display())))?;
    let mut checkpoint = Checkpoint::open(
        &output,
        "track-b-cases.jsonl",
        &identity,
        |r: &CaseResult| r.test_name.clone(),
        |_| true,
    )?;
    write_json(
        &output.join("sample-manifest.json"),
        &json!({
            "benchmarkVersion": version,
            "benchmarkCommit": commit,
            "fingerprint": identity["sha256"],
            "seed": args.seed,
            "neutralize": args.neutralize,
            "promptMode": args.prompt_mode,
            "perCategoryTrue": args.per_category_true,
            "perCategoryFalse": args.per_category_false,
            "totalSelected": sample.len(),
            "cases": sample,
        }),
    )?;

    let started_at = now();
    let runner = Runner {
        benchmark: benchmark.clone(),
        runs: output.join("case-runs"),
        neutralize: args.neutralize,
        track: args.track,
        prompt_mode: args.prompt_mode,
        research: options,
    };
    let tasks = sample.iter().map(|case| (case.test_name.clone(), case)).collect();
    checkpoint.finish(tasks, args.concurrency, |case| runner.run_case(case), describe).await?;
    let results: Vec<&CaseResult> = sample.iter().filter_map(|c| checkpoint.done.get(&c.test_name)).collect();
    summarize(Summary {
        args: &args,
        output: &output,
        version,
        commit,
        total: cases.len(),
        sample: &sample,
        results,
        identity,
        started_at,
        track_a,
        options: &runner.research,
    })
}

pub fn describe_models(options: &ResearchOptions) -> Result<Value> {
    let judge = options.judge.as_ref().map(|judge| {
        let endpoint = options.judge_endpoint().unwrap_or_else(|| options.endpoint.clone());
        describe_model(&endpoint, judge.model.as_deref().unwrap_or(&options.model))
    });
    let second = options.second_judge.as_ref().map(|judge| {
        let endpoint = options.second_judge_endpoint().unwrap_or_else(|| options.endpoint.clone());
        describe_model(&endpoint, judge.model.as_deref().unwrap_or(&options.model))
    });
    let researcher = describe_model(&options.endpoint, &options.model)?;
    let mut out = json!({ "researcher": researcher, "judge": judge.transpose()? });
    if let Some(second) = second {
        out["secondJudge"] = second?;
    }
    Ok(out)
}

pub fn describe_limits(options: &ResearchOptions) -> Value {
    let limits = |l: &Limits| json!({ "turns": l.max_turns, "toolCalls": l.max_tool_calls, "tokens": l.max_total_tokens, "wallTimeMs": l.max_wall_time_ms });
    json!({
        "researcher": limits(&options.limits),
        "judge": options.judge.as_ref().map(|j| limits(&j.limits)),
        "judgeFindings": options.judge.as_ref().and_then(|j| j.max_findings),
        "sharedTokens": options.shared_max_total_tokens,
        "totalWallTimeMs": options.total_wall_time.map(|t| t.as_millis() as u64),
        "maxFileBytes": options.scan.max_file_bytes,
    })
}

async fn run_static(args: &Args, benchmark: &Path, output: &Path, cases: &[Case]) -> Result<Value> {
    let started = Instant::now();
    let semgrep_config = args.semgrep_config.as_deref().map(absolute).transpose()?;
    let result = pipeline::scan(ScanOptions {
        target: text(&benchmark.join("testcode")),
        output_dir: text(&output.join("track-a-static")),
        max_file_bytes: MAX_FILE_BYTES,
        python_command: args.python.clone(),
        semgrep_config: semgrep_config.as_deref().map(text),
        sarif: true,
        ..ScanOptions::default()
    })
    .await?;
    let duration_ms = started.elapsed().as_millis() as u64;
    let report = &result.report;
    // Without all scanners the missing findings would count as wrong answers.
    if report.run_status == RunStatus::Failed
        || report.agents.iter().any(|a| a.agent.starts_with("python") && !a.available)
    {
        return Err(Error::new(format!(
            "The static scan is incomplete: {}",
            report.run_status_reasons.join("; ")
        )));
    }
    let predictions = owasp::predictions(report, &HashMap::new());
    let score = |label: &str, cases: &[Case]| owasp::score(label, cases, |name| predictions.get(name), false);
    let in_scope: Vec<Case> =
        cases.iter().filter(|c| SCANNER_CATEGORIES.contains(&c.category)).cloned().collect();
    let all = score("Track A: Static Python AST (All 14 CWEs)", cases);
    let in_scope = score("Track A: Static Python AST (6 In-Scope CWEs)", &in_scope);
    print(&all);
    print(&in_scope);
    Ok(json!({
        "durationMs": duration_ms,
        "allCategories": all,
        "inScopeCategories": in_scope,
        "sarifPath": result.sarif,
        "reportJsonPath": result.paths.json,
    }))
}

fn print(card: &Scorecard) {
    print_score(&card.label, &json!(card));
}

impl Runner {
    async fn run_case(&self, case: &Case) -> CaseResult {
        let started = Instant::now();
        let mut result = CaseResult {
            test_name: case.test_name.clone(),
            alias: None,
            target_relative_path: String::new(),
            category: case.category,
            cwe: case.cwe.clone(),
            real_vulnerability: case.real_vulnerability,
            safe_difficulty: None,
            outcome: Outcome::Error,
            duration_ms: 0,
            run_status: "failed".to_owned(),
            stop_reason: "error".to_owned(),
            researcher_turns: 0,
            researcher_tool_calls: 0,
            researcher_tokens: 0,
            judge_judged: 0,
            judge_confirmed: 0,
            judge_rejected: 0,
            judge_inconclusive: 0,
            judge_tokens: 0,
            error: None,
            prediction: Prediction { test_name: case.test_name.clone(), ..Prediction::default() },
            raw_findings: vec![],
        };
        if let Err(e) = self.fill(case, &mut result).await {
            result.outcome = Outcome::Error;
            result.error = Some(e.to_string());
        }
        result.prediction.outcome = result.outcome;
        result.duration_ms = started.elapsed().as_millis() as u64;
        result
    }

    async fn fill(&self, case: &Case, result: &mut CaseResult) -> Result<()> {
        if !case.real_vulnerability {
            let source = read(&source_path(&self.benchmark, &case.test_name))?;
            result.safe_difficulty = Some(owasp::safe_kind(&source));
        }
        let workspace = prepare(&self.benchmark, &case.test_name, self.neutralize)?;
        result.alias.clone_from(&workspace.alias);
        result.target_relative_path.clone_from(&workspace.target);
        if self.track == Track::Plain {
            self.ask_plainly(&workspace, result).await
        } else {
            self.research(case, &workspace, result).await
        }
    }

    async fn research(&self, case: &Case, workspace: &Workspace, result: &mut CaseResult) -> Result<()> {
        let mut options = self.research.clone();
        options.scan.target = text(workspace.folder.path());
        options.scan.output_dir = text(&self.runs.join(&case.test_name));
        options.prompt = Some(if self.prompt_mode == PromptMode::Clued && !self.neutralize {
            owasp::clued_prompt(&case.test_name)
        } else {
            owasp::neutral_prompt(&workspace.target)
        });
        let providers = Providers::connect(&options, &process_environment)?;
        let report = research(&options, &providers, &|_, _| {}).await?.report;

        let aliases = workspace.alias.iter().map(|alias| (alias.clone(), case.test_name.clone())).collect();
        if let Some(prediction) = owasp::predictions(&report, &aliases).shift_remove(&case.test_name) {
            result.prediction = prediction;
        }
        if let Some(m) = &report.model {
            result.outcome = classify(&m.stop_reason);
            result.stop_reason.clone_from(&m.stop_reason);
            result.researcher_turns = m.turns;
            result.researcher_tool_calls = m.tool_calls;
            result.researcher_tokens = m.total_tokens.unwrap_or(0);
        }
        if let Some(j) = &report.judges {
            result.judge_judged = j.judged;
            result.judge_confirmed = j.confirmed;
            result.judge_rejected = j.rejected;
            result.judge_inconclusive = j.inconclusive;
            result.judge_tokens = j.total_tokens.unwrap_or(0);
        }
        result.run_status = report.run_status.to_string();
        result.raw_findings =
            report.findings.into_iter().filter(|f| f.status != FindingStatus::Rejected).collect();
        Ok(())
    }

    /// The baseline: the same model with the same files, but without tools, evidence check
    /// or judge.
    async fn ask_plainly(&self, workspace: &Workspace, result: &mut CaseResult) -> Result<()> {
        let provider = connect(&self.research.endpoint, &process_environment)?;
        let request = Request {
            model: self.research.model.clone(),
            system_prompt: PLAIN_SYSTEM_PROMPT.to_owned(),
            messages: vec![ModelMessage {
                role: Role::User,
                content: vec![ContentBlock::Text { text: plain_prompt(workspace)?, extra: Extra::new() }],
                extra: Extra::new(),
            }],
            tools: vec![],
        };
        let reply = tokio::time::timeout(PLAIN_TIMEOUT, provider.complete(&request)).await;
        let reply = reply.map_err(|_| Error::new("plain prompt timeout"))?.map_err(Error::new)?;
        result.researcher_turns = 1;
        let usage = reply.usage.unwrap_or_default();
        result.researcher_tokens = usage.input_tokens.unwrap_or(0) + usage.output_tokens.unwrap_or(0);
        result.stop_reason = reply.stop_reason;
        result.outcome = classify(&result.stop_reason);
        if result.outcome != Outcome::Scored {
            result.run_status = "partial".to_owned();
            return Ok(());
        }
        let texts = reply.content.iter().filter_map(|block| match block {
            ContentBlock::Text { text, .. } => Some(text.as_str()),
            _ => None,
        });
        let texts = texts.collect::<Vec<_>>().join("\n");
        // An answer that cannot be read does not mean "no findings".
        let answer = read_answer(&texts)
            .ok_or_else(|| Error::new("The model's answer has no readable JSON object."))?;
        result.run_status = "complete".to_owned();
        let name = &result.test_name;
        let findings = answer["findings"].as_array().into_iter().flatten().filter(|item| item.is_object());
        result.prediction.findings = findings
            .enumerate()
            .map(|(at, item)| {
                let field = |key: &str, default: &str| item[key].as_str().unwrap_or(default).to_owned();
                let cwe = item["cwe"].as_str().and_then(normalize_cwe);
                let (category, title) =
                    (field("category", "unknown"), field("title", "Plain-prompt finding"));
                PredictedFinding {
                    id: format!("plain-{name}-{at}"),
                    matched_categories: categories_of(cwe.as_deref(), &category, &title),
                    title,
                    category,
                    cwe,
                    severity: field("severity", "medium"),
                    status: "candidate".to_owned(),
                    judge_verdict: None,
                    confirmed_for_gate: true,
                }
            })
            .collect();
        Ok(())
    }
}

fn plain_prompt(workspace: &Workspace) -> Result<String> {
    let folder = workspace.folder.path();
    let helpers = folder.join("helpers");
    let names = fs::read_dir(&helpers).map_err(|e| Error::new(format!("Cannot list the helpers: {e}")))?;
    let mut names: Vec<String> = names
        .flatten()
        .filter_map(|f| f.file_name().into_string().ok())
        .filter(|n| n.ends_with(".py"))
        .collect();
    names.sort();
    let target = &workspace.target;
    let mut parts = vec![
        format!(
            "Review ONLY the route handlers in `{target}` (use helpers solely to trace runtime behavior; do not report boilerplate inside helpers/)."
        ),
        String::new(),
        format!("=== {target} ==="),
        read(&folder.join(target))?,
        String::new(),
    ];
    for name in names {
        parts.push(format!("=== helpers/{name} ===\n{}", read(&helpers.join(&name))?));
    }
    if let Ok(settings) = read(&helpers.join("resources/ThingFactory.ini")) {
        parts.push(format!("=== helpers/resources/ThingFactory.ini ===\n{settings}"));
    }
    Ok(parts.join("\n"))
}

/// The JSON object in an answer, fenced or not.
fn read_answer(text: &str) -> Option<Value> {
    static FENCE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?s)```(?:(?i-u)json)?(.*?)```").expect("a valid pattern"));
    let inner = FENCE.captures(text).and_then(|c| c.get(1)).map_or(text, |m| m.as_str());
    let object = inner.get(inner.find('{')?..=inner.rfind('}')?)?;
    parse_json(object).ok().map(|(value, _)| value)
}

fn describe(r: &CaseResult) -> String {
    let found = |confirmed: bool| {
        r.prediction
            .findings
            .iter()
            .any(|f| (!confirmed || f.confirmed_for_gate) && f.matched_categories.contains(&r.category))
    };
    let status = if r.outcome == Outcome::Scored {
        let seconds = r.duration_ms as f64 / 1000.0;
        let (vulnerable, all, confirmed) = (r.real_vulnerability, found(false), found(true));
        format!(
            "vuln={vulnerable} -> res={all} judge={confirmed} ({seconds:.1}s, turns={})",
            r.researcher_turns
        )
    } else {
        let why: String = r.error.as_ref().unwrap_or(&r.stop_reason).chars().take(70).collect();
        format!("{}({why})", json!(r.outcome).as_str().unwrap_or_default().to_uppercase())
    };
    format!("{} ({}/{}): {status}", r.test_name, r.category, r.cwe)
}

struct Summary<'a> {
    args: &'a Args,
    output: &'a Path,
    version: String,
    commit: String,
    total: usize,
    sample: &'a [Case],
    results: Vec<&'a CaseResult>,
    identity: Value,
    started_at: String,
    track_a: Option<Value>,
    options: &'a ResearchOptions,
}

fn summarize(s: Summary) -> Result<()> {
    let (args, results) = (s.args, &s.results);
    let by_name: HashMap<&str, &Prediction> =
        results.iter().map(|r| (r.test_name.as_str(), &r.prediction)).collect();
    let is_plain = args.track == Track::Plain;
    let mode = json!(args.prompt_mode);
    let score = |name: &str, confirmed| {
        let name = if is_plain { "Plain-Prompt Baseline" } else { name };
        let label =
            format!("{name} (neutralize={}, prompt={})", args.neutralize, mode.as_str().unwrap_or_default());
        owasp::score(&label, s.sample, |name| by_name.get(name).copied(), confirmed)
    };
    let researcher = score("Researcher Only", false);
    let judged = score("Researcher + Judge", true);

    let safe = |kind: SafeKind| {
        let cases = results.iter().filter(|r| {
            !r.real_vulnerability && r.safe_difficulty == Some(kind) && r.outcome == Outcome::Scored
        });
        let wrong = |confirmed: bool| {
            let is_wrong = |r: &&&CaseResult| {
                let mut findings = r.prediction.findings.iter();
                findings.any(|f| {
                    (!confirmed || f.confirmed_for_gate) && f.matched_categories.contains(&r.category)
                })
            };
            cases.clone().filter(is_wrong).count()
        };
        json!({ "total": cases.clone().count(), "fpResearcher": wrong(false), "fpJudgeConfirmed": wrong(true) })
    };
    let sum = |field: fn(&CaseResult) -> u64| results.iter().map(|r| field(r)).sum::<u64>();
    let scored = results.iter().filter(|r| r.outcome == Outcome::Scored).count();

    let benchmark = text(&absolute(&args.benchmark_dir)?);
    let report: ScanReport = serde_json::from_value(json!({
        "schemaVersion": "1.3",
        "runId": format!("owasp-{}-seed{}", json!(args.track).as_str().unwrap_or_default(), args.seed),
        "startedAt": s.started_at,
        "completedAt": now(),
        "target": benchmark,
        "runStatus": "complete",
        "runStatusReasons": [],
        "inventory": { "root": benchmark, "files": [], "skippedFiles": 0, "languages": { "python": s.sample.len() } },
        "manifest": { "fileCount": s.sample.len(), "totalBytes": 0, "changedFiles": [], "files": [] },
        "agents": [],
        "findings": results.iter().flat_map(|r| &r.raw_findings).collect::<Vec<_>>(),
        "limitations": [],
    }))
    .map_err(|e| Error::new(format!("Cannot build the combined report: {e}")))?;
    let refused = |e: std::io::Error| Error::new(format!("Cannot write to {}: {e}", s.output.display()));
    let sarif_all = write_sarif(&report, s.output, false).map_err(refused)?;
    let sarif_confirmed = write_sarif(&report, &s.output.join("confirmed-only"), true).map_err(refused)?;

    let mut summary = json!({
        "generatedAt": now(),
        "promptVersion": PROMPT_VERSION,
        "rulesVersion": RULES_VERSION,
        "notes": notes(&s.identity),
        "fingerprint": s.identity,
        "benchmark": {
            "repository": "https://github.com/OWASP-Benchmark/BenchmarkPython",
            "version": s.version,
            "commit": s.commit,
            "totalCases": s.total,
        },
        "config": {
            "track": args.track,
            "neutralize": args.neutralize,
            "promptMode": args.prompt_mode,
            "seed": args.seed,
            "models": describe_models(s.options)?,
        },
        "telemetry": {
            "totalCases": results.len(),
            "scoredCases": scored,
            "incompleteCases": results.len() - scored,
            "totalDurationMs": sum(|r| r.duration_ms),
            "totalResearcherTokens": sum(|r| r.researcher_tokens),
            "totalJudgeTokens": sum(|r| r.judge_tokens),
        },
        "safeDifficultyBreakdown": {
            "sanitizedOrSafeApi": safe(SafeKind::SanitizedOrSafeApi),
            "constantOrDeadBranch": safe(SafeKind::ConstantOrDeadBranch),
        },
        "researcherOnly": researcher,
        "judgeConfirmed": judged,
        "sarifAllPath": sarif_all,
        "sarifConfirmedPath": sarif_confirmed,
        "cases": results,
    });
    if let Some(track_a) = s.track_a {
        summary["trackA"] = track_a;
    }
    let path = s.output.join("summary.json");
    write_json(&path, &summary)?;
    println!();
    print(&researcher);
    if s.options.judge.is_some() {
        print(&judged);
    }
    println!("Saved summary to {}", path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers() {
        let ok = json!({ "vulnerable": true, "findings": [] });
        for text in [
            r#"{"vulnerable":true,"findings":[]}"#,
            "```json\n{\"vulnerable\":true,\"findings\":[]}\n```",
            "```\n{\"vulnerable\":true,\"findings\":[]}```",
            "Here: {\"vulnerable\":true,\"findings\":[]} as asked",
        ] {
            assert_eq!(read_answer(text), Some(ok.clone()), "{text}");
        }
        for text in ["", "safe", "}{", "{", "{x}", "```json\nnone\n``` {\"vulnerable\":true}"] {
            assert_eq!(read_answer(text), None, "{text}");
        }
    }
}
