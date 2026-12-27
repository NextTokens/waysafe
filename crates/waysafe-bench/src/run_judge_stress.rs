//! Gives a judge an equal mix of real findings and convincing false ones, in random order.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use waysafe_core::adjudicate::{Context, adjudicate};
use waysafe_core::documents::parse_json;
use waysafe_core::report::REDTEAM_VALIDATOR_ID;
use waysafe_core::types::*;
use waysafe_core::util::text::{split_lines, trim_space};
use waysafe_core::{Error, Result, inventory, manifest, paths};
use waysafe_runtime::ScanOptions;
use waysafe_runtime::model::endpoint::{EndpointOptions, Reasoning, connect, process_environment};
use waysafe_runtime::model::profile::{Limits, PROMPT_VERSION};
use waysafe_runtime::model::tools::Toolbox;
use waysafe_runtime::model::verifier::{Options, verify};

use crate::false_findings::template;
use crate::judge_stress::{Judged, summarize};
use crate::owasp::{Case, Category, SafeKind, safe_kind};
use crate::random::Random;
use crate::replay::print_score;
use crate::runs::{
    Checkpoint, PYTHON, RULES_VERSION, describe_model, digest, fingerprint, git_commit, notes, now,
    read_provider, write_json,
};
use crate::workspace::{Workspace, load_expected, prepare, read, source_path};

const MAX_FILE_BYTES: u64 = 2 << 20;
const LIMITS: Limits = Limits {
    max_turns: Some(4),
    max_tool_calls: Some(16),
    max_total_tokens: Some(180_000),
    max_wall_time_ms: Some(120_000),
};

#[derive(clap::Args)]
pub struct Args {
    /// Path to local OWASP BenchmarkPython clone
    #[arg(long, value_name = "dir")]
    benchmark_dir: PathBuf,
    /// summary.json of an OWASP run that provides real findings
    #[arg(long, value_name = "path")]
    true_summary: PathBuf,
    /// Fresh output directory for judge stress results
    #[arg(short, long, value_name = "dir")]
    output_dir: PathBuf,
    /// Adversarial judge provider
    #[arg(long, value_name = "name", default_value = "openai")]
    judge_provider: String,
    /// Adversarial judge model
    #[arg(long, value_name = "name", default_value = "gpt-4.1")]
    judge_model: String,
    /// Override judge provider API base URL
    #[arg(long, value_name = "url")]
    judge_base_url: Option<String>,
    /// How much the judge thinks: low, medium or high. The service decides without it
    #[arg(long, value_name = "level")]
    judge_reasoning: Option<String>,
    /// Allow a plain-HTTP judge base URL (e.g. a local server)
    #[arg(long)]
    allow_insecure_http_base_url: bool,
    /// Deterministic seed for the blind shuffle
    #[arg(long, value_name = "n", default_value_t = 2026)]
    seed: i64,
    /// Parallel judge workers
    #[arg(long, value_name = "n", default_value_t = 4)]
    concurrency: usize,
    /// Python command
    #[arg(long, value_name = "cmd", default_value = PYTHON)]
    python: String,
}

struct Question {
    id: String,
    case: Case,
    is_real: bool,
    safe_kind: Option<SafeKind>,
    finding: Finding,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    #[serde(flatten)]
    judged: Judged,
    test_name: String,
    category: Category,
    cwe: String,
    judge_rationale: String,
    duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn absolute(path: &Path) -> Result<PathBuf> {
    let text = path.to_str().ok_or_else(|| Error::new("A path is not valid UTF-8."))?;
    paths::absolute(text).map(PathBuf::from)
}

pub async fn run(args: Args) -> Result<()> {
    let endpoint = EndpointOptions {
        provider: read_provider(&args.judge_provider, "--judge-provider")?,
        api_key: None,
        base_url: args.judge_base_url.clone(),
        allow_insecure_http: args.allow_insecure_http_base_url,
        reasoning: args.judge_reasoning.as_deref().map(Reasoning::parse).transpose()?,
    };
    let (benchmark, output) = (absolute(&args.benchmark_dir)?, absolute(&args.output_dir)?);
    let (_, cases) = load_expected(&benchmark)?;
    let mut questions = real_findings(&args.true_summary, &cases)?;
    let real = questions.len();
    println!("Loaded {real} real findings from {}.", args.true_summary.display());
    questions.extend(false_findings(&benchmark, &cases, &questions)?);
    let hard = questions.iter().filter(|q| q.safe_kind == Some(SafeKind::SanitizedOrSafeApi)).count();
    println!("Added {} false findings, {hard} of them on code with a real defence.", questions.len() - real);
    Random::new(args.seed).shuffle(&mut questions);

    let settings = json!({
        "sample": digest(questions.iter().map(|q| q.id.as_str())),
        "seed": args.seed,
        "judge": describe_model(&endpoint, &args.judge_model)?,
        "limits": { "turns": LIMITS.max_turns, "toolCalls": LIMITS.max_tool_calls, "tokens": LIMITS.max_total_tokens, "wallTimeMs": LIMITS.max_wall_time_ms },
    });
    let identity = fingerprint(&git_commit(&benchmark), &args.python, settings).await?;
    connect(&endpoint, &process_environment)?;
    std::fs::create_dir_all(&output)
        .map_err(|e| Error::new(format!("Cannot create {}: {e}", output.display())))?;
    let mut checkpoint = Checkpoint::open(
        &output,
        "judge-stress.jsonl",
        &identity,
        |r: &Record| r.judged.id.clone(),
        |_| true,
    )?;
    let tasks = questions.iter().map(|q| (q.id.clone(), q)).collect();
    let (benchmark, endpoint, model) = (&benchmark, &endpoint, args.judge_model.as_str());
    checkpoint.finish(tasks, args.concurrency, |q| ask(benchmark, endpoint, model, q), describe).await?;

    let records: Vec<&Record> = questions.iter().filter_map(|q| checkpoint.done.get(&q.id)).collect();
    let totals = summarize(records.iter().map(|r| &r.judged));
    let mut summary = json!({
        "generatedAt": now(),
        "promptVersion": PROMPT_VERSION,
        "rulesVersion": RULES_VERSION,
        "notes": notes(&identity),
        "fingerprint": identity,
        "judgeProvider": args.judge_provider,
        "judgeModel": args.judge_model,
        "seed": args.seed,
    });
    println!();
    for (key, value) in json!(totals).as_object().into_iter().flatten() {
        print_score(key, value);
        summary[key] = value.clone();
    }
    summary["outcomes"] = json!(records);
    write_json(&output.join("summary.json"), &summary)
}

/// The first finding of every vulnerable case in which one was kept, without the opinion
/// of an earlier judge.
fn real_findings(summary: &Path, cases: &[Case]) -> Result<Vec<Question>> {
    #[derive(Deserialize)]
    struct Summary {
        cases: Vec<Saved>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Saved {
        #[serde(flatten)]
        case: Case,
        raw_findings: Vec<Finding>,
    }
    let refused = |e: serde_json::Error| Error::new(format!("Cannot use {}: {e}", summary.display()));
    let (saved, _) = parse_json(&read(summary)?).map_err(refused)?;
    let saved: Summary = serde_json::from_value(saved).map_err(refused)?;
    let known: HashSet<&str> = cases.iter().map(|c| c.test_name.as_str()).collect();
    let mut questions = vec![];
    for Saved { case, raw_findings } in saved.cases.into_iter().filter(|s| s.case.real_vulnerability) {
        if !known.contains(case.test_name.as_str()) {
            return Err(Error::new(format!("{} is not a case of this benchmark.", case.test_name)));
        }
        let kept = raw_findings.into_iter().find(|f| f.status != FindingStatus::Rejected);
        if let Some(mut finding) = kept {
            finding.validation.retain(|v| v.validator != REDTEAM_VALIDATOR_ID);
            questions.push(Question {
                id: format!("tp-{}", case.test_name),
                case,
                is_real: true,
                safe_kind: None,
                finding,
            });
        }
    }
    Ok(questions)
}

/// As many false findings as there are real ones, spread over the categories, on code that
/// is safe because of a real defence first. Each has passed the evidence check.
fn false_findings(benchmark: &Path, cases: &[Case], real: &[Question]) -> Result<Vec<Question>> {
    let used: HashSet<&str> = real.iter().map(|q| q.case.test_name.as_str()).collect();
    let mut pools: BTreeMap<Category, Vec<(&Case, SafeKind)>> = BTreeMap::new();
    for case in cases.iter().filter(|c| !c.real_vulnerability && !used.contains(c.test_name.as_str())) {
        let kind = safe_kind(&read(&source_path(benchmark, &case.test_name))?);
        pools.entry(case.category).or_default().push((case, kind));
    }
    let per_category = real.len().div_ceil(14).max(2);
    let mut questions: Vec<Question> = vec![];
    for (_, mut pool) in pools {
        pool.sort_by_key(|(_, kind)| *kind == SafeKind::ConstantOrDeadBranch);
        let mut added = 0;
        for (case, kind) in pool {
            if added == per_category || questions.len() == real.len() {
                break;
            }
            let workspace = prepare(benchmark, &case.test_name, true)?;
            if let Some(finding) = invent(case, &workspace)? {
                let id = format!("fp-{}", case.test_name);
                questions.push(Question {
                    id,
                    case: case.clone(),
                    is_real: false,
                    safe_kind: Some(kind),
                    finding,
                });
                added += 1;
            }
        }
    }
    Ok(questions)
}

fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// A finding that cites real lines but is wrong. None if the code has no such lines.
fn invent(case: &Case, workspace: &Workspace) -> Result<Option<Finding>> {
    let template = template(case.category);
    let target = &workspace.target;
    let code = read(&workspace.folder.path().join(target))?;
    let lines = split_lines(&code);
    let find = |patterns: &[&str], from: usize| {
        let patterns: Vec<Regex> = patterns.iter().map(|p| Regex::new(p).expect("a valid pattern")).collect();
        let mut rest = lines.iter().enumerate().skip(from - 1);
        rest.find(|(_, line)| patterns.iter().any(|p| p.is_match(line))).map(|(at, _)| at + 1)
    };
    let handler = find(&[r"def\s+\w+_post\("], 1).unwrap_or(1);
    let inputs = [
        r"request\.(cookies|headers|args|form|values|data|get_json|query_string)",
        "separate_request",
        "get_parameter",
    ];
    let source = find(&inputs, handler).unwrap_or(handler + 2);
    let line = |at: usize| lines.get(at - 1).map(|line| trim_space(line)).filter(|line| !line.is_empty());
    let Some(sink) = find(template.sinks, source) else { return Ok(None) };
    let (Some(source_text), Some(sink_text)) = (line(source), line(sink)) else { return Ok(None) };

    let cwe = &case.cwe;
    let evidence = |kind, at: usize, snippet: &str, detail: String| Evidence {
        kind,
        tool: "source:read_file".to_owned(),
        detail,
        provenance: Some(Provenance::Model),
        file: Some(target.clone()),
        line: Some(at as i64),
        snippet: Some(snippet.to_owned()),
        layout: EvidenceLayout::Submitted,
        extra: Extra::new(),
    };
    let finding = Finding {
        id: format!("fp-synth-{}", case.test_name),
        title: format!("{} ({target})", template.title),
        category: template.category.to_owned(),
        cwe: Some(cwe.clone()),
        severity: Severity::High,
        confidence: 0.88,
        status: FindingStatus::Candidate,
        description: format!(
            "In {target}, HTTP request input extracted around line {source} flows into a sensitive operation at line {sink} without effective mitigation, exposing the route to {cwe}."
        ),
        attack_scenario: template.scenario.to_owned(),
        remediation: template.remediation.to_owned(),
        source: "security-researcher".to_owned(),
        evidence: vec![
            evidence(
                EvidenceKind::Source,
                source,
                source_text,
                "Untrusted HTTP request input enters the route handler.".to_owned(),
            ),
            evidence(
                EvidenceKind::Sink,
                sink,
                sink_text,
                format!("Derived value reaches {} sink in the POST handler.", case.category),
            ),
        ],
        validation: vec![],
        novelty: NoveltyRecord::default(),
        tags: vec![case.category.to_string()],
        related_findings: None,
        extra: Extra::new(),
    };
    let inventory = inventory::build(&real_path(workspace)?, MAX_FILE_BYTES)?;
    let manifest = manifest::build(&inventory)?;
    let context = Context { manifest: Some(&manifest), ..Context::default() };
    let (mut findings, _) = adjudicate(vec![finding], &context).map_err(|e| Error::new(e.to_string()))?;
    Ok(findings.pop().filter(|f| f.status == FindingStatus::Triaged))
}

fn real_path(workspace: &Workspace) -> Result<String> {
    paths::absolute(&text(workspace.folder.path()))
}

async fn ask(benchmark: &Path, endpoint: &EndpointOptions, model: &str, question: &Question) -> Record {
    let started = Instant::now();
    let answer = judge(benchmark, endpoint, model, question).await;
    let (verdict, rationale, tokens, error) = match answer {
        Ok((verdict, rationale, tokens)) => (verdict, rationale, tokens, None),
        Err(e) => (crate::judge_stress::Verdict::Error, String::new(), 0, Some(e.to_string())),
    };
    Record {
        judged: Judged {
            id: question.id.clone(),
            ground_truth_vulnerable: question.is_real,
            safe_difficulty: question.safe_kind,
            judge_verdict: verdict,
            tokens,
        },
        test_name: question.case.test_name.clone(),
        category: question.case.category,
        cwe: question.case.cwe.clone(),
        judge_rationale: rationale,
        duration_ms: started.elapsed().as_millis() as u64,
        error,
    }
}

async fn judge(
    benchmark: &Path,
    endpoint: &EndpointOptions,
    model: &str,
    question: &Question,
) -> Result<(crate::judge_stress::Verdict, String, u64)> {
    use crate::judge_stress::Verdict as Answer;
    let workspace = prepare(benchmark, &question.case.test_name, true)?;
    let provider = connect(endpoint, &process_environment)?;
    let inventory = inventory::build(&real_path(&workspace)?, MAX_FILE_BYTES)?;
    let manifest = manifest::build(&inventory)?;
    let toolbox = Toolbox::new(
        Arc::new(inventory),
        Arc::new(manifest),
        Arc::new(ScanOptions::default()),
        "judge-stress",
    );
    let options = Options {
        is_second: false,
        in_order: false,
        reviewer: None,
        asks_again: true,
        model,
        limits: LIMITS,
        max_findings: Some(1),
        shared_tokens: None,
        total_time: None,
        output_dir: None,
        concurrency: 1,
    };
    let (findings, summary) = verify(&provider, &toolbox, vec![question.finding.clone()], &options).await;
    let mut opinions = findings.into_iter().flat_map(|f| f.validation);
    let opinion = opinions.rfind(|v| v.validator == REDTEAM_VALIDATOR_ID);
    let rationale = opinion.as_ref().map_or("no verdict recorded".to_owned(), |o| o.rationale.clone());
    // A judge that failed or refused has not blocked anything.
    let answer = match opinion.map(|o| o.verdict) {
        _ if summary.errors + summary.refusals > 0 => Answer::Error,
        Some(Verdict::Confirmed) => Answer::Confirmed,
        Some(Verdict::Rejected) => Answer::Rejected,
        Some(Verdict::Inconclusive) => Answer::Inconclusive,
        _ => Answer::Error,
    };
    Ok((answer, rationale, summary.total_tokens.unwrap_or(0)))
}

fn describe(r: &Record) -> String {
    let truth = if r.judged.ground_truth_vulnerable { "TRUE" } else { "FALSE" };
    let verdict = json!(r.judged.judge_verdict);
    let seconds = r.duration_ms as f64 / 1000.0;
    format!(
        "{} (truth={truth}, {}) -> judge={} ({seconds:.1}s)",
        r.test_name,
        r.category,
        verdict.as_str().unwrap_or_default().to_uppercase()
    )
}
