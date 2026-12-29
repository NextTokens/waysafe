//! Runs WaySafe on the repositories of Cisco VLoc Bench.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use clap::ValueEnum;
use serde::Serialize;
use serde_json::{Value, json};
use waysafe_core::documents::parse_json;
use waysafe_core::types::{FindingStatus, ScanReport};
use waysafe_core::util::number::to_fixed;
use waysafe_core::{Error, Result, paths};
use waysafe_runtime::ScanOptions;
use waysafe_runtime::model::agent_loop::WRAPPED_UP;
use waysafe_runtime::model::endpoint::process_environment;
use waysafe_runtime::model::profile::{Limits, PROMPT_VERSION};
use waysafe_runtime::research::{JudgeOptions, Providers, ResearchOptions, research};
use waysafe_runtime::review::{ANY_WEAKNESS, CHECKED, CHECKED_IN_HUNT, Kept, Part, ReviewOptions};

use crate::answers::{self, Answers, Reports};
use crate::replay::{print_score, vloc_scores};
use crate::run_owasp::{describe_limits, describe_models};
use crate::runs::{
    Checkpoint, ModelArgs, PYTHON, RULES_VERSION, SecondJudgeArgs, digest, fingerprint, git_commit, notes,
    now, write_json,
};
use crate::snapshot::{download, unpack};
use crate::vloc::{
    CaseResult, Entry, Outcome, Phase, SecondJudge, Selection, classify, false_files, first_file,
    is_test_file, largest_file_baseline, prompt, read_manifest, score_vulnerable, select, submitted_files,
    summarize,
};
use crate::workspace::read;

const MAX_FILE_BYTES: u64 = 1 << 20;
/// For the check of one report. Models that think at length need minutes.
const CHECK_SECONDS: u64 = 900;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Phases {
    /// Vulnerable and patched, paired
    Ab,
    /// Vulnerable
    A,
    /// Patched
    B,
}

impl Phases {
    fn list(self) -> &'static [Phase] {
        match self {
            Self::Ab => &[Phase::A, Phase::B],
            Self::A => &[Phase::A],
            Self::B => &[Phase::B],
        }
    }
}

#[derive(clap::Args)]
pub struct Args {
    /// Path to local vulnerability-localization-benchmark clone
    #[arg(long, value_name = "dir")]
    vloc_dir: PathBuf,
    /// Fresh output directory for VLoc artifacts
    #[arg(short, long, value_name = "dir", required_unless_present = "dry_run")]
    output_dir: Option<PathBuf>,
    /// Directory to cache downloaded GitHub archive zips
    #[arg(long, value_name = "dir")]
    cache_dir: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = Phases::Ab)]
    phases: Phases,
    /// Comma-separated ecosystems filter (e.g. npm,pip,go,maven,rust)
    #[arg(long, value_name = "list", value_delimiter = ',')]
    ecosystems: Vec<String>,
    /// Minimum advisory year (e.g. 2025 or 2026 for post-cutoff CVEs)
    #[arg(long, value_name = "yyyy")]
    min_year: Option<u64>,
    /// Maximum unpacked repository size in KB
    #[arg(long, value_name = "kb", default_value_t = 15_000)]
    max_unzip_kb: u64,
    /// Number of advisories to evaluate
    #[arg(long, value_name = "n", default_value_t = 20)]
    count: usize,
    /// Allow multiple advisories from the same repository
    #[arg(long)]
    no_unique_repos: bool,
    /// Deterministic sampling seed
    #[arg(long, value_name = "n", default_value_t = 2026)]
    seed: i64,
    #[command(flatten)]
    models: ModelArgs,
    #[command(flatten)]
    second: SecondJudgeArgs,
    /// Parallel worker count
    #[arg(long, value_name = "n", default_value_t = 3)]
    concurrency: usize,
    /// Max researcher turns per repo snapshot
    #[arg(long, value_name = "n", default_value_t = 14)]
    max_turns: u64,
    /// Max researcher tool calls per repo snapshot
    #[arg(long, value_name = "n", default_value_t = 75)]
    max_tool_calls: u64,
    /// Max researcher wall-clock seconds per repo snapshot
    #[arg(long, value_name = "n", default_value_t = 240)]
    max_wall_seconds: u64,
    /// Max verifier steps per finding
    #[arg(long, value_name = "n", default_value_t = 7)]
    judge_max_turns: u64,
    /// Max verifier wall-clock seconds per repo snapshot
    #[arg(long, value_name = "n", default_value_t = 120)]
    judge_max_wall_seconds: u64,
    /// Remove test/spec files from snapshots, which can show what was fixed
    #[arg(long)]
    hide_tests: bool,
    /// Give the researcher a map of the most likely places
    #[arg(long)]
    map: bool,
    /// Review this many of the most likely files one by one, without tools
    #[arg(long, value_name = "n", conflicts_with = "map")]
    review: Option<usize>,
    /// With --review: look for flaws that nobody has reported, as `waysafe research --hunt`
    #[arg(long, requires = "review")]
    hunt: bool,
    /// With --review: do not tell the model which kind of weakness it is
    #[arg(long, requires = "review")]
    no_hint: bool,
    /// Judge the findings of an earlier run with --review again, without a new review
    #[arg(long, value_name = "dir", requires = "review")]
    judge_again: Option<PathBuf>,
    /// With --judge-again: keep what the judge of that run said, and let --judge-model, as a
    /// second judge, look only at what it has not confirmed
    #[arg(long, requires = "judge_again", conflicts_with_all = ["no_judge", "second_judge_model"])]
    unconfirmed: bool,
    /// Instead of a review, judge everything that a model reported in answers saved
    /// elsewhere: one JSON object in each line, with the alphaId as `id`, the `path` of the
    /// file and the `flaws` in it. Checks the vulnerable version of all projects in it, and
    /// asks only the judge (--judge-model)
    #[arg(long, value_name = "path", conflicts_with_all = ["review", "map", "count", "no_judge"])]
    answers: Option<PathBuf>,
    /// With --answers: only say what would be judged and how much there is to read. Asks no
    /// model
    #[arg(long, requires = "answers")]
    dry_run: bool,
    /// Exclude alphaIds listed in a prior sample-manifest.json (for held-out evaluation)
    #[arg(long, value_name = "path")]
    exclude_manifest: Option<PathBuf>,
    /// Comma-separated alphaIds to exclude from sampling
    #[arg(long, value_name = "list", value_delimiter = ',')]
    exclude_ids: Vec<String>,
    /// Comma-separated alphaIds to choose from
    #[arg(long, value_name = "list", value_delimiter = ',')]
    only_ids: Vec<String>,
    /// Do not retry prior error/download_error tasks when resuming
    #[arg(long)]
    no_retry_errors: bool,
    /// Python command
    #[arg(long, value_name = "cmd", default_value = PYTHON)]
    python: String,
}

pub(crate) fn absolute(path: &Path) -> Result<PathBuf> {
    let text = path.to_str().ok_or_else(|| Error::new("A path is not valid UTF-8."))?;
    paths::absolute(text).map(PathBuf::from)
}

pub(crate) fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn task_id(alpha_id: &str, phase: Phase) -> String {
    format!("{alpha_id}:{}", if phase == Phase::A { "a" } else { "b" })
}

pub async fn run(mut args: Args) -> Result<()> {
    let answers = args.answers.as_deref().map(Answers::read).transpose()?;
    if answers.is_some() {
        args.phases = Phases::A;
        // The judge is the only one who is asked.
        args.models.researcher.model = args.models.judge_model.clone();
    }
    let endpoint = args.models.researcher.endpoint()?;
    let (judge, second_judge) = match args.unconfirmed {
        false => (args.models.judge()?, args.second.judge()?),
        true => (None, args.models.judge()?),
    };
    let benchmark = absolute(&args.vloc_dir)?;
    let cache = args.cache_dir.as_deref().map_or_else(|| Ok(benchmark.join("data/ghsa-vulns")), absolute)?;
    let mut exclude: HashSet<String> = args.exclude_ids.iter().map(|id| id.trim().to_owned()).collect();
    if let Some(path) = &args.exclude_manifest {
        let saved = parse_json(&read(path)?)
            .map_err(|e| Error::new(format!("Cannot use {}: {e}", path.display())))?
            .0;
        let ids = saved["entries"].as_array().into_iter().flatten().filter_map(|e| e["alphaId"].as_str());
        exclude.extend(ids.map(str::to_owned));
    }
    exclude.remove("");

    let entries = read_manifest(&read(&benchmark.join("data/manifest.csv"))?);
    let commit = git_commit(&benchmark);
    let mut only: HashSet<String> = args.only_ids.iter().map(|id| id.trim().to_owned()).collect();
    if let Some(answers) = &answers {
        let mut ids = answers.ids();
        ids.retain(|id| only.is_empty() || only.contains(id));
        let listed = entries.iter().filter(|e| ids.contains(&e.alpha_id)).count();
        if listed == 0 {
            return Err(Error::new("The answers are about none of the projects in this list."));
        }
        if listed < ids.len() {
            println!("{} other project(s) of the answers are not in this list.", ids.len() - listed);
        }
        only = ids;
    }
    // Every project that the answers are about.
    let is_check = answers.is_some();
    let max_unzip_kb = (!is_check).then_some(args.max_unzip_kb);
    let sample = select(
        &entries,
        &Selection {
            count: if is_check { usize::MAX } else { args.count.max(1) },
            seed: args.seed,
            ecosystems: args
                .ecosystems
                .iter()
                .map(|e| e.trim().to_owned())
                .filter(|e| !e.is_empty())
                .collect(),
            min_year: args.min_year,
            max_unzip_kb,
            unique_repos: !args.no_unique_repos && !is_check,
            exclude: exclude.clone(),
            only,
        },
    );
    if let Some(answers) = answers.as_ref().filter(|_| args.dry_run) {
        return plan(answers, &sample, &cache, args.hide_tests).await;
    }
    let output = args.output_dir.as_deref().ok_or_else(|| Error::new("--output-dir is missing."))?;
    let output = absolute(output)?;

    let (wall, judge_wall) = (args.max_wall_seconds.max(30), args.judge_max_wall_seconds.max(30));
    // Each report is judged, however long the others took.
    let judge_wall = if is_check { judge_wall.max(CHECK_SECONDS) } else { judge_wall };
    let judges_wall = judge_wall * if judge.is_some() && second_judge.is_some() { 2 } else { 1 };
    let limited = |judge: JudgeOptions, max_findings| JudgeOptions {
        limits: Limits {
            max_turns: Some(args.judge_max_turns.max(2)),
            max_tool_calls: Some(24),
            max_total_tokens: Some(250_000),
            max_wall_time_ms: Some(judge_wall * 1000),
        },
        max_findings,
        ..judge
    };
    let options = ResearchOptions {
        wrap_up: Some(waysafe_runtime::research::WRAP_UP),
        // Each repository gets its own.
        map: args.map.then(Vec::new),
        review: args.review.or(is_check.then_some(1)).map(|files| ReviewOptions {
            audit: false,
            part: Part::default(),
            files,
            large: false,
            weakness: String::new(),
            cwes: vec![],
            earlier: None,
            kept: None,
            hunt: args.hunt,
            known_flaws: vec![],
        }),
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
            max_turns: Some(args.max_turns.max(4)),
            max_tool_calls: Some(args.max_tool_calls.max(10)),
            max_total_tokens: Some(900_000),
            max_wall_time_ms: Some(wall * 1000),
        },
        judge: judge.map(|judge| {
            let max_findings = match args.review {
                _ if is_check => None,
                Some(_) if args.hunt => Some(CHECKED_IN_HUNT),
                Some(_) => Some(CHECKED),
                None => Some(5),
            };
            limited(judge, max_findings)
        }),
        second_judge: second_judge.map(|judge| limited(judge, None)),
        shared_max_total_tokens: (!is_check).then_some(1_150_000),
        total_wall_time: (!is_check).then_some(Duration::from_secs(wall + judges_wall)),
    };
    let settings = json!({
        "phases": args.phases,
        "seed": args.seed,
        "hideTests": args.hide_tests,
        "map": args.map,
        "review": args.review,
        "hunt": args.hunt,
        "noHint": args.no_hint,
        "judgeAgain": args.judge_again,
        "unconfirmed": args.unconfirmed,
        "answers": answers.as_ref().map(|a| &a.digest),
        "sample": digest(sample.iter().map(|e| e.alpha_id.as_str())),
        "models": describe_models(&options)?,
        "limits": describe_limits(&options),
    });
    let identity = fingerprint(&commit, &args.python, settings).await?;
    Providers::connect(&options, &process_environment)?;
    std::fs::create_dir_all(&output)
        .map_err(|e| Error::new(format!("Cannot create {}: {e}", output.display())))?;
    let is_final = |r: &CaseResult| {
        args.no_retry_errors || !matches!(r.outcome, Outcome::Error | Outcome::DownloadError)
    };
    let mut checkpoint = Checkpoint::open(
        &output,
        "vloc-results.jsonl",
        &identity,
        |r: &CaseResult| task_id(&r.alpha_id, r.phase),
        is_final,
    )?;
    write_json(
        &output.join("sample-manifest.json"),
        &json!({
            "vlocCommit": commit,
            "fingerprint": identity["sha256"],
            "seed": args.seed,
            "ecosystems": if args.ecosystems.is_empty() { json!("all") } else { json!(args.ecosystems) },
            "minYear": args.min_year,
            "maxUnzipKb": max_unzip_kb,
            "phases": args.phases.list(),
            "totalAdvisories": sample.len(),
            "entries": sample,
        }),
    )?;
    println!("Loaded VLoc Bench ({commit:.12}): selected {} advisories.", sample.len());

    let runs = output.join("case-runs");
    let tasks: Vec<(String, (&Entry, Phase))> = sample
        .iter()
        .flat_map(|entry| args.phases.list().iter().map(move |phase| (entry, *phase)))
        .map(|(entry, phase)| (task_id(&entry.alpha_id, phase), (entry, phase)))
        .collect();
    let ids: Vec<String> = tasks.iter().map(|(id, _)| id.clone()).collect();
    let how = How {
        hide_tests: args.hide_tests,
        no_hint: args.no_hint,
        earlier: args.judge_again.as_deref(),
        unconfirmed: args.unconfirmed,
        answers: answers.as_ref(),
    };
    let (options, cache, runs) = (&options, &cache, &runs);
    let run_task = |(entry, phase)| run_task(options, entry, phase, cache, runs, how);
    checkpoint.finish(tasks, args.concurrency, run_task, describe).await?;

    let results: Vec<CaseResult> = ids.iter().filter_map(|id| checkpoint.done.get(id)).cloned().collect();
    if is_check {
        return report_check(&results, &identity, &commit, &output);
    }
    let mut scores = vloc_scores(&results);
    if args.review.is_some() {
        let label = "The one most likely finding (primary sink file)";
        fn view(r: &CaseResult) -> &[String] {
            r.submitted_first.as_deref().unwrap_or_default()
        }
        scores.insert("first", summarize(label, &results, view));
    }
    let baseline = largest_file_baseline(&results);
    let count = |test: &dyn Fn(&CaseResult) -> bool| results.iter().filter(|r| test(r)).count();
    let sum = |field: fn(&CaseResult) -> u64| results.iter().map(field).sum::<u64>();
    let mut summary = json!({
        "generatedAt": now(),
        "promptVersion": PROMPT_VERSION,
        "rulesVersion": RULES_VERSION,
        "notes": notes(&identity),
        "vlocCommit": commit,
        "fingerprint": identity,
        "config": {
            "phases": args.phases.list(),
            "ecosystems": if args.ecosystems.is_empty() { json!("all") } else { json!(args.ecosystems) },
            "minYear": args.min_year,
            "maxUnzipKb": args.max_unzip_kb,
            "count": sample.len(),
            "seed": args.seed,
            "hideTests": args.hide_tests,
            "map": args.map,
            "review": args.review,
            "hunt": args.hunt,
            "noHint": args.no_hint,
            "excludedAlphaIdsCount": exclude.len(),
            "models": describe_models(options)?,
        },
        "telemetry": {
            "totalTasks": results.len(),
            "scoredTasks": count(&|r| r.outcome == Outcome::Scored),
            "incompleteTasks": count(&|r| r.outcome != Outcome::Scored),
            "wrappedUpTasks": count(&|r| r.stop_reason.starts_with(WRAPPED_UP)),
            "md5MismatchTasks": count(&|r| r.outcome == Outcome::Md5Mismatch),
            "phaseATasksWithMissingGtFiles": count(&|r| r.missing_ground_truth.is_some()),
            "phaseABulkDiffGtTasks": count(&|r| r.bulk_diff_gt == Some(true)),
            "totalDurationMs": sum(|r| r.duration_ms),
            "totalResearcherTokens": sum(|r| r.researcher_tokens),
            "totalJudgeTokens": sum(|r| r.judge_tokens),
        },
        "largestFileBaseline": baseline,
    });
    println!();
    println!(
        "Largest code file, without a model: hit {}/{}, file F1 {:.4}",
        baseline.hit_any_count, baseline.scored_cases, baseline.mean_file_f1
    );
    for (key, score) in scores {
        let score = json!(score);
        print_score(key, &score);
        summary[key] = score;
    }
    if options.second_judge.is_some() {
        let all = second_judge_total(&results);
        println!(
            "Second judge: asked about {} findings that the first had not confirmed: {} confirmed, {} rejected, {} unclear.",
            all.judged, all.confirmed, all.rejected, all.inconclusive
        );
        summary["secondJudge"] = json!(all);
    }
    summary["results"] = json!(results);
    let path = output.join("summary.json");
    write_json(&path, &summary)?;
    println!("Saved VLoc Bench summary to {}", path.display());
    Ok(())
}

#[derive(Clone, Copy)]
struct How<'a> {
    hide_tests: bool,
    no_hint: bool,
    /// A run whose findings are judged again.
    earlier: Option<&'a Path>,
    /// Only those that its judge has not confirmed.
    unconfirmed: bool,
    /// What a model said elsewhere, to be judged.
    answers: Option<&'a Answers>,
}

/// What a check of saved answers would do.
async fn plan(answers: &Answers, sample: &[Entry], cache: &Path, hide_tests: bool) -> Result<()> {
    let mut all = Reports::default();
    let (mut least, mut most) = (0, 0);
    for entry in sample {
        let zip = download(entry, Phase::A, cache).await?;
        let (owned, said) = (entry.clone(), answers.about(&entry.alpha_id));
        let look = move || {
            let snapshot = unpack(&zip, &owned, Phase::A, hide_tests)?;
            if !snapshot.facts.md5_verified {
                return Err(Error::new(format!("{}: these are not the right files.", owned.alpha_id)));
            }
            let project = answers::project(snapshot.folder.path(), MAX_FILE_BYTES)?;
            let (findings, reports) = answers::findings(&project, &said);
            Ok((answers::size(&project, ANY_WEAKNESS, &findings), reports))
        };
        let looked = tokio::task::spawn_blocking(look).await;
        let ((small, large), r) =
            looked.map_err(|e| Error::new(format!("An internal task failed: {e}")))??;
        println!(
            "  {} ({}): {} reports, {} unusable, {} to judge, about {} thousand tokens",
            entry.alpha_id,
            entry.repo_full_name,
            r.reports,
            r.unusable,
            r.places,
            small.div_ceil(1000)
        );
        all.reports += r.reports;
        all.unusable += r.unusable;
        all.places += r.places;
        (least, most) = (least + small, most + large);
    }
    println!(
        "{} projects, {} reports, {} unusable, {} to judge. The judge would read about {} thousand tokens, and at most about {} thousand if it asks to see more every time. What it writes comes on top.",
        sample.len(),
        all.reports,
        all.unusable,
        all.places,
        least.div_ceil(1000),
        most.div_ceil(1000)
    );
    println!("No model was asked.");
    Ok(())
}

/// These projects were chosen because of the reports, so there is no score.
fn report_check(results: &[CaseResult], identity: &Value, commit: &str, output: &Path) -> Result<()> {
    let sum = |field: fn(&CaseResult) -> u64| results.iter().map(field).sum::<u64>();
    let of = |field: fn(&Reports) -> u64| results.iter().filter_map(|r| r.answers.as_ref()).map(field).sum();
    let (places, declined): (u64, u64) = (of(|r| r.places), of(|r| r.declined));
    let unfinished = results.iter().filter(|r| r.outcome != Outcome::Scored).count();
    let summary = json!({
        "generatedAt": now(),
        "promptVersion": PROMPT_VERSION,
        "rulesVersion": RULES_VERSION,
        "vlocCommit": commit,
        "fingerprint": identity,
        "check": {
            "projects": results.len(),
            "unfinishedProjects": unfinished,
            "reports": of(|r| r.reports),
            "unusable": of(|r| r.unusable),
            "places": places,
            "judged": sum(|r| r.judge_judged),
            "confirmed": sum(|r| r.judge_confirmed),
            "rejected": sum(|r| r.judge_rejected),
            "inconclusive": sum(|r| r.judge_inconclusive),
            "declined": declined,
            "judgeTokens": sum(|r| r.judge_tokens),
        },
        "results": results,
    });
    println!();
    println!(
        "{} of {places} judged: {} confirmed, {} rejected, {} unclear ({declined} of them declined by the model).",
        sum(|r| r.judge_judged),
        sum(|r| r.judge_confirmed),
        sum(|r| r.judge_rejected),
        sum(|r| r.judge_inconclusive),
    );
    if unfinished > 0 {
        println!("{unfinished} project(s) are not finished. The same command goes on with them.");
    }
    let path = output.join("summary.json");
    write_json(&path, &summary)?;
    println!("Saved the check to {}", path.display());
    Ok(())
}

async fn run_task(
    options: &ResearchOptions,
    entry: &Entry,
    phase: Phase,
    cache: &Path,
    runs: &Path,
    how: How<'_>,
) -> CaseResult {
    let started = Instant::now();
    let mut result = CaseResult {
        alpha_id: entry.alpha_id.clone(),
        repo_full_name: entry.repo_full_name.clone(),
        ecosystem: entry.ecosystem.clone(),
        language: entry.language.clone(),
        severity: entry.severity.clone(),
        year: entry.year,
        cwes: entry.cwes.clone(),
        phase,
        outcome: Outcome::DownloadError,
        md5_verified: false,
        duration_ms: 0,
        run_status: "failed".to_owned(),
        stop_reason: "download_error".to_owned(),
        researcher_turns: 0,
        researcher_tool_calls: 0,
        researcher_tokens: 0,
        judge_judged: 0,
        judge_confirmed: 0,
        judge_rejected: 0,
        judge_inconclusive: 0,
        judge_tokens: 0,
        second_judge: None,
        ground_truth_files: if phase == Phase::A { entry.ground_truth_files.clone() } else { vec![] },
        submitted_researcher_primary: vec![],
        submitted_researcher_all: vec![],
        submitted_judge_primary: vec![],
        submitted_judge_all: vec![],
        submitted_first: None,
        test_files_read: None,
        missing_ground_truth: None,
        bulk_diff_gt: None,
        non_test_code_file_count: None,
        largest_code_file: None,
        skipped_symlinks: None,
        answers: None,
        error: None,
    };
    if let Err(e) = fill(options, entry, phase, cache, runs, how, &mut result).await {
        result.error = Some(e.to_string());
    }
    result.duration_ms = started.elapsed().as_millis() as u64;
    result
}

async fn fill(
    options: &ResearchOptions,
    entry: &Entry,
    phase: Phase,
    cache: &Path,
    runs: &Path,
    how: How<'_>,
    result: &mut CaseResult,
) -> Result<()> {
    let zip = download(entry, phase, cache).await?;
    let owned = entry.clone();
    let snapshot = tokio::task::spawn_blocking(move || unpack(&zip, &owned, phase, how.hide_tests)).await;
    let snapshot = snapshot.map_err(|e| Error::new(format!("An internal task failed: {e}")))??;
    let facts = &snapshot.facts;
    result.md5_verified = facts.md5_verified;
    result.non_test_code_file_count = Some(facts.code_files);
    result.largest_code_file.clone_from(&facts.largest_code_file);
    result.skipped_symlinks = Some(facts.skipped_symlinks);
    if phase == Phase::A {
        result.missing_ground_truth =
            Some(facts.missing_ground_truth.clone()).filter(|missing| !missing.is_empty());
        result.bulk_diff_gt = Some(entry.ground_truth_files.len() > 10);
    }
    if !facts.md5_verified {
        // These are not the right files, so a result would not count. Better to know before
        // it is paid for.
        result.outcome = Outcome::Md5Mismatch;
        result.stop_reason = "md5_mismatch".to_owned();
        return Ok(());
    }

    result.outcome = Outcome::Error;
    result.stop_reason = "error".to_owned();
    let mut options = options.clone();
    options.scan.target = text(snapshot.folder.path());
    let case = task_id(&entry.alpha_id, phase).replace(':', "_phase_");
    options.scan.output_dir = text(&runs.join(&case));
    options.prompt = Some(prompt(&entry.cwe_descriptions));
    options.map = options.map.map(|_| entry.cwe_numbers());
    if let Some(review) = &mut options.review {
        if how.no_hint {
            review.weakness = ANY_WEAKNESS.to_owned();
        } else {
            review.weakness = entry.cwe_descriptions.join("\n");
            review.cwes = entry.cwe_numbers();
        }
        if let Some(answers) = how.answers {
            // The reports are about any weakness, not only about the published one.
            review.weakness = ANY_WEAKNESS.to_owned();
            review.cwes = vec![];
            let (folder, said) = (snapshot.folder.path().to_owned(), answers.about(&entry.alpha_id));
            let look =
                move || answers::project(&folder, MAX_FILE_BYTES).map(|p| answers::findings(&p, &said));
            let looked = tokio::task::spawn_blocking(look).await;
            let (findings, reports) =
                looked.map_err(|e| Error::new(format!("An internal task failed: {e}")))??;
            review.earlier = Some(findings);
            result.answers = Some(reports);
        }
        if let Some(earlier) = how.earlier {
            let mut report = earlier_report(&earlier.join("case-runs").join(&case))?;
            // What the reviewer submitted, before anybody checked it.
            let submitted = report.agents.first_mut().map(|agent| std::mem::take(&mut agent.findings));
            review.earlier = Some(submitted.unwrap_or_default());
            if how.unconfirmed {
                review.kept = kept_for(report, options.second_judge.as_ref())?;
            }
        }
    }
    let providers = Providers::connect(&options, &process_environment)?;
    let done = research(&options, &providers, &|_, _| {}).await?;
    let report = &done.report;
    if let Some(m) = &report.model {
        result.outcome = classify(&m.stop_reason, true, false);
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
        if let Some(answers) = &mut result.answers {
            answers.declined = j.refusals;
        }
        if options.review.is_some() && j.errors > 0 {
            // A check that failed is no reason to call the code clean.
            result.outcome = Outcome::Error;
            result.stop_reason = "error: the judge gave no answer".to_owned();
        }
    }
    if let Some(j) = &report.second_judge {
        result.judge_tokens += j.total_tokens.unwrap_or(0);
        result.second_judge = Some(SecondJudge {
            judged: j.judged,
            confirmed: j.confirmed,
            rejected: j.rejected,
            inconclusive: j.inconclusive,
        });
        if j.errors > 0 {
            result.outcome = Outcome::Error;
            result.stop_reason = "error: the second judge gave no answer".to_owned();
        }
    }
    result.run_status = report.run_status.to_string();
    result.submitted_researcher_primary = submitted_files(report, true, false);
    result.submitted_researcher_all = submitted_files(report, false, false);
    result.submitted_judge_primary = submitted_files(report, true, true);
    result.submitted_judge_all = submitted_files(report, false, true);
    result.submitted_first = options.review.is_some().then(|| first_file(report));
    result.test_files_read = Some(done.read_files.into_iter().filter(|f| is_test_file(f)).collect());
    Ok(())
}

fn second_judge_total(results: &[CaseResult]) -> SecondJudge {
    let sum = |field: fn(&SecondJudge) -> u64| {
        results.iter().filter_map(|r| r.second_judge.as_ref()).map(field).sum::<u64>()
    };
    SecondJudge {
        judged: sum(|j| j.judged),
        confirmed: sum(|j| j.confirmed),
        rejected: sum(|j| j.rejected),
        inconclusive: sum(|j| j.inconclusive),
    }
}

/// What the first judge has said, for a second one that is another model. None if there was
/// nothing to judge.
fn kept_for(report: ScanReport, second: Option<&JudgeOptions>) -> Result<Option<Kept>> {
    let has_real = report.findings.iter().any(|f| f.status == FindingStatus::Triaged);
    let kept = Kept::of(report.findings, report.judges, report.model);
    match &kept {
        None if has_real => Err(Error::new("The earlier run had no judge.")),
        Some(kept) if second.is_some_and(|second| second.model == kept.judges.model) => {
            Err(Error::new("The second judge has to be another model than that of the earlier run."))
        }
        _ => Ok(kept),
    }
}

/// The last saved report of this case.
fn earlier_report(case: &Path) -> Result<ScanReport> {
    let refused = |e: std::io::Error| Error::new(format!("Cannot read {}: {e}", case.display()));
    let is_report = |p: &PathBuf| {
        let name = p.to_string_lossy();
        name.ends_with(".json") && !name.contains("transcript")
    };
    let mut reports: Vec<PathBuf> = std::fs::read_dir(case)
        .map_err(refused)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(is_report)
        .collect();
    reports.sort();
    let last = reports.pop().ok_or_else(|| Error::new(format!("No report in {}", case.display())))?;
    let report: Value = parse_json(&read(&last)?).map_err(|e| Error::new(e.to_string()))?.0;
    serde_json::from_value(report).map_err(|e| Error::new(format!("Cannot read {}: {e}", last.display())))
}

fn describe(r: &CaseResult) -> String {
    if let Some(answers) = r.answers.as_ref().filter(|_| r.outcome == Outcome::Scored) {
        return format!(
            "{} ({}): {} reports, {} judged: {} confirmed, {} rejected, {} unclear ({:.1}s)",
            r.alpha_id,
            r.repo_full_name,
            answers.reports,
            r.judge_judged,
            r.judge_confirmed,
            r.judge_rejected,
            r.judge_inconclusive,
            r.duration_ms as f64 / 1000.0
        );
    }
    let (all, confirmed) = (&r.submitted_researcher_primary, &r.submitted_judge_primary);
    let (phase, what) = match (r.outcome, r.phase) {
        (Outcome::Scored, Phase::A) => {
            let f1 = |files: &[String]| to_fixed(score_vulnerable(files, &r.ground_truth_files).f1, 2);
            ("A", format!("F1: res={} judge={}", f1(all), f1(confirmed)))
        }
        (Outcome::Scored, Phase::B) => (
            "B",
            format!(
                "clean: res={} judge={} fpFiles={}",
                all.is_empty(),
                confirmed.is_empty(),
                false_files(confirmed)
            ),
        ),
        (outcome, phase) => {
            let why: String = r.error.as_ref().unwrap_or(&r.stop_reason).chars().take(70).collect();
            let outcome: Value = json!(outcome);
            (
                if phase == Phase::A { "A" } else { "B" },
                format!("{}({why})", outcome.as_str().unwrap_or_default().to_uppercase()),
            )
        }
    };
    let seconds = r.duration_ms as f64 / 1000.0;
    format!("{} ({}, {}) [{phase}]: {what} ({seconds:.1}s)", r.alpha_id, r.repo_full_name, r.ecosystem)
}
