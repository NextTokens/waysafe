//! Runs `waysafe research --audit` on the projects of RealVuln, and has the results scored by
//! RealVuln's own program when all of them are done.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use waysafe_core::documents::parse_json;
use waysafe_core::types::RunStatus;
use waysafe_core::{Error, Result, TOOL_VERSION};
use waysafe_runtime::ScanOptions;
use waysafe_runtime::model::endpoint::process_environment;
use waysafe_runtime::model::profile::{Limits, PROMPT_VERSION};
use waysafe_runtime::research::{Providers, ResearchOptions, WRAP_UP, research};
use waysafe_runtime::review::{ANY_WEAKNESS, ReviewOptions};

use crate::realvuln::{
    Account, Benchmark, Counted, Counts, Language, Project, Score, Usage, as_semgrep, fetch, score,
};
use crate::run_owasp::{describe_limits, describe_models};
use crate::run_vloc::{absolute, text};
use crate::runs::{
    Checkpoint, PYTHON, RULES_VERSION, ResearcherArgs, digest, fingerprint, git_commit, notes, now,
    write_json,
};

/// As `waysafe research` has it.
const MAX_FILE_BYTES: u64 = 2 << 20;
/// For one project. Only there to end what has gone wrong.
const MAX_TOKENS: u64 = 20_000_000;
const MAX_MINUTES: u64 = 120;

pub const RESULTS: &str = "realvuln-results.jsonl";
/// The folder that is handed in, with one folder for each project.
pub const HAND_IN: &str = "scan-results";

#[derive(clap::Args)]
pub struct Args {
    /// Path to local Real-Vuln-Benchmark clone
    #[arg(long, value_name = "dir")]
    realvuln_dir: PathBuf,
    /// Fresh output directory
    #[arg(short, long, value_name = "dir")]
    output_dir: PathBuf,
    /// Where the projects are kept. The usual place of the benchmark, repos/, without it
    #[arg(long, value_name = "dir")]
    cache_dir: Option<PathBuf>,
    /// Languages to review. All without it
    #[arg(long, value_enum, value_name = "list", value_delimiter = ',')]
    languages: Vec<Language>,
    /// Review only the projects that WaySafe was improved with, to try everything out
    #[arg(long)]
    trial: bool,
    #[command(flatten)]
    model: ResearcherArgs,
    /// Dollars for a million tokens in and out, such as 0.1,0.5, to say what the run costs
    #[arg(long, value_name = "in,out", value_parser = prices)]
    prices: Option<(f64, f64)>,
    /// Name of the result folders, which stands for the entry in the ranking
    #[arg(long, value_name = "name")]
    slug: Option<String>,
    /// Projects at the same time
    #[arg(long, value_name = "n", default_value_t = 4)]
    concurrency: usize,
    /// Python command. RealVuln's own program needs it as well
    #[arg(long, value_name = "cmd", default_value = PYTHON)]
    python: String,
}

pub fn prices(text: &str) -> std::result::Result<(f64, f64), String> {
    let price = |text: &str| text.trim().parse().ok().filter(|p: &f64| p.is_finite() && *p >= 0.0);
    let both = text.split_once(',').and_then(|(a, b)| Some((price(a)?, price(b)?)));
    both.ok_or_else(|| "two prices are needed, such as 0.1,0.5".to_owned())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseResult {
    pub name: String,
    pub language: Language,
    /// False if something technical failed. Such a project is tried again.
    pub finished: bool,
    pub error: Option<String>,
    pub stop_reason: String,
    /// What is handed in.
    pub findings: u64,
    pub usage: Usage,
    pub duration_ms: u64,
}

/// `waysafe-v0.3-claude-haiku-5-5`
fn usual_slug(model: &str) -> String {
    let version = TOOL_VERSION.rsplit_once('.').map_or(TOOL_VERSION, |(version, _)| version);
    let model: String = model
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' { c } else { '-' })
        .collect();
    format!("waysafe-v{version}-{}", model.trim_matches(['-', '.']))
}

struct Setup<'a> {
    options: &'a ResearchOptions,
    benchmark: &'a Benchmark,
    cache: &'a Path,
    output: &'a Path,
    slug: &'a str,
    prices: Option<(f64, f64)>,
    account: Arc<Account>,
}

pub async fn run(args: Args) -> Result<()> {
    let (folder, output) = (absolute(&args.realvuln_dir)?, absolute(&args.output_dir)?);
    let cache = args.cache_dir.as_deref().map_or_else(|| Ok(folder.join("repos")), absolute)?;
    let benchmark = Benchmark::read(&folder)?;
    let projects = benchmark.choose(&args.languages, args.trial);
    if projects.is_empty() {
        return Err(Error::new("The benchmark has no such projects."));
    }
    let slug = args.slug.clone().unwrap_or_else(|| usual_slug(&args.model.model));
    if slug.is_empty()
        || !slug.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
        || slug.starts_with('.')
    {
        return Err(Error::new("--slug may only have letters, digits, points, - and _."));
    }
    let options = ResearchOptions {
        wrap_up: Some(WRAP_UP),
        map: None,
        review: Some(ReviewOptions {
            audit: true,
            files: 1,
            large: false,
            weakness: ANY_WEAKNESS.to_owned(),
            cwes: vec![],
            earlier: None,
            kept: None,
            hunt: false,
            known_flaws: vec![],
        }),
        scan: ScanOptions {
            max_file_bytes: MAX_FILE_BYTES,
            python_command: args.python.clone(),
            ..ScanOptions::default()
        },
        endpoint: args.model.endpoint()?,
        model: args.model.model.clone(),
        agent: None,
        prompt: None,
        limits: Limits {
            max_total_tokens: Some(MAX_TOKENS),
            max_wall_time_ms: Some(MAX_MINUTES * 60_000),
            ..Limits::default()
        },
        judge: None,
        second_judge: None,
        shared_max_total_tokens: None,
        total_wall_time: None,
    };
    // A wrong address or a missing key shows here, before anything is fetched.
    Providers::connect(&options, &process_environment)?;
    let commit = git_commit(&folder);
    let settings = json!({
        "languages": args.languages,
        "trial": args.trial,
        "slug": slug,
        "sample": digest(projects.iter().map(|p| p.name.as_str())),
        "models": describe_models(&options)?,
        "limits": describe_limits(&options),
    });
    let identity = fingerprint(&commit, &args.python, settings).await?;
    // Or everything would be paid for, and have no score.
    if identity["params"]["python"].is_null() {
        return Err(Error::new(format!(
            "The score comes from RealVuln's own program, which needs Python 3. \"{}\" did not start.",
            args.python
        )));
    }
    fs::create_dir_all(&output)
        .map_err(|e| Error::new(format!("Cannot create {}: {e}", output.display())))?;
    let mut checkpoint =
        Checkpoint::open(&output, RESULTS, &identity, |r: &CaseResult| r.name.clone(), |r| r.finished)?;
    write_json(
        &output.join("sample-manifest.json"),
        &json!({ "realvulnCommit": commit, "benchmark": benchmark.versions, "projects": projects }),
    )?;
    // An old score would not be about what is there at the end.
    let _ = fs::remove_file(output.join("summary.json"));
    println!("Loaded RealVuln ({commit:.12}): selected {} projects.", projects.len());

    let setup = Setup {
        options: &options,
        benchmark: &benchmark,
        cache: &cache,
        output: &output,
        slug: &slug,
        prices: args.prices,
        account: Arc::new(Account::open(&output, args.prices)),
    };
    let work = |project| run_project(&setup, project);
    let mut failed = None;
    for is_again in [false, true] {
        let tasks: Vec<(String, &Project)> = projects.iter().map(|p| (p.name.clone(), p)).collect();
        let left = tasks.iter().filter(|(name, _)| !checkpoint.done.contains_key(name)).count();
        if is_again && (left == 0 || left == projects.len()) {
            break;
        }
        if is_again {
            println!("{left} project(s) failed, and are tried once more.");
        }
        checkpoint.finish(tasks, args.concurrency, work, describe).await?;
        failed = checkpoint.done.values().rfind(|result| !result.finished).cloned();
        checkpoint.done.retain(|_, result| result.finished);
    }
    let left = report(&args.python, &folder, &projects, &checkpoint, &identity, &setup).await?;
    let Some(failed) = failed.filter(|_| left > 0) else { return Ok(()) };
    let why = reason(failed.error.as_deref().unwrap_or("unknown"));
    Err(Error::new(format!(
        "{left} of {} projects could not be reviewed. The last one was {}: {why} To try them again, go on.",
        projects.len(),
        failed.name
    )))
}

/// Services wrap what they have to say in JSON.
fn reason(error: &str) -> String {
    let said = error.find('{').and_then(|at| Some((at, parse_json(&error[at..]).ok()?.0)));
    let text = match said.as_ref().and_then(|(at, body)| Some((at, body["error"]["message"].as_str()?))) {
        Some((at, message)) => format!("{}{message}", &error[..*at]),
        None => error.to_owned(),
    };
    let text: String = text.trim_start_matches("error: ").chars().take(300).collect();
    if text.ends_with(['.', '!', '?']) { text } else { text + "." }
}

/// Has the results scored. Gives the number of projects that are missing.
async fn report(
    python: &str,
    folder: &Path,
    projects: &[Project],
    checkpoint: &Checkpoint<CaseResult>,
    identity: &Value,
    setup: &Setup<'_>,
) -> Result<usize> {
    let done: Vec<&CaseResult> = projects.iter().filter_map(|p| checkpoint.done.get(&p.name)).collect();
    let left = projects.len() - done.len();
    let usage = setup.account.so_far();
    println!("\nScoring with RealVuln's own program.");
    let score = match done.is_empty() {
        true => Err(Error::new("Nothing is done yet.")),
        false => score(python, folder, &setup.output.join(HAND_IN), setup.slug, projects).await,
    };
    let summary = json!({
        "generatedAt": now(),
        "promptVersion": PROMPT_VERSION,
        "rulesVersion": RULES_VERSION,
        "notes": notes(identity),
        "fingerprint": identity,
        "benchmark": setup.benchmark.versions,
        "slug": setup.slug,
        "projects": projects.len(),
        "unfinished": left,
        "usage": usage,
        "cost": usage.cost(setup.prices),
        "score": score.as_ref().ok(),
        "scoreError": score.as_ref().err().map(ToString::to_string),
        "results": done,
    });
    let path = setup.output.join("summary.json");
    write_json(&path, &summary)?;
    if let Ok(score) = &score {
        print(score);
    }
    let cost = usage.cost(setup.prices).map(|cost| format!(", ${cost:.2}")).unwrap_or_default();
    println!("{} questions ({} declined), {} tokens{cost}", usage.questions, usage.declined, usage.tokens());
    println!("Saved the summary to {}", path.display());
    if left == 0 { score.map(|_| 0) } else { Ok(left) }
}

fn print(score: &Score) {
    let share = |good: u64, all: u64| 100.0 * good as f64 / all.max(1) as f64;
    let show = |label: &str, c: &Counts| {
        println!(
            "{label}: F3 {:.1}, found {} of {} flaws ({:.0}%), {:.0}% of the reports are right",
            c.f3,
            c.found,
            c.found + c.missed,
            share(c.found, c.found + c.missed),
            share(c.found, c.found + c.wrong)
        );
    };
    show("All projects", &score.all);
    if let Some(fresh) = &score.fresh {
        show("Without the projects that WaySafe was improved with", fresh);
    }
    for r in &score.rankings {
        let own = r.rows.iter().find(|row| row.own).map_or(0.0, |row| row.f3);
        println!(
            "{} ranking of {}: place {} of {} (F3 {own:.1})",
            r.label, score.ranking_from, r.place, r.of
        );
    }
}

async fn run_project(setup: &Setup<'_>, project: &Project) -> CaseResult {
    let started = Instant::now();
    let own = Arc::new(Mutex::new(Usage::default()));
    let mut result = CaseResult {
        name: project.name.clone(),
        language: project.language,
        finished: false,
        error: None,
        stop_reason: String::new(),
        findings: 0,
        usage: Usage::default(),
        duration_ms: 0,
    };
    if let Err(e) = fill(setup, project, &own, started, &mut result).await {
        result.finished = false;
        result.error = Some(e.to_string());
    }
    result.usage = *own.lock().unwrap_or_else(PoisonError::into_inner);
    result.duration_ms = started.elapsed().as_millis() as u64;
    result
}

async fn fill(
    setup: &Setup<'_>,
    project: &Project,
    own: &Arc<Mutex<Usage>>,
    started: Instant,
    result: &mut CaseResult,
) -> Result<()> {
    let source = fetch(project, setup.cache).await?;
    let mut options = setup.options.clone();
    options.scan.target = text(&source);
    options.scan.output_dir = text(&setup.output.join("case-runs").join(&project.name));
    let mut providers = Providers::connect(&options, &process_environment)?;
    providers.researcher = Box::new(Counted {
        provider: providers.researcher,
        own: Arc::clone(own),
        account: Arc::clone(&setup.account),
    });
    let report = research(&options, &providers, &|_, _| {}).await?.report;
    let model = report.model.as_ref().ok_or_else(|| Error::new("The report names no model."))?;
    result.stop_reason.clone_from(&model.stop_reason);
    if report.run_status == RunStatus::Failed {
        return Err(Error::new(model.stop_reason.clone()));
    }

    let handed_in = as_semgrep(&report.findings);
    result.findings = handed_in["results"].as_array().map_or(0, Vec::len) as u64;
    let usage = *own.lock().unwrap_or_else(PoisonError::into_inner);
    let mut metrics = json!({
        "model": options.model,
        "repo": project.name,
        "run_id": 1,
        "input_tokens": usage.input_tokens,
        "output_tokens": usage.output_tokens,
        "total_tokens": usage.tokens(),
        "wall_clock_seconds": started.elapsed().as_secs(),
        "exit_status": "success",
        "prompt_version": format!("waysafe-{PROMPT_VERSION}"),
        "reasoning_effort": options.endpoint.reasoning.map_or("", |level| level.as_str()),
    });
    if let Some(cost) = usage.cost(setup.prices) {
        metrics["cost_usd"] = json!(cost);
    }
    if let (Some(metrics), Some(versions)) = (metrics.as_object_mut(), setup.benchmark.versions.as_object()) {
        metrics.extend(versions.clone());
    }
    // Any other JSON file here would count as a second run without a finding.
    let folder = setup.output.join(HAND_IN).join(&project.name).join(setup.slug);
    write_json(&folder.join("run-1.metrics.json"), &metrics)?;
    write_json(&folder.join("results.json"), &handed_in)?;
    result.finished = true;
    Ok(())
}

fn describe(r: &CaseResult) -> String {
    let seconds = r.duration_ms / 1000;
    if !r.finished {
        return format!(
            "{}: FAILED ({seconds} s): {}",
            r.name,
            reason(r.error.as_deref().unwrap_or("unknown"))
        );
    }
    let declined = match r.usage.declined {
        0 => String::new(),
        n => format!(", {n} of {} questions declined", r.usage.questions),
    };
    format!("{}: {} findings, {} tokens{declined} ({seconds} s)", r.name, r.findings, r.usage.tokens())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_model_gives_the_entry_its_name() {
        let version = TOOL_VERSION.rsplit_once('.').unwrap().0;
        assert_eq!(usual_slug("claude-haiku-5-5"), format!("waysafe-v{version}-claude-haiku-5-5"));
        assert_eq!(usual_slug("A/b:medium"), format!("waysafe-v{version}-a-b-medium"));
        let refused = r#"error: Anthropic request failed (400): {"type":"error","error":{"type":"x","message":"Your credit balance is too low."}}"#;
        assert_eq!(reason(refused), "Anthropic request failed (400): Your credit balance is too low.");
        assert_eq!(reason("git fetch failed: {no"), "git fetch failed: {no.");
        assert_eq!(
            (prices("0.1, 0.5"), prices("0.1").is_err(), prices("a,1").is_err()),
            (Ok((0.1, 0.5)), true, true)
        );
    }
}
