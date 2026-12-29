use std::fs;
use std::num::NonZeroUsize;
use std::path::Path;
use std::time::Duration;

use waysafe_core::documents::{Document, open};
use waysafe_core::paths::validate_target;
use waysafe_core::types::{Finding, JudgeSummary, ScanReport};
use waysafe_core::{Error, Result, known};
use waysafe_runtime::environment::changed_since;
use waysafe_runtime::model::endpoint::{
    Endpoint, EndpointOptions, ProviderName, Reasoning, process_environment,
};
use waysafe_runtime::model::profile::Limits;
use waysafe_runtime::research::{
    JUDGE_KEY, JudgeOptions, Providers, ResearchOptions, SECOND_JUDGE_KEY, research,
};
use waysafe_runtime::review::{ANY_WEAKNESS, CHECKED, CHECKED_IN_HUNT, Kept, Part, ReviewOptions};

use crate::scan::{SourceArgs, positive};

#[derive(clap::Args)]
#[command(group = clap::ArgGroup::new("what").args(["review", "recheck"]))]
pub struct Args {
    #[command(flatten)]
    source: SourceArgs,
    /// Provider model identifier
    #[arg(long, value_name = "name", allow_hyphen_values = true)]
    model: String,
    /// anthropic, anthropic-compatible, openai, openai-compatible, gemini
    #[arg(long, value_name = "name", default_value = "openai-compatible", allow_hyphen_values = true)]
    provider: String,
    /// Override the provider API base URL
    #[arg(long, value_name = "url", allow_hyphen_values = true)]
    base_url: Option<String>,
    /// How much the model thinks: low, medium or high. The service decides without it
    #[arg(long, value_name = "level")]
    reasoning: Option<String>,
    /// Model agent manifest name
    #[arg(long, value_name = "name", default_value = "security-researcher", allow_hyphen_values = true)]
    agent: String,
    /// Additional research objective
    #[arg(long, value_name = "text", allow_hyphen_values = true)]
    prompt: Option<String>,
    /// Review this many of the most likely files one by one, without tools
    #[arg(long, value_name = "files")]
    review: Option<usize>,
    /// Review every file for every kind of weakness, without tools. For small projects
    #[arg(long, conflicts_with_all = ["review", "cwe"])]
    audit: bool,
    /// With --audit: only the files that have changed since this commit or branch. What is not
    /// committed does not count
    #[arg(long, value_name = "commit", requires = "audit")]
    changed_since: Option<String>,
    /// With --audit: only this many files, the most likely ones first
    #[arg(long, value_name = "number", requires = "audit")]
    max_files: Option<NonZeroUsize>,
    /// Kinds of weakness to review for, as CWE numbers. All kinds without it
    #[arg(long, value_name = "list", value_delimiter = ',', value_parser = crate::map::cwe, requires = "what")]
    cwe: Vec<u32>,
    /// A second opinion: this model judges the findings of an earlier report, without a new
    /// review. Whose quotes are not in the code any more are rejected
    #[arg(long, value_name = "report", conflicts_with_all = ["audit", "judge", "judge_model", "judge_provider", "judge_base_url", "second_judge_model"])]
    recheck: Option<String>,
    /// Only this finding of --recheck. Can be repeated
    #[arg(long, value_name = "id", requires = "recheck")]
    finding: Vec<String>,
    /// With --recheck: only what the judge of that report has not confirmed. The new report
    /// keeps what it said, and this model is its second judge
    #[arg(long, requires = "recheck", conflicts_with = "finding")]
    unconfirmed: bool,
    /// Look for flaws that nobody has reported yet: two questions for each file instead of
    /// one, with what the project has fixed before as a hint, and more findings are judged
    #[arg(long, requires = "review")]
    hunt: bool,
    /// Flaws of this project that are public already, as a JSON list, as a hint for --hunt
    #[arg(long, value_name = "path", requires = "hunt")]
    earlier_flaws: Option<String>,
    /// For a large project: chooses the files for --review in rounds and has every finding
    /// judged. No limit but yours: --max-total-tokens then holds for the judge as well. If it
    /// is interrupted, the same command with the same output folder goes on where it was
    #[arg(long, requires = "review")]
    large: bool,
    /// Filter SARIF output to judge-confirmed or validated findings only
    #[arg(long)]
    confirmed_only: bool,
    /// Allow a plain-HTTP provider endpoint (source and key travel unencrypted)
    #[arg(long)]
    allow_insecure_http_base_url: bool,
    /// Print each step as it begins
    #[arg(long)]
    progress: bool,
    /// Omit source excerpts from the audit transcript
    #[arg(long)]
    redact_transcript: bool,
    /// Run an adversarial model judge over triaged candidates (advisory only)
    #[arg(long)]
    judge: bool,
    /// Use a separate model identifier for the adversarial judge (implies --judge)
    #[arg(long, value_name = "name", allow_hyphen_values = true)]
    judge_model: Option<String>,
    /// Use a separate provider for the adversarial judge (implies --judge)
    #[arg(long, value_name = "name", allow_hyphen_values = true)]
    judge_provider: Option<String>,
    /// Override the API base URL for the adversarial judge provider
    #[arg(long, value_name = "url", allow_hyphen_values = true)]
    judge_base_url: Option<String>,
    /// The same as --reasoning, for a judge with a service of its own
    #[arg(long, value_name = "level")]
    judge_reasoning: Option<String>,
    /// The judge checks only this many findings, the most important ones first
    #[arg(long, value_name = "number")]
    max_judged: Option<NonZeroUsize>,
    /// Another model judges what the first judge has rejected, left open or not reached, and
    /// what it confirms is reported as well (implies --judge)
    #[arg(long, value_name = "name", allow_hyphen_values = true)]
    second_judge_model: Option<String>,
    /// The provider of the second judge, if it is not that of --provider
    #[arg(long, value_name = "name", allow_hyphen_values = true, requires = "second_judge_model")]
    second_judge_provider: Option<String>,
    /// Override the API base URL for the second judge
    #[arg(long, value_name = "url", allow_hyphen_values = true, requires = "second_judge_model")]
    second_judge_base_url: Option<String>,
    /// The same as --reasoning, for a second judge with a service of its own
    #[arg(long, value_name = "level", requires = "second_judge_model")]
    second_judge_reasoning: Option<String>,
    /// Override the model agent turn limit
    #[arg(long, value_name = "number", allow_hyphen_values = true)]
    max_turns: Option<String>,
    /// Override the model agent tool-call limit
    #[arg(long, value_name = "number", allow_hyphen_values = true)]
    max_tool_calls: Option<String>,
    /// Override the model agent total token limit
    #[arg(long, value_name = "number", allow_hyphen_values = true)]
    max_total_tokens: Option<String>,
    /// Override the model agent wall-time limit in minutes
    #[arg(long, value_name = "number", allow_hyphen_values = true)]
    max_wall_minutes: Option<String>,
}

/// A review of a large project ends when it is done. This only ends one that hangs.
pub const A_DAY: Duration = Duration::from_secs(24 * 60 * 60);

fn provider(name: &str, flag: &str) -> Result<ProviderName> {
    let names = ProviderName::ALL.map(ProviderName::as_str).join(", ");
    ProviderName::parse(name).ok_or_else(|| Error::new(format!("{flag} must be one of: {names}.")))
}

/// A count. `1.5` turns would end a run early without a word.
fn count(raw: Option<&String>, flag: &str) -> Result<Option<u64>> {
    let Some(raw) = raw else { return Ok(None) };
    let value = positive(raw, flag)?;
    if value.fract() != 0.0 {
        return Err(Error::new(format!("{flag} must be a whole number.")));
    }
    Ok(Some(value as u64))
}

/// An empty text counts as not given.
fn given(text: Option<String>) -> Option<String> {
    text.filter(|t| !t.is_empty())
}

/// What a reviewer has submitted, as it was before anybody checked it, and what the judge has
/// said about it.
fn submitted(path: &str, ids: &[String]) -> Result<(Vec<Finding>, Option<Kept>)> {
    let refused = |e: String| Error::new(format!("Cannot read the report {path}: {e}"));
    let text = fs::read_to_string(path).map_err(|e| refused(e.to_string()))?;
    let Document::Report(report) = open(&text).map_err(|e| refused(e.to_string()))?.document else {
        return Err(refused("it is not a report of this version".to_owned()));
    };
    let ScanReport { agents, findings, judges, model, .. } = *report;
    let kept = Kept::of(findings, judges, model);
    let mut all: Vec<Finding> = agents.into_iter().flat_map(|agent| agent.findings).collect();
    if let Some(id) = ids.iter().find(|id| all.iter().all(|f| f.id != **id)) {
        return Err(refused(format!("it has no finding {id}")));
    }
    all.retain(|f| ids.is_empty() || ids.contains(&f.id));
    if all.is_empty() { Err(refused("it has no findings".to_owned())) } else { Ok((all, kept)) }
}

/// What a review looks for, in words.
fn weakness(cwes: &[u32], prompt: Option<&str>) -> String {
    let mut out = if cwes.is_empty() {
        ANY_WEAKNESS.to_owned()
    } else {
        cwes.iter().map(|cwe| format!("CWE-{cwe}")).collect::<Vec<_>>().join(", ")
    };
    if let Some(prompt) = prompt.filter(|p| !p.is_empty()) {
        out.push_str(&format!("\nThe owner adds: {prompt}"));
    }
    out
}

pub async fn run(args: Args) -> Result<()> {
    let researcher = provider(&args.provider, "--provider")?;
    let judge_provider = given(args.judge_provider);
    let judge_provider = judge_provider.map(|name| provider(&name, "--judge-provider")).transpose()?;
    let judge_model = given(args.judge_model);
    let judge_base_url = given(args.judge_base_url);
    let judge_reasoning = args.judge_reasoning.as_deref().map(Reasoning::parse).transpose()?;
    let second_model = given(args.second_judge_model);
    let second_provider = given(args.second_judge_provider);
    let second_provider =
        second_provider.map(|name| provider(&name, "--second-judge-provider")).transpose()?;
    let second_base_url = given(args.second_judge_base_url);
    let second_reasoning = args.second_judge_reasoning.as_deref().map(Reasoning::parse).transpose()?;
    let mut scan = args.source.options()?;
    scan.sarif_confirmed_only = args.confirmed_only;
    scan.redact_tool_outputs = args.redact_transcript;

    let known_flaws = args.earlier_flaws.as_deref().map(known::read).transpose()?.unwrap_or_default();
    let earlier = args.recheck.as_deref().map(|path| submitted(path, &args.finding)).transpose()?;
    let is_recheck = earlier.is_some();
    let (earlier, mut kept) = earlier.unzip();
    if args.unconfirmed {
        let first = kept.iter().flatten().next().map(|k| &k.judges);
        let first = first.ok_or_else(|| {
            Error::new(
                "No judge has looked at this report yet. Leave --unconfirmed out to have all of it judged.",
            )
        })?;
        if first.model.as_ref() == Some(&args.model) {
            return Err(Error::new(format!(
                "{} was the first judge of this report. The second one has to be another model.",
                args.model
            )));
        }
    } else {
        kept = None;
    }
    let is_judged = !args.unconfirmed
        && (args.judge
            || judge_model.is_some()
            || judge_provider.is_some()
            || second_model.is_some()
            || is_recheck);
    if args.max_judged.is_some() && !is_judged {
        return Err(Error::new("--max-judged is for a judge. Add --judge."));
    }
    let part = Part {
        only: match args.changed_since.as_deref().filter(|since| !since.is_empty()) {
            // Refused by its name, before git looks at it.
            Some(since) => Some(changed_since(Path::new(&validate_target(&scan.target)?), since).await?),
            None => None,
        },
        most: args.max_files.map(NonZeroUsize::get),
    };
    // The judge's address needs saying only if it may be another one.
    let has_own_judge = is_judged && (judge_provider.is_some() || judge_base_url.is_some());
    let has_second_judge = second_model.is_some();
    let mut options = ResearchOptions {
        wrap_up: Some(waysafe_runtime::research::WRAP_UP),
        map: None,
        review: args.review.or((args.audit || is_recheck).then_some(1)).map(|files| ReviewOptions {
            audit: args.audit,
            part: part.clone(),
            files: files.max(1),
            large: args.large,
            weakness: weakness(&args.cwe, args.prompt.as_deref()),
            cwes: args.cwe.clone(),
            earlier,
            kept: kept.flatten(),
            hunt: args.hunt,
            known_flaws: known_flaws.clone(),
        }),
        scan,
        endpoint: EndpointOptions {
            provider: researcher,
            api_key: None,
            base_url: given(args.base_url),
            allow_insecure_http: args.allow_insecure_http_base_url,
            reasoning: args.reasoning.as_deref().map(Reasoning::parse).transpose()?,
        },
        model: args.model,
        agent: given(Some(args.agent)),
        prompt: given(args.prompt),
        limits: Limits::default(),
        judge: is_judged.then(|| JudgeOptions {
            provider: judge_provider,
            model: judge_model,
            base_url: judge_base_url,
            api_key: process_environment(JUDGE_KEY),
            reasoning: judge_reasoning,
            max_findings: args.max_judged.map(NonZeroUsize::get).or(args
                .review
                .filter(|_| !args.large)
                .map(|_| if args.hunt { CHECKED_IN_HUNT } else { CHECKED })),
            ..JudgeOptions::default()
        }),
        second_judge: match second_model {
            // Then the model of this command is the second judge.
            None => args.unconfirmed.then(JudgeOptions::default),
            Some(model) => Some(JudgeOptions {
                provider: second_provider,
                model: Some(model),
                base_url: second_base_url,
                api_key: process_environment(SECOND_JUDGE_KEY),
                reasoning: second_reasoning,
                ..JudgeOptions::default()
            }),
        },
        shared_max_total_tokens: None,
        total_wall_time: None,
    };
    let (endpoint, [judge, second]) = options.endpoints(&process_environment)?;
    let (judge, second) = (judge.filter(|_| has_own_judge), second.filter(|_| has_second_judge));
    announce(&endpoint, [judge.as_ref(), second.as_ref()], &options);

    options.limits = Limits {
        max_turns: count(args.max_turns.as_ref(), "--max-turns")?,
        max_tool_calls: count(args.max_tool_calls.as_ref(), "--max-tool-calls")?,
        max_total_tokens: count(args.max_total_tokens.as_ref(), "--max-total-tokens")?,
        max_wall_time_ms: args
            .max_wall_minutes
            .map(|raw| positive(&raw, "--max-wall-minutes"))
            .transpose()?
            .map(|minutes| {
                Duration::try_from_secs_f64(minutes * 60.0).map_or(u64::MAX, |t| t.as_millis() as u64)
            }),
    };
    if args.large {
        // The judge checks every finding, so a limit has to hold for both.
        options.shared_max_total_tokens = options.limits.max_total_tokens;
        options.limits.max_total_tokens.get_or_insert(u64::MAX);
        options.limits.max_wall_time_ms.get_or_insert(A_DAY.as_millis() as u64);
    }
    let providers = Providers::connect(&options, &process_environment)?;
    let show = args.progress;
    let progress = |stage: &str, detail: &str| {
        if show {
            println!("[{stage}] {detail}");
        }
    };
    let result = research(&options, &providers, &progress).await?;

    let report = &result.report;
    crate::scan::print_status(report);
    if let Some(m) = &report.model {
        let text = |value: &Option<String>| value.clone().unwrap_or_default();
        println!("Provider/model: {}/{}", text(&m.provider), text(&m.model));
        let judged = |who: &str, j: &JudgeSummary| {
            println!(
                "{who}: {}/{} ({} confirmed, {} rejected, {} inconclusive)",
                text(&j.provider),
                text(&j.model),
                j.confirmed,
                j.rejected,
                j.inconclusive
            );
        };
        for (who, j) in [("Judge", &report.judges), ("Second judge", &report.second_judge)] {
            j.iter().for_each(|j| judged(who, j));
        }
        println!("Turns/tool calls: {}/{}", m.turns, m.tool_calls);
        println!("Stop reason: {}", m.stop_reason);
    }
    println!("Candidates submitted: {}", report.agents.first().map_or(0, |a| a.findings.len()));
    crate::scan::print_paths(&result.paths, result.sarif.as_deref());
    let redacted = if options.scan.redact_tool_outputs { " (redacted)" } else { "" };
    println!("Transcript: {}{redacted}", result.transcript.display());
    if result.can_go_on {
        println!(
            "Some questions are open. The same command with the same output folder goes on where it was, up to its limit."
        );
    }
    Ok(())
}

/// Says where the source goes before it goes there.
pub fn announce(endpoint: &Endpoint, judges: [Option<&Endpoint>; 2], options: &ResearchOptions) {
    println!(
        "Model research will send source excerpts and tool output to {} ({}//, provider \"{}\").",
        endpoint.host,
        endpoint.protocol(),
        endpoint.provider.as_str()
    );
    let who =
        [("Adversarial judge", options.judge.as_ref()), ("Second judge", options.second_judge.as_ref())];
    for ((who, own), judge) in who.into_iter().zip(judges) {
        let Some(judge) = judge else { continue };
        println!(
            "{who} will send source excerpts to {} ({}//, provider \"{}\", model \"{}\").",
            judge.host,
            judge.protocol(),
            own.and_then(|j| j.provider).unwrap_or(judge.provider).as_str(),
            own.and_then(|j| j.model.as_ref()).unwrap_or(&options.model)
        );
    }
    if endpoint.insecure_http || judges.iter().flatten().any(|j| j.insecure_http) {
        println!("WARNING: an endpoint uses plain HTTP; source code and the API key travel unencrypted.");
    }
    println!();
}
