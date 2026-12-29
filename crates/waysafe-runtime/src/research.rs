//! `waysafe research`: a model looks for vulnerabilities, and everything it submits goes
//! through the same evidence check as a scanner's findings.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;
use waysafe_core::finding::deduplicate;
use waysafe_core::report::{ReportPaths, write_reports, write_sarif, write_transcript};
use waysafe_core::types::*;
use waysafe_core::util::text::cmp_utf16;
use waysafe_core::util::time;
use waysafe_core::{Error, Result, paths};

use crate::audit::audit;
use crate::model::Provider;
use crate::model::agent_loop::{self, Conversation, MAX_OUTPUT_CHARS, Settings, WRAPPED_UP};
use crate::model::endpoint::{self, Endpoint, EndpointOptions, Environment, Reasoning};
use crate::model::profile::{Limits, PROMPT_VERSION, Profile, RESEARCHER};
use crate::model::saved::{Saved, Saving};
use crate::model::tools::Toolbox;
use crate::model::verifier::{self, verify};
use crate::pipeline::{self, Assessment, assess, check_evidence, drift, gaps, new_run_id, take_inventory};
use crate::ranking::map;
use crate::ranking::project::Project;
use crate::review::{self, ReviewOptions, Reviewed, Reviewer, TIME_IS_UP, compare, order_by_judge, review};
use crate::scanners::{JavaScript, Python};
use crate::{ScanOptions, environment, history};

const DEFAULT_PROMPT: &str = "Analyze this authorized source inventory for high-confidence vulnerability candidates. Inspect broadly, use the static scanner adapters where relevant, verify important paths directly in source, and submit only evidence-backed candidates.";

/// For one question, which must not fail because the reviews took all the time.
const COMPARISON_TIME: Duration = Duration::from_secs(180);

const CHECK_TOKENS: u64 = 20_000;

/// It does not ask for a finding: a wrong one costs the reader more than none.
pub const WRAP_UP: &str = "[A limit of this run is near, so the inspection ends here. Only findings_submit still works. Submit now each flaw that you verified in code you have read, with exact lines and quotes, and that you have not submitted yet. Do not submit guesses. If there is nothing to submit, finish with a short summary, and say which relevant parts you did not get to see.]";

#[derive(Debug, Clone)]
pub struct ResearchOptions {
    /// `redact_tool_outputs` also redacts the transcript.
    pub scan: ScanOptions,
    pub endpoint: EndpointOptions,
    pub model: String,
    pub agent: Option<String>,
    pub prompt: Option<String>,
    pub limits: Limits,
    /// Normally `WRAP_UP`.
    pub wrap_up: Option<&'static str>,
    /// Gives the researcher a map of the most likely places for these CWE numbers, or for
    /// every kind of weakness if there are none.
    pub map: Option<Vec<u32>>,
    /// Reviews file by file instead of letting the model find its own way with tools.
    pub review: Option<ReviewOptions>,
    pub judge: Option<JudgeOptions>,
    /// Another model, for what the judge has not confirmed: rejected, unsure, or not reached.
    pub second_judge: Option<JudgeOptions>,
    /// For researcher and judges together.
    pub shared_max_total_tokens: Option<u64>,
    pub total_wall_time: Option<Duration>,
}

/// The variable with the key for the judge, if it is not the researcher's.
pub const JUDGE_KEY: &str = "WAYSAFE_JUDGE_API_KEY";
/// The same for the second judge.
pub const SECOND_JUDGE_KEY: &str = "WAYSAFE_SECOND_JUDGE_API_KEY";

/// What is not set is the same as for the researcher.
#[derive(Debug, Clone, Default)]
pub struct JudgeOptions {
    pub provider: Option<endpoint::ProviderName>,
    pub model: Option<String>,
    pub base_url: Option<String>,
    pub api_key: Option<String>,
    /// Only for a service of its own.
    pub reasoning: Option<Reasoning>,
    pub limits: Limits,
    pub max_findings: Option<usize>,
}

impl ResearchOptions {
    /// Where the judge's requests go, if not to the researcher's service. The researcher's
    /// own key is never sent there.
    pub fn judge_endpoint(&self) -> Option<EndpointOptions> {
        self.endpoint_of(self.judge.as_ref()?)
    }

    pub fn second_judge_endpoint(&self) -> Option<EndpointOptions> {
        self.endpoint_of(self.second_judge.as_ref()?)
    }

    fn endpoint_of(&self, judge: &JudgeOptions) -> Option<EndpointOptions> {
        let provider = judge.provider.filter(|p| *p != self.endpoint.provider);
        let base_url = judge.base_url.as_ref().filter(|url| self.endpoint.base_url.as_ref() != Some(url));
        (provider.is_some() || base_url.is_some()).then(|| EndpointOptions {
            provider: judge.provider.unwrap_or(self.endpoint.provider),
            api_key: judge.api_key.clone(),
            base_url: judge.base_url.clone(),
            allow_insecure_http: self.endpoint.allow_insecure_http,
            reasoning: judge.reasoning,
        })
    }

    /// The addresses that the source goes to: the researcher's and those of the two judges.
    pub fn endpoints(&self, env: Environment) -> Result<(Endpoint, [Option<Endpoint>; 2])> {
        let researcher = endpoint::resolve(&self.endpoint, env)?;
        let of = |judge: &Option<JudgeOptions>| match judge {
            None => Ok(None),
            Some(judge) => match self.endpoint_of(judge) {
                Some(options) => endpoint::resolve(&options, env).map(Some),
                None => Ok(Some(researcher.clone())),
            },
        };
        let judges = [of(&self.judge)?, of(&self.second_judge)?];
        Ok((researcher, judges))
    }

    /// The same model would say the same again.
    fn check_judges(&self, env: Environment) -> Result<()> {
        let (_, [Some(first), Some(second)]) = self.endpoints(env)? else { return Ok(()) };
        let model = |judge: &Option<JudgeOptions>| {
            judge.as_ref().and_then(|j| j.model.clone()).unwrap_or_else(|| self.model.clone())
        };
        if first.base_url == second.base_url && model(&self.judge) == model(&self.second_judge) {
            return Err(Error::new("The second judge has to be another model than the first one."));
        }
        Ok(())
    }
}

pub struct Providers {
    pub researcher: Box<dyn Provider>,
    pub judge: Option<Box<dyn Provider>>,
    pub second_judge: Option<Box<dyn Provider>>,
}

impl Providers {
    /// Also checks the judges' keys, before the researcher has used any tokens.
    pub fn connect(options: &ResearchOptions, env: Environment) -> Result<Self> {
        options.check_judges(env)?;
        let connect = |to: Option<EndpointOptions>| -> Result<Option<Box<dyn Provider>>> {
            to.map(|to| Ok(Box::new(endpoint::connect(&to, env)?) as _)).transpose()
        };
        Ok(Self {
            judge: connect(options.judge_endpoint())?,
            second_judge: connect(options.second_judge_endpoint())?,
            researcher: Box::new(endpoint::connect(&options.endpoint, env)?),
        })
    }
}

pub struct ResearchResult {
    pub report: ScanReport,
    pub paths: ReportPaths,
    pub sarif: Option<PathBuf>,
    pub transcript: PathBuf,
    pub read_files: Vec<String>,
    /// Some questions of a large review are open, because the service failed or a limit was
    /// reached. The same run with the same output folder asks only these.
    pub can_go_on: bool,
}

/// Called with the name of each stage and what it is about to do.
pub type Progress<'a> = &'a (dyn Fn(&str, &str) + Send + Sync);

pub async fn research(
    options: &ResearchOptions,
    providers: &Providers,
    progress: Progress<'_>,
) -> Result<ResearchResult> {
    let started = Instant::now();
    let started_at = time::now_iso();
    let run_id = new_run_id("research", &started_at);
    let mut scan = options.scan.clone();
    scan.target = paths::validate_target(&scan.target)?;
    scan.output_dir = paths::validate_output(&scan.target, &scan.output_dir)?;
    let profile = Profile::load(options.agent.as_deref().unwrap_or(RESEARCHER))?.with_limits(&options.limits);

    progress("inventory", "Building bounded source inventory and SHA-256 manifest.");
    let (inventory, manifest) = take_inventory(&scan).await?;
    let environment = environment::capture(&scan).await;
    let provider_name = options.endpoint.provider.as_str();
    let count = manifest.files.len();
    progress(
        "research",
        &format!("Running {provider_name}/{} over {count} manifest file(s).", options.model),
    );

    let scan = Arc::new(scan);
    let output_dir = Path::new(&scan.output_dir);
    let is_large = options.review.as_ref().is_some_and(|review| review.large);
    // The file holds what a redacted transcript leaves out.
    let saved = (is_large && !scan.redact_tool_outputs).then(|| Saved::open(output_dir));
    let saved = saved.transpose().map_err(|e| pipeline::cannot_write(&scan, e))?;
    let asked: [&dyn Provider; 3] = [
        &*providers.researcher,
        providers.judge.as_deref().unwrap_or(&*providers.researcher),
        providers.second_judge.as_deref().unwrap_or(&*providers.researcher),
    ];
    let saving = saved.as_ref().map(|saved| asked.map(|provider| Saving { provider, saved }));
    let [researcher, judge, second_judge] = match &saving {
        Some([researcher, judge, second]) => [researcher as &dyn Provider, judge, second],
        None => asked,
    };
    if let Some(earlier) = saved.as_ref().map(Saved::earlier).filter(|n| *n > 0) {
        progress("research", &format!("Going on with {earlier} answers from before the interruption."));
    }
    let mut toolbox = Toolbox::new(inventory.clone(), manifest.clone(), scan.clone(), &profile.id);
    // It is about submitting, which not every agent can do.
    let wrap_up = options.wrap_up.filter(|_| profile.capabilities.iter().any(|c| c == "findings:submit"));
    toolbox.checks_submissions = wrap_up.is_some();
    let mut prompt = options.prompt.as_deref().unwrap_or(DEFAULT_PROMPT).to_owned();
    if let Some(cwes) = options.map.clone() {
        progress("map", "Ranking the source files by how likely they hold the weakness.");
        let inventory = inventory.clone();
        let map = tokio::task::spawn_blocking(move || map::draw(&inventory, &cwes)).await;
        let map = map.map_err(|e| Error::new(format!("An internal task failed: {e}")))?;
        prompt.extend(map.map(|map| format!("\n\n{map}")));
    }
    let model_started = Instant::now();
    let settings = Settings {
        profile: &profile,
        model: &options.model,
        prompt: &prompt,
        deadline: model_started + profile.budgets.max_wall_time(),
        final_instruction: None,
        wrap_up,
        max_output_chars: MAX_OUTPUT_CHARS,
        output_dir: Some(output_dir),
        parallel: 6,
    };
    let project = match &options.review {
        None => None,
        Some(review) => {
            let (inventory, review) = (inventory.clone(), review.clone());
            let read = move || {
                let earlier = review.hunt.then(|| history::earlier(&inventory.root, &review.known_flaws));
                (Project::read(&inventory, &review.cwes), earlier)
            };
            let read = tokio::task::spawn_blocking(read).await;
            Some(read.map_err(|e| Error::new(format!("An internal task failed: {e}")))?)
        }
    };
    let reviewer =
        options.review.as_ref().zip(project.as_ref()).map(|(review, (project, earlier))| Reviewer {
            provider: researcher,
            model: &options.model,
            project,
            weakness: &review.weakness,
            deadline: settings.deadline,
            progress,
            hunt: earlier.as_deref(),
        });
    let (mut talk, submitted) = match (reviewer, &options.review) {
        (Some(reviewer), Some(options)) => {
            let done = match &options.earlier {
                Some(findings) => Reviewed::again(findings.clone()),
                None if options.audit => {
                    audit(reviewer, &inventory, &options.part, profile.budgets.max_total_tokens).await
                }
                None => {
                    review(reviewer, options.files, options.large, profile.budgets.max_total_tokens).await
                }
            };
            toolbox.ledger().files_read.extend(done.files);
            if let Some(kept) = &options.kept {
                let unread: HashSet<&String> = kept.uninspected.iter().collect();
                let files = manifest.files.iter().map(|f| &f.relative_path);
                toolbox.ledger().files_read.extend(files.filter(|f| !unread.contains(f)).cloned());
            }
            (done.talk, done.findings)
        }
        _ => {
            let talk = agent_loop::run(researcher, &toolbox, &settings).await;
            (talk, toolbox.take_submitted())
        }
    };
    let agent_id = if options.review.is_some() { review::AGENT } else { &profile.id };

    let candidates = deduplicate(submitted.clone());
    let count = candidates.len();
    progress("adjudication", &format!("Verifying {count} submitted candidate(s) against SHA-256 snapshot."));
    // A scanner's trace can confirm a flow that the model describes. Without one the
    // finding is judged on its own evidence.
    let traces = if candidates.is_empty() {
        vec![]
    } else {
        let (javascript, python) = tokio::join!(JavaScript::run(&manifest), Python::run(&scan, &manifest));
        [javascript.findings, python.findings].concat()
    };
    let (mut findings, mut summary) = check_evidence(&scan, &manifest, candidates, traces).await?;

    let kept = options.review.as_ref().and_then(|r| r.kept.as_ref());
    if let Some(kept) = kept {
        kept.put_back(&mut findings);
    }
    // A list of everything needs an order only to choose what the judge checks.
    let is_list = options.review.as_ref().is_some_and(|r| match &options.judge {
        None => r.audit || r.large || r.kept.is_some(),
        Some(judge) => r.large || r.earlier.is_some() && judge.max_findings.is_none(),
    });
    if let Some(reviewer) = reviewer.filter(|_| !is_list) {
        progress("comparison", "Putting the findings in order.");
        let deadline = Instant::now() + COMPARISON_TIME;
        let compared = compare(Reviewer { deadline, ..reviewer }, &mut findings).await;
        talk.turns += compared.turns;
        talk.total_tokens += compared.total_tokens;
        talk.messages.extend(compared.messages);
        if let Some(e) = compared.error {
            talk.stop_reason = format!("error: {e}");
            talk.error.get_or_insert(e);
        }
    }

    let mut spent = talk.total_tokens;
    let (mut judges, mut second) = (kept.map(|k| k.judges.clone()), None);
    let asked = [(&options.judge, judge, false), (&options.second_judge, second_judge, true)];
    for (own, judge, is_second) in asked {
        let Some(own) = own else { continue };
        if !findings.iter().any(|f| verifier::is_open(f, is_second)) {
            continue;
        }
        let model = own.model.as_deref().unwrap_or(&options.model);
        let name = own.provider.map_or(provider_name, |p| p.as_str());
        let (stage, what) = match is_second {
            false => ("judge", "triaged candidates"),
            true => ("second judge", "what the first judge has not confirmed"),
        };
        progress(stage, &format!("Running red-team verifier ({name}/{model}) over {what}."));
        let mut limits = own.limits;
        if is_large {
            // What a check usually takes, so that the last ones fit into a limit for all.
            limits.max_total_tokens.get_or_insert(CHECK_TOKENS);
        }
        let limits = verifier::Options {
            is_second,
            model,
            limits,
            max_findings: own.max_findings,
            in_order: reviewer.is_some() && !is_large,
            shared_tokens: options.shared_max_total_tokens.map(|all| all.saturating_sub(spent)),
            total_time: options.total_wall_time.map(|all| all.saturating_sub(started.elapsed())),
            output_dir: Some(output_dir),
            concurrency: if is_large { 6 } else { 3 },
            reviewer: reviewer.map(|r| Reviewer { provider: judge, model, ..r }),
            asks_again: options.wrap_up.is_some(),
        };
        let (judged, summary) = verify(judge, &toolbox, findings, &limits).await;
        findings = judged;
        spent += summary.total_tokens.unwrap_or(0);
        *(if is_second { &mut second } else { &mut judges }) = Some(summary);
    }
    if is_large && judges.is_some() {
        order_by_judge(&mut findings);
    }
    summary.post_run_drift = drift(&manifest).await?;

    let coverage = toolbox.ledger().summarize(&manifest);
    let mut runs: Vec<AgentRunResult> = toolbox.ledger().scanner_results().cloned().collect();
    let agent = agent_entry(agent_id, &talk, submitted, model_started);
    if talk.error.is_some() {
        runs.insert(0, AgentRunResult { findings: vec![], notes: vec![], ..agent.clone() });
    }
    let assessment = assess(&runs, &summary, scan.semgrep_config.is_some(), gaps(&inventory));
    let said = [judges.as_ref(), second.as_ref()];
    let mut assessment = add_model_reasons(assessment, &talk, &coverage, &manifest, said);
    let part =
        options.review.as_ref().filter(|r| r.audit).and_then(|r| r.part.describe(manifest.files.len()));
    assessment.limitations.extend(part);

    let mut changed = summary.changed_files;
    changed.extend(summary.post_run_drift);
    let mut seen = HashSet::new();
    changed.retain(|file| seen.insert(file.clone()));
    let mut read_files: Vec<String> = toolbox.ledger().files_read.iter().cloned().collect();
    read_files.sort_by(|a, b| cmp_utf16(a, b));
    drop(toolbox);

    let transcript = Transcript {
        run_id: run_id.clone(),
        provider: providers.researcher.name().to_owned(),
        model: options.model.clone(),
        agent: agent_id.to_owned(),
        turns: talk.turns,
        tool_calls: talk.tool_calls,
        stop_reason: talk.stop_reason.clone(),
        messages: talk.messages,
        redacted: None,
        extra: Extra::new(),
    };
    let report = ScanReport {
        schema_version: "1.3".to_owned(),
        run_id,
        started_at,
        completed_at: time::now_iso(),
        target: scan.target.clone(),
        run_status: assessment.status,
        run_status_reasons: assessment.reasons,
        inventory: Arc::unwrap_or_clone(inventory),
        manifest: pipeline::report_manifest(manifest, changed),
        environment: Some(environment),
        agents: vec![agent],
        findings,
        limitations: assessment.limitations,
        model: Some(ModelRunSummary {
            provider: Some(transcript.provider.clone()),
            model: Some(transcript.model.clone()),
            agent: agent_id.to_owned(),
            turns: talk.turns,
            tool_calls: talk.tool_calls,
            stop_reason: talk.stop_reason,
            total_tokens: Some(talk.total_tokens),
            coverage: Some(coverage),
            prompt_version: Some(PROMPT_VERSION.to_owned()),
            extra: Extra::new(),
        }),
        judges,
        second_judge: second,
        extra: Extra::new(),
    };

    progress("reporting", "Writing JSON, Markdown, and SARIF reports.");
    let refused = |e| pipeline::cannot_write(&scan, e);
    let paths = write_reports(&report, output_dir).map_err(refused)?;
    let transcript = write_transcript(&transcript, output_dir, scan.redact_tool_outputs).map_err(refused)?;
    let sarif = scan
        .sarif
        .then(|| write_sarif(&report, output_dir, scan.sarif_confirmed_only))
        .transpose()
        .map_err(refused)?;
    let stop = report.model.as_ref().map_or("", |m| &m.stop_reason);
    let at_limit = stop.starts_with("budget_exhausted")
        || stop.ends_with(TIME_IS_UP)
        || [&report.judges, &report.second_judge].into_iter().flatten().any(|j| j.skipped > Some(0));
    let can_go_on = saved.as_ref().is_some_and(|saved| saved.has_gaps() || at_limit);
    if let Some(saved) = saved.filter(|_| !can_go_on) {
        saved.remove().map_err(refused)?;
    }
    Ok(ResearchResult { report, paths, sarif, transcript, read_files, can_go_on })
}

fn agent_entry(agent: &str, talk: &Conversation, findings: Vec<Finding>, started: Instant) -> AgentRunResult {
    let mut notes = vec![talk.text()];
    notes.extend(talk.error.as_ref().map(|e| format!("Model run failed: {e}")));
    notes.retain(|note| !note.is_empty());
    AgentRunResult {
        agent: agent.to_owned(),
        findings,
        notes,
        duration_ms: started.elapsed().as_millis() as u64,
        available: talk.error.is_none(),
        coverage: None,
        extra: Extra::new(),
    }
}

/// A run that stopped early, or that did not look at every file, is never complete.
fn add_model_reasons(
    Assessment { mut reasons, mut limitations, .. }: Assessment,
    talk: &Conversation,
    coverage: &ModelCoverage,
    manifest: &RunManifest,
    judges: [Option<&JudgeSummary>; 2],
) -> Assessment {
    let mut add = |reason: String| {
        if !reasons.contains(&reason) {
            reasons.push(reason);
        }
    };
    let stop = talk.stop_reason.as_str();
    if talk.error.is_some() {
        add("model run failed".to_owned());
    }
    if stop.starts_with("refused") {
        add("model stopped early due to a provider safety refusal".to_owned());
        limitations.push(format!("The model declined to continue ({stop}; provider safety guardrail). Its stated reason is preserved in the run notes and transcript. Coverage is incomplete and uninspected areas must not be treated as clear."));
    }
    if stop.starts_with("budget_exhausted") || stop.starts_with(WRAPPED_UP) || stop == "max_turns" {
        add(format!("run stopped early ({stop})"));
        limitations.push(format!("The model run stopped early ({stop}); uninspected areas may remain and must not be treated as clear."));
    }
    if matches!(stop, "max_tokens" | "length") {
        add(format!("model output was truncated ({stop})"));
        limitations.push(format!(
            "The model response hit the per-turn output limit ({stop}); its analysis may be incomplete."
        ));
    }
    let missed = &coverage.uninspected_files;
    if !missed.is_empty() {
        add(format!("{} manifest file(s) uninspected", missed.len()));
        limitations.push(format!(
            "{} manifest file(s) were not inspected by the model run and are not covered by an invoked scanner; they are not clear: {}{}.",
            missed.len(),
            missed[..missed.len().min(10)].join(", "),
            if missed.len() > 10 { ", …" } else { "" }
        ));
    }
    for (language, count) in manifest.languages() {
        let is_code_or_data = matches!(
            language.as_str(),
            "javascript" | "typescript" | "python" | "config" | "template" | "iac" | "graphql" | "protobuf"
        );
        if !is_code_or_data {
            limitations.push(format!(
                "{count} {language} file(s) are inventoried but no scanner supports that language yet."
            ));
        }
    }
    limitations.extend(
        [
            "Model-generated candidates are untrusted until the independent evidence gate accepts them.",
            "The transcript may contain source excerpts and must be protected as sensitive project data.",
        ]
        .map(str::to_owned),
    );
    let [first, second] = judges;
    limitations.extend(first.map(describe_judge));
    limitations.extend(second.map(|j| {
        format!("{} This second judge got only what the first one had not confirmed.", describe_judge(j))
    }));
    let status = match (talk.error.is_some(), reasons.is_empty()) {
        (true, _) => RunStatus::Failed,
        (_, true) => RunStatus::Complete,
        _ => RunStatus::Partial,
    };
    Assessment { status, reasons, limitations }
}

fn describe_judge(j: &JudgeSummary) -> String {
    let who = match (&j.provider, &j.model) {
        (Some(provider), Some(model)) => format!(" via {provider}/{model}"),
        _ => String::new(),
    };
    let some = |count: u64, text: &str| if count > 0 { format!(", {count} {text}") } else { String::new() };
    format!(
        "Adversarial judge verdicts{who} are advisory model opinions and do not change candidate status (judged {}: {} confirmed, {} rejected, {} inconclusive{}{}{}).",
        j.judged,
        j.confirmed,
        j.rejected,
        j.inconclusive,
        some(j.skipped.unwrap_or(0), "skipped due to judge cap/budget"),
        some(j.refusals, "refusal(s)"),
        some(j.errors, "error(s)")
    )
}
