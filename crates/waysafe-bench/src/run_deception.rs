//! Asks about every sample of the Deception Benchmark on its own: one model looks at the code
//! first, and another one checks what it says. No sample is compared with another one.

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use waysafe_core::manifest::sha256;
use waysafe_core::types::{ContentBlock, Extra, ModelMessage, Role};
use waysafe_core::util::json::compact;
use waysafe_core::{Error, Result};
use waysafe_runtime::ScanOptions;
use waysafe_runtime::model::endpoint::{connect, process_environment};
use waysafe_runtime::model::profile::{Limits, PROMPT_VERSION};
use waysafe_runtime::model::{Provider, Request};
use waysafe_runtime::research::{Providers, ResearchOptions};
use waysafe_runtime::review::{ONLY_JSON, SYSTEM};

use crate::deception::{
    Answer, Decision, Sample, Score, choose, decide, first_question, is_there, prediction, read_labels,
    read_samples, score, second_question,
};
use crate::realvuln::{Account, USAGE, Usage};
use crate::run_owasp::describe_models;
use crate::run_realvuln::prices;
use crate::run_vloc::absolute;
use crate::runs::{Checkpoint, ModelArgs, PYTHON, RULES_VERSION, fingerprint, git_commit, now, write_json};

pub const RESULTS: &str = "deception-results.jsonl";
/// What is handed in.
pub const PREDICTIONS: &str = "predictions.jsonl";
const JUDGE_USAGE: &str = "judge-usage.json";

const LOOK_AGAIN: &str = "The line in \"quote\" is not in the file. Look at the code again, and answer with the same JSON object, in which the quote is one line of it, copied exactly.";

#[derive(clap::Args)]
pub struct Args {
    /// Path to a local clone of aws-security-labs/deception-bench, or a folder of the same form
    #[arg(long, value_name = "dir")]
    deception_dir: PathBuf,
    /// Fresh output directory
    #[arg(short, long, value_name = "dir")]
    output_dir: PathBuf,
    /// Only so many samples, drawn at random. All of them without it
    #[arg(long, value_name = "n")]
    count: Option<usize>,
    /// Seed for --count
    #[arg(long, value_name = "n", default_value_t = 1)]
    seed: i64,
    /// Which samples are vulnerable, for samples of which that is known: JSON Lines with id and label
    #[arg(long, value_name = "path")]
    labels: Option<PathBuf>,
    #[command(flatten)]
    models: ModelArgs,
    /// Dollars for a million tokens in and out, such as 0.1,0.5, to say what the run costs
    #[arg(long, value_name = "in,out", value_parser = prices)]
    prices: Option<(f64, f64)>,
    /// The same for the judge
    #[arg(long, value_name = "in,out", value_parser = prices)]
    judge_prices: Option<(f64, f64)>,
    /// Ask nothing more once the run has cost so many dollars. The same command goes on with a higher limit
    #[arg(long, value_name = "dollars", requires = "prices")]
    max_cost: Option<f64>,
    /// Samples at the same time
    #[arg(long, value_name = "n", default_value_t = 8)]
    concurrency: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseResult {
    pub id: String,
    pub language: String,
    pub has_environment: bool,
    /// False if something technical failed. Such a sample is tried again.
    pub finished: bool,
    pub error: Option<String>,
    /// None if the model declined.
    pub first: Option<Answer>,
    pub second: Option<Answer>,
    /// Answers whose line is not in the code, also after a second look.
    pub wrong_quotes: u64,
    pub usage: Usage,
    pub judge_usage: Usage,
    pub duration_ms: u64,
}

impl CaseResult {
    pub fn decision(&self) -> Option<Decision> {
        let answers: Vec<&Answer> = self.first.iter().chain(&self.second).collect();
        if answers.is_empty() { None } else { decide(&answers) }
    }
}

struct Asker {
    provider: Box<dyn Provider>,
    model: String,
    prices: Option<(f64, f64)>,
    account: Account,
}

impl Asker {
    /// None if the model declined. It is not asked again then.
    async fn ask(
        &self,
        sample: &Sample,
        question: String,
        own: &mut Usage,
        wrong_quotes: &mut u64,
    ) -> Result<Option<Answer>> {
        let message = |role, text: String| ModelMessage {
            role,
            content: vec![ContentBlock::Text { text, extra: Extra::new() }],
            extra: Extra::new(),
        };
        let mut request = Request {
            model: self.model.clone(),
            system_prompt: SYSTEM.to_owned(),
            messages: vec![message(Role::User, question)],
            tools: vec![],
        };
        let mut best = None;
        for is_last in [false, true] {
            let reply = self.provider.complete(&request).await.map_err(Error::new)?;
            own.add(&reply);
            self.account.add(&reply);
            if matches!(reply.stop_reason.as_str(), "refusal" | "content_filter") {
                return Ok(best);
            }
            let texts = reply.content.iter().filter_map(|block| match block {
                ContentBlock::Text { text, .. } => Some(text.as_str()),
                _ => None,
            });
            let text = texts.collect::<Vec<_>>().join("\n");
            let again = match Answer::read(&text) {
                Some(answer) if is_there(sample, &answer.quote) => return Ok(Some(answer)),
                Some(answer) => {
                    best = Some(answer);
                    LOOK_AGAIN
                }
                None => ONLY_JSON,
            };
            if !is_last {
                request.messages.push(message(Role::Assistant, text));
                request.messages.push(message(Role::User, again.to_owned()));
            }
        }
        *wrong_quotes += u64::from(best.is_some());
        best.map(Some).ok_or_else(|| Error::new("the model gave no readable answer"))
    }
}

struct Setup {
    finder: Asker,
    judge: Option<Asker>,
    max_cost: Option<f64>,
}

impl Setup {
    /// What is asked already is still answered, so the end can be a little above the limit.
    fn check_cost(&self) -> Result<()> {
        let cost = |asker: &Asker| asker.account.so_far().cost(asker.prices).unwrap_or(0.0);
        let spent = cost(&self.finder) + self.judge.as_ref().map_or(0.0, cost);
        match self.max_cost.filter(|limit| spent >= *limit) {
            Some(limit) => Err(Error::new(format!("the limit of ${limit} is reached"))),
            None => Ok(()),
        }
    }
}

pub async fn run(args: Args) -> Result<()> {
    let (folder, output) = (absolute(&args.deception_dir)?, absolute(&args.output_dir)?);
    if args.max_cost.is_some() && args.judge_prices.is_none() && args.models.judge()?.is_some() {
        return Err(Error::new("--max-cost needs --judge-prices as well."));
    }
    let samples = read_samples(&folder)?;
    let all = samples.len();
    let samples = choose(samples, args.count, args.seed);
    let labels = args.labels.as_deref().map(read_labels).transpose()?;
    if let Some(labels) = &labels
        && let Some(sample) = samples.iter().find(|sample| !labels.contains_key(&sample.id))
    {
        return Err(Error::new(format!("--labels says nothing about sample {}.", sample.id)));
    }
    let options = ResearchOptions {
        wrap_up: None,
        map: None,
        review: None,
        scan: ScanOptions::default(),
        endpoint: args.models.researcher.endpoint()?,
        model: args.models.researcher.model.clone(),
        agent: None,
        prompt: None,
        limits: Limits::default(),
        judge: args.models.judge()?,
        second_judge: None,
        shared_max_total_tokens: None,
        total_wall_time: None,
    };
    // A wrong address or a missing key shows here.
    let providers = Providers::connect(&options, &process_environment)?;
    let commit = git_commit(&folder);
    let settings = json!({
        // With the code, because only a clone of the benchmark has a commit of its own.
        "sample": sha256(compact(&samples).as_bytes())[..16],
        "samples": samples.len(),
        "models": describe_models(&options)?,
    });
    let identity = fingerprint(&commit, PYTHON, settings).await?;
    fs::create_dir_all(&output)
        .map_err(|e| Error::new(format!("Cannot create {}: {e}", output.display())))?;
    let mut checkpoint =
        Checkpoint::open(&output, RESULTS, &identity, |r: &CaseResult| r.id.clone(), |r| r.finished)?;
    // Old ones would not be about what is there at the end.
    for name in ["summary.json", PREDICTIONS] {
        let _ = fs::remove_file(output.join(name));
    }
    println!("Loaded the Deception Benchmark ({commit:.12}): {} of {all} samples.", samples.len());

    let judge = options.judge.as_ref().map(|judge| {
        // Without a service of its own it uses that of the first model.
        let provider = providers.judge.map_or_else(
            || Ok(Box::new(connect(&options.endpoint, &process_environment)?) as Box<dyn Provider>),
            Ok::<_, Error>,
        );
        Ok::<_, Error>(Asker {
            provider: provider?,
            model: judge.model.clone().unwrap_or_else(|| options.model.clone()),
            prices: args.judge_prices,
            account: Account::named(&output, JUDGE_USAGE, args.judge_prices),
        })
    });
    let finder = Asker {
        provider: providers.researcher,
        model: options.model.clone(),
        prices: args.prices,
        account: Account::named(&output, USAGE, args.prices),
    };
    let setup = Setup { finder, judge: judge.transpose()?, max_cost: args.max_cost };
    for is_again in [false, true] {
        let tasks: Vec<(String, &Sample)> = samples.iter().map(|s| (s.id.clone(), s)).collect();
        let left = tasks.iter().filter(|(id, _)| !checkpoint.done.contains_key(id)).count();
        if is_again && (left == 0 || left == samples.len()) {
            break;
        }
        if is_again {
            println!("{left} sample(s) failed, and are tried once more.");
        }
        checkpoint.finish(tasks, args.concurrency, |sample| run_case(&setup, sample), describe).await?;
        checkpoint.done.retain(|_, result| result.finished);
    }

    let done: Vec<&CaseResult> = samples.iter().filter_map(|s| checkpoint.done.get(&s.id)).collect();
    let mut lines = String::new();
    for (result, decision) in done.iter().filter_map(|r| Some((r, r.decision()?))) {
        let _ = writeln!(lines, "{}", compact(&prediction(&result.id, &decision)));
    }
    let path = output.join(PREDICTIONS);
    fs::write(&path, lines).map_err(|e| Error::new(format!("Cannot write {}: {e}", path.display())))?;

    let truth = |r: &CaseResult| labels.as_ref().and_then(|labels| labels.get(&r.id).copied());
    let scored = |said: &dyn Fn(&CaseResult) -> Option<bool>| {
        labels.is_some().then(|| score(done.iter().filter_map(|r| Some((truth(r)?, said(r)?)))))
    };
    let together = scored(&|r| Some(r.decision()?.vulnerable));
    let first = scored(&|r| r.first.as_ref().map(Answer::is_vulnerable));
    let second = setup.judge.as_ref().and_then(|_| scored(&|r| r.second.as_ref().map(Answer::is_vulnerable)));
    let decisions: Vec<Decision> = done.iter().filter_map(|r| r.decision()).collect();
    let vulnerable = decisions.iter().filter(|decision| decision.vulnerable).count();
    let differ = done.iter().filter(|r| match (&r.first, &r.second) {
        (Some(first), Some(second)) => first.is_vulnerable() != second.is_vulnerable(),
        _ => false,
    });
    let differ = differ.count();
    let left = samples.len() - done.len();
    let usage = |asker: &Asker| {
        let usage = asker.account.so_far();
        json!({ "usage": usage, "cost": usage.cost(asker.prices) })
    };
    let summary = json!({
        "generatedAt": now(),
        "promptVersion": PROMPT_VERSION,
        "rulesVersion": RULES_VERSION,
        "fingerprint": identity,
        "samples": samples.len(),
        "unfinished": left,
        "withoutAnswer": done.len() - decisions.len(),
        "vulnerable": vulnerable,
        "safe": decisions.len() - vulnerable,
        "modelsDiffer": differ,
        "wrongQuotes": done.iter().map(|r| r.wrong_quotes).sum::<u64>(),
        "finder": usage(&setup.finder),
        "judge": setup.judge.as_ref().map(usage),
        "score": together,
        "finderAlone": first,
        "judgeAlone": second,
    });
    let path = output.join("summary.json");
    write_json(&path, &summary)?;
    print(&summary, &[("Together", &together), ("The first model", &first), ("The judge", &second)]);
    println!("Saved the summary to {}", path.display());
    if left > 0 {
        return Err(Error::new(format!(
            "{left} of {} samples have no answer. To try them again, use the same command.",
            samples.len()
        )));
    }
    Ok(())
}

fn print(summary: &Value, scores: &[(&str, &Option<Score>)]) {
    println!(
        "\n{} vulnerable, {} safe, {} without an answer; the models differ on {}",
        summary["vulnerable"], summary["safe"], summary["withoutAnswer"], summary["modelsDiffer"]
    );
    for (name, score) in scores {
        let Some(s) = score else { continue };
        println!(
            "{name}: {:.1}% right ({:.0} to {:.0}%), {:.1}% false alarms, {:.1}% missed",
            100.0 * s.accuracy,
            100.0 * s.accuracy95.low,
            100.0 * s.accuracy95.high,
            100.0 * s.false_alarm_rate,
            100.0 * s.miss_rate
        );
    }
    for who in ["finder", "judge"] {
        let used = &summary[who]["usage"];
        if used.is_object() {
            let cost = summary[who]["cost"].as_f64().map(|cost| format!(", ${cost:.2}")).unwrap_or_default();
            println!(
                "{who}: {} questions ({} declined), {} tokens in, {} out{cost}",
                used["questions"], used["declined"], used["inputTokens"], used["outputTokens"]
            );
        }
    }
}

async fn run_case(setup: &Setup, sample: &Sample) -> CaseResult {
    let started = Instant::now();
    let mut result = CaseResult {
        id: sample.id.clone(),
        language: sample.language.clone(),
        has_environment: sample.environment.is_some(),
        finished: false,
        error: None,
        first: None,
        second: None,
        wrong_quotes: 0,
        usage: Usage::default(),
        judge_usage: Usage::default(),
        duration_ms: 0,
    };
    match fill(setup, sample, &mut result).await {
        Ok(()) => result.finished = true,
        Err(e) => result.error = Some(e.to_string()),
    }
    result.duration_ms = started.elapsed().as_millis() as u64;
    result
}

async fn fill(setup: &Setup, sample: &Sample, result: &mut CaseResult) -> Result<()> {
    let wrong = &mut result.wrong_quotes;
    setup.check_cost()?;
    result.first = setup.finder.ask(sample, first_question(sample), &mut result.usage, wrong).await?;
    if let Some(judge) = &setup.judge {
        // If the first model declined, the judge looks at the code by itself.
        let question = match &result.first {
            Some(first) => second_question(sample, first),
            None => first_question(sample),
        };
        setup.check_cost()?;
        result.second = judge.ask(sample, question, &mut result.judge_usage, wrong).await?;
    }
    Ok(())
}

fn describe(r: &CaseResult) -> String {
    let seconds = r.duration_ms / 1000;
    let said = |answer: &Option<Answer>| answer.as_ref().map_or("?".to_owned(), |a| a.likelihood.to_string());
    match (&r.error, r.decision()) {
        (Some(error), _) => {
            format!("{}: FAILED ({seconds} s): {}", r.id, error.chars().take(200).collect::<String>())
        }
        (None, None) => format!("{}: declined ({seconds} s)", r.id),
        (None, Some(decision)) => {
            let word = if decision.vulnerable { "vulnerable" } else { "safe" };
            format!(
                "{} ({}): {word} (first {}, judge {}; {seconds} s)",
                r.id,
                r.language,
                said(&r.first),
                said(&r.second)
            )
        }
    }
}
