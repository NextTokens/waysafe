//! What all benchmark runs share: which models, how a run is identified, and how it goes
//! on after an interruption.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use futures_util::{StreamExt, stream};
use indexmap::IndexMap;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use waysafe_core::documents::parse_json;
use waysafe_core::manifest::sha256;
use waysafe_core::util::json::{compact, document};
use waysafe_core::util::time;
use waysafe_core::{Error, Result, TOOL_VERSION};
use waysafe_runtime::environment;
use waysafe_runtime::model::endpoint::{
    Endpoint, EndpointOptions, ProviderName, Reasoning, process_environment, resolve,
};
use waysafe_runtime::model::profile::PROMPT_VERSION;
use waysafe_runtime::research::{JUDGE_KEY, JudgeOptions, SECOND_JUDGE_KEY};

use crate::owasp::Outcome;

/// Raise this when the meaning of a score changes. In 1 a refusal, a failed service, a turn
/// limit or an unreadable answer could count as a clean result. 3 counts a run that gave its answer near a limit, and reports how many there are.
pub const RULES_VERSION: u32 = 3;

pub const PYTHON: &str = if cfg!(windows) { "py" } else { "python3" };

/// The model that looks for flaws.
#[derive(clap::Args)]
pub struct ResearcherArgs {
    /// Model service: anthropic, anthropic-compatible, openai, openai-compatible, gemini
    #[arg(long, value_name = "name", default_value = "openai")]
    provider: String,
    /// Researcher model
    #[arg(long, value_name = "name", default_value = "gpt-4.1-mini")]
    pub model: String,
    /// Override researcher provider API base URL
    #[arg(long, value_name = "url")]
    base_url: Option<String>,
    /// How much the model thinks: low, medium or high. The service decides without it
    #[arg(long, value_name = "level")]
    reasoning: Option<String>,
    /// Allow plain-HTTP provider base URLs (e.g. local servers)
    #[arg(long)]
    allow_insecure_http_base_url: bool,
}

#[derive(clap::Args)]
pub struct ModelArgs {
    #[command(flatten)]
    pub researcher: ResearcherArgs,
    /// Optional separate provider for judge
    #[arg(long, value_name = "name")]
    judge_provider: Option<String>,
    /// Adversarial judge model
    #[arg(long, value_name = "name", default_value = "gpt-4.1")]
    pub judge_model: String,
    /// Override judge provider API base URL
    #[arg(long, value_name = "url")]
    judge_base_url: Option<String>,
    /// The same for a judge with a service of its own
    #[arg(long, value_name = "level")]
    judge_reasoning: Option<String>,
    /// Disable adversarial judge pass
    #[arg(long)]
    no_judge: bool,
}

/// Another model, for what the judge has not confirmed.
#[derive(clap::Args)]
pub struct SecondJudgeArgs {
    /// Another model judges what the first judge has not confirmed
    #[arg(long, value_name = "name", conflicts_with = "no_judge")]
    second_judge_model: Option<String>,
    /// Its provider, if it is not that of --provider
    #[arg(long, value_name = "name", requires = "second_judge_model")]
    second_judge_provider: Option<String>,
    /// Override the API base URL of the second judge
    #[arg(long, value_name = "url", requires = "second_judge_model")]
    second_judge_base_url: Option<String>,
    /// The same as --reasoning for a second judge with a service of its own
    #[arg(long, value_name = "level", requires = "second_judge_model")]
    second_judge_reasoning: Option<String>,
}

impl SecondJudgeArgs {
    pub fn judge(&self) -> Result<Option<JudgeOptions>> {
        let Some(model) = &self.second_judge_model else { return Ok(None) };
        let provider = self.second_judge_provider.as_deref();
        Ok(Some(JudgeOptions {
            provider: provider.map(|name| read_provider(name, "--second-judge-provider")).transpose()?,
            model: Some(model.clone()),
            base_url: self.second_judge_base_url.clone(),
            api_key: process_environment(SECOND_JUDGE_KEY),
            reasoning: self.second_judge_reasoning.as_deref().map(Reasoning::parse).transpose()?,
            ..JudgeOptions::default()
        }))
    }
}

pub fn read_provider(name: &str, flag: &str) -> Result<ProviderName> {
    ProviderName::parse(name).ok_or_else(|| Error::new(format!("Invalid {flag} \"{name}\".")))
}

impl ResearcherArgs {
    pub fn endpoint(&self) -> Result<EndpointOptions> {
        Ok(EndpointOptions {
            provider: read_provider(&self.provider, "--provider")?,
            api_key: None,
            base_url: self.base_url.clone(),
            allow_insecure_http: self.allow_insecure_http_base_url,
            reasoning: self.reasoning.as_deref().map(Reasoning::parse).transpose()?,
        })
    }
}

impl ModelArgs {
    pub fn judge(&self) -> Result<Option<JudgeOptions>> {
        let provider = self.judge_provider.as_deref().map(|name| read_provider(name, "--judge-provider"));
        let provider = provider.transpose()?;
        let reasoning = self.judge_reasoning.as_deref().map(Reasoning::parse).transpose()?;
        Ok((!self.no_judge).then(|| JudgeOptions {
            provider,
            model: Some(self.judge_model.clone()),
            base_url: self.judge_base_url.clone(),
            api_key: process_environment(JUDGE_KEY),
            reasoning,
            ..JudgeOptions::default()
        }))
    }
}

/// A model with the address it is reached at.
pub fn describe_model(endpoint: &EndpointOptions, model: &str) -> Result<Value> {
    let Endpoint { provider, base_url, .. } = resolve(endpoint, &process_environment)?;
    // An address can contain a password.
    let base_url = match base_url.split_once("://").and_then(|(s, rest)| Some((s, rest.split_once('@')?.1))) {
        Some((scheme, rest)) => format!("{scheme}://{rest}"),
        None => base_url,
    };
    let mut out = json!({ "provider": provider.as_str(), "model": model, "baseUrl": base_url });
    if let Some(reasoning) = endpoint.reasoning {
        out["reasoning"] = json!(reasoning.as_str());
    }
    Ok(out)
}

/// Why a case ended, under the rules that apply to all benchmarks.
pub fn classify(stop_reason: &str) -> Outcome {
    // The word of the service itself, which the agent loop translates and the plain track
    // sees as it is.
    if stop_reason == "content_filter" {
        return Outcome::Refusal;
    }
    match crate::vloc::classify(stop_reason, true, false) {
        crate::vloc::Outcome::Scored => Outcome::Scored,
        crate::vloc::Outcome::Refusal => Outcome::Refusal,
        crate::vloc::Outcome::MaxTurns | crate::vloc::Outcome::BudgetExhausted => Outcome::BudgetExhausted,
        _ => Outcome::Error,
    }
}

pub fn git_commit(folder: &Path) -> String {
    let out = Command::new("git").args(["rev-parse", "HEAD"]).current_dir(folder).output();
    let commit =
        out.ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned());
    commit.unwrap_or_else(|| "unknown".to_owned())
}

/// Everything that could change a result: `settings`, this very program, and Python, which
/// the evidence check uses.
pub async fn fingerprint(benchmark: &str, python: &str, settings: Value) -> Result<Value> {
    let program = std::env::current_exe().and_then(fs::read);
    let program = program.map_err(|e| Error::new(format!("Cannot read this program: {e}")))?;
    let params = json!({
        "benchmark": benchmark,
        "rulesVersion": RULES_VERSION,
        "promptVersion": PROMPT_VERSION,
        "program": { "version": TOOL_VERSION, "sha256": sha256(&program) },
        "python": environment::python_version(python).await,
        "settings": settings,
    });
    Ok(json!({ "sha256": sha256(compact(&params).as_bytes()), "params": params }))
}

/// What a reader of the summary must know. Without Python nothing corroborates a finding in
/// Python code, so the results cannot be compared with those of other runs.
pub fn notes(fingerprint: &Value) -> Vec<&'static str> {
    let has_python = !fingerprint["params"]["python"].is_null();
    let notes: Vec<_> = (!has_python)
        .then_some("Python did not start, so the Python scanner checked nothing.")
        .into_iter()
        .collect();
    notes.iter().for_each(|note| println!("Note: {note}"));
    notes
}

/// A digest of the sample, in its order.
pub fn digest<'a>(ids: impl Iterator<Item = &'a str>) -> String {
    sha256(ids.collect::<Vec<_>>().join(",").as_bytes())[..16].to_owned()
}

pub fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let refused = |e: std::io::Error| Error::new(format!("Cannot write {}: {e}", path.display()));
    fs::create_dir_all(path.parent().unwrap_or(path)).map_err(refused)?;
    fs::write(path, document(value)).map_err(refused)
}

/// The finished cases of a run, one per line, written as they finish.
pub struct Checkpoint<T> {
    file: Mutex<File>,
    path: PathBuf,
    pub done: IndexMap<String, T>,
}

impl<T: Serialize + DeserializeOwned> Checkpoint<T> {
    /// Goes on only with a run that has exactly this fingerprint. `keep` says which saved
    /// cases need not be run again.
    pub fn open(
        folder: &Path,
        name: &str,
        fingerprint: &Value,
        id: impl Fn(&T) -> String,
        keep: impl Fn(&T) -> bool,
    ) -> Result<Self> {
        let path = folder.join(name);
        let identity = folder.join("run-fingerprint.json");
        let refuse = |why: String| {
            Err(Error::new(format!(
                "Refusing to resume \"{}\": {why} Use a fresh --output-dir.",
                folder.display()
            )))
        };
        let short =
            |value: &Value| value["sha256"].as_str().map(|sum| sum.chars().take(12).collect::<String>());
        match fs::read_to_string(&identity) {
            Ok(saved) => {
                let saved = parse_json(&saved).map(|(value, _)| value).unwrap_or_default();
                let Some(sum) = short(&saved) else {
                    return refuse("run-fingerprint.json is damaged.".to_owned());
                };
                if saved["sha256"] != fingerprint["sha256"] {
                    let now = short(fingerprint).unwrap_or_default();
                    return refuse(format!(
                        "the saved run ({sum}) had other settings than this one ({now})."
                    ));
                }
            }
            Err(_) if identity.exists() => return refuse("run-fingerprint.json cannot be read.".to_owned()),
            Err(_) if path.exists() => {
                return refuse(format!("{name} is there without run-fingerprint.json."));
            }
            Err(_) => write_json(&identity, fingerprint)?,
        }

        let refused = |e: std::io::Error| Error::new(format!("Cannot use {}: {e}", path.display()));
        let mut done = IndexMap::new();
        let (mut damaged, mut again) = (0, HashSet::new());
        if path.exists() {
            for line in
                fs::read_to_string(&path).map_err(refused)?.lines().filter(|line| !line.trim().is_empty())
            {
                let record =
                    parse_json(line).ok().and_then(|(value, _)| serde_json::from_value::<T>(value).ok());
                let Some(record) = record else {
                    damaged += 1;
                    continue;
                };
                let id = id(&record);
                if keep(&record) {
                    again.remove(&id);
                    done.insert(id, record);
                } else {
                    done.shift_remove(&id);
                    again.insert(id);
                }
            }
            println!(
                "[Resume] {} case(s) loaded, {damaged} damaged line(s) dropped, {} to run again.",
                done.len(),
                again.len()
            );
            if damaged + again.len() > 0 {
                let draft = path.with_extension("jsonl.tmp");
                let lines: String = done.values().map(|record| compact(record) + "\n").collect();
                fs::write(&draft, lines).and_then(|()| fs::rename(&draft, &path)).map_err(refused)?;
            }
        }
        let file = OpenOptions::new().create(true).append(true).open(&path).map_err(refused)?;
        Ok(Self { file: Mutex::new(file), path, done })
    }

    fn append(&self, record: &T) -> Result<()> {
        let mut file = self.file.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let written = file.write_all((compact(record) + "\n").as_bytes()).and_then(|()| file.sync_data());
        written.map_err(|e| Error::new(format!("Cannot write {}: {e}", self.path.display())))
    }

    /// Runs the tasks that are not done yet, `parallel` at a time, and saves each as it
    /// ends. A result that cannot be saved ends the run, before more is spent.
    pub async fn finish<K, F: Future<Output = T>>(
        &mut self,
        tasks: Vec<(String, K)>,
        parallel: usize,
        run: impl Fn(K) -> F,
        describe: impl Fn(&T) -> String,
    ) -> Result<()> {
        let total = tasks.len();
        let left = tasks.into_iter().filter(|(id, _)| !self.done.contains_key(id)).collect::<Vec<_>>();
        let mut count = total - left.len();
        let work = left.into_iter().map(|(id, task)| {
            let result = run(task);
            async { (id, result.await) }
        });
        let mut work = stream::iter(work).buffer_unordered(parallel.max(1));
        while let Some((id, result)) = work.next().await {
            self.append(&result)?;
            count += 1;
            println!("  [{count}/{total}] {}", describe(&result));
            self.done.insert(id, result);
        }
        Ok(())
    }
}

pub fn now() -> String {
    time::now_iso()
}
