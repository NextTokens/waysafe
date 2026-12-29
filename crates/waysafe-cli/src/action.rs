//! `waysafe action`: a check as a step of GitHub Actions. `action.yml` hands its inputs over as
//! `WAYSAFE_…`, and GitHub says in `GITHUB_…` what the run is about.
//!
//! For a pull request the model reads the files that it changes, otherwise the whole project.
//! Everybody can read the log and the summary of a public project, so there they only say how
//! many findings there are. The findings themselves go to the page under *Security*.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::Value;
use waysafe_core::paths;
use waysafe_core::report::{is_confirmed_for_gate, opinions, render_sarif_in};
use waysafe_core::types::{Finding, FindingStatus, RunStatus, ScanReport, Severity};
use waysafe_core::util::json::document;
use waysafe_core::util::number::to_grouped;
use waysafe_core::util::text::percent_encoded;
use waysafe_core::{Error, Result, TOOL_NAME};
use waysafe_runtime::environment::{changed_since, fetch_commit, first_parent, place_in_project};
use waysafe_runtime::model::endpoint::{
    EndpointOptions, Environment, ProviderName, Reasoning, process_environment, resolve,
};
use waysafe_runtime::model::profile::Limits;
use waysafe_runtime::research::{JudgeOptions, Providers, ResearchOptions, WRAP_UP, research};
use waysafe_runtime::review::{CHECK_FAILED, Part, ReviewOptions};
use waysafe_runtime::{ScanOptions, pipeline};

use crate::research::{A_DAY, announce};
use crate::scan::{PYTHON, positive, print_status};

/// Reads the code if nobody names a model: cheap, and the one with the published result.
const READER: &str = "claude-haiku-5-5";
const MAX_FILES: usize = 300;
const MAX_JUDGED: usize = 10;
/// Findings in the summary of a private project. The report has all of them.
const ROWS: usize = 50;

pub async fn run() -> Result<()> {
    let Err(e) = check(&process_environment).await else { return Ok(()) };
    // On one line: another one could begin like a command for GitHub.
    let text = e.to_string().split_whitespace().collect::<Vec<_>>().join(" ");
    // GitHub puts this at the top of the page of the run.
    println!("::error title=WaySafe::{}", text.replace('%', "%25"));
    Err(Error::new(text))
}

async fn check(env: Environment<'_>) -> Result<()> {
    let settings = Settings::read(env)?;
    let event = Event::read(env)?;
    if event.name == "pull_request_target" {
        return Err(Error::new(
            "WaySafe does not run on pull_request_target, because strangers could then spend the money behind your key. Use pull_request.",
        ));
    }
    // By its name, before anything looks at it.
    paths::check_boundary(&settings.folder)?;
    let target = own_folder(&paths::absolute(&settings.folder)?);
    let folder = Path::new(&target);
    if fs::read_dir(folder).map_or(true, |mut files| files.next().is_none()) {
        return Err(Error::new(format!(
            "There is no code in {target}. The job needs a step with actions/checkout before WaySafe."
        )));
    }
    let output = Path::new(&settings.output).join(TOOL_NAME);
    let scan = ScanOptions {
        target: target.clone(),
        output_dir: output.to_string_lossy().into_owned(),
        max_file_bytes: 2 * 1024 * 1024,
        python_command: PYTHON.to_owned(),
        ..ScanOptions::default()
    };
    let report = if settings.has_model() {
        let changed = if event.is_about_changes() { Some(event.changes(folder).await?) } else { None };
        settings.ask(scan, changed, env).await?
    } else {
        println!("There is no key for a model, so this is the scan without AI. It finds far less.");
        pipeline::scan(scan).await?.report
    };
    print_status(&report);
    if report.model.is_some() && report.run_status == RunStatus::Failed {
        // With an upload of what there is, GitHub would close alerts that nobody has looked at.
        return Err(Error::new(format!("The model could not finish the check. {}", failure(&report))));
    }
    if let Some(judge) = report.judges.as_ref().filter(|judge| judge.errors > 0) {
        // What nobody has judged is not shown, so this would look as if there was nothing.
        return Err(Error::new(format!(
            "The judge could not check {} of {} findings. {}",
            judge.errors,
            judge.judged,
            judge_failure(&report)
        )));
    }

    // With a judge only what it has confirmed. The report has everything.
    let is_judged = settings.judge.is_some() && report.model.is_some();
    let is_shown =
        |f: &&Finding| f.status != FindingStatus::Rejected && (!is_judged || is_confirmed_for_gate(f));
    let shown: Vec<&Finding> = report.findings.iter().filter(is_shown).collect();
    println!("Result: {}", count(&shown));

    let place = place_in_project(folder).await;
    let sarif = output.join(format!("{}.sarif", report.run_id));
    fs::write(&sarif, document(&render_sarif_in(&place.folder, &report, is_judged)))
        .map_err(|e| Error::new(format!("Cannot write {}: {e}", sarif.display())))?;
    let upload = settings.upload.unwrap_or(!event.is_private);
    let summary = Summary {
        report: &report,
        shown: &shown,
        folder: &place.folder,
        event: &event,
        settings: &settings,
        upload,
    };
    append(env, "GITHUB_STEP_SUMMARY", &summary.text())?;
    let outputs = [
        ("findings", shown.len().to_string()),
        ("report", output.join(format!("{}.json", report.run_id)).display().to_string()),
        ("sarif", sarif.display().to_string()),
        ("upload", upload.to_string()),
        // GitHub keeps the findings of each folder apart by this name.
        ("category", format!("{TOOL_NAME}/{}", place.folder).trim_end_matches('/').to_owned()),
        ("root", place.root.unwrap_or(target)),
    ];
    let outputs: String = outputs.iter().map(|(name, value)| format!("{name}={value}\n")).collect();
    append(env, "GITHUB_OUTPUT", &outputs)?;

    let Some(worst) = settings.fail_on else { return Ok(()) };
    let place = |severity: Severity| Severity::ALL.iter().position(|s| *s == severity);
    match shown.iter().filter(|f| place(f.severity) <= place(worst)).count() {
        0 => Ok(()),
        n => {
            Err(Error::new(format!("Findings that are {worst} or worse: {n}. The input fail-on is {worst}.")))
        }
    }
}

/// A folder of this machine. On Windows it can have a short name such as `RUNNER~1`, which a scan
/// refuses.
fn own_folder(path: &str) -> String {
    paths::text(&paths::full_name(PathBuf::from(path))).unwrap_or_else(|| path.to_owned())
}

/// GitHub reads these files after the step.
fn append(env: Environment, name: &str, text: &str) -> Result<()> {
    let Some(path) = env(name).filter(|path| !path.is_empty()) else { return Ok(()) };
    let file = OpenOptions::new().create(true).append(true).open(&path);
    let written = file.and_then(|mut file| file.write_all(text.as_bytes()));
    written.map_err(|e| Error::new(format!("Cannot write {path}: {e}")))
}

/// Such as `3 findings (1 high, 2 medium)`.
fn count(findings: &[&Finding]) -> String {
    let of = |severity: &Severity| {
        let n = findings.iter().filter(|f| f.severity == *severity).count();
        (n > 0).then(|| format!("{n} {severity}"))
    };
    let each: Vec<String> = Severity::ALL.iter().filter_map(of).collect();
    match findings.len() {
        0 => "nothing found".to_owned(),
        1 => format!("1 finding ({})", each.join(", ")),
        n => format!("{n} findings ({})", each.join(", ")),
    }
}

/// Why the model stopped, in the words of the service.
fn failure(report: &ScanReport) -> &str {
    let mut notes = report.agents.iter().flat_map(|a| &a.notes);
    let why = notes.find_map(|note| note.strip_prefix("Model run failed: "));
    why.or(report.model.as_ref().map(|m| &*m.stop_reason)).unwrap_or_default()
}

/// The same for the judge.
fn judge_failure(report: &ScanReport) -> &str {
    let said = report.findings.iter().filter_map(|f| opinions(f)[0]);
    said.filter_map(|judge| judge.rationale.split_once(CHECK_FAILED))
        .map(|(_, why)| why)
        .next()
        .unwrap_or_default()
}

struct Settings {
    /// As somebody has written it.
    folder: String,
    /// The folder of the machine for this job only.
    output: String,
    endpoint: EndpointOptions,
    model: String,
    judge: Option<String>,
    max_files: usize,
    max_judged: usize,
    fail_on: Option<Severity>,
    /// None: only for a public project, where it costs nothing.
    upload: Option<bool>,
}

impl Settings {
    /// An input that nobody has set comes as an empty text.
    fn read(env: Environment) -> Result<Self> {
        let get = |name: &str| env(name).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
        let wrong = |input: &str, allowed: &str| {
            Error::new(format!("The input {input} has to be one of: {allowed}."))
        };
        let number = |name: &str, input: &str, usual: usize| {
            let Some(raw) = get(name) else { return Ok(usual) };
            let n = positive(&raw, &format!("The input {input}"))?;
            Ok(n.ceil() as usize)
        };
        let provider = get("WAYSAFE_PROVIDER").unwrap_or_else(|| "anthropic".to_owned());
        let names = ProviderName::ALL.map(ProviderName::as_str).join(", ");
        let provider = ProviderName::parse(&provider).ok_or_else(|| wrong("provider", &names))?;
        let endpoint = EndpointOptions {
            provider,
            api_key: get("WAYSAFE_API_KEY"),
            base_url: get("WAYSAFE_BASE_URL"),
            // Only on this machine, which `ask` checks.
            allow_insecure_http: true,
            reasoning: get("WAYSAFE_REASONING").as_deref().map(Reasoning::parse).transpose()?,
        };
        let model = get("WAYSAFE_MODEL");
        let has_usual = provider == ProviderName::Anthropic;
        Ok(Self {
            folder: get("WAYSAFE_PATH").unwrap_or_else(|| ".".to_owned()),
            output: own_folder(
                &get("RUNNER_TEMP").ok_or_else(|| {
                    Error::new("RUNNER_TEMP is not set. This command is for GitHub Actions.")
                })?,
            ),
            model: model.or(has_usual.then(|| READER.to_owned())).ok_or_else(|| {
                Error::new(format!("The input model is missing. Only {} has a usual one.", "anthropic"))
            })?,
            judge: get("WAYSAFE_JUDGE_MODEL"),
            max_files: number("WAYSAFE_MAX_FILES", "max-files", MAX_FILES)?,
            max_judged: number("WAYSAFE_MAX_JUDGED", "max-judged", MAX_JUDGED)?,
            fail_on: match get("WAYSAFE_FAIL_ON").as_deref() {
                None | Some("never") => None,
                Some(level) => {
                    let severity = level.parse().ok().filter(|s| *s != Severity::Info);
                    Some(severity.ok_or_else(|| wrong("fail-on", "never, low, medium, high, critical"))?)
                }
            },
            upload: match get("WAYSAFE_CODE_SCANNING").as_deref() {
                None | Some("auto") => None,
                Some("true") => Some(true),
                Some("false") => Some(false),
                Some(_) => return Err(wrong("code-scanning", "auto, true, false")),
            },
            endpoint,
        })
    }

    /// Not a key that lies around in the environment for something else. A model on this machine
    /// needs none, but an address.
    fn has_model(&self) -> bool {
        self.endpoint.api_key.is_some() || self.endpoint.base_url.is_some()
    }

    async fn ask(
        &self,
        scan: ScanOptions,
        changed: Option<HashSet<String>>,
        env: Environment<'_>,
    ) -> Result<ScanReport> {
        let endpoint = resolve(&self.endpoint, env)?;
        if endpoint.insecure_http && !endpoint.is_local {
            return Err(Error::new(
                "The input base-url begins with http://, so your code and the key would be sent unencrypted. Use https://.",
            ));
        }
        let options = ResearchOptions {
            scan,
            endpoint: self.endpoint.clone(),
            model: self.model.clone(),
            agent: None,
            prompt: None,
            limits: Limits {
                max_total_tokens: Some(u64::MAX),
                max_wall_time_ms: Some(A_DAY.as_millis() as u64),
                ..Limits::default()
            },
            wrap_up: Some(WRAP_UP),
            map: None,
            review: Some(ReviewOptions::audit(Part { only: changed, most: Some(self.max_files) })),
            judge: self.judge.clone().map(|model| JudgeOptions {
                model: Some(model),
                max_findings: Some(self.max_judged),
                ..JudgeOptions::default()
            }),
            second_judge: None,
            shared_max_total_tokens: None,
            total_wall_time: None,
        };
        announce(&endpoint, [None, None], &options);
        let providers = Providers::connect(&options, env)?;
        let progress = |stage: &str, detail: &str| println!("[{stage}] {detail}");
        Ok(research(&options, &providers, &progress).await?.report)
    }
}

/// What has started the run.
struct Event {
    name: String,
    commit: String,
    /// The address of the project on GitHub.
    address: String,
    branch: Option<String>,
    is_private: bool,
    body: Value,
}

impl Event {
    fn read(env: Environment) -> Result<Self> {
        let get = |name: &str| env(name).unwrap_or_default();
        let path = get("GITHUB_EVENT_PATH");
        let body = match path.as_str() {
            "" => Value::Null,
            path => {
                let text =
                    fs::read_to_string(path).map_err(|e| Error::new(format!("Cannot read {path}: {e}")))?;
                serde_json::from_str(&text).map_err(|e| Error::new(format!("Cannot read {path}: {e}")))?
            }
        };
        Ok(Self {
            name: get("GITHUB_EVENT_NAME"),
            commit: get("GITHUB_SHA"),
            address: format!("{}/{}", get("GITHUB_SERVER_URL"), get("GITHUB_REPOSITORY")),
            branch: (get("GITHUB_REF_TYPE") == "branch").then(|| get("GITHUB_REF_NAME")),
            // Where nobody says it, it counts as public.
            is_private: body["repository"]["private"] == true,
            body,
        })
    }

    /// A pull request, or one that is in the queue to be merged.
    fn is_about_changes(&self) -> bool {
        ["pull_request", "merge_group"].contains(&&*self.name)
    }

    fn is_from_fork(&self) -> bool {
        let of = |side: &str| &self.body["pull_request"][side]["repo"]["full_name"];
        self.name == "pull_request" && of("head") != of("base")
    }

    /// GitHub starts the run for the merged state, and `actions/checkout` gets only that. So the
    /// state before has to be fetched.
    async fn changes(&self, folder: &Path) -> Result<HashSet<String>> {
        fetch_commit(folder, "origin", &self.commit).await;
        let base = match self.body["merge_group"]["base_sha"].as_str() {
            Some(base) => Some(base.to_owned()),
            None => first_parent(folder, &self.commit).await,
        };
        match base {
            Some(base) if fetch_commit(folder, "origin", &base).await => changed_since(folder, &base).await,
            _ => Err(Error::new(
                "WaySafe cannot see what this pull request changes. Give actions/checkout the input fetch-depth: 2.",
            )),
        }
    }

    /// The page with the findings of this run.
    fn alerts(&self) -> String {
        let number = self.body["pull_request"]["number"].as_u64();
        let part = number.map(|n| format!(" pr:{n}"));
        let part = part.or(self.branch.as_ref().map(|name| format!(" branch:{name}"))).unwrap_or_default();
        let query = percent_encoded(&format!("is:open tool:{TOOL_NAME}{part}"), "-._~");
        format!("{}/security/code-scanning?query={query}", self.address)
    }
}

struct Summary<'a> {
    report: &'a ScanReport,
    shown: &'a [&'a Finding],
    /// The checked folder in the project, such as `server/`.
    folder: &'a str,
    event: &'a Event,
    settings: &'a Settings,
    upload: bool,
}

impl Summary<'_> {
    fn text(&self) -> String {
        let is_empty = self.shown.is_empty();
        let mut parts = vec![format!("### WaySafe: {}", count(self.shown))];
        if !is_empty && self.upload {
            let page = self.event.alerts();
            parts.push(format!(
                "Whoever can write to this repository sees [the findings under Security]({page})."
            ));
        }
        if !is_empty && self.event.is_private {
            parts.push(self.table());
        } else if !is_empty && !self.upload {
            parts.push("Everybody can read this page, so it does not say more. The findings are in the files that this step names in its outputs `report` and `sarif`.".to_owned());
        }
        parts.push(match &self.report.model {
            Some(_) => self.reading(),
            None => {
                let fork = if self.event.is_from_fork() { " Pull requests from forks get none." } else { "" };
                let gaps = match self.report.run_status_reasons.as_slice() {
                    [] => String::new(),
                    reasons => format!(" This time it is incomplete: {}.", plain(&reasons.join("; "))),
                };
                format!("There was no key for an AI model, so this is only the scan without AI.{fork} It knows some patterns in JavaScript, TypeScript and Python, and finds far less: in a test with 1,899 known flaws 6% of them, the check with AI 68%.{gaps}")
            }
        });
        if self.report.model.is_some() {
            parts.push(if is_empty {
                "An AI model overlooks things, so this does not prove that the code is safe.".to_owned()
            } else {
                "An AI model has found this, and no person has confirmed it yet. WaySafe has only checked that the quoted lines are in the code. Look at each finding before you change anything.".to_owned()
            });
        }
        parts.join("\n\n") + "\n\n"
    }

    fn table(&self) -> String {
        let row = |f: &&Finding| {
            let (file, line) = f.sink_location().unwrap_or_default();
            // In a table a bar ends the cell, also in code.
            let place = format!("{}{file}:{line}", self.folder).replace('`', "'").replace('|', "\\|");
            format!("| {} | {} | `{place}` |", f.severity, plain(&f.title))
        };
        let mut rows = vec!["| Severity | Finding | Where |".to_owned(), "|---|---|---|".to_owned()];
        let mut sorted: Vec<&Finding> = self.shown.to_vec();
        sorted.sort_by_key(|f| Severity::ALL.iter().position(|s| *s == f.severity));
        rows.extend(sorted.iter().take(ROWS).map(row));
        if sorted.len() > ROWS {
            rows.push(format!("| | {} more are in the report | |", sorted.len() - ROWS));
        }
        rows.join("\n")
    }

    /// Who has read what, and what it took.
    fn reading(&self) -> String {
        let Some(model) = &self.report.model else { return String::new() };
        let grouped = |n: u64| to_grouped(n as f64);
        let read = model.coverage.as_ref().map_or(0, |c| c.files_read);
        let all = self.report.inventory.files.len() as u64;
        let is_cut = read >= self.settings.max_files as u64;
        let files = match (self.event.is_about_changes(), is_cut) {
            (true, false) if read == 0 => "This pull request changes no code that WaySafe reads.".to_owned(),
            (true, false) => format!("{} that this pull request changes.", files(read)),
            (true, true) => {
                format!("{} that this pull request changes, the most likely ones (`max-files`).", files(read))
            }
            (false, false) => {
                format!("{} of {}. Tests and large data files are left out.", grouped(read), files(all))
            }
            (false, true) => {
                format!("{} of {}, the most likely ones (`max-files`).", grouped(read), files(all))
            }
        };
        let mut lines = vec![format!("- Read: {files}")];
        let mut tokens = model.total_tokens.unwrap_or(0);
        lines.push(format!("- Model: `{}`", self.settings.model));
        if let Some(judge) = &self.report.judges {
            tokens += judge.total_tokens.unwrap_or(0);
            let left = judge.skipped.filter(|n| *n > 0);
            let left = left.map(|n| format!(", {n} less important ones were not judged (`max-judged`)"));
            lines.push(format!(
                "- Judge: `{}` confirmed {} of {}{}",
                judge.model.as_deref().unwrap_or_default(),
                judge.confirmed,
                judge.judged,
                left.unwrap_or_default()
            ));
        }
        lines.push(format!("- Tokens: {}", grouped(tokens)));
        if model.stop_reason.starts_with("refused") {
            lines.push("- The model declined to answer about a part of this code.".to_owned());
        }
        lines.join("\n")
    }
}

fn files(n: u64) -> String {
    if n == 1 { "1 file".to_owned() } else { format!("{} files", to_grouped(n as f64)) }
}

/// A text of a model or a project as it is, on one line, and never as a link or a picture.
fn plain(text: &str) -> String {
    let mut out = String::new();
    for c in text.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(200) {
        if c.is_ascii_punctuation() {
            out.push('\\');
        }
        out.push(c);
    }
    out
}
