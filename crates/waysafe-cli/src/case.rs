use std::fs;
use std::time::Duration;

use clap::Subcommand;
use uuid::Uuid;
use waysafe_core::case::{self, CaseDetails, check_reproducer, split_command};
use waysafe_core::documents::{Document, open};
use waysafe_core::paths::absolute;
use waysafe_core::types::*;
use waysafe_core::util::json;
use waysafe_core::util::text::utf16_prefix;
use waysafe_core::{Error, Result};
use waysafe_runtime::reproduction::{Environment, FileCheck, reproduce};

use crate::scan::positive;

#[derive(clap::Args)]
pub struct Queue {
    /// Case queue directory
    #[arg(short, long, value_name = "directory", default_value = "reports", allow_hyphen_values = true)]
    output: String,
}

#[derive(Subcommand)]
pub enum Command {
    /// Open a research case from a retained finding in a scan report
    #[command(args_override_self = true)]
    Create {
        /// Scan or research report JSON
        #[arg(long, value_name = "path", allow_hyphen_values = true)]
        report: String,
        /// Finding ID to investigate
        #[arg(long, value_name = "id", allow_hyphen_values = true)]
        finding: String,
        /// Testable hypothesis (defaults to the finding attack scenario)
        #[arg(long, value_name = "text", allow_hyphen_values = true)]
        hypothesis: Option<String>,
        /// Affected entry point
        #[arg(long, value_name = "text", allow_hyphen_values = true)]
        entry_point: Option<String>,
        /// Trust boundary that is crossed
        #[arg(long, value_name = "text", allow_hyphen_values = true)]
        trust_boundary: Option<String>,
        /// Suspected call path
        #[arg(long, value_name = "text", allow_hyphen_values = true)]
        call_path: Option<String>,
        /// Violated security invariant
        #[arg(long, value_name = "text", allow_hyphen_values = true)]
        invariant: Option<String>,
        #[command(flatten)]
        queue: Queue,
    },
    /// List research cases in the review queue
    #[command(args_override_self = true)]
    List {
        #[command(flatten)]
        queue: Queue,
    },
    /// Print one research case
    #[command(args_override_self = true)]
    Show {
        #[arg(value_name = "caseId")]
        id: String,
        #[command(flatten)]
        queue: Queue,
    },
    /// Advance a case in the review queue, attach a reproducer, or add a note
    #[command(args_override_self = true)]
    Update {
        #[arg(value_name = "caseId")]
        id: String,
        /// Next status (queued|approved|rejected|failed|closed). Nobody can set "validated"
        #[arg(long, value_name = "status", allow_hyphen_values = true)]
        status: String,
        /// Analyst note recorded with the transition
        #[arg(long, value_name = "text", allow_hyphen_values = true)]
        note: Option<String>,
        /// Reproducer executable plus arguments (e.g. "node repro.js")
        #[arg(long, value_name = "command", allow_hyphen_values = true)]
        reproducer_command: Option<String>,
        /// Observable security effect the reproducer must demonstrate
        #[arg(long, value_name = "text", allow_hyphen_values = true)]
        expected_effect: Option<String>,
        #[command(flatten)]
        queue: Queue,
    },
}

#[derive(clap::Args)]
pub struct ReproduceArgs {
    #[arg(value_name = "caseId")]
    id: String,
    /// local-sandbox, isolated (Linux), or docker
    #[arg(long, value_name = "kind", default_value = "local-sandbox", allow_hyphen_values = true)]
    environment: String,
    /// Docker image that can run the reproducer, required for docker
    #[arg(long, value_name = "image", allow_hyphen_values = true)]
    image: Option<String>,
    /// Scanned file containing the cited sink, distinct from the reproducer script
    #[arg(long, value_name = "relative-path")]
    control_file: Option<String>,
    /// Local control version that changes only the cited sink line
    #[arg(long, value_name = "path")]
    control_source: Option<String>,
    /// New file written during each run and measured by WaySafe
    #[arg(long, value_name = "relative-path")]
    effect_file: Option<String>,
    /// Exact content expected in the effect file on the flawed version only
    #[arg(long, value_name = "text")]
    effect_text: Option<String>,
    /// Per-attempt timeout
    #[arg(long, value_name = "number", default_value = "120", allow_hyphen_values = true)]
    timeout_seconds: String,
    #[command(flatten)]
    queue: Queue,
}

/// An empty text counts as not given.
fn given(text: Option<String>) -> Option<String> {
    text.filter(|t| !t.is_empty())
}

pub fn run(command: Command) -> Result<()> {
    match command {
        Command::Create {
            report,
            finding,
            hypothesis,
            entry_point,
            trust_boundary,
            call_path,
            invariant,
            queue,
        } => {
            let folder = absolute(&queue.output)?;
            let path = absolute(&report)?;
            let report = read_report(&path)?;
            let details = CaseDetails {
                hypothesis: given(hypothesis),
                entry_point: given(entry_point),
                trust_boundary: given(trust_boundary),
                call_path: given(call_path),
                invariant: given(invariant),
            };
            let random = Uuid::new_v4().simple().to_string();
            let case = case::create(&report, &path, &finding, details, &folder, &random)?;
            println!("Case: {}", case.id);
            println!("Status: {}", case.status);
            println!("Hypothesis: {}", case.hypothesis);
            println!("Case file: {folder}/cases/{}.json", case.id);
        }
        Command::List { queue } => {
            let cases = case::list(&absolute(&queue.output)?);
            if cases.is_empty() {
                println!("The review queue is empty.");
            }
            for case in cases {
                let hypothesis = utf16_prefix(&case.hypothesis, 80);
                println!("{}  {:9}  {}  {hypothesis}", case.id, case.status.as_str(), case.origin.finding_id);
            }
        }
        Command::Show { id, queue } => {
            print!("{}", json::document(&case::load(&absolute(&queue.output)?, &id)?))
        }
        Command::Update { id, status, note, reproducer_command, expected_effect, queue } => {
            let folder = absolute(&queue.output)?;
            let mut case = case::load(&folder, &id)?;
            let note = given(note);
            let command = given(reproducer_command);
            if let Some(command) = &command {
                let reproducer = read_reproducer(command, given(expected_effect))?;
                case.set_reproducer(reproducer, note.clone());
            }
            if case.status.as_str() != status {
                let from = case.status;
                let status = status
                    .parse()
                    .map_err(|()| Error::new(format!("Invalid case transition: {from} -> {status}")))?;
                case.transition(status, note)?;
            } else if let Some(note) = note.filter(|_| command.is_none()) {
                case.add_note("analyst", note);
            }
            if command.is_some() && case.status != CaseStatus::Approved {
                println!("Note: the case still needs status \"approved\" before it can be reproduced.");
            }
            case::save(&folder, &case)?;
            println!("Case {} is now {}.", case.id, case.status);
        }
    }
    Ok(())
}

fn read_report(path: &str) -> Result<ScanReport> {
    let text = fs::read_to_string(path).map_err(|e| Error::new(format!("Cannot read {path}: {e}")))?;
    match open(&text).map(|opened| opened.document) {
        Ok(Document::Report(report)) => Ok(*report),
        Err(e @ waysafe_core::documents::OpenError::Json(_)) => {
            Err(Error::new(format!("Cannot read {path}: {e}")))
        }
        _ => Err(Error::new(
            "Report does not contain findings and a manifest; use a report of schema 1.2 or later.",
        )),
    }
}

fn read_reproducer(command: &str, expected_effect: Option<String>) -> Result<ReproducerSpec> {
    let expected_effect = expected_effect
        .ok_or_else(|| Error::new("--expected-effect is required when setting a reproducer."))?;
    let mut words = split_command(command)?.into_iter();
    let command =
        words.next().ok_or_else(|| Error::new("--reproducer-command must specify an executable."))?;
    let reproducer = ReproducerSpec { command, args: words.collect(), expected_effect, extra: Extra::new() };
    check_reproducer(&reproducer)?;
    Ok(reproducer)
}

pub async fn run_reproduce(args: ReproduceArgs) -> Result<()> {
    let environment = match (args.environment.as_str(), given(args.image)) {
        ("local-sandbox", _) => Environment::LocalSandbox,
        ("isolated", _) => Environment::Isolated,
        ("docker", Some(image)) => Environment::Docker { image },
        ("docker", None) => {
            return Err(Error::new(
                "--environment docker needs --image with an image that can run the reproducer, such as node:22 or python:3.13.",
            ));
        }
        _ => return Err(Error::new("--environment must be local-sandbox, isolated, or docker.")),
    };
    let check = match (args.control_file, args.control_source, args.effect_file, args.effect_text) {
        (None, None, None, None) => None,
        (Some(control_file), Some(control_source), Some(effect_file), Some(effect_text)) => {
            Some(FileCheck { control_file, control_source, effect_file, effect_text })
        }
        _ => {
            return Err(Error::new(
                "An outside check needs --control-file, --control-source, --effect-file, and --effect-text together.",
            ));
        }
    };
    let seconds = positive(&args.timeout_seconds, "--timeout-seconds")?;
    let timeout = Duration::try_from_secs_f64(seconds).unwrap_or(Duration::from_secs(u64::from(u32::MAX)));
    let folder = absolute(&args.queue.output)?;
    let case = case::load(&folder, &args.id)?;
    if environment == Environment::LocalSandbox {
        println!(
            "WARNING: local-sandbox reproduction runs with host privileges and only a minimal environment. Use --environment docker for reproducers you do not fully trust."
        );
    }
    let result = reproduce(case, &environment, timeout, check.as_ref()).await?;
    let case = &result.case;
    case::save(&folder, case)?;
    println!("Case: {}", case.id);
    println!("Status: {}", case.status);
    println!("Finding: {} -> {}", case.finding.id, case.finding.status);
    println!("Advanced: {}", if result.advanced { "yes" } else { "no" });
    println!("{}", result.reason);
    println!("Attempts: {}", case.attempts.len());
    Ok(())
}
