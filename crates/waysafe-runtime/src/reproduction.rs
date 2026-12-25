//! Runs an approved reproducer twice, each time in a fresh copy of the files as they were
//! scanned. Only this can turn a finding into a validated one.

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::Value;
use uuid::Uuid;
use waysafe_core::adjudicate::{Context, adjudicate};
use waysafe_core::case::check_reproducer;
use waysafe_core::documents::parse_json;
use waysafe_core::manifest::sha256;
use waysafe_core::paths::{check_boundary, safe_child};
use waysafe_core::types::*;
use waysafe_core::util::text::{decode_utf8, trim_space, utf16_prefix, utf16_slice};
use waysafe_core::util::{number, time};
use waysafe_core::{Error, Result};

use crate::pipeline::blocking;
use crate::process::{Output, Process};

const MAX_OUTPUT: usize = 2_000_000;
const MAX_OBSERVATION: u64 = 64 * 1024;
const OBSERVATION: &str = "observation.json";
const ACTOR: &str = "reproduction-worker";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Environment {
    /// On this machine, with this user's rights. Only the variables are reduced.
    LocalSandbox,
    /// In a container without network. The image must be named: there is no image that
    /// fits every target.
    Docker { image: String },
}

impl Environment {
    fn as_str(&self) -> &'static str {
        match self {
            Self::LocalSandbox => "local-sandbox",
            Self::Docker { .. } => "docker",
        }
    }
}

pub struct Reproduction {
    pub case: ResearchCase,
    pub advanced: bool,
    pub reason: String,
}

pub async fn reproduce(
    mut case: ResearchCase,
    environment: &Environment,
    timeout: Duration,
) -> Result<Reproduction> {
    if case.status != CaseStatus::Approved {
        let status = case.status;
        return Err(Error::new(format!("Only approved cases can be reproduced (current status: {status}).")));
    }
    let Some(reproducer) = case.reproducer.clone() else {
        return Err(Error::new(
            "The case has no reproducer; attach one with: case update <id> --reproducer-command \"<cmd>\" --expected-effect \"<effect>\".",
        ));
    };
    check_reproducer(&reproducer)?;

    let mut attempts = vec![];
    for role in ["primary", "replay"] {
        let files = case.manifest.files.clone();
        let workspace = blocking(move || fresh_copy(&files, role)).await?;
        attempts.push(attempt(&reproducer, workspace.path(), environment, timeout, role).await?);
    }
    let environment = environment.as_str();
    let failures: Vec<Option<String>> = attempts.iter().map(failure).collect();
    let is_shown = failures.iter().all(Option::is_none);

    if !is_shown {
        let failures = attempts.iter().zip(failures);
        let failures = failures.map(|(a, f)| format!("{}: {}", a.role, f.unwrap_or_else(|| "ok".to_owned())));
        let failures = failures.collect::<Vec<_>>().join("; ");
        case.status = CaseStatus::Failed;
        case.attempts.extend(attempts);
        case.add_note(ACTOR, "Reproduction did not demonstrate the expected effect with a valid observation in both fresh environments.".to_owned());
        let status = case.finding.status;
        let reason = format!(
            "Reproducer did not validly demonstrate the effect in both attempts ({failures}). The finding remains {status}."
        );
        return Ok(Reproduction { case, advanced: false, reason });
    }

    let mut finding = case.finding.clone();
    finding.evidence.push(evidence(&finding, &reproducer, &attempts));
    let manifest = case.manifest.clone();
    let checked = blocking(move || {
        let context = Context { manifest: Some(&manifest), ..Context::default() };
        adjudicate(vec![finding], &context).map_err(|e| Error::new(e.to_string()))
    });
    let (mut findings, _) = checked.await?;
    let finding = findings.pop().ok_or_else(|| Error::new("The adjudicator returned no finding."))?;
    let advanced = finding.status == FindingStatus::Validated;
    let last = finding.validation.last();
    let reason = if advanced {
        let confidence = last.and_then(|v| v.verifier_confidence).unwrap_or(0.0);
        format!(
            "Reproduced and independently validated; finding advanced to validated (verifier confidence {}).",
            number::to_fixed(confidence, 2)
        )
    } else {
        let rationale = last.map_or("no rationale", |v| v.rationale.as_str());
        format!("The adjudicator did not validate the finding ({rationale}).")
    };
    case.status = if advanced { CaseStatus::Validated } else { CaseStatus::Failed };
    case.finding = finding;
    case.attempts.extend(attempts);
    case.add_note(
        ACTOR,
        format!(
            "Reproduced in two fresh {environment} environments with independently validated observations."
        ),
    );
    Ok(Reproduction { case, advanced, reason })
}

/// Copies every pinned file, but only if it is still the one that was scanned.
fn fresh_copy(files: &[ManifestFile], role: &str) -> Result<tempfile::TempDir> {
    let folder = tempfile::Builder::new().prefix(&format!("waysafe-repro-{role}-")).tempdir();
    let folder = folder.map_err(|e| Error::new(format!("Cannot create a workspace: {e}")))?;
    let root = folder
        .path()
        .to_str()
        .ok_or_else(|| Error::new("The temporary folder's name is not valid UTF-8."))?;
    let mut drifted = vec![];
    for file in files {
        if check_boundary(&file.absolute_path).is_err() {
            let path = &file.absolute_path;
            return Err(Error::new(format!("Pinned manifest contains a hazardous path: {path}")));
        }
        let target = safe_child(root, &file.relative_path).map_err(|e| {
            let path = &file.relative_path;
            Error::new(format!("Pinned manifest contains an unsafe relative path ({path}): {e}"))
        })?;
        let is_file = fs::symlink_metadata(&file.absolute_path).is_ok_and(|m| m.is_file());
        let bytes = is_file.then(|| fs::read(&file.absolute_path).ok()).flatten();
        let Some(bytes) = bytes.filter(|b| sha256(b) == file.sha256) else {
            drifted.push(file.relative_path.as_str());
            continue;
        };
        let target = Path::new(&target);
        let write = || {
            fs::create_dir_all(target.parent().unwrap_or(target))?;
            fs::write(target, bytes)
        };
        write().map_err(|e: std::io::Error| Error::new(format!("Cannot fill the workspace: {e}")))?;
    }
    if !drifted.is_empty() {
        let more = if drifted.len() > 10 { ", …" } else { "" };
        let drifted = drifted[..drifted.len().min(10)].join(", ");
        return Err(Error::new(format!(
            "Source drifted from the pinned manifest; refusing to reproduce: {drifted}{more}. Re-open the case against a fresh run."
        )));
    }
    Ok(folder)
}

async fn attempt(
    reproducer: &ReproducerSpec,
    workspace: &Path,
    environment: &Environment,
    timeout: Duration,
    role: &str,
) -> Result<ReproductionAttempt> {
    let started = Instant::now();
    let args = reproducer.args.iter().map(String::as_str);
    let run = async |process: Process<'_>| -> Result<Output> {
        let result = process.timeout(timeout).max_output(MAX_OUTPUT).run().await;
        result.map_err(|e| Error::new(format!("The reproducer could not run: {e}")))
    };
    let out = match environment {
        Environment::LocalSandbox => {
            run(Process::new(&reproducer.command, workspace).args(args).environment(sandbox_variables()))
                .await?
        }
        Environment::Docker { image } => {
            let container = Container::new();
            let options = docker_options(workspace, &container.name);
            let options =
                options.iter().map(String::as_str).chain([image.as_str(), &reproducer.command]).chain(args);
            let out = run(Process::new("docker", workspace).args(options)).await?;
            // `--rm` has removed it, unless the client was killed.
            if out.exit_code.is_some() && !out.timed_out {
                container.forget();
            }
            out
        }
    };
    let (observation, observation_error) = match read_observation(&workspace.join(OBSERVATION)) {
        Ok(observation) => (Some(observation), None),
        Err(e) => (None, Some(e)),
    };
    let command = format!("{} {}", reproducer.command, reproducer.args.join(" "));
    Ok(ReproductionAttempt {
        at: time::now_iso(),
        environment: environment.as_str().to_owned(),
        role: role.to_owned(),
        command: trim_space(&command).to_owned(),
        exit_code: out.exit_code.map(i64::from),
        timed_out: out.timed_out,
        duration_ms: started.elapsed().as_millis() as u64,
        stdout_tail: utf16_slice(&out.stdout, -2000, None),
        stderr_tail: utf16_slice(&out.stderr, -2000, None),
        observation,
        observation_error,
        extra: Extra::new(),
    })
}

/// Fewer than other child processes get: not even the home folder or the language.
fn sandbox_variables() -> Vec<(String, String)> {
    const ALLOWED: &[&str] = &[
        "PATH",
        "Path",
        "SYSTEMROOT",
        "SystemRoot",
        "SYSTEMDRIVE",
        "SystemDrive",
        "COMSPEC",
        "ComSpec",
        "WINDIR",
        "windir",
        "TEMP",
        "TMP",
        "NUMBER_OF_PROCESSORS",
        "PROCESSOR_ARCHITECTURE",
        "PROGRAMFILES",
        "ProgramFiles",
        "LOCALAPPDATA",
        "localappdata",
        "APPDATA",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
    ];
    ALLOWED.iter().filter_map(|name| Some(((*name).to_owned(), std::env::var(name).ok()?))).collect()
}

fn docker_options(workspace: &Path, name: &str) -> Vec<String> {
    let mut options: Vec<String> = [
        "run",
        "--rm",
        "--name",
        name,
        "--network",
        "none",
        "--memory",
        "512m",
        "--cpus",
        "1",
        "--pids-limit",
        "128",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
    ]
    .map(str::to_owned)
    .to_vec();
    #[cfg(unix)]
    {
        let (user, group) = (rustix::process::getuid(), rustix::process::getgid());
        options.extend(["--user".to_owned(), format!("{}:{}", user.as_raw(), group.as_raw())]);
    }
    let folder = workspace.to_string_lossy().replace('\\', "/");
    options.extend(["-v".to_owned(), format!("{folder}/:/case"), "-w".to_owned(), "/case".to_owned()]);
    options
}

/// Killing the `docker` client leaves its container running. This removes the container,
/// also when the run is cancelled.
struct Container {
    name: String,
}

impl Container {
    fn new() -> Self {
        Self { name: format!("waysafe-repro-{}", Uuid::new_v4().simple()) }
    }

    fn forget(mut self) {
        self.name.clear();
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        if !self.name.is_empty() {
            let null = std::process::Stdio::null;
            let mut remove = std::process::Command::new("docker");
            remove.args(["rm", "--force", &self.name]).stdin(null()).stdout(null()).stderr(null());
            let _ = remove.status();
        }
    }
}

/// What the reproducer says it saw. The file is made by untrusted code.
fn read_observation(path: &Path) -> std::result::Result<Observation, String> {
    let hint = |e: &dyn std::fmt::Display| {
        format!(
            "No valid {OBSERVATION} was written ({e}). Reproducers must write {{ \"effectObserved\": true, \"observed\": \"...\" }} to {OBSERVATION} in their working directory."
        )
    };
    let info = fs::symlink_metadata(path).map_err(|e| hint(&e))?;
    if !info.is_file() {
        return Err(format!(
            "{OBSERVATION} must be a regular file (symlinks and special files are refused)."
        ));
    }
    if info.len() > MAX_OBSERVATION {
        return Err(format!("{OBSERVATION} exceeds the {MAX_OBSERVATION}-byte limit."));
    }
    let bytes = fs::read(path).map_err(|e| hint(&e))?;
    let (value, _) = parse_json(&decode_utf8(&bytes)).map_err(|e| hint(&e))?;
    let Value::Bool(effect_observed) = value["effectObserved"] else {
        return Err(format!("{OBSERVATION} is missing the boolean \"effectObserved\" field."));
    };
    let Some(observed) = value["observed"].as_str().filter(|text| !trim_space(text).is_empty()) else {
        return Err(format!(
            "{OBSERVATION} is missing a non-empty \"observed\" description of the demonstrated effect."
        ));
    };
    Ok(Observation {
        effect_observed,
        observed: utf16_prefix(observed, 4000),
        preconditions: value["preconditions"].as_str().map(|text| utf16_prefix(text, 2000)),
        extra: Extra::new(),
    })
}

/// Why an attempt does not count.
fn failure(attempt: &ReproductionAttempt) -> Option<String> {
    if attempt.timed_out {
        return Some("timed out".to_owned());
    }
    if attempt.exit_code != Some(0) {
        return Some(format!("exit {}", attempt.exit_code.map_or("null".to_owned(), |c| c.to_string())));
    }
    if let Some(e) = &attempt.observation_error {
        return Some(e.clone());
    }
    let is_seen = attempt.observation.as_ref().is_some_and(|o| o.effect_observed);
    (!is_seen).then(|| "observation states the effect was not observed".to_owned())
}

/// The only evidence that can validate a finding. It is made here and nowhere else.
fn evidence(finding: &Finding, reproducer: &ReproducerSpec, attempts: &[ReproductionAttempt]) -> Evidence {
    let sink = finding.evidence.iter().find(|e| e.kind == EvidenceKind::Sink && e.has_file());
    let (primary, replay) = (&attempts[0], &attempts[1]);
    let observed = primary.observation.as_ref().map_or("", |o| o.observed.as_str());
    let command = format!("{} {}", reproducer.command, reproducer.args.join(" "));
    let command = if reproducer.args.is_empty() { &reproducer.command } else { &command };
    let place = &primary.environment;
    Evidence {
        kind: EvidenceKind::Reproduction,
        tool: ACTOR.to_owned(),
        detail: format!(
            "Minimal reproducer \"{command}\" demonstrated the expected effect twice in fresh {place} environments, each time exiting 0 and writing a harness-validated observation asserting the effect. Observed (primary attempt): \"{}\". Expected effect: {}. Primary at {}, replay at {}.",
            utf16_prefix(observed, 500),
            reproducer.expected_effect,
            primary.at,
            replay.at
        ),
        provenance: Some(Provenance::ReproductionWorker),
        file: sink.and_then(|e| e.file.clone()),
        line: sink.and_then(|e| e.line),
        snippet: sink.and_then(|e| e.snippet.clone()).filter(|s| !s.is_empty()),
        layout: EvidenceLayout::Submitted,
        extra: Extra::new(),
    }
}
