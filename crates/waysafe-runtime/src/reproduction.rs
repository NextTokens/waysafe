//! Runs an approved reproducer twice, each time in a fresh copy of the files as they were
//! scanned. An optional third run compares one changed line. A difference in
//! output can guide a review but cannot establish the cause of a finding.

mod file_check;
pub use file_check::FileCheck;
use file_check::{Measurement, Prepared};

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::Value;
use uuid::Uuid;
use waysafe_core::adjudicate::{Context, adjudicate};
use waysafe_core::case::check_reproducer;
use waysafe_core::documents::parse_json;
use waysafe_core::manifest::sha256;
use waysafe_core::paths::{check_boundary, safe_child, temp_dir};
use waysafe_core::types::*;
use waysafe_core::util::text::{decode_utf8, trim_space, utf16_prefix, utf16_slice};
use waysafe_core::util::time;
use waysafe_core::{Error, Result};

use crate::pipeline::blocking;
use crate::process::{Output, Process};

#[cfg(target_os = "linux")]
const RUNTIME_DIRS: &[&str] = &["/usr/bin", "/usr/lib", "/usr/lib64", "/bin", "/lib", "/lib64"];

const MAX_OUTPUT: usize = 2_000_000;
const MAX_OBSERVATION: u64 = 64 * 1024;
const OBSERVATION: &str = "observation.json";
const ACTOR: &str = "reproduction-worker";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Environment {
    /// On this machine, with this user's rights. Only the variables are reduced.
    LocalSandbox,
    /// Linux namespaces with a private network and read-only system directories.
    Isolated,
    /// In a container without network. The image must be named: there is no image that
    /// fits every target.
    Docker { image: String },
}

impl Environment {
    fn as_str(&self) -> &'static str {
        match self {
            Self::LocalSandbox => "local-sandbox",
            Self::Isolated => "isolated",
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
    check: Option<&FileCheck>,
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

    #[cfg(target_os = "linux")]
    if *environment == Environment::Isolated {
        for folder in [Some(case.manifest.root.clone()), std::env::var("HOME").ok()].into_iter().flatten() {
            check_boundary(&folder)?;
            if let Ok(full) = fs::canonicalize(folder)
                && RUNTIME_DIRS.iter().any(|dir| full.starts_with(dir))
            {
                return Err(Error::new(
                    "The project or home folder is in a mounted runtime directory. Use Docker.",
                ));
            }
        }
    }
    if let Environment::Docker { image } = environment
        && (image.is_empty() || image.starts_with('-') || image.contains(char::is_whitespace))
    {
        return Err(Error::new("Invalid Docker image name."));
    }
    if let Some(check) = check {
        return compare(case, &reproducer, environment, timeout, check).await;
    }

    let mut attempts = vec![];
    for role in ["primary", "replay"] {
        let files = case.manifest.files.clone();
        let workspace = blocking(move || fresh_copy(&files, role)).await?;
        attempts.push(attempt(&reproducer, workspace.path(), environment, timeout, role, false).await?);
    }
    let environment = environment.as_str();
    let failures: Vec<Option<String>> = attempts.iter().map(failure).collect();
    if failures.iter().any(Option::is_some) {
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

    let (finding, manifest) = (case.finding.clone(), case.manifest.clone());
    let checked = blocking(move || {
        let context = Context { manifest: Some(&manifest), ..Context::default() };
        adjudicate(vec![finding], &context).map_err(|e| Error::new(e.to_string()))
    });
    let (mut findings, _) = checked.await?;
    case.finding = findings.pop().ok_or_else(|| Error::new("The adjudicator returned no finding."))?;
    case.attempts.extend(attempts);
    let status = case.finding.status;
    if status == FindingStatus::Rejected {
        case.status = CaseStatus::Failed;
        let rationale = case.finding.validation.last().map_or("no rationale", |v| v.rationale.as_str());
        let reason = format!("The adjudicator did not validate the finding ({rationale}).");
        return Ok(Reproduction { case, advanced: false, reason });
    }
    // The reproducer has written this itself, so it is a claim and no proof.
    let reason = format!(
        "The reproducer reported the expected effect in two fresh {environment} environments, but only in its own words: WaySafe has not seen the effect itself. The finding remains {status}, and a person has to verify it."
    );
    case.status = CaseStatus::Unproven;
    case.add_note(ACTOR, reason.clone());
    Ok(Reproduction { case, advanced: false, reason })
}

/// This path records measurements on attempts only. It has no authority to
/// add reproduction evidence, change the finding or grant report approval.
async fn compare(
    mut case: ResearchCase,
    reproducer: &ReproducerSpec,
    environment: &Environment,
    timeout: Duration,
    check: &FileCheck,
) -> Result<Reproduction> {
    let prepared = Prepared::new(&case, reproducer, environment, check)?;
    let previous = case.attempts.len();
    let result = measure_runs(&mut case, reproducer, environment, timeout, &prepared).await;
    use Measurement::{Absent, Matched};
    let (status, reason) = match result {
        // Before the first launch the caller can correct the inputs and retry.
        Err(error) if case.attempts.len() == previous => return Err(error),
        Err(error) => (CaseStatus::Failed, format!("The outside check failed ({error}).")),
        Ok([_, _, Matched]) => (CaseStatus::Failed, "The control showed the same effect. The check failed.".to_owned()),
        Ok([Matched, Matched, Absent]) => (
            CaseStatus::Unproven,
            "Effect observed twice. The output file was absent on the control. A person must verify whether the cited code caused the effect.".to_owned(),
        ),
        Ok(_) => (
            CaseStatus::Unproven,
            "The outside check was inconclusive. A person has to verify the finding.".to_owned(),
        ),
    };
    case.status = status;
    case.add_note(ACTOR, reason.clone());
    Ok(Reproduction { case, advanced: false, reason })
}

async fn measure_runs(
    case: &mut ResearchCase,
    reproducer: &ReproducerSpec,
    environment: &Environment,
    timeout: Duration,
    prepared: &Prepared<'_>,
) -> Result<[Measurement; 3]> {
    let mut measurements = [Measurement::Skipped; 3];
    for (result, role) in measurements.iter_mut().zip(["primary", "replay", "control"]) {
        let files = case.manifest.files.clone();
        let workspace = blocking(move || fresh_copy(&files, role)).await?;
        let control = role == "control";
        prepared.before(workspace.path(), control)?;
        let mut run = attempt(reproducer, workspace.path(), environment, timeout, role, true).await?;
        let measurement = match execution_failure(&run) {
            Some(reason) => Err(Error::new(reason)),
            None => prepared.measure(&case.manifest.files, workspace.path(), control),
        };
        // Keep completed attempts even if the measurement or a later integrity check fails.
        prepared.record(&mut run, measurement.as_ref().copied().unwrap_or(Measurement::Skipped));
        case.attempts.push(run);
        *result = measurement.map_err(|e| Error::new(format!("{role}: {e}")))?;
    }
    prepared.recheck(&case.manifest)?;
    Ok(measurements)
}

/// Copies every pinned file, but only if it is still the one that was scanned.
fn fresh_copy(files: &[ManifestFile], role: &str) -> Result<tempfile::TempDir> {
    let folder = tempfile::Builder::new().prefix(&format!("waysafe-repro-{role}-")).tempdir_in(temp_dir());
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
        let bytes = file_check::read_file(Path::new(&file.absolute_path), file.size).ok();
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
    comparing: bool,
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
        Environment::Isolated => {
            #[cfg(target_os = "linux")]
            {
                let options = isolated_options(workspace, reproducer);
                run(Process::new("bwrap", workspace).args(options.iter().map(String::as_str))).await?
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err(Error::new("Isolated reproduction needs Linux; use Docker here."));
            }
        }
        Environment::Docker { image } => {
            let container = Container::new();
            let mut options = docker_options(workspace, &container.name);
            if comparing {
                // The image's default entrypoint must not reinterpret the script.
                options.extend([
                    "--pull=never".to_owned(),
                    "--entrypoint".to_owned(),
                    reproducer.command.clone(),
                    image.clone(),
                ]);
            } else {
                options.extend([image.clone(), reproducer.command.clone()]);
            }
            let options = options.iter().map(String::as_str).chain(args);
            let out = run(Process::new("docker", workspace).args(options)).await?;
            // `--rm` has removed it, unless the client was killed.
            if out.exit_code.is_some() && !out.timed_out {
                container.forget();
            }
            out
        }
    };
    let (observation, observation_error) = if comparing {
        (None, None)
    } else {
        match read_observation(&workspace.join(OBSERVATION)) {
            Ok(observation) => (Some(observation), None),
            Err(e) => (None, Some(e)),
        }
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

#[cfg(target_os = "linux")]
fn isolated_options(workspace: &Path, reproducer: &ReproducerSpec) -> Vec<String> {
    let mut args = ["--unshare-all", "--die-with-parent", "--new-session"].map(str::to_owned).to_vec();
    for dir in RUNTIME_DIRS {
        args.extend(["--ro-bind-try", dir, dir].map(str::to_owned));
    }
    args.extend(
        ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--dir", "/case", "--bind"]
            .map(str::to_owned),
    );
    args.push(workspace.to_string_lossy().into_owned());
    args.extend(
        [
            "/case",
            "--chdir",
            "/case",
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
            "--setenv",
            "HOME",
            "/nonexistent",
            "--",
        ]
        .iter()
        .map(|s| (*s).to_owned()),
    );
    args.push(reproducer.command.clone());
    args.extend(reproducer.args.clone());
    args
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
    if let Some(reason) = execution_failure(attempt) {
        return Some(reason);
    }
    if let Some(e) = &attempt.observation_error {
        return Some(e.clone());
    }
    let is_seen = attempt.observation.as_ref().is_some_and(|o| o.effect_observed);
    (!is_seen).then(|| "observation states the effect was not observed".to_owned())
}

fn execution_failure(attempt: &ReproductionAttempt) -> Option<String> {
    if attempt.timed_out {
        return Some("timed out".to_owned());
    }
    if attempt.exit_code != Some(0) {
        return Some(format!("exit {}", attempt.exit_code.map_or("null".to_owned(), |c| c.to_string())));
    }
    None
}
