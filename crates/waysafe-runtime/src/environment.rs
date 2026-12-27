//! Facts about the machine that a later reproduction needs. A tool that is missing is
//! simply not recorded.

use std::path::Path;
use std::time::Duration;

use regex::Regex;
use waysafe_core::TOOL_VERSION;
use waysafe_core::types::{Extra, ReportEnvironment};
use waysafe_core::util::time;

use crate::ScanOptions;
use crate::process::Process;
use crate::scanners::Python;

pub async fn capture(options: &ScanOptions) -> ReportEnvironment {
    let captured_at = time::now_iso();
    let semgrep = async {
        options.semgrep_config.as_ref()?;
        probe("semgrep", r"([0-9]+\.[0-9]+\.[0-9]+)").await
    };
    let (python_version, semgrep_version, git_commit) =
        tokio::join!(python_version(&options.python_command), semgrep, git_commit(&options.target));
    ReportEnvironment {
        captured_at,
        platform: platform(),
        waysafe_version: Some(TOOL_VERSION.to_owned()),
        python_worker_version: Some(Python::WORKER_VERSION.to_owned()),
        python_command: Some(options.python_command.clone()).filter(|c| !c.is_empty()),
        python_version,
        semgrep_version,
        git_commit,
        extra: Extra::new(),
    }
}

const PYTHON_VERSION: &str = r"Python (\S+)";

/// Such as `linux x64`.
fn platform() -> String {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        arch => arch,
    };
    format!("{} {arch}", std::env::consts::OS)
}

/// The version that `--version` of the Python command prints.
pub async fn python_version(command: &str) -> Option<String> {
    probe(command, PYTHON_VERSION).await
}

async fn probe(command: &str, pattern: &str) -> Option<String> {
    let folder = std::env::current_dir().ok()?;
    let run = Process::new(command, &folder)
        .args(["--version"])
        .timeout(Duration::from_secs(15))
        .max_output(100_000)
        .run();
    let out = run.await.ok().filter(|o| o.succeeded())?;
    let text = format!("{}\n{}", out.stdout, out.stderr);
    Some(Regex::new(pattern).ok()?.captures(&text)?[1].to_owned())
}

/// The commit of a folder, which can be a part of a project.
pub async fn git_commit(target: &str) -> Option<String> {
    let folder = Path::new(target);
    if !folder.ancestors().any(|folder| folder.join(".git").exists()) {
        return None;
    }
    let run = Process::new("git", folder)
        .args(["rev-parse", "HEAD", "HEAD:./"])
        .timeout(Duration::from_secs(10))
        .run();
    let out = run.await.ok().filter(|o| o.succeeded())?;
    // The second one is this folder in that commit. A folder that only lies inside of another
    // project, such as an unpacked copy, has none, and then git fails.
    let mut lines = out.stdout.lines();
    let commit = lines.next().filter(|commit| commit.len() == 40)?;
    lines.next().map(|_| commit.to_owned())
}

/// Gets a commit from the web if the project of this folder does not have it yet. Its files,
/// branches and settings stay as they are.
pub async fn fetch_commit(folder: &Path, address: &str, commit: &str) -> bool {
    let has_it = async || {
        let object = format!("{commit}^{{commit}}");
        let run = Process::new("git", folder).args(["cat-file", "-e", &object]);
        run.timeout(Duration::from_secs(10)).run().await.is_ok_and(|o| o.succeeded())
    };
    if has_it().await {
        return true;
    }
    // Nothing that the folder brings along may take part: no hook, key or other protocol.
    let settings = ["core.hooksPath=/dev/null", "credential.helper=", "protocol.allow=never"];
    let allowed = ["protocol.https.allow=always", "protocol.http.allow=always", "gc.auto=0"];
    let settings = settings.iter().chain(&allowed).flat_map(|setting| ["-c", setting]);
    let run = Process::new("git", folder)
        .args(settings)
        .args(["fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules"])
        .args(["--", address, commit])
        .timeout(Duration::from_secs(180));
    run.run().await.is_ok_and(|o| o.succeeded()) && has_it().await
}

/// A file of the folder as it is in a commit, not as it lies there with changes of its own.
pub async fn file_in_commit(folder: &Path, commit: &str, file: &str) -> Option<String> {
    blob(folder, &format!("{commit}:./{}", file.replace('\\', "/"))).await
}

/// A file at the top of the project, also if the folder is only a part of it.
pub async fn file_of_project(folder: &Path, commit: &str, file: &str) -> Option<String> {
    blob(folder, &format!("{commit}:{file}")).await
}

async fn blob(folder: &Path, place: &str) -> Option<String> {
    let run = Process::new("git", folder)
        .args(["cat-file", "blob", place])
        .timeout(Duration::from_secs(10))
        .max_output(8 * 1024 * 1024)
        .run();
    run.await.ok().filter(|o| o.succeeded()).map(|o| o.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_commit_is_known_for_a_part_of_a_project_too() {
        let work = tempfile::tempdir().unwrap();
        let folder = |name: &str| work.path().join(name).to_string_lossy().into_owned();
        assert_eq!(git_commit(&folder("")).await, None);
        for name in ["server/api", "unpacked"] {
            std::fs::create_dir_all(folder(name)).unwrap();
        }
        std::fs::write(work.path().join("server/api/a.js"), "1\n").unwrap();
        std::fs::write(work.path().join(".gitignore"), "unpacked\n").unwrap();
        std::fs::write(work.path().join("unpacked/b.js"), "2\n").unwrap();
        let git = |args: &[&str]| {
            let who = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"];
            let out = std::process::Command::new("git").args(who).args(args).current_dir(&work).output();
            let out = out.unwrap();
            assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        git(&["init", "-q"]);
        git(&["add", "."]);
        git(&["commit", "-q", "-m", "First"]);
        let commit = Some(git(&["rev-parse", "HEAD"]));
        for name in ["", "server", "server/api"] {
            assert_eq!(git_commit(&folder(name)).await, commit, "{name}");
        }
        // It only lies there.
        assert_eq!(git_commit(&folder("unpacked")).await, None);
    }
}
