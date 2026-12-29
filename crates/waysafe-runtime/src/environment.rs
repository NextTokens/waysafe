//! Facts about the machine that a later reproduction needs. A tool that is missing is
//! simply not recorded.

use std::collections::HashSet;
use std::io;
use std::path::Path;
use std::time::Duration;

use regex::Regex;
use waysafe_core::types::{Extra, ReportEnvironment};
use waysafe_core::util::time;
use waysafe_core::{Error, Result, TOOL_VERSION};

use crate::ScanOptions;
use crate::process::{Output, Process};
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

/// Git in a project that can be of somebody else. No program is started that its settings name.
/// In a container the files often do not belong to the user, which git refuses otherwise.
async fn git(folder: &Path, args: &[&str]) -> io::Result<Output> {
    let settings = ["core.fsmonitor=false", "core.hooksPath=/dev/null", "safe.directory=*"];
    let run = Process::new("git", folder).args(settings.iter().flat_map(|setting| ["-c", *setting]));
    let run = run.args(args.iter().copied()).max_output(64 * 1024 * 1024);
    run.timeout(Duration::from_secs(180)).run().await
}

/// What git printed, if it did what it was asked for.
async fn git_says(folder: &Path, args: &[&str]) -> Option<String> {
    git(folder, args).await.ok().filter(Output::succeeded).map(|out| out.stdout)
}

/// The files that have changed since a commit or branch, by their names in the folder. What that
/// branch got later itself does not count, nor what is not committed: to compare the files as
/// they lie there, git can start a program that the settings of the project name.
pub async fn changed_since(folder: &Path, since: &str) -> Result<HashSet<String>> {
    let failed =
        |why: &str| Error::new(format!("Cannot find out what has changed since {since}: {}", why.trim()));
    let git = async |args: &[&str]| git(folder, args).await.map_err(|e| failed(&e.to_string()));
    // It would be an option for git.
    if since.starts_with('-') {
        return Err(failed("that is not the name of a commit or branch."));
    }
    let commit = git(&["rev-parse", "--verify", &format!("{since}^{{commit}}")]).await?;
    if !commit.succeeded() {
        return Err(failed(&commit.stderr));
    }
    let commit = commit.stdout.trim();
    // Where this branch began. A copy without its history does not know that.
    let began = git(&["merge-base", commit, "HEAD"]).await?;
    let base = if began.succeeded() { began.stdout.trim() } else { commit };
    let how = ["diff-tree", "-r", "-z", "--name-only", "--relative", "--no-renames", "--diff-filter=d"];
    let changed = git(&[&how[..], &[base, "HEAD", "--"]].concat()).await?;
    if !changed.succeeded() {
        return Err(failed(&changed.stderr));
    }
    Ok(changed.stdout.split('\0').filter(|name| !name.is_empty()).map(str::to_owned).collect())
}

/// The commit before this one, on the branch that it was made on: for the merged state of a
/// pull request, the branch that it goes into. Also known in a copy without its history.
pub async fn first_parent(folder: &Path, commit: &str) -> Option<String> {
    let text = git_says(folder, &["cat-file", "commit", commit]).await?;
    let mut head = text.lines().take_while(|line| !line.is_empty());
    head.find_map(|line| line.strip_prefix("parent ")).map(str::to_owned)
}

pub struct ProjectPlace {
    /// Of the whole project. None if git does not know it.
    pub root: Option<String>,
    /// The folder in it, such as `server/api/`. Empty for the project itself.
    pub folder: String,
}

/// Where a folder is in its project.
pub async fn place_in_project(folder: &Path) -> ProjectPlace {
    let text = git_says(folder, &["rev-parse", "--show-toplevel", "--show-prefix"]).await;
    let text = text.unwrap_or_default();
    let mut lines = text.lines().map(str::to_owned);
    ProjectPlace { root: lines.next(), folder: lines.next().unwrap_or_default() }
}

/// Gets a commit from the web if the project of this folder does not have it yet. Its files,
/// branches and settings stay as they are.
pub async fn fetch_commit(folder: &Path, address: &str, commit: &str) -> bool {
    let object = format!("{commit}^{{commit}}");
    let has_it = async || git_says(folder, &["cat-file", "-e", &object]).await.is_some();
    if has_it().await {
        return true;
    }
    // A copy that was made without its history does not get all of it now.
    let is_shallow = git_says(folder, &["rev-parse", "--is-shallow-repository"]).await;
    let depth = is_shallow.is_some_and(|answer| answer.trim() == "true").then_some("--depth=1");
    // Also no key of the user, and no other protocol.
    let settings = ["credential.helper=", "protocol.allow=never", "gc.auto=0"];
    let allowed = ["protocol.https.allow=always", "protocol.http.allow=always"];
    let settings: Vec<&str> = settings.iter().chain(&allowed).flat_map(|setting| ["-c", *setting]).collect();
    let fetch = ["fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules"];
    let what = ["--", address, commit];
    let all = [&settings[..], &fetch, depth.as_slice(), &what].concat();
    git_says(folder, &all).await.is_some() && has_it().await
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

    fn git(folder: &Path, args: &[&str]) -> String {
        let who = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"];
        let own = ["-c", "init.defaultBranch=main", "-c", "protocol.file.allow=always"];
        let out =
            std::process::Command::new("git").args(who).args(own).args(args).current_dir(folder).output();
        let out = out.unwrap();
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn sorted(names: HashSet<String>) -> Vec<String> {
        let mut names: Vec<String> = names.into_iter().collect();
        names.sort();
        names
    }

    #[tokio::test]
    async fn only_what_a_branch_changes_counts() {
        let work = tempfile::tempdir().unwrap();
        let project = work.path().join("project");
        let write = |name: &str, text: &str| {
            let file = project.join(name);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, text).unwrap();
        };
        for name in ["same.js", "api/edited.js", "api/open.js", "gone.js", "old name.js", "main.js"] {
            write(name, &format!("// {name}\n"));
        }
        write(".gitignore", "built\n");
        git(&project, &["init", "-q"]);
        git(&project, &["add", "."]);
        git(&project, &["commit", "-q", "-m", "First"]);
        git(&project, &["checkout", "-q", "-b", "topic"]);
        write("api/edited.js", "edited();\n");
        write("api/[id]/ü.js", "fresh();\n");
        git(&project, &["mv", "old name.js", "new name.js"]);
        git(&project, &["rm", "-q", "gone.js"]);
        git(&project, &["add", "."]);
        git(&project, &["commit", "-q", "-m", "Second"]);
        // The other branch goes on, which is nothing that this one changes.
        git(&project, &["checkout", "-q", "main"]);
        write("main.js", "later();\n");
        git(&project, &["commit", "-q", "-am", "Third"]);
        let branch = ["api/[id]/ü.js", "api/edited.js", "new name.js"];

        // What GitHub checks out for a pull request: the merged state, without any history.
        git(&project, &["checkout", "-q", "--detach"]);
        git(&project, &["merge", "-q", "--no-ff", "-m", "Merge", "topic"]);
        let merged = git(&project, &["rev-parse", "HEAD"]);
        git(&project, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
        let address = format!("file://{}", waysafe_core::paths::text(&project).unwrap());
        let address = address.replace("file://C:", "file:///C:").replace("file://D:", "file:///D:");
        let copy = work.path().join("copy");
        std::fs::create_dir(&copy).unwrap();
        git(&copy, &["init", "-q"]);
        git(&copy, &["fetch", "-q", "--depth=1", &address, &merged]);
        git(&copy, &["checkout", "-q", "FETCH_HEAD"]);
        let base = first_parent(&copy, &merged).await.unwrap();
        assert_eq!(base, git(&project, &["rev-parse", "main"]));
        assert!(changed_since(&copy, &base).await.unwrap_err().to_string().contains(&base));
        git(&copy, &["fetch", "-q", "--depth=1", &address, &base]);
        assert_eq!(sorted(changed_since(&copy, &base).await.unwrap()), branch);
        assert_eq!(first_parent(&copy, "0123").await, None);

        // On the own computer, where the history is known.
        git(&project, &["checkout", "-q", "topic"]);
        write("api/open.js", "not_committed();\n");
        assert_eq!(sorted(changed_since(&project, "main").await.unwrap()), branch);
        let part = changed_since(&project.join("api"), "main").await.unwrap();
        assert_eq!(sorted(part), ["[id]/ü.js", "edited.js"]);
        for (since, expected) in
            [("nowhere", "since nowhere: fatal"), ("--output=x", "not the name of a commit")]
        {
            let error = changed_since(&project, since).await.unwrap_err().to_string();
            assert!(error.contains(expected), "{error}");
        }
        let place = place_in_project(&project.join("api")).await;
        assert_eq!(place.folder, "api/");
        assert!(place.root.unwrap().ends_with("/project"));
        assert_eq!(place_in_project(&project).await.folder, "");
    }

    /// The settings of a project can name programs. A project that somebody unpacked may be bad.
    #[cfg(unix)]
    #[tokio::test]
    async fn no_program_of_the_project_is_started() {
        use std::os::unix::fs::PermissionsExt;
        let work = tempfile::tempdir().unwrap();
        let folder = work.path();
        std::fs::write(folder.join("a.js"), "1\n").unwrap();
        std::fs::write(folder.join(".gitattributes"), "*.js filter=own diff=own\n").unwrap();
        git(folder, &["init", "-q"]);
        git(folder, &["add", "."]);
        git(folder, &["commit", "-q", "-m", "First"]);
        let program = folder.join(".git/program");
        std::fs::write(&program, "#!/bin/sh\ntouch \"$(dirname \"$0\")/started\"\ncat\n").unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        for name in [
            "core.fsmonitor",
            "filter.own.clean",
            "filter.own.process",
            "diff.external",
            "diff.own.textconv",
            "core.pager",
        ] {
            git(folder, &["config", name, program.to_str().unwrap()]);
        }
        // Git looks into a file that was changed right after it was committed.
        std::fs::write(folder.join("a.js"), "2\n").unwrap();
        assert!(changed_since(folder, "HEAD").await.unwrap().is_empty());
        assert!(first_parent(folder, "HEAD").await.is_none());
        assert!(!fetch_commit(folder, "origin", "0123").await);
        assert_eq!(place_in_project(folder).await.folder, "");
        assert!(!folder.join(".git/started").exists());
    }
}
