//! Which repositories are accepted, and how one is fetched.

use std::path::Path;
use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;
use tokio::time::{interval, sleep};
use url::Url;
use waysafe_core::paths;
use waysafe_core::util::text::{trim_space, utf16_prefix};
use waysafe_runtime::process::Process;

use crate::log;

const CLONE_TIMEOUT: Duration = Duration::from_secs(60);
const DISK_CHECK: Duration = Duration::from_millis(500);

/// Why a visitor does not get a result.
#[derive(Debug, Clone, PartialEq)]
pub enum Failure {
    /// The visitor asked for something that is not possible.
    Visitor(String),
    /// Our fault. The visitor reads this text; details are only in the log.
    Service(String),
}

impl Failure {
    pub fn internal() -> Self {
        Self::Service("Scan failed due to an internal error. Please try again later.".to_owned())
    }

    pub fn message(&self) -> &str {
        let (Self::Visitor(message) | Self::Service(message)) = self;
        message
    }
}

fn pattern(pattern: &str) -> Regex {
    Regex::new(pattern).expect("a valid pattern")
}

/// A branch, tag or commit. Nothing that Git could take for an option or a range.
pub fn check_ref(raw: &str) -> Result<&str, String> {
    static REF: LazyLock<Regex> =
        LazyLock::new(|| pattern(r"\A[A-Za-z0-9._/~^@{}][A-Za-z0-9._/~^@{}:-]{0,200}\z"));
    let name = trim_space(raw);
    if REF.is_match(name) && !name.contains("..") {
        Ok(name)
    } else {
        Err(format!("Invalid Git ref \"{raw}\". Pass a branch, tag, or commit SHA."))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Repository {
    pub owner: String,
    pub name: String,
}

impl Repository {
    pub fn parse(raw: &str) -> Result<Self, String> {
        static SHORT: LazyLock<Regex> = LazyLock::new(|| pattern(r"\A[A-Za-z0-9-]+/[A-Za-z0-9._-]+\z"));
        static OWNER: LazyLock<Regex> = LazyLock::new(|| pattern(r"\A[A-Za-z0-9][A-Za-z0-9-]{0,38}\z"));
        static NAME: LazyLock<Regex> = LazyLock::new(|| pattern(r"\A[A-Za-z0-9._-]{1,100}\z"));
        let text = trim_space(raw);
        if text.is_empty() {
            return Err(
                "Please enter a public GitHub repository URL (e.g. https://github.com/owner/repo).".into()
            );
        }
        let path = if SHORT.is_match(text) {
            text.to_owned()
        } else {
            let Ok(url) = Url::parse(text) else {
                return Err("Invalid repository URL. Use https://github.com/owner/repo.".into());
            };
            if url.scheme() != "https" || url.host_str() != Some("github.com") {
                return Err(
                    "Only public https://github.com/<owner>/<repo> repositories are supported.".into()
                );
            }
            if !url.username().is_empty()
                || url.password().is_some_and(|p| !p.is_empty())
                || url.port().is_some()
            {
                return Err("Credentials and custom ports are not allowed in repository URLs.".into());
            }
            url.path().to_owned()
        };
        let mut parts = path.split('/').filter(|part| !part.is_empty());
        let (Some(owner), Some(name)) = (parts.next(), parts.next()) else {
            return Err("Repository URL must include both owner and repository name.".into());
        };
        let name = match name.len().checked_sub(4).and_then(|at| name.split_at_checked(at)) {
            Some((name, end)) if end.eq_ignore_ascii_case(".git") => name,
            _ => name,
        };
        if !OWNER.is_match(owner) || !NAME.is_match(name) || matches!(name, "." | "..") {
            return Err("Invalid GitHub owner or repository name.".into());
        }
        Ok(Self { owner: owner.to_owned(), name: name.to_owned() })
    }

    pub fn url(&self) -> String {
        format!("https://github.com/{}/{}", self.owner, self.name)
    }

    pub fn clone_url(&self) -> String {
        format!("{}.git", self.url())
    }

    pub fn key(&self) -> String {
        format!("{}/{}", self.owner, self.name).to_lowercase()
    }
}

/// The size of all files below a folder, without following links. Stops as soon as it is
/// more than `limit`.
pub fn folder_size(folder: &Path, limit: u64) -> u64 {
    let mut total = 0;
    let mut folders = vec![folder.to_owned()];
    while let Some(folder) = folders.pop() {
        // Git moves and removes files while we look.
        for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
            let Ok(info) = entry.metadata() else { continue };
            if info.is_dir() {
                folders.push(entry.path());
            } else if info.is_file() {
                total += info.len();
                if total > limit {
                    return total;
                }
            }
        }
    }
    total
}

/// A repository on disk, removed when dropped.
pub struct Checkout {
    pub folder: tempfile::TempDir,
}

impl Checkout {
    pub fn path(&self) -> std::path::PathBuf {
        self.folder.path().join("repo")
    }

    pub fn new() -> std::io::Result<Self> {
        Ok(Self { folder: tempfile::Builder::new().prefix("waysafe-clone-").tempdir_in(paths::temp_dir())? })
    }
}

/// Only the newest commit, only over HTTPS, and without anything that a repository could
/// use to run code or reach other files.
pub async fn clone(
    git: &str,
    repository: &Repository,
    git_ref: Option<&str>,
    max_bytes: u64,
) -> Result<Checkout, Failure> {
    let name = format!("{}/{}", repository.owner, repository.name);
    let git_ref = git_ref.map(check_ref).transpose().map_err(Failure::Visitor)?;
    let checkout = Checkout::new().map_err(|e| {
        log(format_args!("[github] cannot create a folder for {name}: {e}"));
        Failure::internal()
    })?;
    let folder = checkout.folder.path().to_owned();
    let (url, target) = (repository.clone_url(), checkout.path().to_string_lossy().into_owned());
    let mut args = vec![
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.https.allow=always",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.symlinks=false",
        "-c",
        "core.fsmonitor=false",
        "clone",
        "--depth",
        "1",
        "--single-branch",
        "--no-tags",
        "--no-recurse-submodules",
    ];
    args.extend(git_ref.iter().flat_map(|name| ["--branch", *name]));
    args.extend(["--", &url, &target]);
    let path = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".to_owned());
    let variables = [
        ("PATH", path.as_str()),
        ("HOME", &folder.to_string_lossy()),
        ("GIT_TERMINAL_PROMPT", "0"),
        ("GIT_CONFIG_NOSYSTEM", "1"),
    ]
    .map(|(name, value)| (name.to_owned(), value.to_owned()));
    let git = Process::new(git, &folder).args(args).timeout(CLONE_TIMEOUT).environment(variables.to_vec());

    let too_large = || {
        let limit = (max_bytes as f64 / 1_048_576.0).round();
        Failure::Visitor(format!(
            "Repository unpacked size exceeded the free trial disk limit of {limit} MB."
        ))
    };
    let size = || {
        let folder = folder.clone();
        async move { tokio::task::spawn_blocking(move || folder_size(&folder, max_bytes)).await.unwrap_or(0) }
    };
    let watch = async {
        let mut ticks = interval(DISK_CHECK);
        loop {
            ticks.tick().await;
            if size().await > max_bytes {
                return;
            }
        }
    };
    // Whichever ends first drops the other, and dropping Git ends all its processes.
    let output = tokio::select! {
        output = git.run() => output,
        () = watch => return Err(too_large()),
        () = sleep(CLONE_TIMEOUT * 2) => Err(std::io::ErrorKind::TimedOut.into()),
    };
    let detail = match &output {
        Ok(output) if output.timed_out => {
            return Err(Failure::Service("Cloning the repository timed out after 60 seconds.".to_owned()));
        }
        // It can grow past the limit between two looks.
        Ok(output) if output.succeeded() => {
            return if size().await > max_bytes { Err(too_large()) } else { Ok(checkout) };
        }
        Ok(output) => utf16_prefix(trim_space(&output.stderr), 500),
        Err(e) => e.to_string(),
    };
    log(format_args!("[github] git clone failed for {name}: {detail}"));
    let which = git_ref.map_or(String::new(), |name| format!(" and branch/tag \"{name}\""));
    let message = format!("Could not clone {name}. Verify the repository{which} exist and are public.");
    // Everything else, such as a network problem, is not the visitor's mistake.
    let is_wrong_name = ["not found", "could not read Username", "Authentication failed"]
        .iter()
        .any(|text| detail.contains(text));
    Err(if is_wrong_name { Failure::Visitor(message) } else { Failure::Service(message) })
}
