//! Runs a program without a shell and without our secrets. It always comes back: at the
//! timeout the whole process group is ended, even if a grandchild keeps the pipes open.

use std::io;
use std::path::Path;
use std::time::Duration;

use process_wrap::tokio::{ChildWrapper, CommandWrap};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::{Instant, sleep_until, timeout};
use waysafe_core::util::text::decode_utf8;

/// How long a program gets to stop by itself before it is killed.
#[cfg(unix)]
const GRACE: Duration = Duration::from_secs(2);

/// Variables a child may see. API keys, tokens and cookies are not among them, because
/// children handle untrusted repositories.
const SAFE_VARIABLES: &[&str] = &[
    "PATH",
    "Path",
    "HOME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "TEMP",
    "TMP",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "SYSTEMROOT",
    "SystemRoot",
    "SYSTEMDRIVE",
    "SystemDrive",
    "COMSPEC",
    "ComSpec",
    "WINDIR",
    "windir",
    "PROGRAMFILES",
    "ProgramFiles",
    "LOCALAPPDATA",
    "APPDATA",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "PYTHONUTF8",
    "PYTHONIOENCODING",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    /// `None` if a signal ended the program.
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

impl Output {
    pub fn succeeded(&self) -> bool {
        self.exit_code == Some(0) && !self.timed_out
    }
}

#[derive(Debug)]
pub struct Process<'a> {
    command: &'a str,
    args: Vec<&'a str>,
    folder: &'a Path,
    timeout: Duration,
    /// Shared by stdout and stderr. A program that writes more is stopped.
    max_output: usize,
    environment: Option<Vec<(String, String)>>,
}

impl<'a> Process<'a> {
    pub fn new(command: &'a str, folder: &'a Path) -> Self {
        Self {
            command,
            args: Vec::new(),
            folder,
            timeout: Duration::from_secs(120),
            max_output: 10_000_000,
            environment: None,
        }
    }

    pub fn args(mut self, args: impl IntoIterator<Item = &'a str>) -> Self {
        self.args.extend(args);
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn max_output(mut self, bytes: usize) -> Self {
        self.max_output = bytes;
        self
    }

    /// Replaces the default environment completely.
    pub fn environment(mut self, variables: Vec<(String, String)>) -> Self {
        self.environment = Some(variables);
        self
    }

    fn spawn(&self) -> io::Result<Group> {
        let mut command = CommandWrap::with_new(self.command, |command| {
            command
                .args(&self.args)
                .current_dir(self.folder)
                .env_clear()
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            match &self.environment {
                Some(variables) => command.envs(variables.iter().map(|(k, v)| (k, v))),
                None => command.envs(SAFE_VARIABLES.iter().filter_map(|k| Some((k, std::env::var_os(k)?)))),
            };
        });
        #[cfg(unix)]
        command.wrap(process_wrap::tokio::ProcessGroup::leader());
        #[cfg(windows)]
        command.wrap(process_wrap::tokio::JobObject);
        command
            .spawn()
            .map(Group)
            .map_err(|e| io::Error::new(e.kind(), format!("cannot start {}: {e}", self.command)))
    }

    /// Dropping the returned future kills the program and everything it started.
    pub async fn run(self) -> io::Result<Output> {
        let deadline = Instant::now() + self.timeout;
        let mut child = self.spawn()?;
        let mut stdout = Pipe::new(child.0.stdout().take());
        let mut stderr = Pipe::new(child.0.stderr().take());
        let mut status = None;
        let mut timed_out = false;
        while status.is_none() || stdout.is_open() || stderr.is_open() {
            tokio::select! {
                read = stdout.read(), if stdout.is_open() => read?,
                read = stderr.read(), if stderr.is_open() => read?,
                ended = child.0.wait(), if status.is_none() => status = Some(ended?),
                () = sleep_until(deadline) => {
                    timed_out = true;
                    break;
                }
            }
            if stdout.bytes.len() + stderr.bytes.len() > self.max_output {
                break;
            }
        }
        if status.is_none() || stdout.is_open() || stderr.is_open() {
            status = Some(child.end().await?);
            // What was written just before the end often says why.
            let _ = timeout(Duration::from_millis(200), async {
                while stdout.is_open() && stdout.bytes.len() < self.max_output {
                    stdout.read().await?;
                }
                while stderr.is_open() && stderr.bytes.len() < self.max_output {
                    stderr.read().await?;
                }
                io::Result::Ok(())
            })
            .await;
        }
        stdout.bytes.truncate(self.max_output);
        stderr.bytes.truncate(self.max_output - stdout.bytes.len());
        Ok(Output {
            exit_code: status.and_then(|s| s.code()),
            stdout: decode_utf8(&stdout.bytes),
            stderr: decode_utf8(&stderr.bytes),
            timed_out,
        })
    }
}

/// A Mac lets a program open 256 files. That is too few for many questions at once.
#[cfg(unix)]
pub fn allow_more_files() {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    /// macOS refuses more.
    const ENOUGH: u64 = 10_240;
    let limit = getrlimit(Resource::Nofile);
    let enough = limit.maximum.map_or(ENOUGH, |most| most.min(ENOUGH));
    // Without a number there is no limit.
    if limit.current.is_some_and(|now| now < enough) {
        let _ = setrlimit(Resource::Nofile, Rlimit { current: Some(enough), ..limit });
    }
}

/// A program with everything it started.
struct Group(Box<dyn ChildWrapper>);

impl Group {
    async fn end(&mut self) -> io::Result<std::process::ExitStatus> {
        #[cfg(unix)]
        {
            const SIGTERM: i32 = 15;
            let _ = self.0.signal(SIGTERM);
            let _ = timeout(GRACE, self.0.wait()).await;
        }
        // Also when the program itself has stopped: a grandchild may have ignored the signal.
        let _ = self.0.start_kill();
        self.0.wait().await
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        let _ = self.0.start_kill();
    }
}

struct Pipe<R> {
    reader: Option<R>,
    bytes: Vec<u8>,
}

impl<R: AsyncRead + Unpin> Pipe<R> {
    fn new(reader: Option<R>) -> Self {
        Self { reader, bytes: Vec::new() }
    }

    fn is_open(&self) -> bool {
        self.reader.is_some()
    }

    async fn read(&mut self) -> io::Result<()> {
        if let Some(reader) = &mut self.reader
            && reader.read_buf(&mut self.bytes).await? == 0
        {
            self.reader = None;
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn sh(script: &str) -> Process<'_> {
        Process::new("/bin/sh", Path::new("/")).args(["-c", script])
    }

    #[tokio::test]
    async fn reports_output_and_exit_code() {
        let out = sh("echo out; echo err >&2; exit 3").run().await.unwrap();
        assert_eq!((out.stdout.as_str(), out.stderr.as_str(), out.exit_code), ("out\n", "err\n", Some(3)));
        assert_eq!(sh("kill -9 $$").run().await.unwrap().exit_code, None);
        let missing = Process::new("/no/such/program", Path::new("/")).run().await.unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
    }

    #[tokio::test]
    async fn does_not_pass_secrets_on() {
        let out = Process::new("/usr/bin/env", Path::new("/")).run().await.unwrap();
        for line in out.stdout.lines() {
            let name = line.split('=').next().unwrap();
            assert!(SAFE_VARIABLES.contains(&name), "{name}");
        }
        let only = vec![("A".to_owned(), "1".to_owned())];
        let out = Process::new("/usr/bin/env", Path::new("/")).environment(only).run().await.unwrap();
        assert_eq!(out.stdout, "A=1\n");
    }

    #[tokio::test]
    async fn characters_split_between_writes_stay_whole() {
        let out = sh(r"printf '\303'; sleep 0.1; printf '\251'").run().await.unwrap();
        assert_eq!(out.stdout, "é");
    }

    /// Whether any process still runs with this marker in its command line.
    fn alive(marker: &str) -> bool {
        if !cfg!(target_os = "linux") {
            let all = std::process::Command::new("ps").args(["-axwwo", "command="]).output().unwrap();
            assert!(all.status.success());
            return String::from_utf8_lossy(&all.stdout).split_whitespace().any(|a| a == marker);
        }
        std::fs::read_dir("/proc").unwrap().flatten().any(|p| {
            std::fs::read(p.path().join("cmdline"))
                .is_ok_and(|c| String::from_utf8_lossy(&c).split('\0').any(|a| a == marker))
        })
    }

    async fn assert_gone(marker: &str) {
        for _ in 0..50 {
            if !alive(marker) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("still running: {marker}");
    }

    #[tokio::test]
    async fn a_grandchild_that_keeps_the_pipe_cannot_defeat_the_timeout() {
        let started = Instant::now();
        let out = sh("sleep 30.0101 & echo started").timeout(Duration::from_millis(300)).run().await.unwrap();
        assert!(out.timed_out);
        assert_eq!(out.stdout, "started\n");
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_gone("30.0101").await;
    }

    #[tokio::test]
    async fn kills_what_ignores_the_polite_signal() {
        let script = "trap '' TERM; sleep 30.0202 & while :; do sleep 0.1; done";
        let out = sh(script).timeout(Duration::from_millis(200)).run().await.unwrap();
        assert!(out.timed_out);
        assert_eq!(out.exit_code, None);
        assert_gone("30.0202").await;
    }

    #[tokio::test]
    async fn stops_a_program_that_writes_too_much() {
        let started = Instant::now();
        let out = sh("yes").max_output(1000).run().await.unwrap();
        assert_eq!(out.stdout.len(), 1000);
        assert!(!out.timed_out && out.exit_code != Some(0));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn cancelling_kills_the_whole_group() {
        let run = sh("sleep 30.0303 & sleep 30.0303").run();
        assert!(timeout(Duration::from_millis(200), run).await.is_err());
        assert_gone("30.0303").await;
    }
}
