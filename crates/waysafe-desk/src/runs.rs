//! Starts scans, reviews and tests as programs of their own, one test at a time, and
//! remembers them. What a test has finished is safe when it is stopped, and it can go on.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use indexmap::IndexMap;
use process_wrap::tokio::{ChildWrapper, CommandWrap, KillOnDrop};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::{sleep, timeout};
use waysafe_core::manifest::sha256;
use waysafe_core::util::json::document;
use waysafe_core::util::time::now_iso;
use waysafe_core::{Error, Result};
use waysafe_runtime::advisories;
use waysafe_runtime::model::endpoint::{ProviderName, WORKSPACE};
use waysafe_runtime::model::saved::Saved;
use waysafe_runtime::research::{JUDGE_KEY, SECOND_JUDGE_KEY};
use waysafe_runtime::review::{DECLINED, is_opinion};

use crate::log::{Log, Opinion, Origin};
use crate::results;
use crate::settings::{Connection, Settings, replace};

/// How long a stopped program has to save its work.
const GRACE: Duration = Duration::from_secs(10);
const TICK: Duration = Duration::from_secs(2);
const REVIEWS_AT_ONCE: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Scan,
    Review,
    Test,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Waiting,
    Running,
    Finished,
    Stopped,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Who {
    pub connection: String,
    pub model: String,
}

/// What a run was asked to do. Holds names of keys, never keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Run {
    pub id: String,
    pub kind: Kind,
    pub title: String,
    pub status: Status,
    pub created_at: String,
    pub started_at: Option<String>,
    pub ended_at: Option<String>,
    /// Why it ended early, for the owner.
    pub note: Option<String>,
    pub reviewer: Option<Who>,
    pub judge: Option<Who>,
    /// Another model, for what the first judge has not confirmed.
    #[serde(default)]
    pub second_judge: Option<Who>,
    /// The test it belongs to.
    pub test: Option<String>,
    /// What the owner chose, to show it again.
    pub choices: Value,
    /// Stop after so many tokens.
    pub token_limit: Option<u64>,
    /// The program's arguments.
    pub args: Vec<String>,
    /// A copy of the test program: a test can only go on with the very same one.
    pub program: Option<PathBuf>,
}

pub struct NewRun {
    pub kind: Kind,
    pub title: String,
    pub reviewer: Option<Who>,
    pub judge: Option<Who>,
    pub second_judge: Option<Who>,
    pub test: Option<String>,
    pub choices: Value,
    pub token_limit: Option<u64>,
    /// Without the output folder and the model service, which are added at the start.
    pub args: Vec<String>,
}

pub struct Programs {
    pub waysafe: PathBuf,
    /// Missing if only `waysafe` itself was installed.
    pub bench: Option<PathBuf>,
}

pub struct Runs {
    pub data: PathBuf,
    pub programs: Programs,
    pub settings: Mutex<Settings>,
    pub log: Log,
    runs: Mutex<IndexMap<String, Run>>,
    /// Tells a running program to stop.
    active: Mutex<HashMap<String, watch::Sender<bool>>>,
    helpers: tokio::sync::Mutex<HashMap<String, Box<dyn ChildWrapper>>>,
}

pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Runs {
    pub fn open(data: &Path, programs: Programs) -> Result<Arc<Self>> {
        let folder = data.join("runs");
        let refused = |e: std::io::Error| Error::new(format!("Cannot use {}: {e}", folder.display()));
        fs::create_dir_all(&folder).map_err(refused)?;
        let mut all: Vec<Run> = fs::read_dir(&folder)
            .map_err(refused)?
            .filter_map(|e| fs::read_to_string(e.ok()?.path().join("run.json")).ok())
            .filter_map(|text| serde_json::from_str(&text).ok())
            .collect();
        all.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
        let runs = Self {
            data: data.to_owned(),
            programs,
            settings: Mutex::new(Settings::load(data)?),
            log: Log::open(data)?,
            runs: Mutex::new(all.into_iter().map(|run| (run.id.clone(), run)).collect()),
            active: Mutex::default(),
            helpers: tokio::sync::Mutex::default(),
        };
        let interrupted: Vec<String> = lock(&runs.runs)
            .values()
            .filter(|r| matches!(r.status, Status::Running | Status::Waiting))
            .map(|r| r.id.clone())
            .collect();
        for id in interrupted {
            runs.change(&id, |run| {
                run.status = Status::Stopped;
                run.note = Some("WaySafe was closed.".to_owned());
            });
        }
        Ok(Arc::new(runs))
    }

    pub fn list(&self) -> Vec<Run> {
        lock(&self.runs).values().cloned().collect()
    }

    pub fn get(&self, id: &str) -> Result<Run> {
        lock(&self.runs).get(id).cloned().ok_or_else(|| Error::new("There is no such run."))
    }

    pub fn folder(&self, id: &str) -> PathBuf {
        self.data.join("runs").join(id)
    }

    pub fn output(&self, id: &str) -> PathBuf {
        self.folder(id).join("out")
    }

    fn change(&self, id: &str, change: impl FnOnce(&mut Run)) {
        let mut runs = lock(&self.runs);
        let Some(run) = runs.get_mut(id) else { return };
        change(run);
        if let Err(e) = replace(&self.folder(id).join("run.json"), &document(run), false) {
            eprintln!("{e}");
        }
    }

    pub fn add(self: &Arc<Self>, new: NewRun) -> Result<Run> {
        let program = (new.kind == Kind::Test).then(|| self.keep_program()).transpose()?;
        let at = now_iso();
        let mut random = [0; 3];
        getrandom::fill(&mut random).map_err(|e| Error::new(format!("No random numbers: {e}")))?;
        let random: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let run = Run {
            id: format!("{}-{random}", at[..19].replace([':', 'T'], "-")),
            kind: new.kind,
            title: new.title,
            status: Status::Waiting,
            created_at: at,
            started_at: None,
            ended_at: None,
            note: None,
            reviewer: new.reviewer,
            judge: new.judge,
            second_judge: new.second_judge,
            test: new.test,
            choices: new.choices,
            token_limit: new.token_limit,
            args: new.args,
            program,
        };
        let folder = self.folder(&run.id);
        let refused = |e: std::io::Error| Error::new(format!("Cannot create {}: {e}", folder.display()));
        fs::create_dir_all(&folder).map_err(refused)?;
        replace(&folder.join("run.json"), &document(&run), false)?;
        lock(&self.runs).insert(run.id.clone(), run.clone());
        self.start_waiting();
        Ok(run)
    }

    fn keep_program(&self) -> Result<PathBuf> {
        let missing =
            || Error::new("The test program waysafe-bench is missing. Build it with: cargo build --release");
        let source = self.programs.bench.as_ref().filter(|p| p.is_file()).ok_or_else(missing)?;
        let refused = |e: std::io::Error| Error::new(format!("Cannot copy the test program: {e}"));
        let sum = sha256(&fs::read(source).map_err(refused)?);
        let folder = self.data.join("programs").join(&sum[..12]);
        let kept = folder.join(source.file_name().unwrap_or_default());
        if !kept.is_file() {
            fs::create_dir_all(&folder).map_err(refused)?;
            let draft = folder.join("draft");
            fs::copy(source, &draft).and_then(|_| fs::rename(&draft, &kept)).map_err(refused)?;
        }
        Ok(kept)
    }

    /// Starts what is waiting, as far as there is room.
    fn start_waiting(self: &Arc<Self>) {
        let mut runs = lock(&self.runs);
        let is = |run: &&Run, status, is_test| run.status == status && (run.kind == Kind::Test) == is_test;
        let mut chosen = vec![];
        for (is_test, room) in [(true, 1), (false, REVIEWS_AT_ONCE)] {
            let running = runs.values().filter(|r| is(r, Status::Running, is_test)).count();
            let waiting = runs.values().filter(|r| is(r, Status::Waiting, is_test));
            chosen.extend(waiting.take(room.saturating_sub(running)).map(|r| r.id.clone()));
        }
        for id in &chosen {
            if let Some(run) = runs.get_mut(id) {
                run.status = Status::Running;
            }
            lock(&self.active).insert(id.clone(), watch::Sender::new(false));
        }
        drop(runs);
        for id in chosen {
            let all = Arc::clone(self);
            tokio::spawn(async move {
                all.change(&id, |run| {
                    run.started_at = Some(now_iso());
                    run.ended_at = None;
                    run.note = None;
                });
                let (status, note) = match all.work(&id).await {
                    // Also what a review has found before it reached its limit.
                    Ok((status, note)) => {
                        (status, note.or(all.follow_up(&id).unwrap_or_else(|e| Some(e.to_string()))))
                    }
                    Err(e) => (Status::Failed, Some(e.to_string())),
                };
                all.change(&id, |run| {
                    run.status = status;
                    run.note = note;
                    run.ended_at = Some(now_iso());
                });
                lock(&all.active).remove(&id);
                all.start_waiting();
            });
        }
    }

    /// Puts what a review found into the log: the main findings, and what the judge
    /// confirmed. The owner can add others. A second opinion goes to the findings it is about.
    /// Says so if some of them have not got one.
    fn follow_up(&self, id: &str) -> Result<Option<String>> {
        let run = self.get(id)?;
        if run.kind != Kind::Review {
            return Ok(None);
        }
        let report = results::report(&self.output(id))?;
        if let Some(entries) = run.choices["opinionFor"].as_object() {
            let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
            let (mut declined, mut unanswered) = (0, 0);
            for finding in report["findings"].as_array().into_iter().flatten() {
                let Some(entry) = finding["id"].as_str().and_then(|id| entries.get(id)?.as_str()) else {
                    continue;
                };
                let (verdict, why) = if finding["status"] == "rejected" {
                    ("gone".to_owned(), "The quoted code is not at this place any more.".to_owned())
                } else {
                    (text(&finding["judge"]["verdict"]), text(&finding["judge"]["why"]))
                };
                // An earlier opinion of the same model stays.
                if why.starts_with(DECLINED) {
                    declined += 1;
                    continue;
                }
                if verdict.is_empty() || !is_opinion(&why) {
                    unanswered += 1;
                    continue;
                }
                let (at, model) = (now_iso(), text(&run.choices["model"]));
                self.log.add_opinion(entry, Opinion { at, model, verdict, why, run: run.id.clone() })?;
            }
            let all = entries.len();
            let notes = [
                (declined, "The AI declined to judge", "Ask another one about them."),
                (unanswered, "There was no readable answer about", "Ask again about them."),
            ];
            let notes: Vec<String> = notes
                .iter()
                .filter(|(n, ..)| *n > 0)
                .map(|(n, what, then)| format!("{what} {n} of {all} findings. {then}"))
                .collect();
            return Ok((!notes.is_empty()).then(|| notes.join(" ")));
        }
        let findings = report["findings"].as_array().into_iter().flatten();
        for finding in findings.filter(|f| f["status"] != "rejected") {
            let is_confirmed =
                ["judge", "secondJudge"].iter().any(|who| finding[who]["verdict"] == "confirmed");
            if finding["main"] == true || is_confirmed {
                self.keep(&run, &report, finding)?;
            }
        }
        Ok(None)
    }

    /// Puts a finding of a review into the log, with what its judges say.
    pub fn keep(&self, run: &Run, report: &Value, finding: &Value) -> Result<String> {
        let id = self.log.add(&self.origin(run, report), finding)?;
        let [first, second] = self.judges(run);
        // One that was there before keeps its first judge.
        if self.log.get(&id)?.run == run.id {
            self.log.set_judge(&id, first)?;
        }
        let text = |name: &str| finding["secondJudge"][name].as_str().unwrap_or_default().to_owned();
        let (verdict, why) = (text("verdict"), text("why"));
        if let Some(model) = second.filter(|_| !verdict.is_empty() && is_opinion(&why)) {
            self.log.add_opinion(&id, Opinion { at: now_iso(), model, verdict, why, run: run.id.clone() })?;
        }
        Ok(id)
    }

    /// The first and the second judge of a run, as the page calls them. If a second judge went
    /// on from another run, the first one is there.
    pub fn judges(&self, run: &Run) -> [Option<String>; 2] {
        let label = |who: &Option<Who>| who.as_ref().map(|who| self.label_of(who));
        match run.choices["secondOf"].as_str() {
            Some(first) => [self.get(first).ok().and_then(|run| label(&run.judge)), label(&run.reviewer)],
            None => [label(&run.judge), label(&run.second_judge)],
        }
    }

    pub fn label_of(&self, who: &Who) -> String {
        let settings = lock(&self.settings);
        let model = settings.connection(&who.connection).ok();
        let model = model.and_then(|c| c.models.iter().find(|m| m.name == who.model));
        model.map(|m| m.label.clone()).filter(|l| !l.is_empty()).unwrap_or_else(|| who.model.clone())
    }

    pub fn origin(&self, run: &Run, report: &Value) -> Origin {
        let folder = run.choices["folder"].as_str().map(PathBuf::from);
        let name = folder.as_ref().and_then(|f| f.file_name()).map(|n| n.to_string_lossy().into_owned());
        Origin {
            project: name.unwrap_or_else(|| run.title.clone()),
            // As the owner has named it, because the folder can be a part of the project.
            repository: run.choices["repository"]
                .as_str()
                .map(str::to_owned)
                .or_else(|| folder.as_deref().and_then(advisories::origin)),
            folder,
            commit: report["commit"].as_str().map(str::to_owned),
            run: run.id.clone(),
        }
    }

    async fn work(self: &Arc<Self>, id: &str) -> Result<(Status, Option<String>)> {
        let run = self.get(id)?;
        let output = self.output(id);
        let mut args = run.args.clone();
        args.extend(["-o".to_owned(), output.to_string_lossy().into_owned()]);
        let mut variables = vec![];
        if let Some(reviewer) = &run.reviewer {
            let (settings, data) = (lock(&self.settings).clone(), &self.data);
            let service = settings.connection(&reviewer.connection)?.clone();
            args.extend(service_args(&service, "", &reviewer.model));
            if let Some(name) = &service.key_name {
                let key = settings.key(data, name).ok_or_else(|| no_key(&service))?;
                variables.push((key_variable(&service).to_owned(), key));
            }
            let mut services = vec![service.clone()];
            let judges =
                [(&run.judge, "judge-", JUDGE_KEY), (&run.second_judge, "second-judge-", SECOND_JUDGE_KEY)];
            for (judge, prefix, variable) in judges {
                let Some(judge) = judge else { continue };
                let own = settings.connection(&judge.connection)?.clone();
                args.extend(service_args(&own, prefix, &judge.model));
                if own.id != service.id {
                    if let Some(name) = &own.key_name {
                        let key = settings.key(data, name).ok_or_else(|| no_key(&own))?;
                        variables.push((variable.to_owned(), key));
                    } else {
                        // Or the reviewer's key would go there.
                        variables.push((variable.to_owned(), "local-no-key".to_owned()));
                    }
                    services.push(own);
                }
            }
            // A judge at Claude shares the reviewer's workspace, as it shares the key.
            if let Some(claude) = services.iter().find(|s| s.is_claude())
                && let Some(workspace) = settings.workspace(data, claude)
            {
                variables.push((WORKSPACE.to_owned(), workspace));
            }
            if services.iter().any(Connection::is_unencrypted) {
                args.push("--allow-insecure-http-base-url".to_owned());
            }
            for service in services {
                self.help(&service).await?;
            }
        }
        let program = run.program.as_ref().unwrap_or(&self.programs.waysafe);
        let log = self.folder(id).join("log.txt");
        let refused = |e: std::io::Error| Error::new(format!("Cannot start {}: {e}", program.display()));
        let open = || fs::OpenOptions::new().create(true).append(true).open(&log);
        let (out, err) = (open().map_err(refused)?, open().map_err(refused)?);
        let mut child = start(program, |command| {
            command.args(&args).envs(variables).stdout(out).stderr(err);
        })
        .map_err(refused)?;

        let stop = lock(&self.active).get(id).map(watch::Sender::subscribe);
        let mut stop = stop.ok_or_else(|| Error::new("The run was removed."))?;
        let mut why = None;
        let ended = loop {
            tokio::select! {
                ended = child.wait() => break ended.map_err(refused)?,
                _ = stop.wait_for(|stop| *stop) => {
                    why.get_or_insert_with(|| "You stopped it.".to_owned());
                }
                () = sleep(TICK) => {
                    if let Some(limit) = run.token_limit.filter(|_| run.kind == Kind::Test)
                        && let Some(used) = results::summary(&output).and_then(|s| s["tokens"].as_u64())
                        && used >= limit
                    {
                        why = Some("Your limit of tokens was reached.".to_owned());
                    }
                }
            }
            if why.is_some() {
                break end(&mut child).await.map_err(refused)?;
            }
        };
        let has_gaps = run.kind == Kind::Review && Saved::is_in(&output);
        Ok(match why {
            Some(why) => (Status::Stopped, Some(why)),
            None if ended.success() && has_gaps => {
                let note = "Some questions are open, because the service did not answer or your limit was reached. \"Go on\" asks only these.";
                (Status::Stopped, Some(note.to_owned()))
            }
            None if ended.success() => (Status::Finished, None),
            None => (Status::Failed, Some(last_error(&log))),
        })
    }

    pub fn stop(&self, id: &str) -> Result<()> {
        if let Some(stop) = lock(&self.active).get(id) {
            stop.send_replace(true);
            return Ok(());
        }
        if self.get(id)?.status == Status::Waiting {
            self.change(id, |run| run.status = Status::Stopped);
        }
        Ok(())
    }

    /// A test and a check of a large project go on where they were. Anything else begins again.
    pub fn go_on(self: &Arc<Self>, id: &str, token_limit: Option<u64>) -> Result<()> {
        let run = self.get(id)?;
        if !matches!(run.status, Status::Stopped | Status::Failed) {
            return Err(Error::new("Only a run that was stopped or has failed can go on."));
        }
        if let Some(program) = run.program.as_ref().filter(|p| !p.is_file()) {
            return Err(Error::new(format!("The program of this test is gone: {}", program.display())));
        }
        self.change(id, |run| {
            run.status = Status::Waiting;
            run.token_limit = token_limit;
            if run.choices["large"] == true {
                let limit = "--max-total-tokens=";
                run.args.retain(|arg| !arg.starts_with(limit));
                run.args.extend(token_limit.map(|tokens| format!("{limit}{tokens}")));
            }
        });
        self.start_waiting();
        Ok(())
    }

    /// Moves it out of the way. Nothing is deleted.
    pub fn remove(&self, id: &str) -> Result<()> {
        let run = self.get(id)?;
        if matches!(run.status, Status::Running | Status::Waiting) {
            return Err(Error::new("Stop it first."));
        }
        let bin = self.data.join("removed");
        let refused = |e: std::io::Error| Error::new(format!("Cannot remove it: {e}"));
        fs::create_dir_all(&bin).map_err(refused)?;
        fs::rename(self.folder(id), bin.join(id)).map_err(refused)?;
        lock(&self.runs).shift_remove(id);
        Ok(())
    }

    pub fn rename(&self, id: &str, title: &str) {
        self.change(id, |run| run.title = title.to_owned());
    }

    /// Starts the program that a service needs, unless something answers there already.
    async fn help(&self, service: &Connection) -> Result<()> {
        let Some(helper) = service.helper.as_ref().filter(|h| !h.command.is_empty()) else { return Ok(()) };
        let mut helpers = self.helpers.lock().await;
        if answers(service).await {
            return Ok(());
        }
        helpers.remove(&service.id);
        let refused = |e: std::io::Error| Error::new(format!("Cannot start {}: {e}", helper.command[0]));
        let log = fs::File::create(self.data.join(format!("{}.log", service.id))).map_err(refused)?;
        let child = start(Path::new(&helper.command[0]), |command| {
            command.args(&helper.command[1..]).envs(&helper.variables).stdout(Stdio::null()).stderr(log);
            if let Some(folder) = &helper.folder {
                command.current_dir(folder);
            }
        });
        helpers.insert(service.id.clone(), child.map_err(refused)?);
        for _ in 0..60 {
            if answers(service).await {
                return Ok(());
            }
            sleep(Duration::from_millis(250)).await;
        }
        helpers.remove(&service.id);
        Err(Error::new(format!("The program for \"{}\" was started, but does not answer.", service.name)))
    }

    /// Asks a service for its models. Costs nothing.
    pub async fn models(&self, service: &Connection) -> Result<Vec<String>> {
        self.help(service).await?;
        let settings = lock(&self.settings).clone();
        let key = service
            .key_name
            .as_ref()
            .map(|name| settings.key(&self.data, name).ok_or_else(|| no_key(service)));
        let workspace = settings.workspace(&self.data, service);
        crate::service::models(service, key.transpose()?, workspace).await
    }

    /// Ends everything that this program has started.
    pub async fn close(&self) {
        let waiting: Vec<String> =
            self.list().into_iter().filter(|r| r.status == Status::Waiting).map(|r| r.id).collect();
        waiting.iter().for_each(|id| self.change(id, |run| run.status = Status::Stopped));
        lock(&self.active).values().for_each(|stop| {
            stop.send_replace(true);
        });
        let _ = timeout(GRACE + Duration::from_secs(3), async {
            while !lock(&self.active).is_empty() {
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        for (_, mut helper) in self.helpers.lock().await.drain() {
            let _ = end(&mut helper).await;
        }
    }
}

fn no_key(service: &Connection) -> Error {
    Error::new(format!("The key for \"{}\" is missing. Enter it under Models.", service.name))
}

/// Where the program looks for the key of this service.
fn key_variable(service: &Connection) -> &'static str {
    match ProviderName::parse(&service.provider) {
        Some(ProviderName::Anthropic | ProviderName::AnthropicCompatible) => "ANTHROPIC_API_KEY",
        Some(ProviderName::Gemini) => "GEMINI_API_KEY",
        _ => "OPENAI_API_KEY",
    }
}

fn service_args(service: &Connection, prefix: &str, model: &str) -> Vec<String> {
    let mut args =
        vec![format!("--{prefix}provider={}", service.provider), format!("--{prefix}model={model}")];
    args.extend(service.base_url.iter().map(|url| format!("--{prefix}base-url={url}")));
    args.extend(service.reasoning.iter().map(|level| format!("--{prefix}reasoning={level}")));
    args
}

fn start(
    program: &Path,
    set_up: impl FnOnce(&mut tokio::process::Command),
) -> std::io::Result<Box<dyn ChildWrapper>> {
    let mut command = CommandWrap::with_new(program, |command| {
        // Keys that are not needed for this run stay here.
        for name in ["OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", WORKSPACE] {
            command.env_remove(name);
        }
        for name in [JUDGE_KEY, SECOND_JUDGE_KEY] {
            command.env_remove(name);
        }
        for name in ["OPENAI_BASE_URL", "ANTHROPIC_BASE_URL", "GEMINI_BASE_URL"] {
            command.env_remove(name);
        }
        command.stdin(Stdio::null());
        set_up(command);
    });
    #[cfg(unix)]
    command.wrap(process_wrap::tokio::ProcessGroup::leader());
    #[cfg(windows)]
    command.wrap(process_wrap::tokio::JobObject);
    command.wrap(KillOnDrop);
    command.spawn()
}

/// Asks the program to end, and ends it if it does not.
async fn end(child: &mut Box<dyn ChildWrapper>) -> std::io::Result<std::process::ExitStatus> {
    #[cfg(unix)]
    if let Some(id) = child.id().and_then(|id| rustix::process::Pid::from_raw(id as i32)) {
        let _ = rustix::process::kill_process_group(id, rustix::process::Signal::INT);
        if let Ok(ended) = timeout(GRACE, child.wait()).await {
            // Also what it has started, if that is still there.
            let _ = child.start_kill();
            return ended;
        }
    }
    child.start_kill()?;
    child.wait().await
}

async fn answers(service: &Connection) -> bool {
    let address = service.base_url.as_deref().and_then(|url| url::Url::parse(url).ok());
    let Some(address) = address else { return false };
    let place = (address.host_str().unwrap_or_default(), address.port_or_known_default().unwrap_or(80));
    matches!(timeout(Duration::from_secs(2), TcpStream::connect(place)).await, Ok(Ok(_)))
}

/// The end of a log, for a reader.
pub fn tail(path: &Path, bytes: usize) -> String {
    let text = fs::read(path).unwrap_or_default();
    let start = text.len().saturating_sub(bytes);
    String::from_utf8_lossy(&text[start..]).into_owned()
}

fn last_error(log: &Path) -> String {
    let text = tail(log, 4000);
    let error = text.lines().rev().find_map(|line| line.strip_prefix("Error: "));
    error.unwrap_or("The program ended without a reason. See the log.").to_owned()
}

/// The steps of a review that is running, from its log.
pub fn steps(log: &Path) -> Value {
    let text = tail(log, 20_000);
    let step = |line: &str| {
        let (stage, detail) = line.strip_prefix('[')?.split_once("] ")?;
        Some((stage.to_owned(), detail.to_owned()))
    };
    let steps: Vec<(String, String)> = text.lines().filter_map(step).collect();
    let last = |name: &str| steps.iter().rev().find(|(stage, _)| stage == name).map(|(_, detail)| detail);
    let now = steps.last().map(|(stage, _)| stage.as_str());
    let judge = if now == Some("second judge") { "second judge" } else { "judge" };
    json!({ "now": now, "reviewed": last("review"), "judged": last(judge) })
}
