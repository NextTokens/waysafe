//! Runs the scans, a few at a time.

use std::collections::VecDeque;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::FutureExt;
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, timeout};
use waysafe_core::inventory;
use waysafe_core::types::FindingStatus;
use waysafe_runtime::model::Pending;
use waysafe_runtime::research::{ResearchResult, research};

use crate::config::Config;
use crate::github::{Failure, Repository};
use crate::limits::lock;
use crate::log;
use crate::outside::Outside;
use crate::state::{SavedPaths, Stage, Store, Summary};

/// Time for a stopped scan to clean up.
const CLEAN_UP: Duration = Duration::from_secs(5);

struct Task {
    id: String,
    repository: Repository,
}

#[derive(Default)]
struct Line {
    waiting: VecDeque<Task>,
    active: usize,
    /// Places of requests that are still being checked.
    reserved: usize,
    is_closed: bool,
}

pub struct Queue {
    config: Arc<Config>,
    store: Arc<Store>,
    outside: Arc<dyn Outside>,
    line: Mutex<Line>,
    /// Changes whenever a place becomes free.
    freed: watch::Sender<()>,
    stop: watch::Sender<bool>,
}

/// A place in the queue. Free again when dropped, unless it was used.
pub struct Place {
    queue: Arc<Queue>,
    is_used: bool,
}

impl Drop for Place {
    fn drop(&mut self) {
        if !self.is_used {
            lock(&self.queue.line).reserved -= 1;
            self.queue.freed.send_replace(());
        }
    }
}

impl Queue {
    pub fn new(config: Arc<Config>, store: Arc<Store>, outside: Arc<dyn Outside>) -> Arc<Self> {
        let (freed, stop) = (watch::Sender::new(()), watch::Sender::new(false));
        Arc::new(Self { config, store, outside, line: Mutex::default(), freed, stop })
    }

    /// Taken before the slow checks of a request, so that many requests at the same time
    /// cannot all pass.
    pub fn reserve(self: &Arc<Self>) -> Option<Place> {
        let mut line = lock(&self.line);
        let taken = line.waiting.len() + line.active + line.reserved;
        if line.is_closed || taken >= self.config.max_concurrent_scans + self.config.max_queued_scans {
            return None;
        }
        line.reserved += 1;
        Some(Place { queue: self.clone(), is_used: false })
    }

    /// Running and waiting scans.
    pub fn depth(&self) -> (usize, usize) {
        let line = lock(&self.line);
        (line.active, line.waiting.len())
    }

    /// If a worker is free, the job has already started when this returns.
    pub fn add(self: &Arc<Self>, mut place: Place, id: String, repository: Repository) {
        place.is_used = true;
        {
            let mut line = lock(&self.line);
            line.reserved -= 1;
            if !line.is_closed {
                line.waiting.push_back(Task { id, repository });
            } else {
                drop(line);
                self.store.interrupt(&id);
            }
        }
        self.start_next();
        self.freed.send_replace(());
    }

    fn start_next(self: &Arc<Self>) {
        loop {
            let task = {
                let mut line = lock(&self.line);
                if line.active >= self.config.max_concurrent_scans {
                    return;
                }
                let Some(task) = line.waiting.pop_front() else { return };
                line.active += 1;
                task
            };
            let git_ref = self.store.job(&task.id).and_then(|job| job.git_ref);
            let which = git_ref.as_ref().map_or(String::new(), |name| format!(" ({name})"));
            let Repository { owner, name } = &task.repository;
            self.store.note(
                &task.id,
                Stage::Cloning,
                &format!("Cloning {owner}/{name}{which} into ephemeral workspace."),
            );
            let queue = self.clone();
            tokio::spawn(async move {
                queue.run(&task, git_ref).await;
                lock(&queue.line).active -= 1;
                queue.start_next();
                queue.freed.send_replace(());
            });
        }
    }

    /// Always leaves the job completed or failed.
    async fn run(&self, task: &Task, git_ref: Option<String>) {
        let started = Instant::now();
        let id = &task.id;
        self.save(id).await;
        let mut stop = self.stop.subscribe();
        let result = tokio::select! {
            result = AssertUnwindSafe(self.start_scan(task, git_ref)).catch_unwind() => Some(result),
            _ = stop.wait_for(|stop| *stop) => None,
        };
        match result {
            Some(Ok(Ok(result))) => self.record(id, result, started),
            Some(Ok(Err(failure))) => {
                self.store.fail(id, failure.message(), matches!(failure, Failure::Service(_)));
            }
            Some(Err(_)) => {
                log(format_args!("[scan:{id}] the scan panicked"));
                self.store.fail(id, Failure::internal().message(), true);
            }
            None => self.store.interrupt(id),
        }
        self.save(id).await;
    }

    /// The scan goes on if its progress cannot be saved. The next save includes it.
    async fn save(&self, id: &str) {
        if let Err(e) = self.store.save().await {
            log(format_args!("[scan:{id}] {e}"));
        }
    }

    /// In a box, because the compiler cannot follow the borrows of the whole scan.
    fn start_scan<'a>(
        &'a self,
        task: &'a Task,
        git_ref: Option<String>,
    ) -> Pending<'a, Result<ResearchResult, Failure>> {
        Box::pin(self.scan(task, git_ref))
    }

    async fn scan(&self, task: &Task, git_ref: Option<String>) -> Result<ResearchResult, Failure> {
        let id = &task.id;
        let internal = |e: waysafe_core::Error| {
            log(format_args!("[scan:{id}] internal scan failure: {e}"));
            Failure::internal()
        };
        let checkout = self.outside.fetch(&task.repository, git_ref.as_deref()).await?;
        let target = checkout.path().to_string_lossy().into_owned();
        self.check_file_count(target.clone(), internal).await?;

        let output = self.store.output_folder(id).to_string_lossy().into_owned();
        let options = self.config.research_options(target, output);
        let providers = self.outside.providers(&options).map_err(internal)?;
        let (notes, mut received) = mpsc::unbounded_channel::<(String, String)>();
        let work: Pending<Result<ResearchResult, waysafe_core::Error>> = Box::pin(async move {
            let progress = move |stage: &str, text: &str| {
                let _ = notes.send((stage.to_owned(), text.to_owned()));
            };
            research(&options, &providers, &progress).await
        });
        let record = async {
            while let Some((stage, text)) = received.recv().await {
                self.store.note(id, read_stage(&stage), &text);
                self.save(id).await;
            }
        };
        let (result, ()) = tokio::join!(work, record);
        let result = result.map_err(internal)?;
        if let Some(model) = &result.report.model
            && model.stop_reason.starts_with("error")
        {
            log(format_args!("[scan:{id}] the model service failed: {}", model.stop_reason));
            if result.report.findings.is_empty() {
                return Err(Failure::internal());
            }
        }
        Ok(result)
    }

    /// Before any tokens are spent.
    async fn check_file_count(
        &self,
        target: String,
        internal: impl Fn(waysafe_core::Error) -> Failure,
    ) -> Result<(), Failure> {
        let max_bytes = self.config.max_file_bytes;
        let work = move || inventory::build(&target, max_bytes).map(|inventory| inventory.files.len());
        let count = tokio::task::spawn_blocking(work).await;
        let count =
            count.map_err(|e| internal(waysafe_core::Error::new(e.to_string())))?.map_err(&internal)?;
        let max = self.config.max_manifest_files;
        if count == 0 {
            let text = "No supported source, template, or configuration files were found in this repository.";
            return Err(Failure::Visitor(text.to_owned()));
        }
        if count as u64 > max {
            return Err(Failure::Visitor(format!(
                "Repository contains {count} analyzable files, exceeding the free trial cap of {max} files. Join Early Access for larger repository quotas."
            )));
        }
        Ok(())
    }

    fn record(&self, id: &str, result: ResearchResult, started: Instant) {
        let report = &result.report;
        let rejected = report.findings.iter().filter(|f| f.status == FindingStatus::Rejected).count() as u64;
        let judges = report.judges.as_ref();
        let summary = Summary {
            run_status: report.run_status,
            manifest_files: report.manifest.file_count,
            retained_findings: report.findings.len() as u64 - rejected,
            rejected_findings: rejected,
            judge_confirmed: judges.map_or(0, |j| j.confirmed),
            judge_rejected: judges.map_or(0, |j| j.rejected),
            judge_inconclusive: judges.map_or(0, |j| j.inconclusive),
            judge_skipped: judges.and_then(|j| j.skipped).unwrap_or(0),
            duration_ms: started.elapsed().as_millis() as u64,
            extra: Default::default(),
        };
        let text = |path: &std::path::Path| path.to_string_lossy().into_owned();
        let paths = SavedPaths {
            json_path: text(&result.paths.json),
            markdown_path: text(&result.paths.markdown),
            sarif_path: result.sarif.as_deref().map(text),
            extra: Default::default(),
        };
        let is_service_failure = report.model.as_ref().is_some_and(|m| m.stop_reason.starts_with("error"));
        self.store.complete(id, paths, summary, is_service_failure);
    }

    /// Takes no new scans, records the waiting ones as interrupted, and gives the running
    /// ones some time. Afterwards everything is saved.
    pub async fn close(&self, grace: Duration) {
        let waiting = {
            let mut line = lock(&self.line);
            line.is_closed = true;
            std::mem::take(&mut line.waiting)
        };
        waiting.iter().for_each(|task| self.store.interrupt(&task.id));
        if let Err(e) = self.store.save().await {
            log(format_args!("[queue] {e}"));
        }
        let mut freed = self.freed.subscribe();
        let mut wait = async |time| {
            let is_empty = |(): &()| {
                let line = lock(&self.line);
                line.active + line.reserved == 0
            };
            timeout(time, freed.wait_for(is_empty)).await.is_ok()
        };
        if !wait(grace).await {
            self.stop.send_replace(true);
            if !wait(CLEAN_UP).await {
                log(format_args!("[queue] some scans did not stop in time"));
            }
        }
        if let Err(e) = self.store.save().await {
            log(format_args!("[queue] {e}"));
        }
    }
}

fn read_stage(name: &str) -> Stage {
    match name {
        "inventory" => Stage::Inventory,
        "adjudication" => Stage::Adjudication,
        "judge" => Stage::Judge,
        "reporting" => Stage::Reporting,
        _ => Stage::Research,
    }
}
