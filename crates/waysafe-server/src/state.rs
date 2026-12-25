//! What the service must not forget: jobs, used trials, and the waiting list. All of it is
//! one file.

use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::watch;
use uuid::Uuid;
use waysafe_core::documents::parse_json;
use waysafe_core::types::{Extra, RunStatus};
use waysafe_core::util::json::document;
use waysafe_core::util::text::trim_space;
use waysafe_core::util::time::{iso, now_iso, now_ms};
use waysafe_core::{Error, Result};

use crate::identity::{Signer, is_same, new_token, normal_email, token_hash};
use crate::limits::lock;

const FILE: &str = "service-state.json";
const DEV_SECRET: &str = ".dev-secret";
const SCHEMA: u64 = 2;
const DAY_MS: i64 = 86_400_000;

const RESTARTED: &str = "Worker restarted before this scan completed.";
/// Added to what a visitor reads if their trial still counts as unused.
pub const NOT_USED_UP: &str = "Your free scan was not used up, so you can start it again.";
/// Lookups are by hash, so none of them ever finds a key that starts so.
const REPLACED: &str = "replaced:";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stage {
    Queued,
    Cloning,
    Inventory,
    Research,
    Adjudication,
    Judge,
    Reporting,
    Completed,
    Failed,
}

impl Stage {
    pub fn is_final(self) -> bool {
        matches!(self, Self::Completed | Self::Failed)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub at: String,
    pub stage: Stage,
    pub message: String,
    #[serde(flatten)]
    extra: Extra,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedPaths {
    pub json_path: String,
    pub markdown_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sarif_path: Option<String>,
    #[serde(flatten)]
    pub extra: Extra,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub run_status: RunStatus,
    pub manifest_files: u64,
    pub retained_findings: u64,
    pub rejected_findings: u64,
    pub judge_confirmed: u64,
    pub judge_rejected: u64,
    pub judge_inconclusive: u64,
    pub judge_skipped: u64,
    pub duration_ms: u64,
    #[serde(flatten)]
    pub extra: Extra,
}

/// Which marks a job has set, to take them back if it fails through our fault. Jobs of the
/// reference's service do not have it, and get nothing back.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Trial {
    ip_hash: String,
    token_id: String,
    #[serde(default)]
    given_back: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Job {
    pub id: String,
    pub created_at: String,
    pub updated_at: String,
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
    pub repo_url: String,
    pub owner: String,
    pub repo: String,
    #[serde(default, rename = "ref", skip_serializing_if = "Option::is_none")]
    pub git_ref: Option<String>,
    email_hash: String,
    access_token_hash: String,
    pub status: Stage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub events: Vec<Event>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_paths: Option<SavedPaths>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<Summary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trial: Option<Trial>,
    #[serde(flatten)]
    extra: Extra,
}

impl Job {
    fn note(&mut self, stage: Stage, message: &str) {
        let at = now_iso();
        self.status = stage;
        self.updated_at.clone_from(&at);
        self.events.push(Event { at, stage, message: message.to_owned(), extra: Extra::new() });
    }

    fn end(&mut self, stage: Stage, message: &str) {
        self.note(stage, message);
        self.completed_at = Some(self.updated_at.clone());
    }

    /// An unreadable date counts as passed.
    fn is_expired(&self, now: &str) -> bool {
        let is_date =
            self.expires_at.len() == now.len() && self.expires_at.starts_with(|c: char| c.is_ascii_digit());
        !is_date || now > self.expires_at.as_str()
    }

    /// What a visitor may see.
    pub fn public(&self) -> Value {
        let mut out = json!({
            "id": self.id,
            "createdAt": self.created_at,
            "updatedAt": self.updated_at,
            "expiresAt": self.expires_at,
        });
        let mut set = |key: &str, value: Value| {
            if !value.is_null() {
                out[key] = value;
            }
        };
        set("completedAt", json!(self.completed_at));
        set("repoUrl", json!(self.repo_url));
        set("owner", json!(self.owner));
        set("repo", json!(self.repo));
        set("ref", json!(self.git_ref));
        set("status", json!(self.status));
        set("error", json!(self.error));
        set("events", json!(self.events));
        set("summary", json!(self.summary));
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WaitlistEntry {
    id: String,
    created_at: String,
    email: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    github_org: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    note: Option<String>,
    source: String,
    #[serde(flatten)]
    extra: Extra,
}

type Marks = IndexMap<String, Value>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Saved {
    schema_version: u64,
    #[serde(default)]
    scans: IndexMap<String, Job>,
    #[serde(default)]
    used_emails: Marks,
    #[serde(default)]
    used_ips: Marks,
    #[serde(default)]
    used_tokens: Marks,
    #[serde(default)]
    daily_counts: IndexMap<String, u64>,
    #[serde(default)]
    waitlist: Vec<WaitlistEntry>,
    /// What a later version has added.
    #[serde(flatten)]
    extra: Extra,
}

impl Saved {
    fn empty() -> Self {
        Self {
            schema_version: SCHEMA,
            scans: IndexMap::new(),
            used_emails: Marks::new(),
            used_ips: Marks::new(),
            used_tokens: Marks::new(),
            daily_counts: IndexMap::new(),
            waitlist: vec![],
            extra: Extra::new(),
        }
    }

    /// Ends a job without a result. If it is our fault, the visitor gets one replacement:
    /// the marks are removed, and that is noted under a key of its own.
    fn fail(&mut self, id: &str, message: &str, is_our_fault: bool) {
        let Some(job) = self.scans.get_mut(id).filter(|job| !job.status.is_final()) else { return };
        let mut message = message.to_owned();
        if is_our_fault && give_back(job, &mut self.used_emails, &mut self.used_ips, &mut self.used_tokens) {
            message = format!("{message} {NOT_USED_UP}");
        }
        job.end(Stage::Failed, &message);
        job.error = Some(message);
    }

    /// Ends a job that this or an earlier process did not finish. It has no time of its end.
    fn interrupt(&mut self, id: &str) {
        self.fail(id, RESTARTED, true);
        if let Some(job) = self.scans.get_mut(id).filter(|job| job.status == Stage::Failed) {
            job.completed_at = None;
        }
    }
}

/// Whether the visitor of this job may try again. Nobody gets a second replacement.
fn give_back(job: &mut Job, emails: &mut Marks, ips: &mut Marks, tokens: &mut Marks) -> bool {
    let Some(trial) = job.trial.as_mut().filter(|trial| !trial.given_back) else { return false };
    let (email, ip) = (format!("{REPLACED}{}", job.email_hash), format!("{REPLACED}{}", trial.ip_hash));
    if emails.contains_key(&email) || ips.contains_key(&ip) {
        return false;
    }
    emails.shift_remove(&job.email_hash);
    ips.shift_remove(&trial.ip_hash);
    tokens.shift_remove(&trial.token_id);
    let mark = json!({ "at": now_iso() });
    emails.insert(email, mark.clone());
    ips.insert(ip, mark);
    trial.given_back = true;
    true
}

struct Live {
    saved: Saved,
    /// Goes up with every change.
    version: u64,
    /// Trials of requests that are still being checked.
    reserved: Vec<Reserved>,
}

#[derive(Clone, PartialEq)]
struct Reserved {
    number: Uuid,
    day: String,
    email_hash: String,
    ip_hash: String,
    token_id: Option<String>,
}

pub struct Store {
    folder: PathBuf,
    pub signer: Signer,
    live: Mutex<Live>,
    /// The version on disk. Held while saving, so that saves happen one after the other.
    on_disk: Mutex<u64>,
    changed: watch::Sender<()>,
}

/// A trial that nobody else can take. Free again when dropped, unless a job was made of it.
pub struct TrialPlace {
    store: Arc<Store>,
    reserved: Reserved,
}

impl Drop for TrialPlace {
    fn drop(&mut self) {
        lock(&self.store.live).reserved.retain(|r| *r != self.reserved);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoTrial {
    DailyCap,
    Used,
}

pub struct NewJob<'a> {
    pub repo_url: &'a str,
    pub owner: &'a str,
    pub repo: &'a str,
    pub git_ref: Option<&'a str>,
    pub email: &'a str,
    pub report_ttl_hours: u64,
    /// `None` for the administrator.
    pub trial: Option<TrialPlace>,
}

pub struct CreatedJob {
    pub id: String,
    pub access_token: String,
    pub trial_cookie: Option<String>,
}

pub enum Access {
    Allowed(Box<Job>),
    Expired,
    Unknown,
}

impl Store {
    /// Never writes over a state that it cannot read. `may_create` allows a new, empty one.
    pub fn open(folder: &Path, secret: Option<&str>, may_create: bool) -> Result<Arc<Self>> {
        let path = folder.join(FILE);
        let refuse = |why: String| Err(Error::new(format!("{why} Nothing was changed.")));
        let saved = match fs::read_to_string(&path) {
            Ok(text) => match read(&text) {
                Ok(saved) => saved,
                Err(why) => return refuse(format!("Cannot use {}: {why}.", path.display())),
            },
            Err(e) if e.kind() != ErrorKind::NotFound => {
                return refuse(format!("Cannot read {}: {e}.", path.display()));
            }
            Err(_) => {
                let reports = fs::read_dir(folder.join("reports"));
                if reports.is_ok_and(|mut reports| reports.next().is_some()) {
                    return refuse(format!(
                        "{} is missing, but its folder has reports. Restore the file from a backup.",
                        path.display()
                    ));
                }
                if !may_create {
                    return refuse(format!(
                        "There is no {}. Is the volume missing? For the first start, set WAYSAFE_CREATE_STATE=true.",
                        path.display()
                    ));
                }
                Saved::empty()
            }
        };
        let refused =
            |e: io::Error| Error::new(format!("Cannot use the data folder {}: {e}", folder.display()));
        fs::create_dir_all(folder.join("reports")).map_err(refused)?;
        let secret = match secret {
            Some(secret) => secret.to_owned(),
            None => dev_secret(&folder.join(DEV_SECRET)).map_err(refused)?,
        };
        remove_drafts(folder);

        let store = Self {
            folder: folder.to_owned(),
            signer: Signer::new(&secret),
            live: Mutex::new(Live { saved, version: 1, reserved: vec![] }),
            on_disk: Mutex::new(0),
            changed: watch::Sender::new(()),
        };
        store.edit(|saved| {
            let open = saved.scans.values().filter(|job| !job.status.is_final());
            let open: Vec<String> = open.map(|job| job.id.clone()).collect();
            open.iter().for_each(|id| saved.interrupt(id));
        });
        // Also shows now, and not at the first scan, that the folder can be written.
        store.save_now()?;
        Ok(Arc::new(store))
    }

    pub fn output_folder(&self, id: &str) -> PathBuf {
        self.folder.join("reports").join(id)
    }

    fn edit<T>(&self, change: impl FnOnce(&mut Saved) -> T) -> T {
        let mut live = lock(&self.live);
        let result = change(&mut live.saved);
        live.version += 1;
        drop(live);
        self.changed.send_replace(());
        result
    }

    /// Changes in memory are saved together with those that came after them.
    fn save_now(&self) -> Result<()> {
        let wanted = lock(&self.live).version;
        let mut on_disk = lock(&self.on_disk);
        if *on_disk >= wanted {
            return Ok(());
        }
        let (version, text) = {
            let live = lock(&self.live);
            (live.version, document(&live.saved))
        };
        // Another attempt does not depend on whether this one succeeds.
        replace(&self.folder.join(FILE), text.as_bytes())
            .map_err(|e| Error::new(format!("Cannot save the service state: {e}")))?;
        *on_disk = version;
        Ok(())
    }

    /// Finishes even if the caller goes away.
    pub async fn save(self: &Arc<Self>) -> Result<()> {
        let store = self.clone();
        let done = tokio::task::spawn_blocking(move || store.save_now()).await;
        done.map_err(|e| Error::new(format!("An internal task failed: {e}")))?
    }

    /// Wakes up after every change.
    pub fn watch(&self) -> watch::Receiver<()> {
        self.changed.subscribe()
    }

    // --- trials ---------------------------------------------------------------------------------

    pub fn used_today(&self) -> u64 {
        used_on(&lock(&self.live), &today())
    }

    /// Checks and takes a trial in one step, before anything slow happens, so that two
    /// requests at the same time cannot both have it.
    pub fn reserve_trial(
        self: &Arc<Self>,
        email: &str,
        address_group: &str,
        cookie: Option<&str>,
        max_per_day: u64,
    ) -> std::result::Result<TrialPlace, NoTrial> {
        let day = today();
        let mut live = lock(&self.live);
        if used_on(&live, &day) >= max_per_day {
            return Err(NoTrial::DailyCap);
        }
        let email_hash = self.signer.email_hash(email);
        let ip_hash = self.signer.hash("ip", address_group);
        let token = cookie.and_then(|cookie| self.signer.read_trial_cookie(cookie));
        let is_token = |id: &Option<String>| token.is_some() && id.as_deref() == token;
        let saved = &live.saved;
        let is_used = saved.used_emails.contains_key(&email_hash)
            || saved.used_ips.contains_key(&ip_hash)
            || token.is_some_and(|token| saved.used_tokens.contains_key(token))
            || live
                .reserved
                .iter()
                .any(|r| r.email_hash == email_hash || r.ip_hash == ip_hash || is_token(&r.token_id));
        if is_used {
            return Err(NoTrial::Used);
        }
        let token_id = token.map(str::to_owned);
        let reserved = Reserved { number: Uuid::new_v4(), day, email_hash, ip_hash, token_id };
        live.reserved.push(reserved.clone());
        Ok(TrialPlace { store: self.clone(), reserved })
    }

    // --- jobs -----------------------------------------------------------------------------------

    /// Saves a new job and uses up the trial, or does neither.
    pub async fn create(self: &Arc<Self>, new: NewJob<'_>) -> Result<CreatedJob> {
        let now = now_ms();
        let at = iso(now);
        let id = format!("scan-{}-{}", at[..19].replace(':', "-"), &Uuid::new_v4().to_string()[..8]);
        let access_token = new_token();
        let trial = new.trial.as_ref().map(|place| Trial {
            ip_hash: place.reserved.ip_hash.clone(),
            token_id: token_hash(&new_token())[..16].to_owned(),
            given_back: false,
        });
        let mut job = Job {
            id: id.clone(),
            created_at: at.clone(),
            updated_at: at.clone(),
            expires_at: iso(now + new.report_ttl_hours as i64 * 3_600_000),
            completed_at: None,
            repo_url: new.repo_url.to_owned(),
            owner: new.owner.to_owned(),
            repo: new.repo.to_owned(),
            git_ref: new.git_ref.map(str::to_owned),
            email_hash: self.signer.email_hash(new.email),
            access_token_hash: token_hash(&access_token),
            status: Stage::Queued,
            error: None,
            events: vec![],
            report_paths: None,
            summary: None,
            trial: trial.clone(),
            extra: Extra::new(),
        };
        job.note(Stage::Queued, "Scan queued for isolated analysis.");
        let email_hash = job.email_hash.clone();
        let day = new.trial.as_ref().map(|place| place.reserved.day.clone());
        self.edit(|saved| {
            if let (Some(trial), Some(day)) = (&trial, &day) {
                let mark = json!({ "at": at });
                saved.used_emails.insert(email_hash.clone(), mark.clone());
                saved.used_ips.insert(trial.ip_hash.clone(), mark.clone());
                saved.used_tokens.insert(trial.token_id.clone(), mark);
                *saved.daily_counts.entry(day.clone()).or_default() += 1;
            }
            saved.scans.insert(id.clone(), job);
        });
        // From here on the marks count, not the reservation.
        drop(new.trial);
        if let Err(e) = self.save().await {
            self.edit(|saved| {
                saved.scans.shift_remove(&id);
                if let (Some(trial), Some(day)) = (&trial, &day) {
                    saved.used_emails.shift_remove(&email_hash);
                    saved.used_ips.shift_remove(&trial.ip_hash);
                    saved.used_tokens.shift_remove(&trial.token_id);
                    if let Some(count) = saved.daily_counts.get_mut(day) {
                        *count = count.saturating_sub(1);
                    }
                }
            });
            return Err(e);
        }
        let trial_cookie = trial.map(|trial| self.signer.trial_cookie(&trial.token_id));
        Ok(CreatedJob { id, access_token, trial_cookie })
    }

    pub fn job(&self, id: &str) -> Option<Job> {
        lock(&self.live).saved.scans.get(id).cloned()
    }

    pub fn open_job(&self, id: &str, token: Option<&str>) -> Access {
        let Some(job) = self.job(id) else { return Access::Unknown };
        let is_allowed =
            token.is_some_and(|t| !t.is_empty() && is_same(&token_hash(t), &job.access_token_hash));
        match (is_allowed, job.is_expired(&now_iso())) {
            (false, _) => Access::Unknown,
            (true, true) => Access::Expired,
            (true, false) => Access::Allowed(Box::new(job)),
        }
    }

    pub fn note(&self, id: &str, stage: Stage, message: &str) {
        self.edit(|saved| {
            if let Some(job) = saved.scans.get_mut(id).filter(|job| !job.status.is_final()) {
                job.note(stage, message);
            }
        });
    }

    /// `is_service_failure`: there is a result, but a service failed on the way to it.
    pub fn complete(&self, id: &str, paths: SavedPaths, summary: Summary, is_service_failure: bool) {
        self.edit(|saved| {
            let Some(job) = saved.scans.get_mut(id).filter(|job| !job.status.is_final()) else { return };
            let mut message = format!(
                "Completed ({}): {} candidate(s) retained, {} judge-confirmed.",
                summary.run_status, summary.retained_findings, summary.judge_confirmed
            );
            if is_service_failure
                && give_back(job, &mut saved.used_emails, &mut saved.used_ips, &mut saved.used_tokens)
            {
                message = format!("{message} {NOT_USED_UP}");
            }
            job.report_paths = Some(paths);
            job.summary = Some(summary);
            job.end(Stage::Completed, &message);
        });
    }

    pub fn fail(&self, id: &str, message: &str, is_our_fault: bool) {
        self.edit(|saved| saved.fail(id, message, is_our_fault));
    }

    pub fn interrupt(&self, id: &str) {
        self.edit(|saved| saved.interrupt(id));
    }

    /// Deletes finished jobs whose time is over, with their reports, and old daily counts.
    pub async fn delete_expired(self: &Arc<Self>) -> Result<usize> {
        let now = now_iso();
        let oldest_day = iso(now_ms() - 30 * DAY_MS)[..10].to_owned();
        let is_over = |job: &Job| job.status.is_final() && job.is_expired(&now);
        {
            let live = lock(&self.live);
            let has_old_days = live.saved.daily_counts.keys().any(|day| *day < oldest_day);
            if !has_old_days && !live.saved.scans.values().any(is_over) {
                return Ok(0);
            }
        }
        let expired = self.edit(|saved| {
            saved.daily_counts.retain(|day, _| *day >= oldest_day);
            let expired: Vec<String> =
                saved.scans.values().filter(|job| is_over(job)).map(|job| job.id.clone()).collect();
            saved.scans.retain(|_, job| !is_over(job));
            expired
        });
        self.save().await?;
        // Only now: a report without a job is waste, a job without its report is an error.
        for id in &expired {
            if is_plain_id(id) {
                let _ = fs::remove_dir_all(self.output_folder(id));
            }
        }
        Ok(expired.len())
    }

    // --- waiting list and numbers ---------------------------------------------------------------

    /// False if the list is full. An address that is already on it is no news to the caller.
    pub async fn join_waitlist(
        self: &Arc<Self>,
        email: &str,
        github_org: Option<&str>,
        note: Option<&str>,
        max_entries: usize,
    ) -> Result<bool> {
        let normal = normal_email(email);
        let text =
            |text: Option<&str>| text.map(trim_space).filter(|text| !text.is_empty()).map(str::to_owned);
        let entry = WaitlistEntry {
            id: format!("wl-{}", &Uuid::new_v4().to_string()[..12]),
            created_at: now_iso(),
            email: trim_space(email).to_lowercase(),
            github_org: text(github_org),
            note: text(note),
            source: "product-hunt-trial".to_owned(),
            extra: Extra::new(),
        };
        let id = entry.id.clone();
        // `None`: it is on the list already.
        let is_added = self.edit(|saved| {
            if saved.waitlist.iter().any(|entry| normal_email(&entry.email) == normal) {
                return None;
            }
            let has_room = saved.waitlist.len() < max_entries;
            if has_room {
                saved.waitlist.push(entry);
            }
            Some(has_room)
        });
        if is_added == Some(true)
            && let Err(e) = self.save().await
        {
            self.edit(|saved| saved.waitlist.retain(|entry| entry.id != id));
            return Err(e);
        }
        Ok(is_added != Some(false))
    }

    pub fn numbers(&self) -> Value {
        let live = lock(&self.live);
        let count = |stage: Stage| live.saved.scans.values().filter(|job| job.status == stage).count();
        let (all, completed, failed) =
            (live.saved.scans.len(), count(Stage::Completed), count(Stage::Failed));
        json!({
            "totalScans": all,
            "completedScans": completed,
            "failedScans": failed,
            "inFlightScans": all - completed - failed,
            "todayTrialScans": used_on(&live, &today()),
            "waitlistCount": live.saved.waitlist.len(),
            "waitlist": live.saved.waitlist,
        })
    }
}

fn read(text: &str) -> std::result::Result<Saved, String> {
    let (value, _) = parse_json(text).map_err(|e| format!("it is not valid JSON ({e})"))?;
    if value["schemaVersion"] != SCHEMA {
        return Err(format!(
            "it has schema version {}, and this program knows version {SCHEMA}",
            value["schemaVersion"]
        ));
    }
    serde_json::from_value(value).map_err(|e| format!("it is not as expected ({e})"))
}

fn today() -> String {
    now_iso()[..10].to_owned()
}

fn used_on(live: &Live, day: &str) -> u64 {
    let reserved = live.reserved.iter().filter(|r| r.day == day).count() as u64;
    live.saved.daily_counts.get(day).copied().unwrap_or(0) + reserved
}

/// The name of a folder and nothing else.
fn is_plain_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Without a configured secret, one is kept on disk, so that a restart does not make all
/// cookies and trials invalid. Production requires a configured one.
fn dev_secret(path: &Path) -> io::Result<String> {
    match fs::read_to_string(path) {
        Ok(secret) if !secret.trim().is_empty() => return Ok(secret.trim().to_owned()),
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let secret = format!("{}{}", new_token(), &new_token()[..16]);
    replace(path, format!("{secret}\n").as_bytes())?;
    Ok(secret)
}

/// Afterwards the file has all of the old or all of the new content, also after a crash or
/// a power failure.
fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut draft = path.as_os_str().to_owned();
    draft.push(format!(".{}.tmp", &Uuid::new_v4().to_string()[..8]));
    let draft = PathBuf::from(draft);
    let write = || {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        // It has the addresses of people.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&draft)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&draft, path)?;
        #[cfg(unix)]
        fs::File::open(path.parent().unwrap_or(Path::new(".")))?.sync_all()?;
        Ok(())
    };
    let result = write();
    if result.is_err() {
        let _ = fs::remove_file(&draft);
    }
    result
}

/// What a killed process has left behind. Never the state itself.
fn remove_drafts(folder: &Path) {
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let name = entry.file_name();
        if name.to_str().is_some_and(|n| n.starts_with(FILE) && n.ends_with(".tmp")) {
            let _ = fs::remove_file(entry.path());
        }
    }
}
