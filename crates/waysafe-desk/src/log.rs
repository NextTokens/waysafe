//! The log of findings that the owner follows up, from the first look to the published fix.
//! It is one file, apart from the runs, so removing a run does not remove what it found.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use waysafe_core::known::KnownFlaw;
use waysafe_core::util::json::document;
use waysafe_core::util::time::now_iso;
use waysafe_core::{Error, Result};
use waysafe_runtime::advisories::likeness;

use crate::ready::{Checks, Current, Said, Step};
use crate::runs::lock;
use crate::settings::replace;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// Nobody has looked at it.
    Open,
    /// Somebody has read the code and agrees.
    Real,
    /// WaySafe has seen it happen. Nobody can say so by hand.
    Proven,
    Reported,
    Fixed,
    Known,
    Dismissed,
}

impl State {
    fn words(self) -> &'static str {
        match self {
            Self::Open => "To check",
            Self::Real => "Real",
            Self::Proven => "Proven",
            Self::Reported => "Reported",
            Self::Fixed => "Fixed",
            Self::Known => "Known already",
            Self::Dismissed => "Not a flaw",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Note {
    pub at: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub id: String,
    pub project: String,
    /// On this computer. Never part of a report.
    pub folder: Option<PathBuf>,
    /// `owner/name` on GitHub.
    pub repository: Option<String>,
    pub commit: Option<String>,
    pub run: String,
    pub state: State,
    pub found_at: String,
    /// When a later check found it again.
    pub seen_at: String,
    /// As the page shows it.
    pub finding: Value,
    #[serde(default)]
    pub notes: Vec<Note>,
    /// Published flaws of the project that look like this one, and how many there are.
    #[serde(default)]
    pub known: Option<Comparison>,
    #[serde(default)]
    pub opinions: Vec<Opinion>,
    /// The first judge, as the page calls it.
    #[serde(default)]
    pub judged_by: Option<String>,
    /// What was done before it may be reported.
    #[serde(default)]
    pub checks: Checks,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Comparison {
    pub at: String,
    pub all: usize,
    pub similar: Vec<KnownFlaw>,
}

/// What another model says about a finding, without knowing the verdict of the first judge.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Opinion {
    pub at: String,
    pub model: String,
    /// `confirmed`, `rejected`, `inconclusive`, or `gone` if the code is not there any more.
    pub verdict: String,
    pub why: String,
    pub run: String,
}

/// Where a finding comes from.
#[derive(Debug, Clone, Default)]
pub struct Origin {
    pub project: String,
    pub folder: Option<PathBuf>,
    pub repository: Option<String>,
    pub commit: Option<String>,
    pub run: String,
}

/// Two findings of the same kind this near to each other are one.
const SAME_PLACE: i64 = 3;
const SIMILAR: usize = 5;

pub struct Log {
    file: PathBuf,
    entries: Mutex<Vec<Entry>>,
}

impl Log {
    pub fn open(data: &Path) -> Result<Self> {
        let file = data.join("log.json");
        let refused = |e: String| Error::new(format!("Cannot read the log {}: {e}", file.display()));
        let mut entries: Vec<Entry> = match fs::read_to_string(&file) {
            Ok(text) => serde_json::from_str(&text).map_err(|e| refused(e.to_string()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![],
            Err(e) => return Err(refused(e.to_string())),
        };
        // Until version 0.4.2 a click was enough to call something proven.
        for entry in entries.iter_mut().filter(|e| e.state == State::Proven) {
            entry.state = State::Real;
            let text = "Proven → Real: somebody has said that it is proven, and WaySafe has not seen it.";
            entry.notes.push(Note { at: now_iso(), text: text.to_owned() });
        }
        Ok(Self { file, entries: Mutex::new(entries) })
    }

    /// Nothing changes if it cannot be written.
    fn change<T>(&self, change: impl FnOnce(&mut Vec<Entry>) -> Result<T>) -> Result<T> {
        let mut entries = lock(&self.entries);
        let mut new = entries.clone();
        let done = change(&mut new)?;
        replace(&self.file, &document(&new), true)?;
        *entries = new;
        Ok(done)
    }

    pub fn all(&self) -> Vec<Entry> {
        lock(&self.entries).clone()
    }

    pub fn get(&self, id: &str) -> Result<Entry> {
        lock(&self.entries).iter().find(|e| e.id == id).cloned().ok_or_else(unknown)
    }

    /// The new or the earlier entry of this finding.
    pub fn add(&self, origin: &Origin, finding: &Value) -> Result<String> {
        let at = now_iso();
        let mut random = [0; 4];
        getrandom::fill(&mut random).map_err(|e| Error::new(format!("No random numbers: {e}")))?;
        let id: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        self.change(|entries| {
            if let Some(same) = entries.iter_mut().find(|e| e.is_same(origin, finding)) {
                same.seen_at = at;
                return Ok(same.id.clone());
            }
            entries.push(Entry {
                id: id.clone(),
                project: origin.project.clone(),
                folder: origin.folder.clone(),
                repository: origin.repository.clone(),
                commit: origin.commit.clone(),
                run: origin.run.clone(),
                state: State::Open,
                found_at: at.clone(),
                seen_at: at,
                finding: finding.clone(),
                notes: vec![],
                known: None,
                opinions: vec![],
                judged_by: None,
                checks: Checks::default(),
            });
            Ok(id)
        })
    }

    /// What somebody says about a finding.
    pub fn update(&self, id: &str, state: Option<State>, note: &str) -> Result<()> {
        if state == Some(State::Proven) {
            return Err(Error::new(
                "Nobody can say by hand that a finding is proven. Say that it is real, and describe in the note what you saw.",
            ));
        }
        if state == Some(State::Reported) && !self.get(id)?.is_ready() {
            return Err(Error::new(
                "This finding is not ready to be reported. Do what is still open under \u{201c}Before you report it\u{201d}, and approve the report.",
            ));
        }
        self.edit(id, |entry| {
            let mut text = note.trim().chars().take(4000).collect::<String>();
            if let Some(state) = state.filter(|state| *state != entry.state) {
                let moved = format!("{} → {}", entry.state.words(), state.words());
                text = if text.is_empty() { moved } else { format!("{moved}: {text}") };
                entry.state = state;
                // Whoever looks at it again starts from the beginning.
                if matches!(state, State::Open | State::Known | State::Dismissed) {
                    entry.checks = Checks::default();
                }
            }
            if !text.is_empty() {
                entry.notes.push(Note { at: now_iso(), text });
            }
        })
    }

    /// Remembers what is public about the project, and what of it looks like this finding.
    pub fn compare(&self, id: &str, repository: &str, flaws: &[KnownFlaw]) -> Result<()> {
        self.edit(id, |entry| {
            let text = |name: &str| entry.finding[name].as_str().unwrap_or_default().to_owned();
            let (cwe, file, words) =
                (text("cwe"), text("file"), format!("{} {}", text("title"), text("what")));
            let rate = |flaw: &KnownFlaw| likeness(flaw, Some(&cwe), Some(&file), &words);
            let mut similar: Vec<(u32, &KnownFlaw)> =
                flaws.iter().map(|flaw| (rate(flaw), flaw)).filter(|(score, _)| *score >= 2).collect();
            similar.sort_by_key(|(score, _)| std::cmp::Reverse(*score));
            let similar = similar.into_iter().take(SIMILAR).map(|(_, flaw)| flaw.clone()).collect();
            entry.repository = Some(repository.to_owned());
            entry.known = Some(Comparison { at: now_iso(), all: flaws.len(), similar });
        })
    }

    /// What a person says about one of the steps before a report.
    pub fn say(&self, id: &str, step: Step, who: &str, text: &str) -> Result<()> {
        self.change(|entries| {
            let entry = entries.iter_mut().find(|e| e.id == id).ok_or_else(unknown)?;
            let text = entry.say(step, who, text)?;
            entry.notes.push(Note { at: now_iso(), text });
            Ok(())
        })
    }

    pub fn set_judge(&self, id: &str, model: Option<String>) -> Result<()> {
        self.edit(id, |entry| entry.judged_by = model.or_else(|| entry.judged_by.take()))
    }

    /// Where the report goes, or why it cannot go there yet.
    pub fn set_rules(
        &self,
        id: &str,
        found: std::result::Result<String, (String, Vec<String>)>,
    ) -> Result<()> {
        self.edit(id, |entry| {
            let at = now_iso();
            let (text, limits) = match &found {
                Ok(place) => (format!("Private place for a report: {place}"), vec![]),
                Err((why, limits)) => (why.clone(), limits.clone()),
            };
            entry.checks.rules = found.ok().map(|text| Said { at: at.clone(), who: None, text });
            entry.checks.limits = limits;
            entry.notes.push(Note { at, text });
        })
    }

    /// Whether the quoted code is in the newest version, or why it is not.
    pub fn set_current(&self, id: &str, current: std::result::Result<Current, String>) -> Result<()> {
        self.edit(id, |entry| {
            let text = match &current {
                Ok(current) => format!("Still in the newest version. {}", current.text),
                Err(why) => why.clone(),
            };
            entry.checks.current = current.ok();
            entry.notes.push(Note { at: now_iso(), text });
        })
    }

    /// Another opinion of the same model takes the place of its earlier one.
    pub fn add_opinion(&self, id: &str, opinion: Opinion) -> Result<()> {
        self.edit(id, |entry| {
            entry.opinions.retain(|other| other.model != opinion.model);
            entry.opinions.push(opinion);
        })
    }

    pub fn remove(&self, id: &str) -> Result<()> {
        self.change(|entries| {
            let at = entries.iter().position(|e| e.id == id).ok_or_else(unknown)?;
            entries.remove(at);
            Ok(())
        })
    }

    fn edit(&self, id: &str, edit: impl FnOnce(&mut Entry)) -> Result<()> {
        self.change(|entries| entries.iter_mut().find(|e| e.id == id).map(edit).ok_or_else(unknown))
    }
}

fn unknown() -> Error {
    Error::new("This is not in the log.")
}

impl Entry {
    fn is_same(&self, origin: &Origin, finding: &Value) -> bool {
        let is_same_project = self.project == origin.project
            && (self.folder == origin.folder
                || self.repository.is_some() && self.repository == origin.repository);
        let own = &self.finding;
        let line = |f: &Value| f["line"].as_i64().unwrap_or(-100);
        is_same_project
            && own["file"] == finding["file"]
            && (own["id"] == finding["id"]
                || own["cwe"] == finding["cwe"] && (line(own) - line(finding)).abs() <= SAME_PLACE)
    }

    /// For the list, with less text.
    pub fn short(&self) -> Value {
        let f = &self.finding;
        json!({ "id": self.id, "project": self.project, "repository": self.repository, "state": self.state,
            "foundAt": self.found_at, "seenAt": self.seen_at, "title": f["title"], "severity": f["severity"], "cwe": f["cwe"],
            "file": f["file"], "line": f["line"], "judge": f["judge"]["verdict"], "run": self.run, "ready": self.is_ready(),
            "opinions": self.opinions.iter().map(|o| json!({ "model": o.model, "verdict": o.verdict })).collect::<Vec<_>>() })
    }

    /// All of it, and what is still to do before a report.
    pub fn full(&self) -> Value {
        let mut all = json!(self);
        all["steps"] = self.steps();
        all["ready"] = json!(self.is_ready());
        all
    }

    /// A draft for the people who maintain the project. The owner reads, changes and sends it.
    pub fn draft(&self) -> String {
        let f = &self.finding;
        let text = |name: &str| f[name].as_str().unwrap_or_default().trim().to_owned();
        let place = match f["line"].as_i64() {
            Some(line) => format!("`{}`, line {line}", text("file")),
            None => format!("`{}`", text("file")),
        };
        let is_locked = !self.is_ready() && !self.is_sent();
        let mut out = if is_locked {
            format!("# NOT READY TO SEND: {}\n\n{}\n", text("title"), self.warning())
        } else {
            format!("# {}\n\n", text("title"))
        };
        out.push_str(&format!("- Project: {}\n", self.repository.as_ref().unwrap_or(&self.project)));
        let version = match &self.checks.current {
            Some(Current { commit: Some(commit), at, .. }) => {
                format!("{commit}, the newest on {}", &at[..10])
            }
            Some(Current { text, .. }) => text.clone(),
            None => self.commit.clone().unwrap_or_else(|| "(add the version or commit)".to_owned()),
        };
        out.push_str(&format!("- Version: {version}\n"));
        out.push_str(&format!("- Where: {place}\n"));
        if let Some(cwe) = f["cwe"].as_str() {
            out.push_str(&format!("- Kind of weakness: {cwe}\n"));
        }
        out.push_str(&format!("- Severity, estimated: {}\n", text("severity")));
        let mut part = |title: &str, text: &str| {
            if !text.is_empty() {
                out.push_str(&format!("\n## {title}\n\n{text}\n"));
            }
        };
        part("What is wrong", &text("what"));
        let quotes = f["evidence"].as_array().into_iter().flatten().filter_map(|e| {
            let (file, line, quote) = (e["file"].as_str()?, e["line"].as_i64()?, e["snippet"].as_str()?);
            // Longer than any row of backticks in the quote, so that it stays a quote.
            let longest = quote.split(|c| c != '`').map(str::len).max().unwrap_or(0);
            let fence = "`".repeat(longest.max(2) + 1);
            Some(format!("{file}:{line}\n\n{fence}\n{quote}\n{fence}"))
        });
        part("The code", &quotes.collect::<Vec<_>>().join("\n\n"));
        part("How it happens", &text("attack"));
        part("A possible fix", &text("fix"));
        let confirmed = self.checks.confirmed.as_ref().map(|said| {
            let end = if said.text.ends_with(['.', '!', '?']) { "" } else { "." };
            format!(
                "It was found by a review of the source code with WaySafe, and a person has checked it: {}{end} WaySafe itself has not reproduced it.",
                said.text
            )
        });
        // Whoever reads the report has to know that no person stands behind it.
        let confirmed = confirmed.or_else(|| {
            let models = self.agreement().ok()?;
            Some(format!(
                "It was found by AI: a review of the source code with the tool WaySafe. {} AI models ({}) have judged it, each without knowing what the others said, and all of them agreed. No person has checked it, and it was not reproduced.",
                models.len(),
                models.join(", ")
            ))
        });
        part(
            "How sure this is",
            match self.state {
                _ if confirmed.is_some() => confirmed.as_deref().unwrap_or_default(),
                State::Open => {
                    "It was found by a review of the source code with WaySafe. Nobody has checked it yet: do that before you send this."
                }
                _ => {
                    "It was found by a review of the source code with WaySafe and checked by reading the code. It was not reproduced."
                }
            },
        );
        out
    }
}

#[cfg(test)]
mod tests {
    use waysafe_core::util::time::now_ms;

    use super::*;

    fn finding(line: i64, title: &str) -> Value {
        json!({ "id": format!("{line}{title}"), "title": title, "file": "lib/a.rb", "line": line, "cwe": "CWE-1333", "severity": "high",
            "what": "The pattern is quadratic.", "attack": "A long name.", "fix": "Anchor it.",
            "evidence": [{ "file": "lib/a.rb", "line": line, "snippet": "x = `a ``` b`" }] })
    }

    const WHAT: &str = "I read the function and its two callers, and nothing limits the name.";

    fn make_ready(log: &Log, id: &str) {
        let current = Current { at: now_iso(), commit: Some("c".repeat(40)), text: "Commit cc".into() };
        log.set_current(id, Ok(current)).unwrap();
        log.say(id, Step::Confirmed, "Ada", WHAT).unwrap();
        log.say(id, Step::Unknown, "", "Read G2, which is another function.").unwrap();
        log.say(id, Step::Rules, "", "https://example.com/private").unwrap();
        log.say(id, Step::Approved, "", "").unwrap();
    }

    #[test]
    fn a_report_is_locked_until_every_step_is_done() {
        let folder = tempfile::tempdir().unwrap();
        let log = Log::open(folder.path()).unwrap();
        let origin = Origin { project: "p".into(), repository: Some("o/p".into()), ..Origin::default() };
        let id = log.add(&origin, &finding(10, "Slow")).unwrap();
        let entry = || log.get(&id).unwrap();
        let refused = |step, who: &str, text: &str| log.say(&id, step, who, text).unwrap_err().to_string();

        // A click is not enough, and GitHub comes before the opinion about it.
        assert!(refused(Step::Confirmed, " 1 ", WHAT).contains("Enter the name of the person"));
        assert!(refused(Step::Confirmed, "Ada", "Looks good to me").contains("what was checked"));
        assert!(refused(Step::Unknown, "", "I looked everywhere.").contains("Ask GitHub"));
        assert!(refused(Step::Rules, "", " - ").contains("where the report goes"));
        assert!(refused(Step::Current, "", "Yes, it is.").contains("WaySafe has to check this itself"));
        let early = refused(Step::Approved, "", "");
        assert!(early.starts_with("Not yet.") && early.contains("newest version"), "{early}");
        assert!(entry().checks == Checks::default() && !entry().is_ready());

        log.compare(&id, "o/p", &[]).unwrap();
        make_ready(&log, &id);
        let draft = entry().draft();
        assert!(entry().is_ready() && draft.starts_with("# Slow\n"), "{draft}");
        assert!(draft.contains(WHAT) && draft.contains("WaySafe itself has not reproduced it"), "{draft}");
        assert!(draft.contains(&format!("- Version: {}, the newest on 20", "c".repeat(40))), "{draft}");
        // The name is for the log only.
        assert!(!draft.contains("Ada"), "{draft}");

        // Whatever is new after the approval needs another one.
        let opinion = |verdict: &str| Opinion {
            at: now_iso(),
            model: "m".into(),
            verdict: verdict.into(),
            why: "w".into(),
            run: "r".into(),
        };
        log.add_opinion(&id, opinion("rejected")).unwrap();
        assert_eq!(entry().missing(now_ms()), [Step::Approved]);
        assert!(log.update(&id, Some(State::Reported), "").is_err());
        log.say(&id, Step::Approved, "", "").unwrap();
        log.say(&id, Step::Rules, "", "https://example.com/another").unwrap();
        assert_eq!(entry().missing(now_ms()), [Step::Approved]);
        log.set_current(&id, Err("It is gone.".into())).unwrap();
        assert_eq!(entry().missing(now_ms()), [Step::Current, Step::Approved]);
        make_ready(&log, &id);
        assert!(entry().is_ready());
        // So does an approval that somebody writes into the file for another finding.
        let file = folder.path().join("log.json");
        let saved = fs::read_to_string(&file).unwrap();
        fs::write(&file, saved.replace("The pattern is quadratic.", "Something else.")).unwrap();
        let changed = Log::open(folder.path()).unwrap().get(&id).unwrap();
        assert_eq!(changed.missing(now_ms()), [Step::Approved]);
        fs::write(&file, saved).unwrap();

        // After a week the newest version and the published flaws may be others.
        let week = 7 * 86_400_000;
        assert_eq!(entry().missing(now_ms() + week - 60_000), []);
        assert_eq!(entry().missing(now_ms() + week + 60_000), [Step::Current, Step::Unknown]);
        // A new answer from GitHub needs a new approval, and a flaw that looks similar a word.
        std::thread::sleep(std::time::Duration::from_millis(5));
        log.compare(&id, "o/p", &[]).unwrap();
        assert_eq!(entry().missing(now_ms()), [Step::Approved]);
        log.compare(&id, "o/p", &[alike()]).unwrap();
        assert_eq!(entry().missing(now_ms()), [Step::Unknown, Step::Approved]);
        // Whoever takes it back starts again.
        log.update(&id, Some(State::Dismissed), "").unwrap();
        log.update(&id, Some(State::Open), "").unwrap();
        assert!(refused(Step::Rules, "", " - ").contains("where the report goes"));
        assert_eq!(entry().missing(now_ms()).len(), 5);
        log.update(&id, Some(State::Known), "").unwrap();
        assert!(refused(Step::Confirmed, "Ada", WHAT).contains("set aside"));
        assert!(entry().draft().contains("This finding is set aside"));
    }

    /// Something published that looks like the finding of these tests.
    fn alike() -> KnownFlaw {
        KnownFlaw {
            id: "G2".into(),
            title: "Quadratic pattern".into(),
            cwes: vec!["CWE-1333".into()],
            ..KnownFlaw::default()
        }
    }

    #[test]
    fn three_models_that_agree_are_enough_and_the_report_says_so() {
        let folder = tempfile::tempdir().unwrap();
        let log = Log::open(folder.path()).unwrap();
        let origin = Origin { project: "p".into(), repository: Some("o/p".into()), ..Origin::default() };
        let mut found = finding(10, "Slow");
        found["judge"] = json!({ "verdict": "confirmed", "why": "w" });
        let id = log.add(&origin, &found).unwrap();
        let entry = || log.get(&id).unwrap();
        let opinion = |model: &str, verdict: &str| {
            let (model, verdict) = (model.to_owned(), verdict.to_owned());
            log.add_opinion(&id, Opinion { at: now_iso(), model, verdict, why: "w".into(), run: "r".into() })
                .unwrap();
        };
        let missing = || entry().missing(now_ms()).contains(&Step::Confirmed);
        opinion("B", "confirmed");
        opinion("C", "confirmed");
        // Nobody knows which model the first judge was: it could be one of the others.
        assert!(entry().agreement().unwrap_err().starts_with("2 of 3 different"));
        log.set_judge(&id, Some("B".into())).unwrap();
        assert!(entry().agreement().unwrap_err().starts_with("2 of 3 different"));
        log.set_judge(&id, Some("A".into())).unwrap();
        assert_eq!(entry().agreement().unwrap(), ["A", "B", "C"]);
        // One who disagrees is enough to stop it, however many agree.
        for (verdict, why) in
            [("rejected", "D does not agree."), ("inconclusive", "D is not sure."), ("gone", "had changed")]
        {
            opinion("D", verdict);
            assert!(missing() && entry().agreement().unwrap_err().contains(why), "{verdict}");
        }
        opinion("D", "confirmed");
        assert!(!missing());

        // The rest is done by WaySafe, and nobody has said that the finding is real.
        let current = Current { at: now_iso(), commit: Some("c".repeat(40)), text: "Commit cc".into() };
        log.set_current(&id, Ok(current)).unwrap();
        log.compare(&id, "o/p", &[]).unwrap();
        log.set_rules(&id, Err(("Read it.".into(), vec!["No AI.".into()]))).unwrap();
        assert!(entry().steps()[3]["lacks"].as_str().unwrap().contains("AI or scanners"));
        log.set_rules(&id, Ok("https://example.com/private (no rules)".into())).unwrap();
        assert_eq!((entry().missing(now_ms()), entry().state), (vec![Step::Approved], State::Open));
        assert!(log.update(&id, Some(State::Reported), "").is_err());
        log.say(&id, Step::Approved, "", "").unwrap();
        let draft = entry().draft();
        assert!(entry().is_ready() && draft.starts_with("# Slow\n"), "{draft}");
        for part in ["found by AI", "4 AI models (A, B, C, D)", "No person has checked it", "not reproduced"]
        {
            assert!(draft.contains(part), "{part}: {draft}");
        }
        // Who changes the mind takes everything back.
        opinion("C", "rejected");
        assert_eq!(entry().missing(now_ms()), [Step::Confirmed, Step::Approved]);
        assert!(entry().draft().starts_with("# NOT READY TO SEND"));
        assert!(!entry().draft().contains("all of them agreed"));
    }

    #[test]
    fn a_finding_is_followed_from_the_first_look_to_the_fix() {
        let folder = tempfile::tempdir().unwrap();
        let log = Log::open(folder.path()).unwrap();
        let origin = Origin {
            project: "p".into(),
            folder: Some("/home/me/p".into()),
            run: "r".into(),
            ..Origin::default()
        };
        let id = log.add(&origin, &finding(10, "Slow")).unwrap();
        // The next check words it differently, two lines further down.
        assert_eq!(log.add(&origin, &finding(12, "Slow pattern")).unwrap(), id);
        let other = Origin { project: "q".into(), folder: None, ..origin.clone() };
        assert_ne!(log.add(&other, &finding(10, "Slow")).unwrap(), id);
        assert_ne!(log.add(&origin, &finding(40, "Slow")).unwrap(), id);

        assert!(log.get(&id).unwrap().draft().contains("Nobody has checked it yet"));
        log.update(&id, Some(State::Real), " Read it. ").unwrap();
        log.update(&id, Some(State::Real), "").unwrap();
        assert!(log.get(&id).unwrap().draft().contains("was not reproduced"));
        // A click is no proof, and the draft says so to the end.
        assert!(log.update(&id, Some(State::Proven), "I am sure.").is_err());
        assert_eq!(log.get(&id).unwrap().state, State::Real);
        // Nothing is reported before all steps are done.
        let refused = log.update(&id, Some(State::Reported), "").unwrap_err().to_string();
        assert!(refused.contains("not ready to be reported"), "{refused}");
        assert!(log.get(&id).unwrap().draft().starts_with("# NOT READY TO SEND: Slow\n\n> **Do not send"));

        let flaw = |id: &str, title: &str, cwe: &str| KnownFlaw {
            id: id.into(),
            title: title.into(),
            cwes: vec![cwe.into()],
            ..KnownFlaw::default()
        };
        let public = [flaw("G1", "Header injection", "CWE-113"), flaw("G2", "Quadratic pattern", "CWE-1333")];
        log.compare(&id, "o/p", &public).unwrap();
        make_ready(&log, &id);
        log.update(&id, Some(State::Reported), "").unwrap();

        // It is all there after a restart.
        let entry = Log::open(folder.path()).unwrap().get(&id).unwrap();
        let notes: Vec<&str> = entry.notes.iter().map(|n| n.text.as_str()).collect();
        assert_eq!((notes.len(), notes[0], notes[6]), (7, "To check → Real: Read it.", "Real → Reported"));
        let known = entry.known.as_ref().unwrap();
        assert_eq!((known.all, known.similar.len(), &*known.similar[0].id), (2, 1, "G2"));
        let draft = entry.draft();
        assert!(draft.contains("- Project: o/p\n") && draft.starts_with("# Slow\n"), "{draft}");
        assert!(draft.contains("lib/a.rb:10\n\n````\nx = `a ``` b`\n````"), "{draft}");
        // Folders of this computer are nobody else's business.
        assert!(!draft.contains("/home/me"));

        // What an earlier version let somebody call proven, by a click or in the file itself.
        let file = folder.path().join("log.json");
        let saved = fs::read_to_string(&file).unwrap();
        assert!(saved.contains(r#""state": "reported""#), "{saved}");
        fs::write(&file, saved.replace(r#""state": "reported""#, r#""proven": true, "state": "proven""#))
            .unwrap();
        let old = Log::open(folder.path()).unwrap().get(&id).unwrap();
        assert!(old.state == State::Real && old.draft().contains("has not reproduced it"), "{old:?}");
        assert!(old.notes.last().unwrap().text.starts_with("Proven → Real"), "{old:?}");

        log.remove(&id).unwrap();
        assert!(log.get(&id).is_err() && log.all().len() == 2);
        // A damaged log is not replaced by an empty one.
        fs::write(folder.path().join("log.json"), "[{").unwrap();
        assert!(Log::open(folder.path()).is_err());
    }
}
