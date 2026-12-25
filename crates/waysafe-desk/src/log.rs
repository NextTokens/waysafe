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
        self.edit(id, |entry| {
            let mut text = note.trim().chars().take(4000).collect::<String>();
            if let Some(state) = state.filter(|state| *state != entry.state) {
                let moved = format!("{} → {}", entry.state.words(), state.words());
                text = if text.is_empty() { moved } else { format!("{moved}: {text}") };
                entry.state = state;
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
            "file": f["file"], "line": f["line"], "judge": f["judge"]["verdict"], "run": self.run,
            "opinions": self.opinions.iter().map(|o| json!({ "model": o.model, "verdict": o.verdict })).collect::<Vec<_>>() })
    }

    /// A draft for the people who maintain the project. The owner reads, changes and sends it.
    pub fn draft(&self) -> String {
        let f = &self.finding;
        let text = |name: &str| f[name].as_str().unwrap_or_default().trim().to_owned();
        let place = match f["line"].as_i64() {
            Some(line) => format!("`{}`, line {line}", text("file")),
            None => format!("`{}`", text("file")),
        };
        let mut out = format!("# {}\n\n", text("title"));
        out.push_str(&format!("- Project: {}\n", self.repository.as_ref().unwrap_or(&self.project)));
        out.push_str(&format!(
            "- Version: {}\n",
            self.commit.as_deref().unwrap_or("(add the version or commit)")
        ));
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
        part(
            "How sure this is",
            match self.state {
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
    use super::*;

    fn finding(line: i64, title: &str) -> Value {
        json!({ "id": format!("{line}{title}"), "title": title, "file": "lib/a.rb", "line": line, "cwe": "CWE-1333", "severity": "high",
            "what": "The pattern is quadratic.", "attack": "A long name.", "fix": "Anchor it.",
            "evidence": [{ "file": "lib/a.rb", "line": line, "snippet": "x = `a ``` b`" }] })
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
        log.update(&id, Some(State::Reported), "").unwrap();

        let flaw = |id: &str, title: &str, cwe: &str| KnownFlaw {
            id: id.into(),
            title: title.into(),
            cwes: vec![cwe.into()],
            ..KnownFlaw::default()
        };
        let public = [flaw("G1", "Header injection", "CWE-113"), flaw("G2", "Quadratic pattern", "CWE-1333")];
        log.compare(&id, "o/p", &public).unwrap();

        // It is all there after a restart.
        let entry = Log::open(folder.path()).unwrap().get(&id).unwrap();
        let notes: Vec<&str> = entry.notes.iter().map(|n| n.text.as_str()).collect();
        assert_eq!(notes, ["To check → Real: Read it.", "Real → Reported"]);
        let known = entry.known.as_ref().unwrap();
        assert_eq!((known.all, known.similar.len(), &*known.similar[0].id), (2, 1, "G2"));
        let draft = entry.draft();
        assert!(draft.contains("- Project: o/p\n") && draft.contains("It was not reproduced"), "{draft}");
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
        assert!(old.state == State::Real && old.draft().contains("It was not reproduced"), "{old:?}");
        assert!(old.notes.last().unwrap().text.starts_with("Proven → Real"), "{old:?}");

        log.remove(&id).unwrap();
        assert!(log.get(&id).is_err() && log.all().len() == 2);
        // A damaged log is not replaced by an empty one.
        fs::write(folder.path().join("log.json"), "[{").unwrap();
        assert!(Log::open(folder.path()).is_err());
    }
}
