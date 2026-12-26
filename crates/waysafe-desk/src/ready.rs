//! What has to be done before a finding may be reported. A wrong report costs the people who
//! maintain a project their time, and can get its sender banned. WaySafe checks what it can;
//! the rest is the word of a person, kept with the day.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use waysafe_core::manifest::sha256;
use waysafe_core::util::json::compact;
use waysafe_core::util::text::collapse_whitespace;
use waysafe_core::util::time::{iso, now_ms};
use waysafe_core::{Error, Result};

use crate::log::{Entry, State};

/// Projects change, and others report flaws too.
const DAYS: i64 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Step {
    /// A person with security knowledge has checked it.
    Confirmed,
    /// The quoted code is in the newest version.
    Current,
    /// Nobody has published it, as far as a person can see.
    Unknown,
    /// The project's rules for reports are read, and there is a private place for this one.
    Rules,
    /// The owner says yes to all of it. Always the last one.
    Approved,
}

impl Step {
    pub const ALL: [Self; 5] = [Self::Confirmed, Self::Current, Self::Unknown, Self::Rules, Self::Approved];

    pub fn title(self) -> &'static str {
        match self {
            Self::Confirmed => "A person with security knowledge has confirmed it",
            Self::Current => "The code is still in the newest version",
            Self::Unknown => "It is not known already",
            Self::Rules => "The rules of the project are read, and the report goes to a private place",
            Self::Approved => "The owner has approved the report",
        }
    }
}

/// What a person says.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Said {
    pub at: String,
    #[serde(default)]
    pub who: Option<String>,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Current {
    pub at: String,
    /// The newest one of the project, if it is on GitHub.
    pub commit: Option<String>,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Approval {
    pub at: String,
    /// Of everything that was approved. If any of it changes, there is no approval any more.
    pub seal: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Checks {
    pub confirmed: Option<Said>,
    pub current: Option<Current>,
    pub unknown: Option<Said>,
    pub rules: Option<Said>,
    pub approved: Option<Approval>,
}

fn is_fresh(at: &str, now: i64) -> bool {
    // Both have the same form, so they compare as texts.
    at > iso(now - DAYS * 86_400_000).as_str() && at <= iso(now + 60_000).as_str()
}

impl Entry {
    fn seal(&self) -> String {
        let Checks { confirmed, current, unknown, rules, .. } = &self.checks;
        let all = json!([
            self.finding,
            self.project,
            self.repository,
            self.commit,
            self.known,
            self.opinions,
            [json!(confirmed), json!(current), json!(unknown), json!(rules)]
        ]);
        sha256(compact(&all).as_bytes())
    }

    /// Why a step is still to do. None if it is done.
    fn lacks(&self, step: Step, now: i64) -> Option<&'static str> {
        const OLD: &str = "That was more than 7 days ago. Check it again.";
        let checks = &self.checks;
        match step {
            Step::Confirmed => checks.confirmed.is_none().then_some("Nobody has confirmed it yet."),
            Step::Current => match &checks.current {
                None => Some("Not checked yet."),
                Some(current) => (!is_fresh(&current.at, now)).then_some(OLD),
            },
            Step::Unknown => match (&checks.unknown, &self.known) {
                (_, None) if self.repository.is_some() => {
                    Some("GitHub has not been asked for the published flaws yet.")
                }
                (None, _) => Some("Nobody has compared it with what is public yet."),
                (Some(said), Some(known)) if known.at > said.at => {
                    Some("GitHub has been asked again since. Compare it with the new answer.")
                }
                (Some(said), known) => {
                    let is_new = is_fresh(&said.at, now)
                        && known.as_ref().is_none_or(|known| is_fresh(&known.at, now));
                    (!is_new).then_some(OLD)
                }
            },
            Step::Rules => checks.rules.is_none().then_some("Nobody has read them yet."),
            Step::Approved => match &checks.approved {
                None => Some("Not approved yet."),
                Some(approval) => (approval.seal != self.seal())
                    .then_some("Something has changed since the approval. Read the report again."),
            },
        }
    }

    pub fn missing(&self, now: i64) -> Vec<Step> {
        Step::ALL.into_iter().filter(|step| self.lacks(*step, now).is_some()).collect()
    }

    pub fn is_ready(&self) -> bool {
        self.state == State::Real && self.missing(now_ms()).is_empty()
    }

    /// The report has gone out, so there is nothing to lock any more.
    pub fn is_sent(&self) -> bool {
        matches!(self.state, State::Reported | State::Fixed)
    }

    /// For the page.
    pub fn steps(&self) -> Value {
        let now = now_ms();
        let steps = Step::ALL
            .map(|step| json!({ "name": step, "title": step.title(), "lacks": self.lacks(step, now) }));
        json!(steps)
    }

    /// What a person says about one of the steps. `Current` is not among them: see `set_current`.
    pub(crate) fn say(&mut self, step: Step, who: &str, text: &str) -> Result<String> {
        let refused = |text: &str| Err(Error::new(text));
        if self.state != State::Real {
            return refused("Say first that this finding is real.");
        }
        let cut = |text: &str, n: usize| text.trim().chars().take(n).collect::<String>();
        let (who, text) = (cut(who, 100), cut(text, 4000));
        let is_short = |least: usize| text.chars().filter(|c| c.is_alphanumeric()).count() < least;
        let at = iso(now_ms());
        let said = |who: Option<String>| Some(Said { at: at.clone(), who, text: text.clone() });
        match step {
            Step::Confirmed => {
                if who.chars().filter(|c| c.is_alphabetic()).count() < 2 {
                    return refused("Enter the name of the person who has checked it. An AI does not count.");
                }
                if is_short(30) {
                    return refused("Write in a sentence or two what was checked, and how.");
                }
                self.checks.confirmed = said(Some(who.clone()));
                Ok(format!("Confirmed by {who}: {text}"))
            }
            Step::Current => refused("WaySafe has to check this itself."),
            Step::Unknown => {
                if self.repository.is_some() && self.known.is_none() {
                    return refused("Ask GitHub for the published flaws of the project first.");
                }
                if is_short(10) {
                    return refused("Write where you looked, and why this is another flaw.");
                }
                self.checks.unknown = said(None);
                Ok(format!("Not known already: {text}"))
            }
            Step::Rules => {
                if is_short(8) {
                    return refused(
                        "Write where the report goes, for example the address of the private form.",
                    );
                }
                self.checks.rules = said(None);
                Ok(format!("Rules read. The report goes to: {text}"))
            }
            Step::Approved => {
                let mut missing = self.missing(now_ms());
                missing.retain(|step| *step != Step::Approved);
                if !missing.is_empty() {
                    let missing: Vec<&str> = missing.into_iter().map(Step::title).collect();
                    return Err(Error::new(format!("Not yet. Still to do: {}.", missing.join("; "))));
                }
                self.checks.approved = Some(Approval { at, seal: self.seal() });
                Ok("The report is approved.".to_owned())
            }
        }
    }

    /// The code that the finding quotes, each with its file.
    pub fn quotes(&self) -> Vec<(String, String)> {
        let items = self.finding["evidence"].as_array().into_iter().flatten();
        let quote = |e: &Value| Some((e["file"].as_str()?.to_owned(), e["snippet"].as_str()?.to_owned()));
        let mut quotes: Vec<_> =
            items.filter_map(quote).filter(|(_, code)| code.chars().any(char::is_alphanumeric)).collect();
        quotes.dedup();
        quotes
    }

    /// The first lines of a draft that nobody may send yet.
    pub(crate) fn warning(&self) -> String {
        let now = now_ms();
        let mut out = "> **Do not send this yet.** Still to do:\n".to_owned();
        if self.state != State::Real {
            out.push_str("> - Somebody has to read the code and say that the finding is real\n");
        }
        for step in self.missing(now) {
            let why = self.lacks(step, now).unwrap_or_default();
            out.push_str(&format!("> - {}: {why}\n", step.title()));
        }
        out
    }
}

/// Whether a file still has the quoted code, wherever it is by now. As in the check of
/// evidence, spacing, case and a backslash before a quote do not matter.
pub fn has_code(source: &str, quote: &str) -> bool {
    let plain = |text: &str| {
        collapse_whitespace(text).trim().to_lowercase().replace("\\\"", "\"").replace("\\'", "'")
    };
    let quote = plain(quote);
    !quote.is_empty() && plain(source).contains(&quote)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_code_is_found_wherever_it_is_now() {
        let source = "def a():\n    x = 1\n\n    run(\"ls \" + x)\n";
        for quote in ["run(\"ls \" + x)", "x = 1\nrun(\"ls \" + x)", "  RUN(\\\"ls \\\" +   x)  "] {
            assert!(has_code(source, quote), "{quote}");
        }
        for quote in ["run(\"ls\")", "", "  ", "x = 1\nreturn x"] {
            assert!(!has_code(source, quote), "{quote}");
        }
    }
}
