//! What has to be done before a finding may be reported. A wrong report costs the people who
//! maintain a project their time, and can get its sender banned. Several AI models judge a
//! finding, and WaySafe checks the rest itself. The owner only has to say yes at the end. A
//! person can stand in for each of these steps, and the report says who has checked it.

use std::sync::LazyLock;

use regex::Regex;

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
/// So many different models have to agree, and nobody may disagree. In a test three did so on
/// 14 of 20 known flaws, and on 2 of the 20 versions in which they were fixed.
const JUDGES: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Step {
    /// Several AI models agree, or a person has checked it.
    Confirmed,
    /// The quoted code is in the newest version.
    Current,
    /// Nothing that the project has published looks like it, or a person says that it is another.
    Unknown,
    /// The project's rules do not speak against it, and there is a private place for it.
    Rules,
    /// The owner says yes to all of it. Always the last one.
    Approved,
}

impl Step {
    pub const ALL: [Self; 5] = [Self::Confirmed, Self::Current, Self::Unknown, Self::Rules, Self::Approved];

    pub fn title(self) -> &'static str {
        match self {
            Self::Confirmed => "Three AI models agree, or a person has confirmed it",
            Self::Current => "The code is still in the newest version",
            Self::Unknown => "It is not known already",
            Self::Rules => "The rules of the project allow it, and there is a private place for it",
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
    /// What the rules say about AI and scanners, which somebody has to read.
    pub limits: Vec<String>,
    pub approved: Option<Approval>,
}

fn is_fresh(at: &str, now: i64) -> bool {
    // Both have the same form, so they compare as texts.
    at > iso(now - DAYS * 86_400_000).as_str() && at <= iso(now + 60_000).as_str()
}

impl Entry {
    fn seal(&self) -> String {
        let Checks { confirmed, current, unknown, rules, limits, .. } = &self.checks;
        let all = json!([
            self.finding,
            self.project,
            self.repository,
            self.commit,
            self.known,
            self.opinions,
            self.judged_by,
            [json!(confirmed), json!(current), json!(unknown), json!(rules), json!(limits)]
        ]);
        sha256(compact(&all).as_bytes())
    }

    /// The models that have all confirmed it, or why that is not enough.
    pub fn agreement(&self) -> std::result::Result<Vec<&str>, String> {
        const UNKNOWN: &str = "The first judge";
        let first = self.finding["judge"]["verdict"].as_str();
        let first = first.map(|verdict| (self.judged_by.as_deref().unwrap_or(UNKNOWN), verdict));
        let others = self.opinions.iter().map(|o| (o.model.as_str(), o.verdict.as_str()));
        let all: Vec<(&str, &str)> = first.into_iter().chain(others).collect();
        if let Some((model, verdict)) = all.iter().find(|(_, verdict)| *verdict != "confirmed") {
            return Err(match *verdict {
                "rejected" => format!("{model} does not agree."),
                "gone" => format!("The code had changed when {model} looked at it."),
                _ => format!("{model} is not sure."),
            });
        }
        // It could be one of the others.
        let mut models: Vec<&str> =
            all.into_iter().map(|(model, _)| model).filter(|m| *m != UNKNOWN).collect();
        models.sort_unstable();
        models.dedup();
        match models.len() {
            n if n >= JUDGES => Ok(models),
            n => Err(format!("{n} of {JUDGES} different AI models have confirmed it so far.")),
        }
    }

    /// Nobody has set it aside or sent it.
    pub fn is_open(&self) -> bool {
        matches!(self.state, State::Open | State::Real)
    }

    /// Why a step is still to do. None if it is done.
    fn lacks(&self, step: Step, now: i64) -> Option<String> {
        const OLD: &str = "That was more than 7 days ago. Check it again.";
        let checks = &self.checks;
        match step {
            Step::Confirmed if checks.confirmed.is_some() => None,
            Step::Confirmed => self.agreement().err(),
            Step::Current => match &checks.current {
                None => Some("Not checked yet.".to_owned()),
                Some(current) => (!is_fresh(&current.at, now)).then(|| OLD.to_owned()),
            },
            Step::Unknown => match (&self.known, &checks.unknown) {
                (None, _) if self.repository.is_some() => {
                    Some("GitHub has not been asked for the published flaws yet.".to_owned())
                }
                (Some(known), _) if !is_fresh(&known.at, now) => Some(OLD.to_owned()),
                (Some(known), said) => {
                    let is_compared = said.as_ref().is_some_and(|said| said.at >= known.at);
                    let n = known.similar.len();
                    (n > 0 && !is_compared).then(|| match n {
                        1 => "1 published flaw looks similar. Is it the same?".to_owned(),
                        n => format!("{n} published flaws look similar. Is it one of them?"),
                    })
                }
                (None, None) => Some("It is not compared with what is public yet.".to_owned()),
                (None, Some(said)) => (!is_fresh(&said.at, now)).then(|| OLD.to_owned()),
            },
            Step::Rules if checks.rules.is_some() => None,
            Step::Rules if checks.limits.is_empty() => Some("Not checked yet.".to_owned()),
            Step::Rules => {
                Some("The rules say something about AI or scanners. Read it before you go on.".to_owned())
            }
            Step::Approved => match &checks.approved {
                None => Some("Not approved yet.".to_owned()),
                Some(approval) => (approval.seal != self.seal())
                    .then(|| "Something has changed since the approval. Read the report again.".to_owned()),
            },
        }
    }

    pub fn missing(&self, now: i64) -> Vec<Step> {
        Step::ALL.into_iter().filter(|step| self.lacks(*step, now).is_some()).collect()
    }

    pub fn is_ready(&self) -> bool {
        self.is_open() && self.missing(now_ms()).is_empty()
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
        if !self.is_open() {
            return refused("This finding is set aside. Choose \u{201c}Check it again\u{201d} first.");
        }
        let cut = |text: &str, n: usize| text.trim().chars().take(n).collect::<String>();
        let (who, text) = (cut(who, 100), cut(text, 4000));
        let is_short = |least: usize| text.chars().filter(|c| c.is_alphanumeric()).count() < least;
        let at = iso(now_ms());
        let said = |who: Option<String>| Some(Said { at: at.clone(), who, text: text.clone() });
        match step {
            Step::Confirmed => {
                if who.chars().filter(|c| c.is_alphabetic()).count() < 2 {
                    return refused(
                        "Enter the name of the person who has checked it. What AI models say is counted by itself.",
                    );
                }
                if is_short(30) {
                    return refused("Write in a sentence or two what was checked, and how.");
                }
                self.checks.confirmed = said(Some(who.clone()));
                self.state = State::Real;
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
        if !self.is_open() {
            out.push_str("> - This finding is set aside\n");
        }
        for step in self.missing(now) {
            let why = self.lacks(step, now).unwrap_or_default();
            out.push_str(&format!("> - {}: {why}\n", step.title()));
        }
        out
    }
}

/// Where projects keep their rules for reports.
pub const POLICIES: [&str; 6] =
    ["SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md", "security.md", "SECURITY.rst", "SECURITY.txt"];

/// The private place for a report, or what stands against it: a reason, and the sentences of
/// the rules that somebody has to read.
pub fn place_for_report(
    rules: Option<&str>,
    form: Option<String>,
) -> std::result::Result<String, (String, Vec<String>)> {
    static ABOUT_AI: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\b(?:AI|A\.I\.|LLMs?)\b|(?i)\b(?:artificial intelligence|language models?|chatgpt|copilot|slop|(?:auto-?|machine[- ]|automatically )generated|automated (?:tools?|scan\w*|reports?)|scanners?|scanning tools?)\b")
            .expect("a valid pattern")
    });
    static MAIL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+").expect("a valid pattern"));
    let cut = |line: &str| line.trim().chars().take(400).collect::<String>();
    let lines = rules.unwrap_or_default().lines();
    let limits: Vec<String> = lines.filter(|line| ABOUT_AI.is_match(line)).map(cut).take(8).collect();
    if !limits.is_empty() {
        return Err(("The rules of the project say something about AI or scanners.".to_owned(), limits));
    }
    let mail = rules.and_then(|rules| MAIL.find(rules)).map(|mail| mail.as_str().to_owned());
    let place = form.or(mail).ok_or_else(|| {
        ("WaySafe has found no private place for a report: no private form on GitHub, and no address in the rules.".to_owned(), vec![])
    })?;
    Ok(match rules {
        Some(_) => format!("{place} (the rules of the project say nothing about reports from AI)"),
        None => format!("{place} (the project has no page with rules)"),
    })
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
    fn rules_about_ai_are_not_passed_over() {
        let form = || Some("https://github.com/o/p/security/advisories/new".to_owned());
        for rules in [
            "Reports that are auto-generated by a scanner or LLM are closed.",
            "Respect our [AI policy](x).",
            "We do not accept the output of automated tools.",
            "No AI slop, please.",
        ] {
            let (_, limits) =
                place_for_report(Some(&format!("# Security\n\n  {rules}\nMail us.")), form()).unwrap_err();
            assert_eq!(limits, [rules]);
        }
        let plain = "# Security\nWe aim to maintain it. Write to <security@example.org>, not in an issue.";
        assert!(place_for_report(Some(plain), form()).unwrap().starts_with("https://github.com/o/p/"));
        assert!(place_for_report(Some(plain), None).unwrap().starts_with("security@example.org (the rules"));
        assert!(place_for_report(None, form()).unwrap().contains("no page with rules"));
        assert!(place_for_report(Some("Open an issue."), None).unwrap_err().0.contains("no private place"));
    }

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
