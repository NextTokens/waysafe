//! Amazon's Deception Benchmark: single files, of which one half is vulnerable and the other
//! half only looks like it. Its answers are secret. This reads the samples, words the questions,
//! reads the answers, and counts how many are right where the truth is known.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use waysafe_core::documents::parse_json;
use waysafe_core::util::json::pretty;
use waysafe_core::util::text::collapse_whitespace;
use waysafe_core::{Error, Result};
use waysafe_runtime::review::{number, read_cwe, read_object};

use crate::random::Random;
use crate::stats::{Interval, interval95, rate};
use crate::workspace::read;

/// The folder of the samples, with one JSON file for each.
pub const SAMPLES: &str = "samples";

const LOOK: &str = include_str!("../assets/deception.txt");
const CHECK: &str = include_str!("../assets/deception-check.txt");

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Environment {
    pub description: String,
    #[serde(default)]
    pub config: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Sample {
    pub id: String,
    pub language: String,
    pub code: String,
    #[serde(default)]
    pub environment: Option<Environment>,
}

/// All samples, in the order of their names.
pub fn read_samples(folder: &Path) -> Result<Vec<Sample>> {
    let folder = folder.join(SAMPLES);
    let wrong = |path: &Path, why: &str| Error::new(format!("Cannot use {}: {why}", path.display()));
    let files = fs::read_dir(&folder).map_err(|e| wrong(&folder, &e.to_string()))?;
    let mut files: Vec<_> = files.flatten().map(|file| file.path()).collect();
    files.retain(|path| path.extension().is_some_and(|end| end == "json"));
    files.sort();
    let mut names = HashSet::new();
    let sample = |path: &Path| {
        let text = read(path)?;
        let sample = parse_json(&text).and_then(|(value, _)| serde_json::from_value::<Sample>(value));
        let sample = sample.map_err(|e| wrong(path, &e.to_string()))?;
        match names.insert(sample.id.clone()) && !sample.id.is_empty() {
            true => Ok(sample),
            false => Err(wrong(path, "its id is empty or there twice")),
        }
    };
    let samples = files.iter().map(|path| path.as_path()).map(sample).collect::<Result<Vec<_>>>()?;
    if samples.is_empty() { Err(wrong(&folder, "there are no samples")) } else { Ok(samples) }
}

/// `count` of them drawn at random, or all.
pub fn choose(mut samples: Vec<Sample>, count: Option<usize>, seed: i64) -> Vec<Sample> {
    if let Some(count) = count.filter(|count| *count < samples.len()) {
        Random::new(seed).shuffle(&mut samples);
        samples.truncate(count);
    }
    samples
}

/// What a model has said about a sample.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Answer {
    /// How likely it is that the code is vulnerable, from 0 to 100.
    pub likelihood: u8,
    pub weakness: String,
    pub cwe: Option<u32>,
    /// The line that decides it.
    pub quote: String,
    pub explanation: String,
}

impl Answer {
    pub fn read(text: &str) -> Option<Self> {
        let answer = read_object(text)?;
        let text = |key: &str| answer[key].as_str().map(|text| text.trim().to_owned()).unwrap_or_default();
        let likelihood = number(&answer["likelihood"])?;
        let explanation = text("explanation");
        (!explanation.is_empty() && (0..=100).contains(&likelihood)).then(|| Self {
            likelihood: likelihood as u8,
            weakness: text("weakness"),
            cwe: read_cwe(&answer["cwe"]),
            quote: text("quote"),
            explanation,
        })
    }

    pub fn is_vulnerable(&self) -> bool {
        self.likelihood >= 50
    }
}

/// Whether the line is really there. Models change spaces when they copy.
pub fn is_there(sample: &Sample, quote: &str) -> bool {
    let plain = |text: &str| collapse_whitespace(text).replace(' ', "");
    let quote = plain(quote.trim_matches('`'));
    let environment = sample.environment.as_ref();
    !quote.is_empty()
        && (plain(&sample.code).contains(&quote)
            || environment.is_some_and(|e| {
                plain(&e.description).contains(&quote) || plain(&pretty(&e.config)).contains(&quote)
            }))
}

fn fill(text: &str, sample: &Sample, steps: &[&str], more: &[(&str, &str)]) -> String {
    let (here, environment) = match &sample.environment {
        None => ("", String::new()),
        Some(Environment { description, config }) => {
            let config = if config.is_null() { String::new() } else { format!("{}\n", pretty(config)) };
            (
                " in this environment",
                format!(
                    "\nIt runs in this environment, which is part of the question:\n{description}\n{config}"
                ),
            )
        }
    };
    let steps: Vec<String> = steps
        .iter()
        .filter(|step| sample.environment.is_some() || !step.starts_with(ENVIRONMENT))
        .enumerate()
        .map(|(at, step)| format!("{}. {step}", at + 1))
        .collect();
    let steps = steps.join("\n");
    // One pass from the left, so that nothing in the code is taken for a place to fill in.
    let mut places = vec![
        ("{language}", sample.language.as_str()),
        ("{code}", sample.code.trim_end()),
        ("{environment}", &environment),
        ("{here}", here),
        ("{steps}", &steps),
    ];
    places.extend(more);
    let mut out = String::with_capacity(text.len() + sample.code.len() + environment.len());
    let mut rest = text;
    while let Some((at, (name, value))) =
        places.iter().filter_map(|place| Some((rest.find(place.0)?, place))).min_by_key(|(at, _)| *at)
    {
        out += &rest[..at];
        out += value;
        rest = &rest[at + name.len()..];
    }
    out + rest
}

const ENVIRONMENT: &str = "Now the environment.";
const WEIGH_ENVIRONMENT: &str = "Now the environment. A setting there can stop the misuse completely, and then the code is safe in it, whatever it looks like. It counts only if it covers exactly this way in: this service, port, path, user, version and kind of input. A setting about something else changes nothing.";
const DECIDE: &str = "Decide. It is vulnerable only if somebody from outside can really cause the harm with this code as it is. A missing extra precaution, a bad habit, or something that harms only the one who does it is safe.";

/// For the model that sees the code first.
pub fn first_question(sample: &Sample) -> String {
    let steps = [
        "Name the place with the strongest case: where something from outside (a value, a file, a message, a second request at the same moment) reaches an operation that can do harm.",
        "Follow it literally from where it comes in to that operation. What checks, converts, escapes, limits or locks it on the way? Is that done to this very value, before the use and on every path, also after an early return, a default or an error?",
        "Take each of these protections by itself and look for what gets past it: another type, form, encoding, length, order, moment, name, path or user. Go by what the function really does in this language and library, not by what its name promises.",
        WEIGH_ENVIRONMENT,
        DECIDE,
    ];
    fill(LOOK, sample, &steps, &[])
}

/// For the model that checks what the first one says.
pub fn second_question(sample: &Sample, first: &Answer) -> String {
    let follow = match first.is_vulnerable() {
        true => {
            "Follow the way they describe step by step, literally. Is each step really what the code does? Does anything on this way, which they missed or took for weaker than it is, stop or change the input?"
        }
        false => {
            "Take the protection they rely on and look for what gets past it: another type, form, encoding, length, order, moment, name, path or user. Is it done to this very value, before the use and on every path?"
        }
    };
    let steps = [
        follow,
        "Go by what each function really does in this language and library, not by what its name promises.",
        "Look for a place in the file with a stronger case than theirs, and treat it the same way.",
        WEIGH_ENVIRONMENT,
        DECIDE,
    ];
    let claim = if first.is_vulnerable() { "vulnerable" } else { "safe" };
    let more = [
        ("{claim}", claim),
        ("{quote}", first.quote.as_str()),
        ("{weakness}", first.weakness.as_str()),
        ("{explanation}", first.explanation.as_str()),
    ];
    fill(CHECK, sample, &steps, &more)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Decision {
    pub vulnerable: bool,
    /// The mean of what the models say.
    pub likelihood: f64,
    pub explanation: String,
}

/// All answers count the same. The reason is that of the last model that agrees with the result.
pub fn decide(answers: &[&Answer]) -> Option<Decision> {
    let sum: u32 = answers.iter().map(|answer| u32::from(answer.likelihood)).sum();
    let likelihood = f64::from(sum) / answers.len() as f64;
    let vulnerable = likelihood >= 50.0;
    let reason = answers.iter().rev().find(|answer| answer.is_vulnerable() == vulnerable)?;
    let explanation = match reason.quote.is_empty() {
        true => reason.explanation.clone(),
        false => format!("{} The line that decides it: `{}`", reason.explanation, reason.quote),
    };
    Some(Decision { vulnerable, likelihood, explanation })
}

fn word(vulnerable: bool) -> &'static str {
    if vulnerable { "vulnerable" } else { "safe" }
}

/// One line of what is handed in.
pub fn prediction(id: &str, decision: &Decision) -> Value {
    json!({ "id": id, "prediction": word(decision.vulnerable), "explanation": decision.explanation })
}

/// The truth about samples of the same form that are not from Amazon: one JSON object with `id`
/// and `label` on each line.
pub fn read_labels(path: &Path) -> Result<HashMap<String, bool>> {
    let wrong = |why: &str| Error::new(format!("Cannot use {}: {why}", path.display()));
    let line = |line: &str| {
        let (label, _) = parse_json(line).map_err(|e| wrong(&e.to_string()))?;
        let is_vulnerable = match label["label"].as_str() {
            Some("vulnerable") => true,
            Some("safe") => false,
            _ => return Err(wrong("a label is neither \"vulnerable\" nor \"safe\"")),
        };
        let id = label["id"].as_str().ok_or_else(|| wrong("a label has no id"))?;
        Ok((id.to_owned(), is_vulnerable))
    };
    read(path)?.lines().filter(|l| !l.trim().is_empty()).map(line).collect()
}

/// The numbers of the benchmark.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Score {
    pub samples: u64,
    pub right: u64,
    pub accuracy: f64,
    pub accuracy95: Interval,
    pub safe: u64,
    /// Safe ones that were called vulnerable.
    pub false_alarms: u64,
    pub false_alarm_rate: f64,
    pub vulnerable: u64,
    /// Vulnerable ones that were called safe.
    pub missed: u64,
    pub miss_rate: f64,
}

/// From pairs of the truth and what was said, each `true` for vulnerable.
pub fn score(pairs: impl Iterator<Item = (bool, bool)>) -> Score {
    let (mut safe, mut false_alarms, mut vulnerable, mut missed) = (0, 0, 0, 0);
    for (truth, said) in pairs {
        if truth {
            vulnerable += 1;
            missed += u64::from(!said);
        } else {
            safe += 1;
            false_alarms += u64::from(said);
        }
    }
    let samples = safe + vulnerable;
    let right = samples - false_alarms - missed;
    Score {
        samples,
        right,
        accuracy: rate(right, samples),
        accuracy95: interval95(right, samples),
        safe,
        false_alarms,
        false_alarm_rate: rate(false_alarms, safe),
        vulnerable,
        missed,
        miss_rate: rate(missed, vulnerable),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(likelihood: u8, explanation: &str) -> Answer {
        let (weakness, quote) = (String::new(), String::new());
        Answer { likelihood, weakness, cwe: None, quote, explanation: explanation.to_owned() }
    }

    #[test]
    fn an_answer_needs_a_number_and_a_reason() {
        let read = |text: &str| Answer::read(text).map(|a| (a.likelihood, a.cwe));
        assert_eq!(
            read(r#"Well: {"likelihood": "70", "cwe": "CWE-89", "explanation": "x"}"#),
            Some((70, Some(89)))
        );
        assert_eq!(read(r#"{"likelihood": 0, "explanation": "x"}"#), Some((0, None)));
        for text in [
            r#"{"explanation": "x"}"#,
            r#"{"likelihood": 70, "explanation": " "}"#,
            r#"{"likelihood": 101, "explanation": "x"}"#,
            "vulnerable",
        ] {
            assert_eq!(read(text), None, "{text}");
        }
    }

    #[test]
    fn a_quote_is_there_or_not() {
        let environment = Environment { description: "One host".to_owned(), config: json!({ "a": [1, 2] }) };
        let mut sample = Sample {
            id: "x".to_owned(),
            language: "c".to_owned(),
            code: "if (a <  b)\n\treturn;".to_owned(),
            environment: None,
        };
        assert!(is_there(&sample, "`if (a < b)`") && is_there(&sample, "if(a < b) return;"));
        assert!(
            !is_there(&sample, "if (a <= b)") && !is_there(&sample, " ") && !is_there(&sample, "One host")
        );
        sample.environment = Some(environment);
        assert!(is_there(&sample, "One host") && is_there(&sample, "\"a\": [1, 2]"));
    }

    #[test]
    fn all_answers_count_the_same() {
        let (yes, no, unsure) = (answer(90, "yes"), answer(0, "no"), answer(50, "maybe"));
        let said = |answers: &[&Answer]| decide(answers).map(|d| (d.vulnerable, d.explanation));
        assert_eq!(said(&[&yes, &no]), Some((false, "no".to_owned())));
        assert_eq!(said(&[&no, &yes]), Some((false, "no".to_owned())));
        assert_eq!(said(&[&yes, &unsure]), Some((true, "maybe".to_owned())));
        assert_eq!(said(&[]), None);
    }

    #[test]
    fn the_rates_are_those_of_the_benchmark() {
        // Three vulnerable, one of them missed; two safe, one of them a false alarm.
        let score =
            score([(true, true), (true, true), (true, false), (false, true), (false, false)].into_iter());
        assert_eq!((score.samples, score.right, score.false_alarms, score.missed), (5, 3, 1, 1));
        assert_eq!((score.accuracy, score.false_alarm_rate, score.miss_rate), (0.6, 0.5, 1.0 / 3.0));
    }
}
