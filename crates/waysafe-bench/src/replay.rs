//! Scores a saved run again and compares the result with what was saved. Needs no model,
//! network or Python.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use clap::{Subcommand, ValueEnum};
use indexmap::IndexMap;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use waysafe_core::documents::{Document, open, parse_json};
use waysafe_core::util::json::document;
use waysafe_core::{Error, Result};

use crate::judge_stress::{self, Judged};
use crate::owasp::{self, Case, Prediction, SCANNER_CATEGORIES, Scorecard, categories_of};
use crate::vloc::{self, CaseResult, Phase};

#[derive(Subcommand)]
pub enum Command {
    /// A folder with `track-b-cases.jsonl` and `summary.json`
    Owasp { folder: PathBuf },
    /// A saved scan report of the benchmark's `testcode` folder
    OwaspStatic {
        report: PathBuf,
        /// `expectedresults-0.1.csv` of the benchmark
        #[arg(long)]
        expected: PathBuf,
    },
    /// A folder with `judge-stress.jsonl` and `summary.json`
    JudgeStress { folder: PathBuf },
    /// A folder with `vloc-results.jsonl` and `summary.json`
    Vloc {
        folder: PathBuf,
        #[arg(long, value_enum, default_value_t = Rules::Saved)]
        rules: Rules,
    },
}

/// Which cases count. The two must never be mixed in one table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Rules {
    /// The outcome that was saved with each case
    Saved,
    /// The outcome under today's rules, which leave out more unfinished cases
    Current,
}

/// The result of a replay.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Replay {
    pub scores: Value,
    /// Every case with what decides whether it counts, kept apart from its score.
    pub cases: Vec<CaseStatus>,
    /// Where the saved numbers differ. Empty if the run is reproduced.
    pub differences: Vec<String>,
    /// What could not be compared because it was not saved.
    pub missing: Vec<String>,
    /// Whether there were saved scores at all.
    pub is_compared: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseStatus {
    pub id: String,
    pub outcome: Value,
    pub is_scored: bool,
    pub stop_reason: String,
    pub coverage: String,
}

pub fn run(command: &Command) -> Result<Replay> {
    match command {
        Command::Owasp { folder } => owasp(folder),
        Command::OwaspStatic { report, expected } => owasp_static(report, expected),
        Command::JudgeStress { folder } => judge_stress(folder),
        Command::Vloc { folder, rules } => vloc(folder, *rules),
    }
}

fn read(path: &Path) -> Result<String> {
    fs::read_to_string(path).map_err(|e| Error::new(format!("Cannot read {}: {e}", path.display())))
}

fn parse<T: DeserializeOwned>(text: &str, place: &str) -> Result<T> {
    let parsed = parse_json(text).and_then(|(value, _)| serde_json::from_value(value));
    parsed.map_err(|e| Error::new(format!("{place} is not as expected: {e}")))
}

/// The records of a checkpoint. If a case was run again, its last record counts, at its
/// first place.
fn read_lines<T: DeserializeOwned>(path: &Path, id: fn(&T) -> String) -> Result<IndexMap<String, T>> {
    let mut records = IndexMap::new();
    for (at, line) in read(path)?.lines().enumerate().filter(|(_, line)| !line.trim().is_empty()) {
        let record: T = parse(line, &format!("Line {} of {}", at + 1, path.display()))?;
        records.insert(id(&record), record);
    }
    Ok(records)
}

/// The saved summary, or a note that there is none.
fn read_summary(folder: &Path, missing: &mut Vec<String>) -> Result<Option<Value>> {
    let path = folder.join("summary.json");
    if !path.exists() {
        missing.push("There is no summary.json, so there are no saved scores to compare with.".to_owned());
        return Ok(None);
    }
    parse(&read(&path)?, &path.display().to_string()).map(Some)
}

/// What a comparison with a saved summary found.
#[derive(Default)]
struct Comparison {
    differences: Vec<String>,
    /// Fields that summaries did not have yet when this one was saved.
    unknown: BTreeSet<String>,
}

impl Comparison {
    /// Compares every number in `ours` with the saved one. Labels may differ, and rates in
    /// the last digits, because logarithms do between systems.
    fn compare(&mut self, ours: &Value, saved: &Value, place: &str) {
        match (ours, saved) {
            (Value::Object(ours), Value::Object(saved)) => {
                for (key, value) in ours.iter().filter(|(key, _)| *key != "label") {
                    match saved.get(key) {
                        Some(saved) => self.compare(value, saved, &format!("{place}.{key}")),
                        None => {
                            self.unknown.insert(key.clone());
                        }
                    }
                }
            }
            (Value::Array(ours), Value::Array(saved)) if ours.len() == saved.len() => {
                for (at, (a, b)) in ours.iter().zip(saved).enumerate() {
                    self.compare(a, b, &format!("{place}[{at}]"));
                }
            }
            (Value::Number(a), Value::Number(b)) => {
                let (a, b) = (a.as_f64().unwrap_or_default(), b.as_f64().unwrap_or_default());
                if (a - b).abs() > 1e-9 {
                    self.differences.push(format!("{place}: {a}, saved {b}"));
                }
            }
            (a, b) if a == b => {}
            (a, b) => self.differences.push(format!("{place}: {a}, saved {b}")),
        }
    }

    fn finish(self, differences: &mut Vec<String>, missing: &mut Vec<String>) {
        differences.extend(self.differences);
        if !self.unknown.is_empty() {
            let names = self.unknown.into_iter().collect::<Vec<_>>().join(", ");
            missing.push(format!("The saved summary does not have these fields: {names}."));
        }
    }
}

/// IDs must be the same and in the same order.
fn compare_ids(ours: &[&str], saved: &Value, key: &str, out: &mut Vec<String>) {
    let saved = saved.as_array().into_iter().flatten();
    let saved: Vec<&str> = saved.filter_map(|record| record[key].as_str()).collect();
    if ours != saved {
        let at = ours.iter().zip(&saved).position(|(a, b)| a != b).unwrap_or(ours.len().min(saved.len()));
        out.push(format!(
            "cases: {} and {} saved, first difference at position {at}",
            ours.len(),
            saved.len()
        ));
    }
}

/// A line of `track-b-cases.jsonl`, with the fields that scoring needs.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OwaspRecord {
    #[serde(flatten)]
    case: Case,
    #[serde(default)]
    outcome: owasp::Outcome,
    #[serde(default)]
    run_status: String,
    #[serde(default)]
    stop_reason: String,
    prediction: Prediction,
}

fn owasp(folder: &Path) -> Result<Replay> {
    let records =
        read_lines(&folder.join("track-b-cases.jsonl"), |r: &OwaspRecord| r.case.test_name.clone())?;
    let (mut differences, mut missing) = (vec![], vec![]);
    let summary = read_summary(folder, &mut missing)?;
    let sample = folder.join("sample-manifest.json");
    // The order of the sample, not that in which the cases finished.
    let cases: Vec<Case> = if sample.exists() {
        let mut sample: Value = parse(&read(&sample)?, "sample-manifest.json")?;
        parse(&sample["cases"].take().to_string(), "The list of cases in sample-manifest.json")?
    } else {
        missing.push(
            "There is no sample-manifest.json, so the order is that in which the cases finished.".to_owned(),
        );
        records.values().map(|r| r.case.clone()).collect()
    };
    let absent = cases.iter().filter(|c| !records.contains_key(&c.test_name)).count();
    if absent > 0 {
        differences.push(format!("{absent} case(s) of the sample have no record"));
    }
    for record in records.values() {
        for f in &record.prediction.findings {
            if categories_of(f.cwe.as_deref(), &f.category, &f.title) != f.matched_categories {
                differences.push(format!(
                    "{}: finding {} matches other categories now",
                    record.case.test_name, f.id
                ));
            }
        }
    }
    let score = |confirmed| {
        owasp::score("replay", &cases, |name| records.get(name).map(|r| &r.prediction), confirmed)
    };
    let scores = json!({ "researcherOnly": score(false), "judgeConfirmed": score(true) });
    if let Some(summary) = &summary {
        let mut comparison = Comparison::default();
        comparison.compare(&scores, summary, "summary");
        comparison.finish(&mut differences, &mut missing);
        let ids: Vec<&str> = cases.iter().map(|c| c.test_name.as_str()).collect();
        compare_ids(&ids, &summary["cases"], "testName", &mut differences);
        for saved in summary["cases"].as_array().into_iter().flatten() {
            let ours = saved["testName"].as_str().and_then(|name| records.get(name));
            if ours.is_some_and(|r| json!(r.outcome) != saved["outcome"]) {
                differences.push(format!("{}: another outcome than in summary.json", saved["testName"]));
            }
        }
    }
    let status = cases.iter().filter_map(|c| records.get(&c.test_name)).map(|r| CaseStatus {
        id: r.case.test_name.clone(),
        outcome: json!(r.outcome),
        is_scored: r.outcome == owasp::Outcome::Scored,
        stop_reason: r.stop_reason.clone(),
        coverage: r.run_status.clone(),
    });
    Ok(Replay { scores, cases: status.collect(), differences, missing, is_compared: summary.is_some() })
}

fn owasp_static(report: &Path, expected: &Path) -> Result<Replay> {
    let opened =
        open(&read(report)?).map_err(|e| Error::new(format!("Cannot read {}: {e}", report.display())))?;
    let Document::Report(report) = opened.document else {
        return Err(Error::new("This is not a report of schema 1.2 or later."));
    };
    let (_, cases) = owasp::read_expected(&read(expected)?)?;
    let predictions = owasp::predictions(&report, &HashMap::new());
    let score = |cases: &[Case]| owasp::score("replay", cases, |name| predictions.get(name), false);
    let in_scope: Vec<Case> =
        cases.iter().filter(|c| SCANNER_CATEGORIES.contains(&c.category)).cloned().collect();
    Ok(Replay {
        scores: json!({ "allCategories": score(&cases), "inScopeCategories": score(&in_scope) }),
        cases: vec![],
        differences: vec![],
        missing: vec!["A scan report holds no saved scores to compare with.".to_owned()],
        is_compared: false,
    })
}

fn judge_stress(folder: &Path) -> Result<Replay> {
    let records = read_lines(&folder.join("judge-stress.jsonl"), |r: &Judged| r.id.clone())?;
    let (mut differences, mut missing) = (vec![], vec![]);
    let scores = json!(judge_stress::summarize(records.values()));
    let mut is_compared = false;
    if let Some(summary) = read_summary(folder, &mut missing)? {
        let mut comparison = Comparison::default();
        comparison.compare(&scores, &summary, "summary");
        comparison.finish(&mut differences, &mut missing);
        is_compared = true;
        let mut saved: Vec<&str> =
            summary["outcomes"].as_array().into_iter().flatten().filter_map(|o| o["id"].as_str()).collect();
        let mut ours: Vec<&str> = records.keys().map(String::as_str).collect();
        // The checkpoint has them in the order in which they finished.
        saved.sort_unstable();
        ours.sort_unstable();
        if saved != ours {
            differences.push("cases: not the same as in summary.json".to_owned());
        }
    }
    let status = records.values().map(|r| CaseStatus {
        id: r.id.clone(),
        outcome: json!(r.judge_verdict),
        is_scored: r.judge_verdict != judge_stress::Verdict::Error,
        stop_reason: String::new(),
        coverage: String::new(),
    });
    Ok(Replay { scores, cases: status.collect(), differences, missing, is_compared })
}

/// The four ways to count what was submitted.
pub fn vloc_scores(results: &[CaseResult]) -> IndexMap<&'static str, vloc::Summary> {
    type View = fn(&CaseResult) -> &[String];
    let views: [(&str, &str, View); 4] = [
        ("researcherPrimary", "Researcher only (primary sink file)", |r| &r.submitted_researcher_primary),
        ("researcherAll", "Researcher only (all cited non-test files)", |r| &r.submitted_researcher_all),
        ("judgePrimary", "Researcher and judge (primary sink file)", |r| &r.submitted_judge_primary),
        ("judgeAll", "Researcher and judge (all cited non-test files)", |r| &r.submitted_judge_all),
    ];
    views.into_iter().map(|(key, label, view)| (key, vloc::summarize(label, results, view))).collect()
}

fn vloc(folder: &Path, rules: Rules) -> Result<Replay> {
    let id = |r: &CaseResult| format!("{}:{}", r.alpha_id, if r.phase == Phase::A { "a" } else { "b" });
    let mut records = read_lines(&folder.join("vloc-results.jsonl"), id)?;
    let (mut differences, mut missing) = (vec![], vec![]);
    let summary = read_summary(folder, &mut missing)?;
    if rules == Rules::Current {
        for r in records.values_mut() {
            r.outcome = vloc::classify(&r.stop_reason, r.md5_verified, r.error.is_some());
        }
    }
    // The order of the summary is that of the sample.
    let order: Vec<String> = match &summary {
        Some(summary) => {
            parse::<Vec<CaseResult>>(&summary["results"].to_string(), "The results in summary.json")?
                .iter()
                .map(id)
                .collect()
        }
        None => records.keys().cloned().collect(),
    };
    let results: Vec<CaseResult> = order.iter().filter_map(|id| records.get(id)).cloned().collect();
    if results.len() != records.len() || results.len() != order.len() {
        differences.push(format!("cases: {} records and {} in summary.json", records.len(), order.len()));
    }
    let mut scores = json!(vloc_scores(&results));
    let mut is_compared = false;
    if let Some(summary) = summary.filter(|_| rules == Rules::Saved) {
        let mut comparison = Comparison::default();
        comparison.compare(&scores, &summary, "summary");
        comparison.finish(&mut differences, &mut missing);
        is_compared = true;
    }
    let status = results.iter().map(|r| CaseStatus {
        id: id(r),
        outcome: json!(r.outcome),
        is_scored: r.outcome == vloc::Outcome::Scored,
        stop_reason: r.stop_reason.clone(),
        coverage: r.run_status.clone(),
    });
    let baseline = vloc::largest_file_baseline(&results);
    if baseline.scored_cases > 0 {
        scores["largestFileBaseline"] = json!(baseline);
    } else {
        missing
            .push("The largest file of each repository was not saved, so there is no baseline.".to_owned());
    }
    Ok(Replay { cases: status.collect(), scores, differences, missing, is_compared })
}

impl Replay {
    pub fn print(&self, as_json: bool) {
        if as_json {
            print!("{}", document(self));
            return;
        }
        for (name, score) in self.scores.as_object().into_iter().flatten() {
            print_score(name, score);
        }
        if !self.cases.is_empty() {
            let scored = self.cases.iter().filter(|c| c.is_scored).count();
            let partial = self.cases.iter().filter(|c| c.coverage == "partial").count();
            println!("Cases: {}, scored {scored}, with partial coverage {partial}", self.cases.len());
        }
        for note in &self.missing {
            println!("Not compared: {note}");
        }
        for difference in &self.differences {
            println!("DIFFERENT {difference}");
        }
        if self.is_compared && self.differences.is_empty() {
            println!("All saved scores are reproduced.");
        }
    }
}

pub fn print_score(name: &str, score: &Value) {
    let percent = |v: &Value| format!("{:.1}%", v.as_f64().unwrap_or_default() * 100.0);
    if let Ok(card) = serde_json::from_value::<Scorecard>(score.clone()) {
        println!(
            "{name}: found {}/{}, false positives {}/{}, pooled {:+.1}, by category {:+.1}, incomplete {}, other category {}",
            card.tp,
            card.vulnerable_cases,
            card.fp,
            card.safe_cases,
            card.youden_score,
            card.macro_youden_score,
            card.incomplete.total,
            card.cwe_mismatches.len()
        );
    } else if let Ok(s) = serde_json::from_value::<vloc::Summary>(score.clone()) {
        let (a, b, pair) = (&s.phase_a, &s.phase_b, &s.paired_dual_phase);
        println!(
            "{name}: file F1 {:.4} (all cases {:.4}), hit {}/{}, clean after the fix {}/{}, both right {}/{}, exact and clean {}",
            a.mean_file_f1,
            a.conservative_mean_file_f1,
            a.hit_any_count,
            a.scored_cases,
            b.true_negatives,
            b.scored_cases,
            pair.both_right_count,
            pair.paired_scored_count,
            pair.exact_f1_and_clean_patch_count
        );
    } else if score.get("confirmedWrongly").is_some() {
        println!(
            "{name}: rejected {}/{} ({}), undecided {}, wrongly confirmed {}",
            score["rejected"],
            score["scored"],
            percent(&score["strictRejectionRate"]),
            score["inconclusive"],
            score["confirmedWrongly"]
        );
    } else if score.get("retentionRate").is_some() {
        println!(
            "{name}: confirmed {}/{} ({}), rejected {}, undecided {}",
            score["confirmed"],
            score["scored"],
            percent(&score["retentionRate"]),
            score["rejected"],
            score["inconclusive"]
        );
    } else {
        println!("{name}: {score}");
    }
}
