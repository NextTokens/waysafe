//! Reads the results of tests and reviews from their folders, also while a test is running.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use waysafe_bench::owasp::{self, Case, Prediction};
use waysafe_bench::stats::interval95;
use waysafe_bench::vloc::{self, CaseResult, Outcome, Phase};
use waysafe_bench::{realvuln, run_owasp, run_realvuln};
use waysafe_core::documents::parse_json;
use waysafe_core::report::{main_findings, opinions};
use waysafe_core::types::{EvidenceKind, Finding, FindingStatus, JudgeSummary, ScanReport, ValidationRecord};
use waysafe_core::{Error, Result};

use crate::settings::TestKind;

const VLOC: &str = "vloc-results.jsonl";
const OWASP: &str = "track-b-cases.jsonl";

/// How often something came out as it should.
#[derive(Debug, Clone, Serialize)]
pub struct Measure {
    pub id: &'static str,
    pub label: &'static str,
    pub good: u64,
    pub total: u64,
    pub low: f64,
    pub high: f64,
}

fn measure(id: &'static str, label: &'static str, good: u64, total: u64) -> Measure {
    let interval = interval95(good, total);
    Measure { id, label, good, total, low: interval.low, high: interval.high }
}

pub fn kind_of(folder: &Path) -> Option<TestKind> {
    let kinds =
        [(VLOC, TestKind::Vloc), (OWASP, TestKind::Owasp), (run_realvuln::RESULTS, TestKind::Realvuln)];
    kinds.into_iter().find(|(file, _)| folder.join(file).is_file()).map(|(_, kind)| kind)
}

/// Changes whenever a case was finished. A test with RealVuln also counts each answer, and gets
/// its score at the end.
pub fn stamp(folder: &Path) -> Option<(u64, std::time::SystemTime)> {
    let files: &[&str] = match kind_of(folder)? {
        TestKind::Vloc => &[VLOC],
        TestKind::Owasp => &[OWASP],
        TestKind::Realvuln => &[run_realvuln::RESULTS, realvuln::USAGE, "summary.json"],
    };
    let facts = files.iter().filter_map(|file| fs::metadata(folder.join(file)).ok());
    let facts: Vec<_> = facts.filter_map(|f| Some((f.len(), f.modified().ok()?))).collect();
    Some((facts.iter().map(|(size, _)| size).sum(), facts.iter().map(|(_, at)| *at).max()?))
}

fn read_json(path: &Path) -> Value {
    fs::read_to_string(path).ok().and_then(|text| parse_json(&text).ok()).map_or(Value::Null, |(v, _)| v)
}

/// The last line of a case counts. A line that is being written is left out.
fn lines<T: DeserializeOwned>(path: &Path, id: impl Fn(&T) -> String) -> Vec<T> {
    let text = fs::read_to_string(path).unwrap_or_default();
    let mut all = indexmap::IndexMap::new();
    for line in text.lines() {
        let record = parse_json(line).ok().and_then(|(value, _)| serde_json::from_value::<T>(value).ok());
        if let Some(record) = record {
            all.insert(id(&record), record);
        }
    }
    all.into_values().collect()
}

fn vloc_cases(folder: &Path) -> Vec<CaseResult> {
    lines(&folder.join(VLOC), |r: &CaseResult| case_id(&r.alpha_id, r.phase))
}

fn case_id(alpha_id: &str, phase: Phase) -> String {
    format!("{alpha_id}:{}", if phase == Phase::A { "a" } else { "b" })
}

fn owasp_cases(folder: &Path) -> Vec<run_owasp::CaseResult> {
    lines(&folder.join(OWASP), |r: &run_owasp::CaseResult| r.test_name.clone())
}

fn realvuln_cases(folder: &Path) -> Vec<run_realvuln::CaseResult> {
    lines(&folder.join(run_realvuln::RESULTS), |r: &run_realvuln::CaseResult| r.name.clone())
}

fn is_found(r: &CaseResult) -> bool {
    r.outcome == Outcome::Scored
        && vloc::score_vulnerable(&r.submitted_judge_primary, &r.ground_truth_files).hit
}

fn is_quiet(r: &CaseResult) -> bool {
    r.outcome == Outcome::Scored && r.submitted_judge_primary.is_empty()
}

fn is_blamed(r: &run_owasp::CaseResult, is_judged: bool) -> bool {
    let card = owasp::score("", &[as_case(r)], |_| Some(&r.prediction), is_judged);
    card.tp + card.fp > 0
}

/// Without a judge nothing is confirmed, and then every finding counts.
fn is_judged(folder: &Path) -> bool {
    !read_json(&folder.join("run-fingerprint.json"))["params"]["settings"]["models"]["judge"].is_null()
}

/// Its judge checked answers that were saved elsewhere. That is no test: nobody looked for
/// anything.
fn is_check(folder: &Path) -> bool {
    !read_json(&folder.join("run-fingerprint.json"))["params"]["settings"]["answers"].is_null()
}

fn as_case(r: &run_owasp::CaseResult) -> Case {
    Case {
        test_name: r.test_name.clone(),
        category: r.category,
        cwe: r.cwe.clone(),
        real_vulnerability: r.real_vulnerability,
        relative_path: String::new(),
    }
}

/// The numbers of a test: how far it is, and how good.
pub fn summary(folder: &Path) -> Option<Value> {
    let kind = kind_of(folder)?;
    let sample = read_json(&folder.join("sample-manifest.json"));
    let settings = read_json(&folder.join("run-fingerprint.json"))["params"].take();
    let models = &settings["settings"]["models"];
    let mut out = match kind {
        TestKind::Vloc => vloc_summary(&vloc_cases(folder), &sample),
        TestKind::Owasp => owasp_summary(&owasp_cases(folder), &sample, is_judged(folder)),
        TestKind::Realvuln => realvuln_summary(&realvuln_cases(folder), &sample, folder),
    };
    let is_check = is_check(folder);
    if is_check {
        let cases = vloc_cases(folder);
        let sum = |field: fn(&CaseResult) -> u64| cases.iter().map(field).sum::<u64>();
        let (confirmed, judged) = (sum(|r| r.judge_confirmed), sum(|r| r.judge_judged));
        out["measures"] = json!([measure("confirmed", "Confirmed by the judge", confirmed, judged)]);
        out["rejected"] = json!(sum(|r| r.judge_rejected));
        out["unclear"] = json!(sum(|r| r.judge_inconclusive));
        out["declined"] = json!(cases.iter().filter_map(|r| Some(r.answers.as_ref()?.declined)).sum::<u64>());
        (out["f1"], out["guess"]) = (Value::Null, Value::Null);
    }
    out["check"] = json!(is_check);
    out["kind"] = json!(kind);
    out["reviewer"] = models["researcher"]["model"].clone();
    out["judge"] = models["judge"]["model"].clone();
    out["files"] = settings["settings"]["review"].clone();
    out["sample"] = settings["settings"]["sample"].clone();
    // Its findings were made by another run, so its tokens say little.
    out["judgedAgain"] = json!(!settings["settings"]["judgeAgain"].is_null());
    out["promptVersion"] = settings["promptVersion"].clone();
    out["rulesVersion"] = settings["rulesVersion"].clone();
    Some(out)
}

fn vloc_summary(cases: &[CaseResult], sample: &Value) -> Value {
    let of = |phase: Phase| cases.iter().filter(move |r| r.phase == phase);
    let count = |phase, test: fn(&CaseResult) -> bool| of(phase).filter(|r| test(r)).count() as u64;
    let (before, after) = (of(Phase::A).count() as u64, of(Phase::B).count() as u64);
    let mut measures = vec![];
    if before > 0 {
        measures.push(measure("found", "Right file named", count(Phase::A, is_found), before));
    }
    if after > 0 {
        measures.push(measure("quiet", "Quiet after the fix", count(Phase::B, is_quiet), after));
        let quiet: HashSet<&str> =
            of(Phase::B).filter(|r| is_quiet(r)).map(|r| r.alpha_id.as_str()).collect();
        let pairs: HashSet<&str> = of(Phase::B).map(|r| r.alpha_id.as_str()).collect();
        let paired: Vec<&CaseResult> = of(Phase::A).filter(|r| pairs.contains(r.alpha_id.as_str())).collect();
        if !paired.is_empty() {
            let both = paired.iter().filter(|r| is_found(r) && quiet.contains(r.alpha_id.as_str())).count();
            measures.push(measure("both", "Both right", both as u64, paired.len() as u64));
        }
    }
    let f1: f64 = of(Phase::A)
        .filter(|r| r.outcome == Outcome::Scored)
        .map(|r| vloc::score_vulnerable(&r.submitted_judge_primary, &r.ground_truth_files).f1)
        .sum();
    let guess = vloc::largest_file_baseline(cases);
    let phases = sample["phases"].as_array().map_or(1, Vec::len) as u64;
    json!({
        "total": sample["totalAdvisories"].as_u64().map_or(cases.len() as u64, |n| n * phases),
        "done": cases.len(),
        "projects": sample["totalAdvisories"].as_u64().unwrap_or(before.max(after)),
        "unfinished": cases.iter().filter(|r| r.outcome != Outcome::Scored).count(),
        "tokens": cases.iter().map(|r| r.researcher_tokens + r.judge_tokens).sum::<u64>(),
        "work": cases.iter().map(|r| r.duration_ms).sum::<u64>() / 1000,
        "measures": measures,
        "f1": if before > 0 { json!(f1 / before as f64) } else { Value::Null },
        "guess": if guess.scored_cases > 0 { json!({ "good": guess.hit_any_count, "total": guess.scored_cases }) } else { Value::Null },
    })
}

fn owasp_summary(cases: &[run_owasp::CaseResult], sample: &Value, is_judged: bool) -> Value {
    let expected: Vec<Case> = cases.iter().map(as_case).collect();
    let answers: HashMap<&str, &Prediction> =
        cases.iter().map(|r| (r.test_name.as_str(), &r.prediction)).collect();
    let card = owasp::score("", &expected, |name| answers.get(name).copied(), is_judged);
    let quiet =
        cases.iter().filter(|r| !r.real_vulnerability && is_finished(r) && !is_blamed(r, is_judged)).count();
    json!({
        "total": sample["totalSelected"].as_u64().unwrap_or(cases.len() as u64),
        "done": cases.len(),
        "projects": sample["totalSelected"].as_u64().unwrap_or(cases.len() as u64),
        "unfinished": card.incomplete.total,
        "tokens": cases.iter().map(|r| r.researcher_tokens + r.judge_tokens).sum::<u64>(),
        "work": cases.iter().map(|r| r.duration_ms).sum::<u64>() / 1000,
        "measures": [
            measure("found", "Flaws found", card.tp, card.vulnerable_cases),
            measure("quiet", "Quiet on safe code", quiet as u64, card.safe_cases),
        ],
        "score": card.youden_score,
    })
}

/// There is no score before the end, because a part of the projects says little about all.
fn realvuln_summary(cases: &[run_realvuln::CaseResult], sample: &Value, folder: &Path) -> Value {
    let usage = read_json(&folder.join(realvuln::USAGE));
    let count = |key: &str| usage[key].as_u64().unwrap_or(0);
    let total = sample["projects"].as_array().map_or(cases.len(), Vec::len);
    let mut end = read_json(&folder.join("summary.json"));
    if let Some(projects) = end["score"].as_object_mut() {
        // They are shown one by one.
        projects.shift_remove("projects");
    }
    json!({
        "total": total,
        "done": cases.iter().filter(|r| r.finished).count(),
        "projects": total,
        "unfinished": cases.iter().filter(|r| !r.finished).count(),
        "tokens": count("inputTokens") + count("outputTokens"),
        "questions": count("questions"),
        "declined": count("declined"),
        "cost": usage["cost"],
        "work": cases.iter().map(|r| r.duration_ms).sum::<u64>() / 1000,
        "measures": [],
        "score": end["score"],
        "scoreError": end["scoreError"],
    })
}

fn is_finished(r: &run_owasp::CaseResult) -> bool {
    r.outcome == owasp::Outcome::Scored
}

/// One line for each project or program of a test.
pub fn cases(folder: &Path) -> Vec<Value> {
    match kind_of(folder) {
        Some(TestKind::Vloc) => {
            let sample = read_json(&folder.join("sample-manifest.json"));
            let entries: HashMap<String, Value> = sample["entries"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|e| Some((e["alphaId"].as_str()?.to_owned(), e.clone())))
                .collect();
            let is_check = is_check(folder);
            let row = |r: &CaseResult| {
                let entry = entries.get(&r.alpha_id).unwrap_or(&Value::Null);
                json!({
                    "id": case_id(&r.alpha_id, r.phase), "project": r.repo_full_name, "fixed": r.phase == Phase::B,
                    "language": r.language, "severity": r.severity, "cwes": r.cwes, "advisory": entry["ghsaId"],
                    "right": if is_check { r.judge_confirmed > 0 } else if r.phase == Phase::A { is_found(r) } else { is_quiet(r) },
                    "confirmed": r.judge_confirmed, "judged": r.judge_judged,
                    "finished": r.outcome == Outcome::Scored, "outcome": r.outcome, "why": r.error.as_ref().unwrap_or(&r.stop_reason),
                    "expected": if is_check { &[] } else { r.ground_truth_files.as_slice() }, "named": r.submitted_judge_primary, "before": r.submitted_researcher_primary,
                    "tokens": r.researcher_tokens + r.judge_tokens, "seconds": r.duration_ms / 1000, "files": r.non_test_code_file_count,
                })
            };
            vloc_cases(folder).iter().map(row).collect()
        }
        Some(TestKind::Owasp) => {
            let is_judged = is_judged(folder);
            let row = |r: &run_owasp::CaseResult| {
                let is_right = is_finished(r) && is_blamed(r, is_judged) == r.real_vulnerability;
                json!({
                    "id": r.test_name, "project": r.test_name, "fixed": !r.real_vulnerability, "language": "Python",
                    "cwes": [r.cwe], "right": is_right, "finished": is_finished(r), "outcome": r.outcome,
                    "why": r.error.as_ref().unwrap_or(&r.stop_reason), "tokens": r.researcher_tokens + r.judge_tokens,
                    "seconds": r.duration_ms / 1000, "expected": [], "named": [], "before": [],
                })
            };
            owasp_cases(folder).iter().map(row).collect()
        }
        Some(TestKind::Realvuln) => {
            let end = read_json(&folder.join("summary.json"));
            let row = |r: &run_realvuln::CaseResult| {
                json!({
                    "id": r.name, "project": r.name, "language": r.language.label(), "finished": r.finished,
                    "known": realvuln::KNOWN.contains(&r.name.as_str()), "reports": r.findings,
                    "score": end["score"]["projects"][&r.name], "declined": r.usage.declined,
                    "why": r.error.as_ref().unwrap_or(&r.stop_reason), "tokens": r.usage.tokens(),
                    "seconds": r.duration_ms / 1000, "expected": [], "named": [], "before": [],
                })
            };
            realvuln_cases(folder).iter().map(row).collect()
        }
        None => vec![],
    }
}

/// The newest report in a folder.
pub fn report_file(folder: &Path) -> Option<PathBuf> {
    let mut reports: Vec<PathBuf> = fs::read_dir(folder)
        .ok()?
        .filter_map(|e| Some(e.ok()?.path()))
        .filter(|p| {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            (name.starts_with("research-") || name.starts_with("scan-"))
                && name.ends_with(".json")
                && !name.ends_with(".transcript.json")
        })
        .collect();
    reports.sort();
    reports.pop()
}

fn read_report(path: &Path) -> Result<ScanReport> {
    let refused = |e: String| Error::new(format!("Cannot read the report: {e}"));
    let text = fs::read_to_string(path).map_err(|e| refused(e.to_string()))?;
    let (value, _) = parse_json(&text).map_err(|e| refused(e.to_string()))?;
    serde_json::from_value(value).map_err(|e| refused(e.to_string()))
}

/// What a report says, without its lists of files.
pub fn report(folder: &Path) -> Result<Value> {
    let path = report_file(folder).ok_or_else(|| Error::new("There is no report."))?;
    let report = read_report(&path)?;
    let has_judge = report.judges.is_some();
    let judge = |judge: &Option<JudgeSummary>| {
        judge.as_ref().map(|j| {
            json!({ "model": j.model, "judged": j.judged, "confirmed": j.confirmed, "rejected": j.rejected,
                "inconclusive": j.inconclusive, "tokens": j.total_tokens })
        })
    };
    Ok(json!({
        "status": report.run_status, "reasons": report.run_status_reasons, "limitations": report.limitations,
        "startedAt": report.started_at, "completedAt": report.completed_at, "fileCount": report.manifest.file_count,
        "languages": report.inventory.languages, "findings": show(&report.findings, has_judge, &[]),
        "judged": has_judge, "commit": report.environment.as_ref().and_then(|e| e.git_commit.as_ref()),
        "model": report.model.as_ref().map(|m| json!({
            "model": m.model, "tokens": m.total_tokens, "questions": m.turns, "stopReason": m.stop_reason,
            "filesRead": m.coverage.as_ref().map(|c| c.files_read) })),
        "judge": judge(&report.judges), "secondJudge": judge(&report.second_judge),
    }))
}

/// The findings of one case of a test.
pub fn case(folder: &Path, id: &str) -> Result<Value> {
    let unknown = || Error::new("There is no such case.");
    let mut row = cases(folder).into_iter().find(|c| c["id"] == id).ok_or_else(unknown)?;
    let findings = match kind_of(folder) {
        Some(TestKind::Vloc) => {
            let expected: Vec<String> = serde_json::from_value(row["expected"].clone()).unwrap_or_default();
            // `id` is the ID of a known case, so it leads nowhere else.
            let saved = report_file(&folder.join("case-runs").join(id.replace(':', "_phase_")));
            let report = saved.map(|path| read_report(&path)).transpose()?;
            report.map_or(vec![], |r| show(&r.findings, r.judges.is_some(), &expected))
        }
        Some(TestKind::Realvuln) => {
            let saved = report_file(&folder.join("case-runs").join(id));
            let report = saved.map(|path| read_report(&path)).transpose()?;
            report.map_or(vec![], |r| show(&r.findings, false, &[]))
        }
        _ => {
            let found = owasp_cases(folder).into_iter().find(|r| r.test_name == id).ok_or_else(unknown)?;
            show(&found.raw_findings, is_judged(folder), &[])
        }
    };
    row["findings"] = json!(findings);
    Ok(row)
}

/// Main findings first, then the others by their place in the comparison and their certainty.
fn show(findings: &[Finding], has_judge: bool, expected: &[String]) -> Vec<Value> {
    let main: Vec<&str> = match main_findings(findings, has_judge) {
        Some(main) => main.iter().map(|f| f.id.as_str()).collect(),
        None => vec![],
    };
    let place = |f: &Finding| main.iter().position(|id| *id == f.id).unwrap_or(usize::MAX);
    let mut order: Vec<&Finding> = findings.iter().collect();
    order.sort_by(|a, b| {
        let key =
            |f: &Finding| (f.status == FindingStatus::Rejected, place(f), f.priority().unwrap_or(usize::MAX));
        key(a).cmp(&key(b)).then(b.confidence.total_cmp(&a.confidence))
    });
    let expected: HashSet<String> = expected.iter().map(|f| vloc::normalise(f)).collect();
    order.into_iter().map(|f| finding(f, main.contains(&f.id.as_str()), &expected)).collect()
}

fn finding(f: &Finding, is_main: bool, expected: &HashSet<String>) -> Value {
    let sink = f.evidence.iter().find(|e| e.kind == EvidenceKind::Sink).or(f.evidence.first());
    let file = sink.and_then(|e| e.file.clone());
    let said = |judge: &ValidationRecord| json!({ "verdict": judge.verdict, "why": without_label(&judge.rationale) });
    let [judge, second_judge] = opinions(f).map(|judge| judge.map(said));
    let evidence: Vec<Value> = f
        .evidence
        .iter()
        .map(|e| json!({ "kind": e.kind, "file": e.file, "line": e.line, "snippet": e.snippet, "detail": e.detail }))
        .collect();
    json!({
        "id": f.id, "title": f.title, "severity": f.severity, "status": f.status, "cwe": f.cwe, "category": f.category,
        "certainty": f.confidence, "main": is_main, "file": file, "line": sink.and_then(|e| e.line),
        "expected": file.is_some_and(|name| expected.contains(&vloc::normalise(&name))),
        "what": f.description, "attack": f.attack_scenario, "fix": f.remediation, "evidence": evidence, "source": f.source,
        "judge": judge, "secondJudge": second_judge,
    })
}

/// Without the note in brackets that is meant for the report files.
fn without_label(text: &str) -> &str {
    text.strip_prefix("[advisory").and_then(|rest| rest.split_once("] ")).map_or(text, |(_, rest)| rest)
}

/// Runs side by side, only on what all of them have done.
pub fn compare(folders: &[PathBuf]) -> Result<Value> {
    let kinds: HashSet<Option<&'static str>> =
        folders.iter().map(|f| kind_of(f).map(TestKind::as_str)).collect();
    if folders.len() < 2 || kinds.len() != 1 || kinds.contains(&None) {
        return Err(Error::new("Choose two or more tests of the same kind."));
    }
    if kinds.contains(&Some("realvuln")) {
        return Err(Error::new("RealVuln gives each test a score and a place. Compare those."));
    }
    if folders.iter().any(|f| is_check(f)) {
        return Err(Error::new("A check of saved reports is no test, so it cannot be compared with one."));
    }
    let all: Vec<Vec<Value>> = folders.iter().map(|f| cases(f)).collect();
    let right: Vec<HashMap<&str, bool>> = all
        .iter()
        .map(|rows| rows.iter().map(|r| (r["id"].as_str().unwrap_or_default(), r["right"] == true)).collect())
        .collect();
    let common: Vec<&Value> = all[0]
        .iter()
        .filter(|r| right.iter().all(|own| own.contains_key(r["id"].as_str().unwrap_or_default())))
        .collect();
    if common.is_empty() {
        return Err(Error::new("These tests have no project in common, so they cannot be compared."));
    }
    let id = |r: &Value| r["id"].as_str().unwrap_or_default().to_owned();
    let side = |is_fixed: bool| -> Vec<String> {
        common.iter().filter(|r| (r["fixed"] == true) == is_fixed).map(|r| id(r)).collect()
    };
    let sides = [("found", side(false)), ("quiet", side(true))];
    let runs: Vec<Value> = right
        .iter()
        .map(|own| {
            let mut out = json!({});
            for (key, ids) in sides.iter().filter(|(_, ids)| !ids.is_empty()) {
                let good = ids.iter().filter(|id| own[id.as_str()]).count() as u64;
                let against = |wins: bool| {
                    ids.iter()
                        .filter(|id| own[id.as_str()] == wins && right[0][id.as_str()] != wins)
                        .count() as u64
                };
                let (won, lost) = (against(true), against(false));
                let interval = interval95(good, ids.len() as u64);
                out[*key] = json!({ "good": good, "total": ids.len(), "low": interval.low, "high": interval.high,
                    "won": won, "lost": lost, "chance": chance(won, lost) });
            }
            out
        })
        .collect();
    let rows: Vec<Value> = common
        .iter()
        .map(|r| {
            let results: Vec<bool> = right.iter().map(|own| own[id(r).as_str()]).collect();
            json!({ "id": r["id"], "project": r["project"], "fixed": r["fixed"], "right": results })
        })
        .collect();
    let left_out = all.iter().map(|rows| rows.len() - common.len()).max().unwrap_or(0);
    Ok(json!({ "runs": runs, "rows": rows, "common": common.len(), "leftOut": left_out }))
}

/// How likely at least so uneven a result is if both were equally good (sign test).
pub fn chance(won: u64, lost: u64) -> f64 {
    let n = won + lost;
    let mut term = 0.5f64.powi(n as i32);
    let mut sum = 0.0;
    for i in 0..=won.min(lost) {
        sum += term;
        term *= (n - i) as f64 / (i + 1) as f64;
    }
    (2.0 * sum).min(1.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chances() {
        let is = |won, lost, expected: f64| (chance(won, lost) - expected).abs() < 1e-9;
        assert!(is(0, 0, 1.0) && is(1, 1, 1.0) && is(8, 0, 0.0078125) && is(4, 0, 0.125) && is(0, 4, 0.125));
        assert!(is(9, 1, 22.0 / 1024.0));
    }
}
