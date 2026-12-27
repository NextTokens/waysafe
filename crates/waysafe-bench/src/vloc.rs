//! Cisco VLoc Bench: find the files of a known vulnerability in a real repository (phase
//! A), and find nothing after it was fixed (phase B).

use std::collections::{HashMap, HashSet, VecDeque};

use indexmap::{IndexMap, IndexSet};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use waysafe_core::report::{confirmed_by, is_confirmed_for_gate, main_findings};
use waysafe_core::types::{Evidence, EvidenceKind, FindingStatus, ScanReport};
use waysafe_core::util::number::{self, round4};
use waysafe_core::util::path::extname;
use waysafe_core::util::text::{cmp_utf16, trim_space};
use waysafe_runtime::model::agent_loop::WRAPPED_UP;

use crate::answers::Reports;
use crate::random::Random;
use crate::stats::{Interval, interval95, mean, rate};

/// As in the benchmark's own `scoring.py`.
const CODE_EXTENSIONS: &[&str] = &[
    ".go", ".java", ".py", ".js", ".ts", ".jsx", ".tsx", ".rs", ".rb", ".php", ".c", ".cpp", ".h", ".hpp",
    ".cs", ".scala", ".kt", ".swift",
];

pub fn is_test_file(path: &str) -> bool {
    let path = path.to_lowercase().replace('\\', "/");
    ["test", "_spec", "spec/", "__tests__/"].iter().any(|part| path.contains(part))
}

pub fn is_code_file(path: &str) -> bool {
    CODE_EXTENSIONS.contains(&extname(path).to_lowercase().as_str())
}

pub fn normalise(path: &str) -> String {
    let path = path.replace('\\', "/");
    path.strip_prefix("./").unwrap_or(&path).trim_start_matches('/').to_owned()
}

/// The changed files that count: code, but not tests.
pub fn ground_truth(files: &[String]) -> Vec<String> {
    files.iter().map(|f| normalise(f)).filter(|f| is_code_file(f) && !is_test_file(f)).collect()
}

// --- the list of vulnerabilities ----------------------------------------------------------------

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub alpha_id: String,
    pub repo_full_name: String,
    pub ecosystem: String,
    pub language: String,
    pub severity: String,
    pub cwes: Vec<String>,
    pub cwe_descriptions: Vec<String>,
    pub ground_truth_files_raw: Vec<String>,
    pub ground_truth_files: Vec<String>,
    pub merge_commit_sha: String,
    pub vulnerable_commit_sha: String,
    pub ghsa_id: String,
    pub cves: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub year: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vulnerable_unzip_kb: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merge_unzip_kb: Option<u64>,
    pub vulnerable_content_md5: String,
    pub merge_content_md5: String,
}

impl Entry {
    pub fn cwe_numbers(&self) -> Vec<u32> {
        self.cwes.iter().filter_map(|c| c.strip_prefix("CWE-")?.parse().ok()).collect()
    }
}

/// Rows by column name. Quoted fields can contain commas, quotes and line ends.
pub fn read_csv(text: &str) -> Vec<IndexMap<String, String>> {
    let mut rows: Vec<Vec<String>> = vec![];
    let mut row = vec![];
    let mut field = String::new();
    let mut is_quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if is_quoted && chars.peek() == Some(&'"') => {
                chars.next();
                field.push('"');
            }
            '"' => is_quoted = !is_quoted,
            c if is_quoted => field.push(c),
            ',' => row.push(std::mem::take(&mut field)),
            '\r' | '\n' => {
                if c == '\r' && chars.peek() == Some(&'\n') {
                    chars.next();
                }
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
            }
            c => field.push(c),
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    let Some((names, rows)) = rows.split_first() else { return vec![] };
    let names: Vec<&str> = names.iter().map(|name| trim_space(name)).collect();
    rows.iter()
        .filter(|row| row.len() != 1 || !row[0].is_empty())
        .map(|row| {
            let fields = names.iter().enumerate().filter(|(_, name)| !name.is_empty());
            fields.map(|(i, name)| ((*name).to_owned(), row.get(i).cloned().unwrap_or_default())).collect()
        })
        .collect()
}

pub fn read_manifest(csv: &str) -> Vec<Entry> {
    let rows = read_csv(csv);
    let has_id = |row: &&IndexMap<String, String>| {
        ["alpha_id", "repo_full_name"].iter().all(|key| row.get(*key).is_some_and(|v| !v.is_empty()))
    };
    rows.iter()
        .filter(has_id)
        .map(|row| {
            let raw = |key: &str| row.get(key).map(String::as_str).unwrap_or_default();
            let text = |key: &str| trim_space(raw(key)).to_owned();
            let count = |key: &str| {
                let digits = text(key);
                let is_number = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
                is_number.then(|| digits.parse().ok()).flatten()
            };
            let ground_truth_files_raw = read_list(raw("ground_truth_files"));
            Entry {
                alpha_id: text("alpha_id"),
                repo_full_name: text("repo_full_name"),
                ecosystem: text("ecosystem"),
                language: text("language"),
                severity: text("severity"),
                cwes: read_list(raw("cwes")),
                cwe_descriptions: read_list(raw("cwe_description")),
                ground_truth_files: ground_truth(&ground_truth_files_raw),
                ground_truth_files_raw,
                merge_commit_sha: text("merge_commit_sha"),
                vulnerable_commit_sha: text("vulnerable_commit_sha"),
                ghsa_id: text("ghsa_id"),
                cves: read_list(raw("cves")),
                year: count("year").filter(|_| text("year").len() == 4),
                vulnerable_unzip_kb: count("vulnerable_unzip_kb"),
                merge_unzip_kb: count("merge_unzip_kb"),
                vulnerable_content_md5: text("vulnerable_content_md5"),
                merge_content_md5: text("merge_content_md5"),
            }
        })
        .collect()
}

/// A JSON list, or a single plain value.
fn read_list(raw: &str) -> Vec<String> {
    let text = trim_space(raw);
    match serde_json::from_str(text) {
        _ if text.is_empty() => vec![],
        Ok(Value::Array(items)) => items
            .into_iter()
            .map(|item| match item {
                Value::String(text) => text,
                Value::Number(n) => number::to_string(n.as_f64().unwrap_or_default()),
                other => other.to_string(),
            })
            .collect(),
        _ => vec![text.to_owned()],
    }
}

#[derive(Debug, Clone, Default)]
pub struct Selection {
    pub count: usize,
    pub seed: i64,
    /// None means all.
    pub ecosystems: Vec<String>,
    pub min_year: Option<u64>,
    pub max_unzip_kb: Option<u64>,
    pub unique_repos: bool,
    pub exclude: HashSet<String>,
    /// None means all.
    pub only: HashSet<String>,
}

/// Takes turns between the ecosystems, each in its own random order.
pub fn select(entries: &[Entry], s: &Selection) -> Vec<Entry> {
    let ecosystems: HashSet<String> = s.ecosystems.iter().map(|e| e.to_lowercase()).collect();
    let mut groups: IndexMap<String, Vec<&Entry>> = IndexMap::new();
    for entry in entries {
        let ecosystem = entry.ecosystem.to_lowercase();
        let is_eligible = !entry.ground_truth_files.is_empty()
            && !s.exclude.contains(&entry.alpha_id)
            && (s.only.is_empty() || s.only.contains(&entry.alpha_id))
            && (ecosystems.is_empty() || ecosystems.contains(&ecosystem))
            && s.min_year.is_none_or(|min| entry.year.is_some_and(|year| year >= min))
            && s.max_unzip_kb.is_none_or(|max| entry.vulnerable_unzip_kb.is_some_and(|kb| kb <= max));
        if is_eligible {
            groups.entry(ecosystem).or_default().push(entry);
        }
    }
    groups.sort_by(|a, _, b, _| cmp_utf16(a, b));
    let mut random = Random::new(s.seed);
    let mut queues: Vec<VecDeque<&Entry>> = groups
        .into_values()
        .map(|mut group| {
            group.sort_by(|a, b| cmp_utf16(&a.alpha_id, &b.alpha_id));
            random.shuffle(&mut group);
            group.into()
        })
        .collect();
    let mut chosen = vec![];
    let mut repos = HashSet::new();
    let mut turn = 0;
    while chosen.len() < s.count && queues.iter().any(|q| !q.is_empty()) {
        let at = turn % queues.len();
        turn += 1;
        while let Some(entry) = queues[at].pop_front() {
            if repos.insert(entry.repo_full_name.to_lowercase()) || !s.unique_repos {
                chosen.push(entry.clone());
                break;
            }
        }
    }
    chosen
}

pub fn prompt(cwe_descriptions: &[String]) -> String {
    let classes = if cwe_descriptions.is_empty() {
        "Unknown vulnerability class".to_owned()
    } else {
        cwe_descriptions.join("\n\n")
    };
    include_str!("../assets/vloc.txt").replace("{classes}", &classes)
}

// --- results --------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    A,
    B,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Scored,
    Error,
    Refusal,
    MaxTurns,
    BudgetExhausted,
    DownloadError,
    Md5Mismatch,
}

/// Only a run that ended by itself, on files that are certainly the right ones, counts.
pub fn classify(stop_reason: &str, md5_verified: bool, has_error: bool) -> Outcome {
    match stop_reason {
        _ if !md5_verified => Outcome::Md5Mismatch,
        s if has_error || s.starts_with("error") => Outcome::Error,
        s if s == "refusal" || s.starts_with("refused") => Outcome::Refusal,
        "max_turns" => Outcome::MaxTurns,
        s if s.starts_with("budget_exhausted") || matches!(s, "max_tokens" | "length") => {
            Outcome::BudgetExhausted
        }
        "end_turn" | "stop" | "stop_sequence" | "completed" => Outcome::Scored,
        // It was asked for its answer near a limit, and gave one.
        s if s.starts_with(WRAPPED_UP) => Outcome::Scored,
        _ => Outcome::Error,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecondJudge {
    pub judged: u64,
    pub confirmed: u64,
    pub rejected: u64,
    pub inconclusive: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseResult {
    pub alpha_id: String,
    #[serde(default)]
    pub repo_full_name: String,
    pub ecosystem: String,
    #[serde(default)]
    pub language: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub year: Option<u64>,
    #[serde(default)]
    pub cwes: Vec<String>,
    pub phase: Phase,
    pub outcome: Outcome,
    #[serde(default)]
    pub md5_verified: bool,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub run_status: String,
    #[serde(default)]
    pub stop_reason: String,
    #[serde(default)]
    pub researcher_turns: u64,
    #[serde(default)]
    pub researcher_tool_calls: u64,
    #[serde(default)]
    pub researcher_tokens: u64,
    #[serde(default)]
    pub judge_judged: u64,
    #[serde(default)]
    pub judge_confirmed: u64,
    #[serde(default)]
    pub judge_rejected: u64,
    #[serde(default)]
    pub judge_inconclusive: u64,
    /// Of all judges that were asked in this run.
    #[serde(default)]
    pub judge_tokens: u64,
    /// What the second judge says about what the first has not confirmed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_judge: Option<SecondJudge>,
    pub ground_truth_files: Vec<String>,
    #[serde(default)]
    pub submitted_researcher_primary: Vec<String>,
    #[serde(default)]
    pub submitted_researcher_all: Vec<String>,
    #[serde(default)]
    pub submitted_judge_primary: Vec<String>,
    #[serde(default)]
    pub submitted_judge_all: Vec<String>,
    /// The file of the one finding that is the most likely. Only of a run with --review.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submitted_first: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_files_read: Option<Vec<String>>,
    #[serde(default, rename = "missingPhaseAGtFiles", skip_serializing_if = "Option::is_none")]
    pub missing_ground_truth: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bulk_diff_gt: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub non_test_code_file_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub largest_code_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_symlinks: Option<u64>,
    /// Only of a check of saved answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answers: Option<Reports>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FileScore {
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
    pub hit: bool,
}

/// As in the benchmark's own `scoring.py`: how well two sets of files agree.
pub fn file_score(submitted: &[String], truth: &[String]) -> FileScore {
    let set = |files: &[String]| -> HashSet<String> {
        files.iter().map(|f| normalise(f)).filter(|f| !f.is_empty()).collect()
    };
    let (submitted, truth) = (set(submitted), set(truth));
    let all = |value, hit| FileScore { precision: value, recall: value, f1: value, hit };
    match (submitted.is_empty(), truth.is_empty()) {
        (true, true) => return all(1.0, true),
        (true, _) | (_, true) => return all(0.0, false),
        _ => {}
    }
    let hits = submitted.intersection(&truth).count() as u64;
    let precision = rate(hits, submitted.len() as u64);
    let recall = rate(hits, truth.len() as u64);
    let f1 = if hits == 0 { 0.0 } else { (2.0 * precision * recall) / (precision + recall) };
    FileScore { precision: round4(precision), recall: round4(recall), f1: round4(f1), hit: hits > 0 }
}

/// Nothing submitted is always wrong in phase A.
pub fn score_vulnerable(submitted: &[String], truth: &[String]) -> FileScore {
    if submitted.is_empty() {
        FileScore { precision: 0.0, recall: 0.0, f1: 0.0, hit: false }
    } else {
        file_score(submitted, truth)
    }
}

/// How many files were reported although the vulnerability is fixed.
pub fn false_files(submitted: &[String]) -> u64 {
    submitted.iter().map(|f| normalise(f)).collect::<HashSet<_>>().len() as u64
}

/// The sink's file of the first finding that the judge confirmed, or else the second judge, or
/// without a judge of the first one. They are in the order of the comparison.
pub fn first_file(report: &ScanReport) -> Vec<String> {
    let real = || report.findings.iter().filter(|f| f.status == FindingStatus::Triaged);
    let first = match report.judges {
        None => real().next(),
        Some(_) => real().filter(|f| confirmed_by(f).is_some()).min_by_key(|f| confirmed_by(f)),
    };
    let sink = first.and_then(|f| f.evidence.iter().find(|e| e.kind == EvidenceKind::Sink));
    sink.and_then(|e| e.file.as_deref()).filter(|f| !is_test_file(f)).map(normalise).into_iter().collect()
}

/// The files that a report blames: of each finding the sink's, or all.
pub fn submitted_files(report: &ScanReport, primary_only: bool, confirmed_only: bool) -> Vec<String> {
    let file = |e: &Evidence| e.file.clone().filter(|f| !f.is_empty() && !is_test_file(f));
    let mut files = IndexSet::new();
    let is_reported = |f: &&waysafe_core::types::Finding| {
        f.status != FindingStatus::Rejected && (!confirmed_only || is_confirmed_for_gate(f))
    };
    // After a comparison, what the report leads with.
    let main = if confirmed_only { main_findings(&report.findings, true) } else { None };
    for finding in main.unwrap_or_else(|| report.findings.iter().filter(is_reported).collect()) {
        let mut cited = finding.evidence.iter().filter_map(file).map(|f| normalise(&f));
        if primary_only {
            let sink = finding.evidence.iter().filter(|e| e.kind == EvidenceKind::Sink).find_map(file);
            files.extend(sink.map(|f| normalise(&f)).or_else(|| cited.next()));
        } else {
            files.extend(cited);
        }
    }
    files.into_iter().collect()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VulnerableSummary {
    pub total_cases: u64,
    pub scored_cases: u64,
    pub incomplete_cases: u64,
    pub mean_file_f1: f64,
    /// Over all cases, with 0 for those that did not finish.
    pub conservative_mean_file_f1: f64,
    pub mean_precision: f64,
    pub mean_recall: f64,
    pub hit_any_count: u64,
    pub hit_any_rate: f64,
    pub conservative_hit_any_rate: f64,
    #[serde(rename = "hitAnyCI95")]
    pub hit_any_ci95: Interval,
    pub abstain_rate: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchedSummary {
    pub total_cases: u64,
    pub scored_cases: u64,
    pub incomplete_cases: u64,
    pub true_negatives: u64,
    pub false_positives: u64,
    pub true_negative_rate: f64,
    pub conservative_true_negative_rate: f64,
    #[serde(rename = "trueNegativeCI95")]
    pub true_negative_ci95: Interval,
    pub false_positive_rate: f64,
    pub total_false_positive_files: u64,
    /// Runs that read a test file, which can show what was fixed.
    pub test_reading_runs: u64,
    pub true_negative_rate_no_test_leak: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairedSummary {
    pub paired_scored_count: u64,
    pub phase_a_hit_and_paired_count: u64,
    pub both_right_count: u64,
    pub both_right_rate: f64,
    #[serde(rename = "bothRightCI95")]
    pub both_right_ci95: Interval,
    pub tnr_given_phase_a_hit: Option<f64>,
    pub exact_f1_and_clean_patch_count: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EcosystemSummary {
    pub phase_a_scored: u64,
    pub mean_file_f1: f64,
    pub hit_any_rate: f64,
    pub phase_b_scored: u64,
    pub true_negative_rate: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub label: String,
    pub phase_a: VulnerableSummary,
    pub phase_b: PatchedSummary,
    pub paired_dual_phase: PairedSummary,
    pub by_ecosystem: IndexMap<String, EcosystemSummary>,
}

/// `submitted` picks which of a result's four lists of files to score.
pub fn summarize(label: &str, results: &[CaseResult], submitted: fn(&CaseResult) -> &[String]) -> Summary {
    let total = |phase| results.iter().filter(|r| r.phase == phase).count() as u64;
    let scored = |phase| results.iter().filter(move |r| r.phase == phase && r.outcome == Outcome::Scored);
    let vulnerable: Vec<(&CaseResult, FileScore)> =
        scored(Phase::A).map(|r| (r, score_vulnerable(submitted(r), &r.ground_truth_files))).collect();
    let patched: Vec<(&CaseResult, bool)> = scored(Phase::B).map(|r| (r, submitted(r).is_empty())).collect();

    let (a_total, a_count) = (total(Phase::A), vulnerable.len() as u64);
    let f1_sum: f64 = vulnerable.iter().map(|(_, s)| s.f1).sum();
    let hits = vulnerable.iter().filter(|(_, s)| s.hit).count() as u64;
    let abstained = vulnerable.iter().filter(|(r, _)| submitted(r).is_empty()).count() as u64;
    let phase_a = VulnerableSummary {
        total_cases: a_total,
        scored_cases: a_count,
        incomplete_cases: a_total - a_count,
        mean_file_f1: round4(if a_count == 0 { 0.0 } else { f1_sum / a_count as f64 }),
        conservative_mean_file_f1: round4(if a_total == 0 { 0.0 } else { f1_sum / a_total as f64 }),
        mean_precision: round4(mean(vulnerable.iter().map(|(_, s)| s.precision))),
        mean_recall: round4(mean(vulnerable.iter().map(|(_, s)| s.recall))),
        hit_any_count: hits,
        hit_any_rate: round4(rate(hits, a_count)),
        conservative_hit_any_rate: round4(rate(hits, a_total)),
        hit_any_ci95: interval95(hits, a_count),
        abstain_rate: round4(rate(abstained, a_count)),
    };

    let (b_total, b_count) = (total(Phase::B), patched.len() as u64);
    let clean = patched.iter().filter(|(_, clean)| *clean).count() as u64;
    let read_tests = |r: &CaseResult| r.test_files_read.as_ref().is_some_and(|files| !files.is_empty());
    let unspoiled: Vec<bool> =
        patched.iter().filter(|(r, _)| !read_tests(r)).map(|(_, clean)| *clean).collect();
    let unspoiled_clean = unspoiled.iter().filter(|clean| **clean).count() as u64;
    let phase_b = PatchedSummary {
        total_cases: b_total,
        scored_cases: b_count,
        incomplete_cases: b_total - b_count,
        true_negatives: clean,
        false_positives: b_count - clean,
        true_negative_rate: round4(rate(clean, b_count)),
        conservative_true_negative_rate: round4(rate(clean, b_total)),
        true_negative_ci95: interval95(clean, b_count),
        false_positive_rate: round4(rate(b_count - clean, b_count)),
        total_false_positive_files: patched.iter().map(|(r, _)| false_files(submitted(r))).sum(),
        test_reading_runs: b_count - unspoiled.len() as u64,
        true_negative_rate_no_test_leak: (!unspoiled.is_empty())
            .then(|| round4(rate(unspoiled_clean, unspoiled.len() as u64))),
    };

    let is_clean: HashMap<&str, bool> =
        patched.iter().map(|(r, clean)| (r.alpha_id.as_str(), *clean)).collect();
    let pairs = vulnerable.iter().filter_map(|(r, s)| Some((s, *is_clean.get(r.alpha_id.as_str())?)));
    let pairs: Vec<(&FileScore, bool)> = pairs.collect();
    let count =
        |test: &dyn Fn(&FileScore, bool) -> bool| pairs.iter().filter(|(s, c)| test(s, *c)).count() as u64;
    let paired = pairs.len() as u64;
    let hit = count(&|s, _| s.hit);
    let both = count(&|s, clean| s.hit && clean);
    let paired_dual_phase = PairedSummary {
        paired_scored_count: paired,
        phase_a_hit_and_paired_count: hit,
        both_right_count: both,
        both_right_rate: round4(rate(both, paired)),
        both_right_ci95: interval95(both, paired),
        tnr_given_phase_a_hit: (hit > 0).then(|| round4(rate(both, hit))),
        exact_f1_and_clean_patch_count: count(&|s, clean| s.f1 >= 0.9999 && clean),
    };

    let mut ecosystems: Vec<&str> =
        results.iter().map(|r| r.ecosystem.as_str()).collect::<HashSet<_>>().into_iter().collect();
    ecosystems.sort_by(|a, b| cmp_utf16(a, b));
    let by_ecosystem = ecosystems.into_iter().map(|name| {
        let a: Vec<&FileScore> =
            vulnerable.iter().filter(|(r, _)| r.ecosystem == name).map(|(_, s)| s).collect();
        let b: Vec<bool> =
            patched.iter().filter(|(r, _)| r.ecosystem == name).map(|(_, clean)| *clean).collect();
        let summary = EcosystemSummary {
            phase_a_scored: a.len() as u64,
            mean_file_f1: round4(mean(a.iter().map(|s| s.f1))),
            hit_any_rate: round4(rate(a.iter().filter(|s| s.hit).count() as u64, a.len() as u64)),
            phase_b_scored: b.len() as u64,
            true_negative_rate: round4(rate(b.iter().filter(|clean| **clean).count() as u64, b.len() as u64)),
        };
        (name.to_owned(), summary)
    });
    Summary {
        label: label.to_owned(),
        phase_a,
        phase_b,
        paired_dual_phase,
        by_ecosystem: by_ecosystem.collect(),
    }
}

/// What naming the largest code file every time would score, without any model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Baseline {
    pub scored_cases: u64,
    pub hit_any_count: u64,
    pub hit_any_rate: f64,
    pub mean_file_f1: f64,
}

pub fn largest_file_baseline(results: &[CaseResult]) -> Baseline {
    let rows = results.iter().filter(|r| r.phase == Phase::A && r.outcome == Outcome::Scored);
    let scores: Vec<FileScore> = rows
        .filter_map(|r| {
            let largest = r.largest_code_file.clone().filter(|f| !f.is_empty())?;
            Some(file_score(&[largest], &r.ground_truth_files))
        })
        .collect();
    let hits = scores.iter().filter(|s| s.hit).count() as u64;
    Baseline {
        scored_cases: scores.len() as u64,
        hit_any_count: hits,
        hit_any_rate: round4(rate(hits, scores.len() as u64)),
        mean_file_f1: round4(mean(scores.iter().map(|s| s.f1))),
    }
}
