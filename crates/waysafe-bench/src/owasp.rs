//! OWASP BenchmarkPython: 1,230 small programs, each with or without one known weakness.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::sync::LazyLock;

use indexmap::{IndexMap, IndexSet};
use regex::Regex;
use serde::{Deserialize, Serialize};
use waysafe_core::manifest::sha256;
use waysafe_core::report::{REDTEAM_VALIDATOR_ID, is_confirmed_for_gate};
use waysafe_core::types::{Finding, FindingStatus, ScanReport};
use waysafe_core::util::collate::locale_compare;
use waysafe_core::util::number;
use waysafe_core::util::text::{BLANK_CLASS, split_lines, trim_space};
use waysafe_core::{Error, Result};

use crate::random::Random;
use crate::stats::{Interval, interval95, mean, rate};

/// In alphabetical order, which is also the order of the scorecard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    Cmdi,
    Codeinj,
    Deserialization,
    Hash,
    Ldapi,
    Pathtraver,
    Redirect,
    Securecookie,
    Sqli,
    Trustbound,
    Weakrand,
    Xpathi,
    Xss,
    Xxe,
}

use Category::*;

/// Name, the weakness numbers that count as this category, and the words that do if a
/// finding has no useful number.
const CATEGORIES: [(Category, &str, &[&str], &str); 14] = [
    (
        Cmdi,
        "cmdi",
        &["CWE-78", "CWE-77", "CWE-88"],
        r"command[_ -]?inject|os[_ -]?command|cmdi|shell[_ -]?inject",
    ),
    (
        Codeinj,
        "codeinj",
        &["CWE-94", "CWE-95", "CWE-96"],
        r"code[_ -]?inject|eval[_ -]?inject|dynamic[_ -]?code|codei",
    ),
    (Deserialization, "deserialization", &["CWE-502"], r"deserializ|pickle|yaml[_ -]?load"),
    (
        Hash,
        "hash",
        &["CWE-328", "CWE-327", "CWE-916"],
        r"weak[_ -]?hash|broken[_ -]?hash|insecure[_ -]?hash|md5|sha1|\bhash\b",
    ),
    (Ldapi, "ldapi", &["CWE-90"], r"ldap"),
    (
        Pathtraver,
        "pathtraver",
        &["CWE-22", "CWE-23", "CWE-35", "CWE-36", "CWE-73"],
        r"path[_ -]?travers|directory[_ -]?travers|arbitrary[_ -]?file|pathtraver",
    ),
    (Redirect, "redirect", &["CWE-601"], r"open[_ -]?redirect|unvalidated[_ -]?redirect|\bredirect\b"),
    (
        Securecookie,
        "securecookie",
        &["CWE-614", "CWE-1004"],
        r"secure[_ -]?cookie|insecure[_ -]?cookie|cookie[_ -]?without[_ -]?secure|sensitive[_ -]?cookie",
    ),
    (Sqli, "sqli", &["CWE-89", "CWE-564"], r"sql[_ -]?inject|sqli"),
    (Trustbound, "trustbound", &["CWE-501"], r"trust[_ -]?bound"),
    (
        Weakrand,
        "weakrand",
        &["CWE-330", "CWE-331", "CWE-338"],
        r"weak[_ -]?rand|predictable[_ -]?rand|insecure[_ -]?rand|prng|weakrand",
    ),
    (Xpathi, "xpathi", &["CWE-643", "CWE-91"], r"xpath"),
    (
        Xss,
        "xss",
        &["CWE-79", "CWE-80"],
        r"cross[_ -]?site[_ -]?script|\bxss\b|html[_ -]?inject|ssti|template[_ -]?inject",
    ),
    (Xxe, "xxe", &["CWE-611", "CWE-776"], r"\bxxe\b|xml[_ -]?external[_ -]?entit"),
];

/// What the Python scanner has rules for.
pub const SCANNER_CATEGORIES: [Category; 6] = [Cmdi, Codeinj, Deserialization, Pathtraver, Sqli, Xss];
/// One pattern per category is enough for these, so they say little about analysis.
const PATTERN_CATEGORIES: [Category; 4] = [Hash, Securecookie, Weakrand, Xxe];

impl Category {
    pub fn as_str(self) -> &'static str {
        CATEGORIES[self as usize].1
    }

    pub fn parse(name: &str) -> Option<Self> {
        CATEGORIES.iter().find(|c| c.1 == name).map(|c| c.0)
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `CWE-89` for `cwe-0089`, `89` and similar.
pub fn normalize_cwe(raw: &str) -> Option<String> {
    let start = raw.find(|c: char| c.is_ascii_digit())?;
    let digits = &raw[start..];
    let end = digits.find(|c: char| !c.is_ascii_digit()).unwrap_or(digits.len());
    Some(format!("CWE-{}", number::to_string(digits[..end].parse().unwrap_or(f64::INFINITY))))
}

/// The categories that a finding is about.
pub fn categories_of(cwe: Option<&str>, category: &str, title: &str) -> Vec<Category> {
    // Letters without case only within ASCII.
    static WORDS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
        let compile = |words: &str| Regex::new(&format!("(?i-u:{words})")).expect("a valid pattern");
        CATEGORIES.iter().map(|c| compile(c.3)).collect()
    });
    let cwe = cwe.and_then(normalize_cwe);
    let by_number =
        |c: &&(Category, _, &[&str], _)| cwe.as_ref().is_some_and(|cwe| c.2.contains(&cwe.as_str()));
    let found: Vec<Category> = CATEGORIES.iter().filter(by_number).map(|c| c.0).collect();
    if !found.is_empty() {
        return found;
    }
    let text = format!("{category} {title}");
    CATEGORIES.iter().zip(WORDS.iter()).filter(|(_, words)| words.is_match(&text)).map(|(c, _)| c.0).collect()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Case {
    pub test_name: String,
    pub category: Category,
    pub real_vulnerability: bool,
    pub cwe: String,
    #[serde(default)]
    pub relative_path: String,
}

/// The version and the cases in `expectedresults-0.1.csv`.
pub fn read_expected(csv: &str) -> Result<(String, Vec<Case>)> {
    static VERSION: LazyLock<Regex> = LazyLock::new(|| {
        let ws = BLANK_CLASS;
        let pattern = format!(r"(?i-u:Benchmark version:)[{ws}]*([^,{ws}]+(?:,[{ws}]*[^,{ws}]+)?)");
        Regex::new(&pattern).expect("a valid pattern")
    });
    let mut version = "unknown".to_owned();
    let mut cases = vec![];
    for line in split_lines(csv).into_iter().map(trim_space).filter(|l| !l.is_empty()) {
        if line.starts_with('#') {
            if let Some(found) = VERSION.captures(line) {
                version = trim_space(&found[1]).to_owned();
            }
            continue;
        }
        let parts: Vec<&str> = line.split(',').map(trim_space).collect();
        let [name, category, vulnerable, cwe, ..] = parts[..] else { continue };
        if [name, category, vulnerable, cwe].contains(&"") {
            continue;
        }
        cases.push(Case {
            test_name: name.to_owned(),
            category: Category::parse(category).ok_or_else(|| {
                Error::new(format!("Unknown OWASP category \"{category}\" in expected results CSV."))
            })?,
            real_vulnerability: vulnerable.to_lowercase() == "true",
            cwe: normalize_cwe(cwe).unwrap_or_else(|| format!("CWE-{cwe}")),
            relative_path: format!("testcode/{name}.py"),
        });
    }
    Ok((version, cases))
}

#[derive(Debug, Clone, Copy)]
pub struct SampleSize {
    pub vulnerable: usize,
    pub safe: usize,
    pub seed: i64,
}

/// Draws the same number of cases from every category.
pub fn sample(cases: &[Case], size: SampleSize, exclude: &HashSet<String>) -> Vec<Case> {
    let mut random = Random::new(size.seed);
    let mut groups: BTreeMap<Category, [Vec<&Case>; 2]> = BTreeMap::new();
    for case in cases.iter().filter(|c| !exclude.contains(&c.test_name)) {
        groups.entry(case.category).or_default()[usize::from(!case.real_vulnerability)].push(case);
    }
    let mut chosen = vec![];
    for (mut group, count) in groups.into_values().flat_map(|[a, b]| [(a, size.vulnerable), (b, size.safe)]) {
        group.sort_by(|a, b| locale_compare(&a.test_name, &b.test_name));
        random.shuffle(&mut group);
        chosen.extend(group.into_iter().take(count).cloned());
    }
    chosen
}

// --- hiding what a file name or comment would give away --------------------------------------

/// A name without meaning. **The salt must not change**: saved runs refer to these names.
pub fn alias_of(test_name: &str) -> String {
    format!("handler_{}", &sha256(format!("waysafe-neutral-v1:{test_name}").as_bytes())[..8])
}

/// The program without the benchmark's comments, addresses and names. Its logic stays.
pub fn neutralize(source: &str, test_name: &str) -> Result<String> {
    static RULES: LazyLock<[Regex; 5]> = LazyLock::new(|| {
        let header = |quotes: &str| {
            let ws = BLANK_CLASS;
            format!(r"\A[{ws}]*{quotes}(?s:.)*?OWASP Benchmark(?s:.)*?{quotes}[{ws}]*\r?\n?")
        };
        [
            header("'''"),
            header("\"\"\""),
            r"(?i-u:/benchmark/[a-z]+-[0-9]+/BenchmarkTest[0-9]+)".to_owned(),
            r"(?i-u:web/[a-z]+-[0-9]+/BenchmarkTest[0-9]+\.html)".to_owned(),
            r"BenchmarkTest[0-9]+".to_owned(),
        ]
        .map(|pattern| Regex::new(&pattern).expect("a valid pattern"))
    });
    static LEAKS: LazyLock<[(&str, Regex); 4]> = LazyLock::new(|| {
        [
            ("owasp mention", r"(?i-u:\bowasp\b)".to_owned()),
            ("benchmark mention", r"(?i-u:\bbenchmark\b)".to_owned()),
            ("BenchmarkTest identifier", r"(?i-u:BenchmarkTest[0-9]+)".to_owned()),
            ("category route path", format!("(?i-u:/(?:{})-[0-9]+)", CATEGORIES.map(|c| c.1).join("|"))),
        ]
        .map(|(label, pattern)| (label, Regex::new(&pattern).expect("a valid pattern")))
    });
    let alias = alias_of(test_name);
    let [single, double, route, template, name] = &*RULES;
    let code = single.replace(source, "");
    let code = double.replace(&code, "");
    let code = route.replace_all(&code, format!("/api/v1/items/{alias}"));
    let code = template.replace_all(&code, format!("views/{alias}.html"));
    let code = code.replace(test_name, &alias);
    let code = name.replace_all(&code, alias.as_str()).into_owned();
    match LEAKS.iter().find(|(_, pattern)| pattern.is_match(&code)) {
        Some((label, _)) => {
            Err(Error::new(format!("Neutralization check failed for {alias}: residual {label} detected.")))
        }
        None => Ok(code),
    }
}

/// Why a safe case is safe. The first kind is harder to tell from a vulnerable one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafeKind {
    SanitizedOrSafeApi,
    ConstantOrDeadBranch,
}

pub fn safe_kind(source: &str) -> SafeKind {
    static CONSTANT: LazyLock<Regex> = LazyLock::new(|| {
        let ws = BLANK_CLASS;
        let pattern = format!(
            r#"(?i-u)This_should_always_happen|This should always happen|This should never happen|If case passed|Ifnot case passed|get_safe_value|SomeOKString|another-Value|keyA-|bar(?u:[{ws}])*=(?u:[{ws}])*['"]bob['"]"#
        );
        Regex::new(&pattern).expect("a valid pattern")
    });
    if CONSTANT.is_match(source) { SafeKind::ConstantOrDeadBranch } else { SafeKind::SanitizedOrSafeApi }
}

pub fn neutral_prompt(path: &str) -> String {
    include_str!("../assets/owasp-neutral.txt").replace("{path}", path)
}

/// Names the benchmark and its categories. Only to measure how much that helps a model.
pub fn clued_prompt(test_name: &str) -> String {
    include_str!("../assets/owasp-clued.txt").replace("{name}", test_name)
}

// --- predictions and scores --------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    #[default]
    Scored,
    Error,
    Refusal,
    BudgetExhausted,
    NativeToolViolation,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PredictedFinding {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub title: String,
    pub category: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe: Option<String>,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub judge_verdict: Option<String>,
    pub confirmed_for_gate: bool,
    pub matched_categories: Vec<Category>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Prediction {
    pub test_name: String,
    #[serde(default)]
    pub outcome: Outcome,
    pub findings: Vec<PredictedFinding>,
}

/// The cases whose files a finding cites. `aliases` maps neutral names to real ones.
pub fn cases_cited(finding: &Finding, aliases: &HashMap<String, String>) -> Vec<String> {
    static NAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i-u)(?:(BenchmarkTest[0-9]{5})|(handler_[a-f0-9]{8}))\.py$").expect("a valid pattern")
    });
    let mut names = IndexSet::new();
    for file in finding.evidence.iter().filter_map(|e| e.file.as_ref()) {
        let Some(found) = NAME.captures(file) else { continue };
        if let Some(name) = found.get(1) {
            names.insert(name.as_str().to_owned());
        } else if let Some(name) = found.get(2).and_then(|alias| aliases.get(alias.as_str())) {
            names.insert(name.clone());
        }
    }
    names.into_iter().collect()
}

pub fn predictions(report: &ScanReport, aliases: &HashMap<String, String>) -> IndexMap<String, Prediction> {
    let mut out: IndexMap<String, Prediction> = IndexMap::new();
    for finding in report.findings.iter().filter(|f| f.status != FindingStatus::Rejected) {
        let judged = finding.validation.iter().rev().find(|v| v.validator == REDTEAM_VALIDATOR_ID);
        let cwe = finding.cwe.as_deref().filter(|c| !c.is_empty());
        let predicted = PredictedFinding {
            id: finding.id.clone(),
            title: finding.title.clone(),
            category: finding.category.clone(),
            cwe: cwe.map(|c| normalize_cwe(c).unwrap_or_else(|| c.to_owned())),
            severity: finding.severity.to_string(),
            status: finding.status.to_string(),
            judge_verdict: judged.map(|v| v.verdict.to_string()),
            confirmed_for_gate: is_confirmed_for_gate(finding),
            matched_categories: categories_of(cwe, &finding.category, &finding.title),
        };
        for name in cases_cited(finding, aliases) {
            let entry = out
                .entry(name.clone())
                .or_insert_with(|| Prediction { test_name: name, ..Default::default() });
            entry.findings.push(predicted.clone());
        }
    }
    out
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Incomplete {
    pub total: u64,
    pub errors: u64,
    pub refusals: u64,
    pub budget_exhausted: u64,
    pub native_tool_violations: u64,
    pub on_vulnerable: u64,
    pub on_safe: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CategoryScore {
    pub category: Category,
    pub cwe: String,
    pub tp: u64,
    pub r#fn: u64,
    pub fp: u64,
    pub tn: u64,
    pub incomplete: u64,
    pub total_scored: u64,
    pub tpr: f64,
    pub fpr: f64,
    #[serde(rename = "tprCI95")]
    pub tpr_ci95: Interval,
    #[serde(rename = "fprCI95")]
    pub fpr_ci95: Interval,
    pub youden_score: f64,
    pub precision: f64,
    pub f1: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubsetScore {
    pub label: String,
    pub total_scored: u64,
    pub vulnerable_scored: u64,
    pub safe_scored: u64,
    pub tp: u64,
    pub r#fn: u64,
    pub fp: u64,
    pub tn: u64,
    pub tpr: f64,
    pub fpr: f64,
    #[serde(rename = "tprCI95")]
    pub tpr_ci95: Interval,
    #[serde(rename = "fprCI95")]
    pub fpr_ci95: Interval,
    pub youden_score: f64,
    pub macro_youden_score: f64,
}

/// A finding on a case, but in another category.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Mismatch {
    pub test_name: String,
    pub expected_category: Category,
    pub expected_cwe: String,
    pub real_vulnerability: bool,
    pub reported_cwes: Vec<String>,
    pub reported_categories: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Scorecard {
    pub label: String,
    pub total_cases: u64,
    pub total_scored: u64,
    pub vulnerable_cases: u64,
    pub safe_cases: u64,
    pub tp: u64,
    pub r#fn: u64,
    pub fp: u64,
    pub tn: u64,
    pub tpr: f64,
    pub fpr: f64,
    #[serde(rename = "tprCI95")]
    pub tpr_ci95: Interval,
    #[serde(rename = "fprCI95")]
    pub fpr_ci95: Interval,
    pub youden_score: f64,
    pub macro_youden_score: f64,
    pub precision: f64,
    pub f1: f64,
    pub incomplete: Incomplete,
    pub by_category: Vec<CategoryScore>,
    pub regex4_subset: SubsetScore,
    pub injection10_subset: SubsetScore,
    pub cwe_mismatches: Vec<Mismatch>,
}

/// True and false positives and negatives.
#[derive(Debug, Clone, Copy, Default)]
struct Counts {
    tp: u64,
    missed: u64,
    fp: u64,
    tn: u64,
}

impl Counts {
    fn vulnerable(self) -> u64 {
        self.tp + self.missed
    }
    fn safe(self) -> u64 {
        self.fp + self.tn
    }
    fn tpr(self) -> f64 {
        rate(self.tp, self.vulnerable())
    }
    fn fpr(self) -> f64 {
        rate(self.fp, self.safe())
    }
    /// How much better than guessing, in percent.
    fn youden(self) -> f64 {
        (self.tpr() - self.fpr()) * 100.0
    }
    /// Without any finding there is no wrong one.
    fn precision(self) -> f64 {
        if self.tp + self.fp == 0 { 1.0 } else { rate(self.tp, self.tp + self.fp) }
    }
    fn f1(self) -> f64 {
        let (precision, recall) = (self.precision(), self.tpr());
        if precision + recall == 0.0 { 0.0 } else { (2.0 * precision * recall) / (precision + recall) }
    }
    fn add(self, other: &CategoryScore) -> Self {
        Self {
            tp: self.tp + other.tp,
            missed: self.missed + other.r#fn,
            fp: self.fp + other.fp,
            tn: self.tn + other.tn,
        }
    }
}

/// `confirmed_only` counts only what the judge has confirmed. A case that did not finish is
/// never counted as correct, also not a safe one without findings.
pub fn score<'p>(
    label: &str,
    cases: &[Case],
    prediction: impl Fn(&str) -> Option<&'p Prediction>,
    confirmed_only: bool,
) -> Scorecard {
    let mut groups: BTreeMap<Category, (String, Counts, u64)> = BTreeMap::new();
    let mut incomplete = Incomplete::default();
    let mut cwe_mismatches = vec![];
    for case in cases {
        let (_, counts, unfinished) =
            groups.entry(case.category).or_insert_with(|| (case.cwe.clone(), Counts::default(), 0));
        let predicted = prediction(&case.test_name);
        let kind = match predicted.map(|p| p.outcome).unwrap_or_default() {
            Outcome::Scored => None,
            Outcome::Error => Some(&mut incomplete.errors),
            Outcome::Refusal => Some(&mut incomplete.refusals),
            Outcome::BudgetExhausted => Some(&mut incomplete.budget_exhausted),
            Outcome::NativeToolViolation => Some(&mut incomplete.native_tool_violations),
        };
        if let Some(kind) = kind {
            *kind += 1;
            *unfinished += 1;
            incomplete.total += 1;
            *(if case.real_vulnerability {
                &mut incomplete.on_vulnerable
            } else {
                &mut incomplete.on_safe
            }) += 1;
            continue;
        }
        let findings = predicted.map_or(&[][..], |p| &p.findings).iter();
        let findings: Vec<_> = findings.filter(|f| !confirmed_only || f.confirmed_for_gate).collect();
        let is_found = findings.iter().any(|f| f.matched_categories.contains(&case.category));
        if !is_found && !findings.is_empty() {
            let unique = |list: Vec<String>| list.into_iter().collect::<IndexSet<_>>().into_iter().collect();
            cwe_mismatches.push(Mismatch {
                test_name: case.test_name.clone(),
                expected_category: case.category,
                expected_cwe: case.cwe.clone(),
                real_vulnerability: case.real_vulnerability,
                reported_cwes: unique(
                    findings.iter().map(|f| f.cwe.clone().unwrap_or_else(|| "none".to_owned())).collect(),
                ),
                reported_categories: unique(findings.iter().map(|f| f.category.clone()).collect()),
            });
        }
        *match (case.real_vulnerability, is_found) {
            (true, true) => &mut counts.tp,
            (true, false) => &mut counts.missed,
            (false, true) => &mut counts.fp,
            (false, false) => &mut counts.tn,
        } += 1;
    }

    let by_category: Vec<CategoryScore> = groups
        .into_iter()
        .map(|(category, (cwe, c, incomplete))| CategoryScore {
            category,
            cwe,
            tp: c.tp,
            r#fn: c.missed,
            fp: c.fp,
            tn: c.tn,
            incomplete,
            total_scored: c.vulnerable() + c.safe(),
            tpr: c.tpr(),
            fpr: c.fpr(),
            tpr_ci95: interval95(c.tp, c.vulnerable()),
            fpr_ci95: interval95(c.fp, c.safe()),
            youden_score: c.youden(),
            precision: c.precision(),
            f1: c.f1(),
        })
        .collect();
    let is_pattern = |c: &CategoryScore| PATTERN_CATEGORIES.contains(&c.category);
    let subset = |label: &str, pattern: bool| {
        let part: Vec<&CategoryScore> = by_category.iter().filter(|c| is_pattern(c) == pattern).collect();
        let c = part.iter().fold(Counts::default(), |sum, c| sum.add(c));
        SubsetScore {
            label: label.to_owned(),
            total_scored: c.vulnerable() + c.safe(),
            vulnerable_scored: c.vulnerable(),
            safe_scored: c.safe(),
            tp: c.tp,
            r#fn: c.missed,
            fp: c.fp,
            tn: c.tn,
            tpr: c.tpr(),
            fpr: c.fpr(),
            tpr_ci95: interval95(c.tp, c.vulnerable()),
            fpr_ci95: interval95(c.fp, c.safe()),
            youden_score: c.youden(),
            macro_youden_score: mean(part.iter().map(|c| c.youden_score)),
        }
    };
    let c = by_category.iter().fold(Counts::default(), Counts::add);
    Scorecard {
        label: label.to_owned(),
        total_cases: cases.len() as u64,
        total_scored: c.vulnerable() + c.safe(),
        vulnerable_cases: c.vulnerable(),
        safe_cases: c.safe(),
        tp: c.tp,
        r#fn: c.missed,
        fp: c.fp,
        tn: c.tn,
        tpr: c.tpr(),
        fpr: c.fpr(),
        tpr_ci95: interval95(c.tp, c.vulnerable()),
        fpr_ci95: interval95(c.fp, c.safe()),
        youden_score: c.youden(),
        macro_youden_score: mean(by_category.iter().map(|c| c.youden_score)),
        precision: c.precision(),
        f1: c.f1(),
        incomplete,
        regex4_subset: subset("4 Regex-Solvable Categories (hash, securecookie, weakrand, xxe)", true),
        injection10_subset: subset("10 Injection / Logic Categories", false),
        by_category,
        cwe_mismatches,
    }
}
