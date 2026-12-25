//! Scores, samples and names.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use waysafe_bench::owasp::{self, Case, Category, Prediction, SCANNER_CATEGORIES, SampleSize};
use waysafe_bench::replay::vloc_scores;
use waysafe_bench::vloc::{self, CaseResult, Entry, Selection};
use waysafe_bench::{judge_stress, stats};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

fn stored(name: &str) -> Value {
    serde_json::from_str(&fs::read_to_string(root().join("tests/expected/scores").join(name)).unwrap())
        .unwrap()
}

fn list(value: &Value) -> &Vec<Value> {
    value.as_array().unwrap()
}

fn read<T: serde::de::DeserializeOwned>(value: &Value) -> T {
    serde_json::from_value(value.clone()).unwrap()
}

/// Counts and texts exactly, rates up to the last digits.
fn assert_close(got: &Value, expected: &Value, place: &str) {
    match (got, expected) {
        (Value::Object(a), Value::Object(b)) => {
            let keys = |o: &serde_json::Map<String, Value>| o.keys().cloned().collect::<Vec<_>>();
            assert_eq!(keys(a), keys(b), "{place}");
            a.iter().for_each(|(k, v)| assert_close(v, &b[k], &format!("{place}.{k}")));
        }
        (Value::Array(a), Value::Array(b)) => {
            assert_eq!(a.len(), b.len(), "{place}");
            a.iter().zip(b).enumerate().for_each(|(i, (a, b))| assert_close(a, b, &format!("{place}[{i}]")));
        }
        (Value::Number(a), Value::Number(b)) if a.is_f64() || b.is_f64() => {
            let (a, b) = (a.as_f64().unwrap(), b.as_f64().unwrap());
            assert!((a - b).abs() <= 1e-11 * b.abs().max(1.0), "{place}: {a} {b}");
        }
        _ => assert_eq!(got, expected, "{place}"),
    }
}

fn by_name(predictions: &[Prediction]) -> HashMap<&str, &Prediction> {
    predictions.iter().map(|p| (p.test_name.as_str(), p)).collect()
}

#[test]
fn saved_owasp_runs() {
    let mut counts = vec![];
    for (name, run) in stored("owasp-saved.json").as_object().unwrap() {
        let cases: Vec<Case> = read(&run["cases"]);
        let predictions: Vec<Prediction> = read(&run["cases"]);
        let predictions = by_name(&predictions);
        for (key, confirmed) in [("researcherOnly", false), ("judgeConfirmed", true)] {
            let card = owasp::score("x", &cases, |n| predictions.get(n).copied(), confirmed);
            assert_close(&json!(card), &run[key], &format!("{name}.{key}"));
            counts.push((
                name.clone(),
                card.tp,
                card.vulnerable_cases,
                card.fp,
                card.safe_cases,
                format!("{:+.1}", card.youden_score),
            ));
        }
    }
    let row = |name: &str, tp, vulnerable, youden: &str| {
        (name.to_owned(), tp, vulnerable, 0, if vulnerable == 14 { 14 } else { 28 }, youden.to_owned())
    };
    for expected in [
        row("neutral-1", 23, 28, "+82.1"),
        row("neutral-2", 24, 27, "+88.9"),
        row("neutral-2", 23, 27, "+85.2"),
        row("plain-neutral", 28, 28, "+100.0"),
        row("plain-clued", 14, 14, "+100.0"),
    ] {
        assert!(counts.contains(&expected), "{expected:?}");
    }
}

#[test]
fn saved_judge_stress_runs() {
    for (name, run) in stored("judge-stress-saved.json").as_object().unwrap() {
        let outcomes: Vec<judge_stress::Judged> = read(&run["outcomes"]);
        let mut expected = run.clone();
        expected.as_object_mut().unwrap().shift_remove("outcomes");
        assert_close(&json!(judge_stress::summarize(outcomes.iter())), &expected, name);
    }
}

#[test]
fn saved_vloc_run() {
    let stored = stored("vloc-saved.json");
    let mut rows: Vec<CaseResult> = read(&stored["rows"]);
    let score = |rows: &[CaseResult]| {
        let mut scores = json!(vloc_scores(rows));
        scores.as_object_mut().unwrap().values_mut().for_each(|s| s["label"] = json!("x"));
        scores
    };
    assert_close(&score(&rows), &stored["saved"], "saved");
    for row in &mut rows {
        row.outcome = vloc::classify(&row.stop_reason, row.md5_verified, false);
    }
    let mut current = stored["current"].clone();
    let outcomes = current.as_object_mut().unwrap().shift_remove("outcomes").unwrap();
    assert_eq!(json!(rows.iter().map(|r| r.outcome).collect::<Vec<_>>()), outcomes);
    assert_eq!(rows.iter().filter(|r| r.outcome == vloc::Outcome::Scored).count(), 27);
    assert_close(&score(&rows), &current, "current");
}

#[test]
fn owasp_rules() {
    let g = stored("owasp-rules.json");
    for case in list(&g["cwes"]) {
        assert_eq!(json!(case[0].as_str().and_then(owasp::normalize_cwe)), case[1], "{case}");
    }
    for case in list(&g["categories"]) {
        let got = owasp::categories_of(
            case["cwe"].as_str(),
            case["category"].as_str().unwrap(),
            case["title"].as_str().unwrap(),
        );
        assert_eq!(json!(got), case["result"], "{case}");
    }
    let read_csv = |text: &str| match owasp::read_expected(text) {
        Ok((version, cases)) => json!({ "benchmarkVersion": version, "cases": cases }),
        Err(e) => json!({ "error": e.to_string() }),
    };
    assert_eq!(read_csv(g["csv"]["text"].as_str().unwrap()), g["csv"]["result"]);
    assert_eq!(read_csv("a,nope,true,1"), g["csv"]["unknown"]);
    assert_eq!(read_csv(""), g["csv"]["empty"]);
    for case in list(&g["intervals"]) {
        // Fewer than no successes cannot happen.
        let Some(k) = case[0].as_u64() else { continue };
        let got = stats::interval95(k, case[1].as_u64().unwrap());
        assert_close(&json!([got.low, got.high]), &json!([case[2], case[3]]), &case.to_string());
    }
    let named = |c: &Value| {
        let mut c = c.clone();
        c["cwe"] = json!("CWE-1");
        read::<Case>(&c)
    };
    let cases: Vec<Case> = list(&g["sampling"]["cases"]).iter().map(named).collect();
    let first: HashSet<String> = cases[..150].iter().map(|c| c.test_name.clone()).collect();
    for draw in list(&g["sampling"]["draws"]) {
        let number = |key: &str| draw[key].as_i64().unwrap();
        let size = SampleSize {
            vulnerable: number("perCategoryTrue") as usize,
            safe: number("perCategoryFalse") as usize,
            seed: number("seed"),
        };
        let exclude = if draw["excluded"] == true { first.clone() } else { HashSet::new() };
        let names: Vec<String> =
            owasp::sample(&cases, size, &exclude).into_iter().map(|c| c.test_name).collect();
        assert_eq!(json!(names), draw["names"], "{size:?}");
    }
    for (i, case) in list(&g["scoring"]).iter().enumerate() {
        let mut cases: Vec<Case> = read(&case["cases"]);
        if case["options"]["filtered"] == true {
            cases.retain(|c| SCANNER_CATEGORIES.contains(&c.category));
        }
        let predictions: Vec<Prediction> = read(&case["predictions"]);
        let predictions = by_name(&predictions);
        let card = owasp::score(
            "x",
            &cases,
            |n| predictions.get(n).copied(),
            case["options"]["confirmedOnly"] == true,
        );
        assert_close(&json!(card), &case["card"], &format!("scoring {i}"));
    }
    for case in list(&g["aliases"]) {
        assert_eq!(owasp::alias_of(case[0].as_str().unwrap()), case[1]);
    }
    for case in list(&g["neutral"]) {
        let (code, name) = (case["code"].as_str().unwrap(), case["testName"].as_str().unwrap());
        match owasp::neutralize(code, name) {
            Ok(code) => assert_eq!(code, case["result"]["ok"]["code"], "{case}"),
            Err(e) => assert_eq!(e.to_string(), case["result"]["error"], "{case}"),
        }
    }
    for case in list(&g["difficulty"]) {
        assert_eq!(json!(owasp::safe_kind(case[0].as_str().unwrap())), case[1], "{case}");
    }
    let aliases = HashMap::from([("handler_0a1b2c3d".to_owned(), "BenchmarkTest00009".to_owned())]);
    let finding = json!({ "id": "", "title": "", "category": "", "severity": "low", "confidence": 1, "status": "triaged", "description": "", "attackScenario": "", "remediation": "", "source": "", "validation": [], "novelty": { "status": "not_checked", "sources": [] }, "tags": [] });
    for case in list(&g["names"]) {
        let mut finding = finding.clone();
        finding["evidence"] = json!([{ "kind": "sink", "tool": "t", "detail": "d", "file": case[0] }]);
        assert_eq!(json!(owasp::cases_cited(&read(&finding), &aliases)), case[1], "{case}");
    }
    assert_eq!(owasp::neutral_prompt("routes/x.py"), g["prompts"]["neutral"]);
    assert_eq!(owasp::clued_prompt("BenchmarkTest00001"), g["prompts"]["clued"]);
    assert!(Category::parse("xss") == Some(Category::Xss) && Category::parse("Xss").is_none());
}

#[test]
fn vloc_rules() {
    let g = stored("vloc-rules.json");
    let texts = |v: &Value| read::<Vec<String>>(v);
    for case in list(&g["files"]) {
        let file = case[0].as_str().unwrap();
        assert_eq!(
            json!([
                file,
                vloc::is_test_file(file),
                vloc::normalise(file),
                vloc::ground_truth(&[file.to_owned()])
            ]),
            *case
        );
    }
    for case in list(&g["outcomes"]) {
        let got = vloc::classify(
            case["stopReason"].as_str().unwrap(),
            case["md5Verified"] == true,
            case["error"].is_string(),
        );
        assert_eq!(json!(got), case["outcome"], "{case}");
    }
    for case in list(&g["f1"]) {
        let (submitted, truth) = (texts(&case["submitted"]), texts(&case["truth"]));
        let score = |s: vloc::FileScore| json!({ "precision": s.precision, "recall": s.recall, "fileF1": s.f1, "hitAny": s.hit });
        assert_close(&score(vloc::file_score(&submitted, &truth)), &case["f1"], "f1");
        let mut a = case["a"].clone();
        assert_eq!(a.as_object_mut().unwrap().shift_remove("abstained"), Some(json!(submitted.is_empty())));
        for (key, value) in score(vloc::score_vulnerable(&submitted, &truth)).as_object().unwrap() {
            assert_close(value, &a[key], key);
        }
        assert_eq!(json!(vloc::false_files(&submitted)), case["b"]["nFalsePositiveFiles"]);
    }
    for case in list(&g["csv"]) {
        assert_eq!(json!(vloc::read_csv(case["text"].as_str().unwrap())), case["records"], "{case}");
    }
    let entries = vloc::read_manifest(g["manifest"]["text"].as_str().unwrap());
    assert_eq!(json!(entries).to_string(), g["manifest"]["entries"].to_string());
    assert_eq!(read::<Vec<Entry>>(&g["manifest"]["entries"]), entries);
    for case in list(&g["sampling"]) {
        let o = &case["options"];
        let names = |key: &str| if o[key].is_array() { texts(&o[key]) } else { vec![] };
        let selection = Selection {
            count: o["count"].as_u64().unwrap() as usize,
            seed: o["seed"].as_i64().unwrap(),
            ecosystems: names("ecosystems"),
            min_year: o["minYear"].as_u64(),
            max_unzip_kb: o["maxUnzipKb"].as_u64(),
            unique_repos: o["uniqueRepos"] == true,
            exclude: names("excludeAlphaIds").into_iter().collect(),
            only: HashSet::new(),
        };
        let ids: Vec<String> = vloc::select(&entries, &selection).into_iter().map(|e| e.alpha_id).collect();
        assert_eq!(json!(ids), case["ids"], "{o}");
    }
    let mut report = json!({ "schemaVersion": "1.2", "runId": "", "startedAt": "", "completedAt": "", "target": "", "runStatus": "complete", "runStatusReasons": [],
        "inventory": { "root": "", "files": [], "skippedFiles": 0, "languages": {} }, "manifest": { "fileCount": 0, "totalBytes": 0, "changedFiles": [], "files": [] }, "agents": [], "limitations": [] });
    let mut findings = g["submitted"]["report"]["findings"].clone();
    for finding in findings.as_array_mut().unwrap() {
        for key in ["id", "title", "category", "description", "attackScenario", "remediation", "source"] {
            finding[key] = json!("");
        }
        for evidence in finding["evidence"].as_array_mut().unwrap() {
            evidence["tool"] = json!("");
            evidence["detail"] = json!("");
        }
        finding["severity"] = json!("low");
        finding["confidence"] = json!(1);
        finding["tags"] = json!([]);
        finding["novelty"] = json!({ "status": "not_checked", "sources": [] });
    }
    report["findings"] = findings;
    let report = read(&report);
    for case in list(&g["submitted"]["results"]) {
        let got = vloc::submitted_files(&report, case["mode"] == "primary", case["confirmedOnly"] == true);
        assert_eq!(json!(got), case["files"], "{case}");
    }
    for (i, case) in list(&g["aggregate"]).iter().enumerate() {
        let mut results = case["results"].clone();
        for r in results.as_array_mut().unwrap() {
            r["submittedJudgeAll"] = r["submitted"].take();
        }
        let results: Vec<CaseResult> = read(&results);
        let summary = vloc::summarize("x", &results, |r| &r.submitted_judge_all);
        assert_close(&json!(summary), &case["summary"], &format!("aggregate {i}"));
        assert_close(&json!(vloc::largest_file_baseline(&results)), &case["baseline"], "baseline");
    }
    let classes = [vec![], vec!["one".to_owned()], vec!["one".to_owned(), "two".to_owned()]];
    assert_eq!(json!(classes.map(|c| vloc::prompt(&c))), g["prompts"]);
}
