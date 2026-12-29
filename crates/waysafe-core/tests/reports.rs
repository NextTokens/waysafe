//! Rendered output, byte for byte.

mod common;

use common::*;
use serde_json::{Value, json};
use waysafe_core::report::*;
use waysafe_core::types::{ScanReport, Transcript};
use waysafe_core::util::json as written_json;

fn with_version(text: &str) -> String {
    text.replace("<version>", waysafe_core::TOOL_VERSION)
}

#[test]
fn synthetic_reports() {
    let cases = stored("reports/synthetic.json");
    assert_eq!(cases.as_object().unwrap().len(), 24);
    for (name, case) in cases.as_object().unwrap() {
        let report: ScanReport = serde_json::from_value(case["report"].clone()).unwrap();
        let written: Value = serde_json::from_str(&written_json::compact(&report)).unwrap();
        assert_eq!(written, case["report"], "{name}: round trip");
        assert_eq!(render_markdown(&report), case["markdown"], "{name}");
        for (key, confirmed_only) in [("sarif", false), ("sarifConfirmedOnly", true)] {
            let expected = with_version(&written_json::document(&case[key]));
            assert_eq!(
                written_json::document(&render_sarif(&report, confirmed_only)),
                expected,
                "{name}: {key}"
            );
        }
        let gate: Vec<&str> =
            report.findings.iter().filter(|f| is_confirmed_for_gate(f)).map(|f| f.id.as_str()).collect();
        assert_eq!(json!(gate), case["confirmedForGate"], "{name}");
    }
}

#[test]
fn written_reports() {
    let dir = std::env::temp_dir().join(format!("waysafe-reports-{}", std::process::id()));
    for name in ["accuracy", "sample-app"] {
        let text = stored_text(&format!("reports/{name}.json"));
        // Normalised durations are text; the types want a number.
        let report: ScanReport =
            serde_json::from_str(&text.replace(r#""<duration>""#, "0").replace("<run>", "run")).unwrap();
        let expected = |suffix: &str| stored_text(&format!("reports/{name}{suffix}")).replace("<run>", "run");
        let read = |path: &std::path::Path| std::fs::read_to_string(path).unwrap();

        let paths = write_reports(&report, &dir).unwrap();
        assert_eq!(read(&paths.json), expected(".json").replace(r#""<duration>""#, "0"), "{name}");
        assert_eq!(read(&paths.markdown), expected(".md"), "{name}");
        let all = read(&write_sarif(&report, &dir, false).unwrap());
        assert_eq!(all, with_version(&expected(".sarif")), "{name}");
        let confirmed = read(&write_sarif(&report, &dir, true).unwrap());
        assert_eq!(confirmed, with_version(&expected(".confirmed.sarif")), "{name}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn transcripts() {
    let dir = std::env::temp_dir().join(format!("waysafe-transcripts-{}", std::process::id()));
    for case in list(&stored("reports/transcripts.json")) {
        let input: Transcript = serde_json::from_value(case["input"].clone()).unwrap();
        let path = write_transcript(&input, &dir, case["mode"] == "redacted").unwrap();
        assert_eq!(path.file_name().unwrap().to_str(), case["fileName"].as_str());
        assert_eq!(Value::String(std::fs::read_to_string(&path).unwrap()), case["text"]);
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// The main findings come first: the first three that the judge confirmed, in the order of
/// the comparison and not of their certainty.
/// The others stay visible.
#[test]
fn main_findings_come_first() {
    let judged = |verdict: &str| json!([{ "validator": "redteam-verifier", "verdict": verdict, "rationale": "[advisory judge] R" }]);
    let finding = |n: u32, certainty: f64, validation: Value| {
        json!({ "id": format!("f{n}"), "title": format!("T{n}"), "category": "c", "severity": "low", "confidence": certainty,
            "status": "triaged", "description": format!("D{n}"), "attackScenario": "A", "remediation": "R", "source": "s",
            "evidence": [{ "kind": "sink", "tool": "t", "detail": "d", "file": "a.js", "line": n }], "validation": validation,
            "novelty": { "status": "not_checked", "sources": [] }, "tags": [format!("priority-{n}")] })
    };
    let cases = stored("reports/synthetic.json");
    let mut report = cases.as_object().unwrap().values().next().unwrap()["report"].clone();
    report["findings"] = json!([
        finding(5, 0.99, json!([])),
        finding(2, 0.9, judged("rejected")),
        finding(3, 0.8, judged("confirmed")),
        finding(1, 0.5, judged("confirmed")),
        finding(4, 0.4, judged("confirmed")),
        finding(6, 0.3, judged("confirmed")),
    ]);
    report["judges"] =
        json!({ "judged": 5, "confirmed": 4, "rejected": 1, "inconclusive": 0, "refusals": 0, "errors": 0 });
    let render = |report: &Value| {
        let report: ScanReport = serde_json::from_value(report.clone()).unwrap();
        let text = render_markdown(&report);
        text.lines()
            .filter(|l| {
                l.starts_with("# ")
                    || l.starts_with("## T")
                    || l.starts_with("- T") && !l.starts_with("- Target")
            })
            .skip(1)
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        render(&report),
        [
            "# Main findings: 3",
            "## T1",
            "## T3",
            "## T4",
            "# Further findings: 3",
            "- T2 (`a.js:2`, low, judge: rejected) `f2`",
            "- T5 (`a.js:5`, low) `f5`",
            "- T6 (`a.js:6`, low, judge: confirmed) `f6`",
        ]
    );
    // Without a judge the first three are the main ones.
    report.as_object_mut().unwrap().remove("judges");
    assert_eq!(render(&report)[..4], ["# Main findings: 3", "## T1", "## T2", "## T3"]);
}

/// What only the second judge has confirmed is reported too, but it never takes the place of
/// what the first one has confirmed.
#[test]
fn a_second_judge_only_adds() {
    let finding = |n: u32, first: Option<&str>, second: Option<&str>| {
        let said = [("redteam-verifier", first), ("second-judge", second)];
        let said: Vec<Value> = said
            .iter()
            .filter_map(|(who, verdict)| {
                Some(
                    json!({ "validator": who, "verdict": (*verdict)?, "rationale": format!("{who} on {n}") }),
                )
            })
            .collect();
        json!({ "id": format!("f{n}"), "title": format!("T{n}"), "category": "c", "severity": "low", "confidence": 0.5,
            "status": "triaged", "description": "D", "attackScenario": "A", "remediation": "R", "source": "s",
            "evidence": [{ "kind": "sink", "tool": "t", "detail": "d", "file": "a.js", "line": n }], "validation": said,
            "novelty": { "status": "not_checked", "sources": [] }, "tags": [format!("priority-{n}")] })
    };
    let (yes, no) = (Some("confirmed"), Some("rejected"));
    let cases = stored("reports/synthetic.json");
    let mut report = cases.as_object().unwrap().values().next().unwrap()["report"].clone();
    report["findings"] = json!([
        finding(1, no, yes),
        finding(2, yes, None),
        finding(3, None, yes),
        finding(4, yes, None),
        finding(5, no, no),
    ]);
    let judge = |judged: u32, confirmed: u32| {
        json!({ "provider": "p", "model": "m", "judged": judged, "confirmed": confirmed, "rejected": judged - confirmed,
            "inconclusive": 0, "refusals": 0, "errors": 0 })
    };
    (report["judges"], report["secondJudge"]) = (judge(4, 2), judge(3, 2));
    let report: ScanReport = serde_json::from_value(report).unwrap();
    let main: Vec<&str> =
        main_findings(&report.findings, true).unwrap().iter().map(|f| f.title.as_str()).collect();
    assert_eq!(main, ["T2", "T4", "T1"]);
    let text = render_markdown(&report);
    for part in [
        "**The judges disagree.** The first one rejected this finding, the second one confirmed it.",
        "**Adversarial judge (rejected, advisory):** redteam-verifier on 1",
        "**Second judge (confirmed, advisory):** second-judge on 1",
        "- T3 (`a.js:3`, low, second judge: confirmed) `f3`",
        "- T5 (`a.js:5`, low, judge: rejected, second judge: rejected) `f5`",
        "- Second judge, about 3 candidate(s) that the first one had not confirmed (`p/m`): 2 confirmed, 1 rejected, 0 inconclusive.",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
    assert_eq!(text.matches("The judges disagree").count(), 1);
    let sarif = render_sarif(&report, true);
    let said: Vec<Value> = list(&sarif["runs"][0]["results"])
        .iter()
        .map(|r| {
            json!([
                r["properties"]["findingId"],
                r["properties"]["judgeVerdict"],
                r["properties"]["secondJudgeVerdict"]
            ])
        })
        .collect();
    assert_eq!(
        json!(said),
        json!([
            ["f1", "rejected", "confirmed"],
            ["f2", "confirmed", null],
            ["f3", null, "confirmed"],
            ["f4", "confirmed", null]
        ])
    );
}

/// GitHub shows the name of a rule as the title of all its alerts, and takes their severity from
/// there. A model describes each finding in words of its own, so these must not become the rule.
#[test]
fn findings_of_a_model_share_only_the_kind_of_weakness() {
    let finding = |n: u32, file: &str, cwe: &str, severity: &str, verdicts: Value| {
        json!({ "id": format!("f{n}"), "title": format!("Title {n}."), "category": "sql", "cwe": cwe, "severity": severity,
            "confidence": 0.7, "status": "triaged", "description": format!("Why {n}."), "attackScenario": format!("How {n}."),
            "remediation": "", "source": "file-reviewer",
            "evidence": [{ "kind": "sink", "tool": "file-reviewer", "detail": "d", "provenance": "model", "file": file, "line": n, "snippet": "x" }],
            "validation": verdicts, "novelty": { "status": "not_checked", "sources": [] }, "tags": [format!("priority-{n}")] })
    };
    let yes = json!([{ "validator": "redteam-verifier", "verdict": "confirmed", "rationale": "R" }]);
    let cases = stored("reports/synthetic.json");
    let mut report = cases.as_object().unwrap().values().next().unwrap()["report"].clone();
    report["findings"] = json!([
        finding(1, "app/[id]/a b.js", "CWE-89", "medium", yes),
        finding(2, "ünit/50%.py", "CWE-89", "critical", json!([])),
        finding(3, "c.py", "CWE-89", "low", json!([])),
        finding(4, "d.py", "CWE-99999", "low", json!([])),
    ]);
    let sarif = render_sarif(&serde_json::from_value::<ScanReport>(report).unwrap(), false);
    let run = &sarif["runs"][0];
    let rules = list(&run["tool"]["driver"]["rules"]);
    let said = |r: &Value| {
        json!([r["id"], r["name"], r["defaultConfiguration"]["level"], r["properties"]["security-severity"]])
    };
    assert_eq!(
        json!(rules.iter().map(said).collect::<Vec<_>>()),
        json!([
            ["waysafe/sql/cwe-89", "SQL injection", "error", "9.5"],
            ["waysafe/sql/cwe-99999", "Weakness of the kind CWE-99999", "note", "3.0"]
        ])
    );
    let first = rules[0].to_string();
    assert!(!first.contains("Title") && !first.contains("Why") && !first.contains("priority"), "{first}");
    assert!(
        rules[0]["help"]["markdown"]
            .as_str()
            .unwrap()
            .ends_with("[CWE-89](https://cwe.mitre.org/data/definitions/89.html)")
    );
    let results = list(&run["results"]);
    let of = |r: &Value| {
        let place = &r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"];
        json!([r["ruleId"], place, r["level"], r["fingerprints"]["waysafe/v1"], r["partialFingerprints"]])
    };
    assert_eq!(
        json!(results.iter().map(of).collect::<Vec<_>>()),
        json!([
            ["waysafe/sql/cwe-89", "app/%5Bid%5D/a%20b.js", "warning", "f1", null],
            ["waysafe/sql/cwe-89", "%C3%BCnit/50%25.py", "error", "f2", null],
            ["waysafe/sql/cwe-89", "c.py", "note", "f3", null],
            ["waysafe/sql/cwe-99999", "d.py", "note", "f4", null],
        ])
    );
    assert_eq!(
        results[0]["message"]["text"],
        "Title 1. Why 1.\n\nHow: How 1.\n\nSeverity: medium. The model was 70% sure. The judge says: confirmed."
    );
}
