//! Finding lifecycle and deduplication.

mod common;

use common::*;
use serde_json::json;
use waysafe_core::finding::deduplicate;
use waysafe_core::types::{Finding, FindingStatus};

#[test]
fn transitions() {
    let sample = stored("adjudication/deduplicate.json");
    let sample: Finding = serde_json::from_value(sample[1]["input"][0].clone()).unwrap();
    let cases = stored("adjudication/transitions.json");
    assert_eq!(list(&cases).len(), FindingStatus::ALL.len().pow(2));
    for case in list(&cases) {
        let status = |key: &str| case[key].as_str().unwrap().parse::<FindingStatus>().unwrap();
        let from = Finding { status: status("from"), ..sample.clone() };
        match from.transition(status("to")) {
            Ok(f) => assert_eq!(f.status.as_str(), case["ok"], "{case}"),
            Err(e) => assert_eq!(e.to_string(), case["error"], "{case}"),
        }
    }
}

#[test]
fn deduplication() {
    for case in list(&stored("adjudication/deduplicate.json")) {
        let input: Vec<Finding> = serde_json::from_value(case["input"].clone()).unwrap();
        let output = deduplicate(input.clone());
        // As text, so that field order counts too.
        assert_eq!(json!(output).to_string(), case["output"].to_string(), "{}", case["name"]);
        let ids = |list: &[Finding]| list.iter().map(|f| f.id.clone()).collect::<Vec<_>>();
        let reversed = deduplicate(input.into_iter().rev().collect());
        assert_eq!(ids(&reversed) == ids(&output), case["reversedGivesSameIds"], "{}", case["name"]);
    }
}
