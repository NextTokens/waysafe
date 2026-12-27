use indexmap::IndexMap;
use serde_json::{Map, Value, json};

use super::{ReportView, confirmed_by, filled, last_verifier, opinions, percent};
use crate::types::*;
use crate::{TOOL_NAME, TOOL_VERSION};

pub fn render(report: ReportView, confirmed_only: bool) -> Value {
    let mut rules: IndexMap<String, Value> = IndexMap::new();
    let mut results = Vec::new();
    for f in report.findings {
        if f.status == FindingStatus::Rejected || confirmed_only && !is_confirmed_for_gate(f) {
            continue;
        }
        let id = rule_id(f);
        // The first finding for a rule supplies its text.
        rules.entry(id.clone()).or_insert_with(|| rule(&id, f));
        results.extend(result(id, f));
    }

    let mut run = json!({
        "tool": { "driver": {
            "name": TOOL_NAME,
            "version": TOOL_VERSION,
            "rules": rules.into_values().collect::<Vec<_>>(),
        } },
    });
    // SARIF cannot say "unknown" here, so a report without a status has no invocation.
    if let Some((status, reasons)) = report.run_status {
        let mut properties = json!({
            "runId": report.run_id,
            "runStatus": status,
            "runStatusReasons": reasons,
            "manifestFiles": report.manifest.map(|m| m.file_count),
        });
        if confirmed_only {
            properties["confirmedOnly"] = true.into();
        }
        run["invocations"] = json!([{
            "executionSuccessful": status != RunStatus::Failed,
            "startTimeUtc": report.started_at,
            "endTimeUtc": report.completed_at,
            "properties": properties,
        }]);
    }
    run["results"] = results.into();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    })
}

/// Past independent validation, or triaged and confirmed by a model judge.
pub fn is_confirmed_for_gate(f: &Finding) -> bool {
    match f.status {
        FindingStatus::Validated | FindingStatus::NoveltyChecked | FindingStatus::ProbableZeroDay => true,
        FindingStatus::Triaged => confirmed_by(f).is_some(),
        _ => false,
    }
}

fn rule_id(f: &Finding) -> String {
    let mut slug = String::new();
    for c in f.category.to_lowercase().chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            slug.push(c);
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug = match slug.trim_matches('-') {
        "" => "finding",
        slug => slug,
    };
    let cwe = filled(&f.cwe).map_or(String::new(), |c| format!("/{}", c.to_lowercase()));
    format!("{TOOL_NAME}/{slug}{cwe}")
}

fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

fn security_severity(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.5",
        Severity::Low => "3.0",
        Severity::Info => "1.0",
    }
}

fn precision(f: &Finding) -> &'static str {
    let confidence = last_verifier(f).map_or(f.confidence, |(_, c)| c);
    match f.status {
        FindingStatus::Validated => "very-high",
        _ if confidence >= 0.85 => "high",
        _ if confidence >= 0.65 => "medium",
        _ => "low",
    }
}

fn rule(id: &str, f: &Finding) -> Value {
    let mut tags = vec!["security".to_owned()];
    tags.extend(f.tags.iter().cloned());
    tags.extend(filled(&f.cwe).map(|c| format!("external/cwe/{}", c.to_lowercase())));
    let help = format!(
        "{}\n\nAttack scenario: {}\n\nRemediation: {}",
        f.description, f.attack_scenario, f.remediation
    );
    json!({
        "id": id,
        "name": f.category,
        "shortDescription": { "text": f.title },
        "fullDescription": { "text": f.description },
        "help": { "text": help },
        "defaultConfiguration": { "level": level(f.severity) },
        "properties": {
            "tags": tags,
            "security-severity": security_severity(f.severity),
            "precision": precision(f),
        },
    })
}

fn physical_location(e: &Evidence) -> Value {
    let uri = e.file.as_deref().unwrap_or_default().replace('\\', "/");
    let mut location = json!({ "artifactLocation": { "uri": uri } });
    // Line 0 means unknown.
    if let Some(line) = e.line.filter(|&l| l != 0) {
        let mut region = json!({ "startLine": line });
        if let Some(snippet) = filled(&e.snippet) {
            region["snippet"] = json!({ "text": snippet });
        }
        location["region"] = region;
    }
    location
}

fn result(rule_id: String, f: &Finding) -> Option<Value> {
    let primary = f.primary_evidence()?;
    let verifier = last_verifier(f);
    let [judge, second_judge] = opinions(f);
    let mut status = format!("Status: {}", f.status);
    if let Some((_, confidence)) = verifier {
        status += &format!(" (verifier confidence {})", percent(confidence));
    }
    if let Some(judge) = judge {
        status += &format!(" | adversarial judge: {}", judge.verdict);
    }
    if let Some(judge) = second_judge {
        status += &format!(" | second judge: {}", judge.verdict);
    }
    let message = format!("{}. {}\n\nRemediation: {}\n\n{status}.", f.title, f.description, f.remediation);
    let label = |e: &Evidence| json!({ "text": format!("[{}] {}", e.kind, e.detail) });

    let mut out = json!({
        "ruleId": rule_id,
        "level": level(f.severity),
        "message": { "text": message },
        "locations": [{ "physicalLocation": physical_location(primary) }],
    });
    let related: Vec<Value> = f
        .evidence
        .iter()
        .filter(|e| e.has_file() && !std::ptr::eq(*e, primary))
        .enumerate()
        .map(|(i, e)| json!({ "id": i + 1, "message": label(e), "physicalLocation": physical_location(e) }))
        .collect();
    if !related.is_empty() {
        out["relatedLocations"] = related.into();
    }
    let flow: Vec<Value> = f
        .evidence
        .iter()
        .filter(|e| {
            e.has_file()
                && matches!(e.kind, EvidenceKind::Source | EvidenceKind::DataFlow | EvidenceKind::Sink)
        })
        .map(|e| json!({ "location": { "message": label(e), "physicalLocation": physical_location(e) } }))
        .collect();
    if flow.len() >= 2 {
        out["codeFlows"] = json!([{ "threadFlows": [{ "locations": flow }] }]);
    }
    out["partialFingerprints"] = json!({ "primaryLocationLineHash": f.id });

    let mut properties = Map::new();
    let mut put = |key: &str, value: Value| properties.insert(key.to_owned(), value);
    put("findingId", json!(f.id));
    put("status", json!(f.status));
    put("severity", json!(f.severity));
    put("category", json!(f.category));
    if let Some(cwe) = filled(&f.cwe) {
        put("cwe", json!(cwe));
    }
    put("submitterConfidence", json!(f.confidence));
    if let Some((_, confidence)) = verifier {
        put("verifierConfidence", json!(confidence));
    }
    if let Some(judge) = judge {
        put("judgeVerdict", json!(judge.verdict));
    }
    if let Some(judge) = second_judge {
        put("secondJudgeVerdict", json!(judge.verdict));
    }
    put("source", json!(f.source));
    put("noveltyStatus", json!(f.novelty.status));
    put("tags", json!(f.tags));
    out["properties"] = properties.into();
    Some(out)
}
