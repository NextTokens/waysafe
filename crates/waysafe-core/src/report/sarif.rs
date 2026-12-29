use indexmap::IndexMap;
use serde_json::{Map, Value, json};

use super::{ReportView, confirmed_by, filled, last_verifier, opinions, percent};
use crate::finding::PRIORITY;
use crate::types::*;
use crate::util::text::percent_encoded;
use crate::{TOOL_NAME, TOOL_VERSION, cwe};

pub fn render(report: ReportView, confirmed_only: bool, folder: &str) -> Value {
    let mut rules: IndexMap<String, Vec<&Finding>> = IndexMap::new();
    let mut results = Vec::new();
    for f in report.findings {
        if f.status == FindingStatus::Rejected || confirmed_only && !is_confirmed_for_gate(f) {
            continue;
        }
        let id = rule_id(f);
        results.extend(result(&id, f, folder));
        rules.entry(id).or_default().push(f);
    }

    let mut run = json!({
        "tool": { "driver": {
            "name": TOOL_NAME,
            "version": TOOL_VERSION,
            "rules": rules.iter().map(|(id, all)| rule(id, all)).collect::<Vec<_>>(),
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

/// A rule and the findings that belong to it, of which there is at least one.
fn rule(id: &str, all: &[&Finding]) -> Value {
    let f = all[0];
    let mut tags = vec!["security".to_owned()];
    // Its place among the others belongs to a finding, and not to the rule.
    tags.extend(f.tags.iter().filter(|t| !t.starts_with(PRIORITY)).cloned());
    tags.extend(filled(&f.cwe).map(|c| format!("external/cwe/{}", c.to_lowercase())));
    if is_from_model(f) {
        return kind(id, all, tags);
    }
    // A scanner uses the same words for all of them.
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

fn is_from_model(f: &Finding) -> bool {
    f.primary_evidence().is_some_and(|e| e.provenance == Some(Provenance::Model))
}

/// A model describes each finding in its own words, so the rule only says what all of this
/// kind have in common. GitHub shows its name as the title of each of them.
fn kind(id: &str, all: &[&Finding], tags: Vec<String>) -> Value {
    let cwe = filled(&all[0].cwe);
    let number: Option<u32> = cwe.and_then(|c| c.rsplit('-').next()?.parse().ok());
    let name = number.and_then(cwe::name).map(str::to_owned);
    let name = name.or(cwe.map(|c| format!("Weakness of the kind {c}")));
    let name = name.unwrap_or_else(|| "Security weakness".to_owned());
    let about = "An AI model has read the code and reported this. WaySafe has checked that the lines it quotes are in the code. That does not prove the weakness, so check it before you change anything.";
    let (mut text, mut markdown) = (about.to_owned(), about.to_owned());
    if let Some((number, cwe)) = number.zip(cwe) {
        let page = format!("https://cwe.mitre.org/data/definitions/{number}.html");
        text += &format!("\n\nMore about this kind of weakness: {page}");
        markdown += &format!("\n\nMore about this kind of weakness: [{cwe}]({page})");
    }
    // GitHub takes the severity from here, for all of them. The worst comes first in the list.
    let is_there = |severity: &&Severity| all.iter().any(|f| f.severity == **severity);
    let worst = Severity::ALL.iter().copied().find(|s| is_there(&s)).unwrap_or(Severity::Info);
    json!({
        "id": id,
        "name": name,
        "shortDescription": { "text": name },
        "fullDescription": { "text": format!("{name}, reported by an AI model that has read the code.") },
        "help": { "text": text, "markdown": markdown },
        "defaultConfiguration": { "level": level(worst) },
        "properties": {
            "tags": tags,
            "security-severity": security_severity(worst),
            "precision": "medium",
        },
    })
}

fn address(path: &str) -> String {
    percent_encoded(&path.replace('\\', "/"), "-._~!$&'()*+,;=@/")
}

fn physical_location(e: &Evidence, folder: &str) -> Value {
    let path = format!("{folder}{}", e.file.as_deref().unwrap_or_default());
    let mut location = json!({ "artifactLocation": { "uri": address(&path) } });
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

/// What a finding says about itself, for a rule that says little.
fn own_words(f: &Finding) -> String {
    let mut parts = vec![format!("{}. {}", f.title.trim_end_matches('.'), f.description)];
    let more = [("How", &f.attack_scenario), ("Fix", &f.remediation)];
    parts.extend(
        more.iter().filter(|(_, text)| !text.is_empty()).map(|(what, text)| format!("{what}: {text}")),
    );
    let mut end = format!("Severity: {}. The model was {} sure.", f.severity, percent(f.confidence));
    for (who, judge) in ["The judge", "The second judge"].into_iter().zip(opinions(f)) {
        end.extend(judge.map(|j| format!(" {who} says: {}.", j.verdict)));
    }
    parts.push(end);
    parts.join("\n\n")
}

fn result(rule_id: &str, f: &Finding, folder: &str) -> Option<Value> {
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
    let message = if is_from_model(f) {
        own_words(f)
    } else {
        format!("{}. {}\n\nRemediation: {}\n\n{status}.", f.title, f.description, f.remediation)
    };
    let label = |e: &Evidence| json!({ "text": format!("[{}] {}", e.kind, e.detail) });

    let mut out = json!({
        "ruleId": rule_id,
        "level": level(f.severity),
        "message": { "text": message },
        "locations": [{ "physicalLocation": physical_location(primary, folder) }],
    });
    let related: Vec<Value> = f
        .evidence
        .iter()
        .filter(|e| e.has_file() && !std::ptr::eq(*e, primary))
        .enumerate()
        .map(|(i, e)| json!({ "id": i + 1, "message": label(e), "physicalLocation": physical_location(e, folder) }))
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
        .map(|e| json!({ "location": { "message": label(e), "physicalLocation": physical_location(e, folder) } }))
        .collect();
    if flow.len() >= 2 {
        out["codeFlows"] = json!([{ "threadFlows": [{ "locations": flow }] }]);
    }
    // Not as `partialFingerprints`: GitHub's own upload step fills them in from the code around
    // the line, so that an alert stays the same one if the line moves. Ours has its number.
    out["fingerprints"] = json!({ format!("{TOOL_NAME}/v1"): f.id });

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
