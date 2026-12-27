use super::{ReportView, filled, last_verifier, main_findings, opinions, percent};
use crate::types::*;
use crate::util::number::to_grouped;

const NOT_RECORDED: &str = "not recorded";

pub fn render(report: ReportView) -> String {
    let active: Vec<&Finding> =
        report.findings.iter().filter(|f| f.status != FindingStatus::Rejected).collect();
    let status = match report.run_status {
        None => NOT_RECORDED.to_owned(),
        Some((status, [])) => format!("**{status}**"),
        Some((status, reasons)) => format!("**{status}** ({})", reasons.join("; ")),
    };
    let manifest = report.manifest.map_or(NOT_RECORDED.to_owned(), |m| {
        format!("{} ({} bytes)", m.file_count, to_grouped(m.total_bytes as f64))
    });
    let mut out = vec![
        "# Vulnerability Research Report".to_owned(),
        String::new(),
        format!("- Run: `{}`", report.run_id),
        format!("- Target: `{}`", report.target),
        format!("- Run status: {status}"),
        format!("- Manifest files: {manifest}"),
        format!("- Candidates retained: {}", active.len()),
        format!("- Candidates rejected: {}", report.findings.len() - active.len()),
        String::new(),
        "> A finding is not a zero-day unless it has been reproduced, independently validated, and checked \
         against relevant public and private disclosures."
            .to_owned(),
        String::new(),
    ];
    coverage(&mut out, report.agents);
    if let Some(e) = report.environment {
        environment(&mut out, e);
    }

    match main_findings(report.findings, report.judges.is_some()) {
        Some(main) => by_priority(&mut out, &main, &active),
        None => by_confidence(&mut out, &active),
    }
    if active.is_empty() {
        out.extend(["No candidates survived independent evidence adjudication.".to_owned(), String::new()]);
    }
    if let Some(j) = report.judges {
        judges(&mut out, j, report.second_judge);
    }
    if let Some(m) = report.model {
        model(&mut out, m);
    }
    if !report.limitations.is_empty() {
        out.extend(["## Limitations".to_owned(), String::new()]);
        out.extend(report.limitations.iter().map(|l| format!("- {l}")));
        out.push(String::new());
    }
    out.join("\n")
}

fn by_confidence(out: &mut Vec<String>, active: &[&Finding]) {
    let confidence = |f: &Finding| last_verifier(f).map_or(f.confidence, |(_, c)| c);
    let mut sorted = active.to_vec();
    sorted.sort_by(|a, b| {
        confidence(b).total_cmp(&confidence(a)).then_with(|| b.confidence.total_cmp(&a.confidence))
    });
    for f in sorted {
        finding(out, f);
    }
}

/// The order of a comparison says more than a certainty that each finding got on its own.
/// Nothing is left out: what is minor or doubted comes at the end in short form.
fn by_priority(out: &mut Vec<String>, main: &[&Finding], active: &[&Finding]) {
    let mut further: Vec<&Finding> =
        active.iter().copied().filter(|f| main.iter().all(|m| m.id != f.id)).collect();
    further.sort_by_key(|f| f.priority().unwrap_or(usize::MAX));
    out.extend([format!("# Main findings: {}", main.len()), String::new()]);
    if main.is_empty() {
        out.extend(["None of the findings stood up to the check.".to_owned(), String::new()]);
    }
    for f in main {
        finding(out, f);
    }
    if further.is_empty() {
        return;
    }
    out.extend([
        format!("# Further findings: {}", further.len()),
        String::new(),
        "Less important in comparison, or doubted by the judge. Many are real but minor. The JSON report has \
         their details."
            .to_owned(),
        String::new(),
    ]);
    for f in further {
        let place = f.primary_evidence().and_then(|e| {
            Some(format!("`{}:{}`", filled(&e.file)?, e.line.map_or("?".to_owned(), |l| l.to_string())))
        });
        let [first, second] = opinions(f);
        let said = |who: &str, judge: Option<&ValidationRecord>| {
            judge.map_or(String::new(), |j| format!(", {who}: {}", j.verdict))
        };
        let judges = said("judge", first) + &said("second judge", second);
        let place = place.unwrap_or_else(|| "not supplied".to_owned());
        out.push(format!("- {} ({place}, {}{judges}) `{}`", f.title, f.severity, f.id));
    }
    out.push(String::new());
}

/// Up to `cap` items, then how many were left out.
fn capped(out: &mut Vec<String>, items: &[String], cap: usize) {
    out.extend(items.iter().take(cap).map(|item| format!("  - {item}")));
    if items.len() > cap {
        out.push(format!("  - ...and {} more", items.len() - cap));
    }
}

fn coverage(out: &mut Vec<String>, agents: &[AgentRunResult]) {
    let mut scanners = agents.iter().filter_map(|a| a.coverage.as_ref()).peekable();
    if scanners.peek().is_none() {
        return;
    }
    out.extend(["## Scanner coverage".to_owned(), String::new()]);
    for c in scanners {
        let analyzed =
            c.analyzed_files.map_or("not reported".to_owned(), |n| format!("{n}/{}", c.eligible_files));
        let mut line = format!("- **{}**: analyzed {analyzed} eligible files", c.scanner);
        if c.skipped_files > 0 {
            line += &format!(", skipped {}", c.skipped_files);
        }
        if c.timed_out {
            line += " (timed out)";
        }
        if c.failed {
            line += " (failed)";
        }
        if !c.languages.is_empty() {
            line += &format!(" [{}]", c.languages.join(", "));
        }
        out.push(line);
        capped(out, &c.skip_reasons, 20);
    }
    out.push(String::new());
}

fn environment(out: &mut Vec<String>, e: &ReportEnvironment) {
    out.extend([
        "## Environment".to_owned(),
        String::new(),
        format!("- Platform: `{}`", e.platform),
        filled(&e.waysafe_version)
            .map_or(format!("- WaySafe: {NOT_RECORDED}"), |version| format!("- WaySafe: `{version}`")),
    ]);
    if let Some(version) = filled(&e.python_version) {
        let command = filled(&e.python_command).map_or(NOT_RECORDED.to_owned(), |c| format!("`{c}`"));
        out.push(format!("- Python: `{version}` ({command})"));
    }
    if let Some(version) = filled(&e.semgrep_version) {
        out.push(format!("- Semgrep: `{version}`"));
    }
    if let Some(commit) = filled(&e.git_commit) {
        out.push(format!("- Git commit: `{commit}`"));
    }
    out.push(String::new());
}

fn finding(out: &mut Vec<String>, f: &Finding) {
    let place = |e: &Evidence| {
        let file = filled(&e.file)?;
        Some(format!("`{file}:{}`", e.line.map_or("?".to_owned(), |l| l.to_string())))
    };
    let verifier = last_verifier(f);
    out.extend([
        format!("## {}", f.title),
        String::new(),
        format!("- ID: `{}`", f.id),
        format!("- Status: `{}`", f.status),
        format!("- Severity: `{}`", f.severity),
        format!("- Submitter confidence: {}", percent(f.confidence)),
    ]);
    if let Some((_, confidence)) = verifier {
        out.push(format!("- Verifier confidence: {}", percent(confidence)));
    }
    let cwe = filled(&f.cwe).map_or(String::new(), |c| format!(" / `{c}`"));
    out.push(format!("- Category: `{}`{cwe}", f.category));
    let location = f.primary_evidence().and_then(place).unwrap_or_else(|| "not supplied".to_owned());
    out.push(format!("- Location: {location}"));
    if let Some(related) = f.related_findings.as_ref().filter(|r| !r.is_empty()) {
        let ids: Vec<String> = related.iter().map(|id| format!("`{id}`")).collect();
        out.push(format!("- Related findings: {}", ids.join(", ")));
    }
    out.extend([
        String::new(),
        f.description.clone(),
        String::new(),
        format!("**Attack scenario:** {}", f.attack_scenario),
        String::new(),
        format!("**Remediation:** {}", f.remediation),
        String::new(),
        "**Evidence:**".to_owned(),
    ]);
    out.extend(f.evidence.iter().map(|e| {
        let at = place(e).map_or(String::new(), |p| format!(" ({p})"));
        format!("- {}: {}{at}", e.kind, e.detail)
    }));
    if let Some((record, _)) = verifier {
        out.extend([String::new(), format!("**Verifier:** {}", record.rationale)]);
    }
    let said = opinions(f);
    if let [Some(first), Some(second)] = said
        && (first.verdict, second.verdict) == (Verdict::Rejected, Verdict::Confirmed)
    {
        let text =
            "**The judges disagree.** The first one rejected this finding, the second one confirmed it.";
        out.extend([String::new(), text.to_owned()]);
    }
    for (who, judge) in ["Adversarial judge", "Second judge"].into_iter().zip(said) {
        if let Some(judge) = judge {
            out.extend([
                String::new(),
                format!("**{who} ({}, advisory):** {}", judge.verdict, judge.rationale),
            ]);
        }
    }
    out.push(String::new());
}

fn judges(out: &mut Vec<String>, first: &JudgeSummary, second: Option<&JudgeSummary>) {
    let some = |n: u64, what: &str| if n > 0 { format!(", {n} {what}") } else { String::new() };
    let said = |j: &JudgeSummary| {
        let who = match (filled(&j.provider), filled(&j.model)) {
            (Some(p), Some(m)) => format!(" (`{p}/{m}`)"),
            _ => String::new(),
        };
        format!(
            "{who}: {} confirmed, {} rejected, {} inconclusive{}{}{}",
            j.confirmed,
            j.rejected,
            j.inconclusive,
            some(j.skipped.unwrap_or(0), "skipped (budget cap)"),
            some(j.refusals, "refusal(s)"),
            some(j.errors, "error(s)"),
        )
    };
    out.extend([
        "## Adversarial judge (advisory)".to_owned(),
        String::new(),
        format!(
            "- Judged {} triaged candidate(s){}. Verdicts do not change candidate status.",
            first.judged,
            said(first)
        ),
    ]);
    out.extend(second.map(|j| {
        let count = j.judged;
        format!("- Second judge, about {count} candidate(s) that the first one had not confirmed{}.", said(j))
    }));
    out.push(String::new());
}

fn model(out: &mut Vec<String>, m: &ModelRunSummary) {
    out.extend(["## Model run".to_owned(), String::new()]);
    if let (Some(p), Some(name)) = (filled(&m.provider), filled(&m.model)) {
        out.push(format!("- Provider/model: `{p}/{name}` (agent `{}`)", m.agent));
    }
    out.push(format!("- Turns: {}, tool calls: {}, stop reason: `{}`", m.turns, m.tool_calls, m.stop_reason));
    if let Some(tokens) = m.total_tokens {
        out.push(format!("- Total tokens reported by provider: {}", to_grouped(tokens as f64)));
    }
    if let Some(c) = &m.coverage {
        out.push(format!(
            "- Files listed: {}, files read: {}, searches: {}",
            c.files_listed, c.files_read, c.search_calls
        ));
        if !c.scanner_runs.is_empty() {
            let runs: Vec<String> = c.scanner_runs.iter().map(|(name, n)| format!("{name} x{n}")).collect();
            out.push(format!("- Scanner invocations: {}", runs.join(", ")));
        }
        if !c.tool_failures.is_empty() {
            out.push(format!("- Tool failures: {}", c.tool_failures.len()));
        }
        if !c.uninspected_files.is_empty() {
            out.push(format!("- Uninspected manifest files: {}", c.uninspected_files.len()));
            capped(out, &c.uninspected_files, 10);
        }
    }
    out.push(String::new());
}
