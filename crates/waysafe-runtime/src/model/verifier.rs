//! A second model run that challenges each triaged finding. Its opinion is recorded next
//! to the finding and never changes its status. A second judge, another model, can do the same
//! with what the first one has not confirmed: a judge also rejects flaws that are real.

use std::path::Path;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures_util::{StreamExt, stream};
use regex::Regex;
use serde_json::Value;
use tokio::time::Instant;
use waysafe_core::documents::parse_json;
use waysafe_core::report::{REDTEAM_VALIDATOR_ID, SECOND_JUDGE_ID, confirmed_by};
use waysafe_core::types::*;
use waysafe_core::util::number;
use waysafe_core::util::text::{BLANK_CLASS, trim_space, utf16_prefix, utf16_slice};

use super::agent_loop::{self, Conversation, MAX_OUTPUT_CHARS, Settings};
use super::profile::{Limits, Profile, VERIFIER};
use super::tools::Toolbox;
use super::{Pending, Provider};
use crate::review::Reviewer;

const FINAL_INSTRUCTION: &str = "Inspection step limit reached. Do not call any further tools. Based strictly on the files and lines you already inspected, output your final fenced JSON decision object now: {\"decision\": \"confirmed\" | \"rejected\" | \"inconclusive\", \"evidenceChecked\": [...], \"reason\": \"...\"}.";
/// For a verifier that ended its turn in the middle of its work.
const DECIDE_NOW: &str = "You ended your turn without a decision. Do not call any further tools. Based strictly on the files and lines you already inspected, output your final fenced JSON decision object now: {\"decision\": \"confirmed\" | \"rejected\" | \"inconclusive\", \"evidenceChecked\": [...], \"reason\": \"...\"}.";
/// For a check that was blocked or ended before it began.
const MAX_RESTARTS: usize = 2;
pub(crate) const NO_DECISION: &str =
    "Red-team verifier output contained no parsable decision JSON or DECISION line.";
const NO_REASON: &str =
    "Red-team verifier returned a decision without a detailed rationale; treat as low-weight advisory.";

pub struct Options<'a> {
    /// Only gets what the first judge has not confirmed.
    pub is_second: bool,
    pub model: &'a str,
    pub limits: Limits,
    /// Findings beyond this number are skipped.
    pub max_findings: Option<usize>,
    /// Whether the findings stand in the order in which they are to be checked. Otherwise the
    /// most severe ones come first.
    pub in_order: bool,
    /// For all findings together. As many are checked at the same time as have room in it
    /// for a whole share each.
    pub shared_tokens: Option<u64>,
    /// For all findings together.
    pub total_time: Option<Duration>,
    pub output_dir: Option<&'a Path>,
    pub concurrency: usize,
    /// Gives the judge the code with the question instead of tools to read it.
    pub reviewer: Option<Reviewer<'a>>,
    /// Asks once more after a blocked request or an answer without a decision.
    pub asks_again: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    pub verdict: Verdict,
    pub rationale: String,
}

struct Judged {
    decision: Decision,
    refused: bool,
    failed: bool,
    tokens: u64,
}

/// Whether a judge is asked about it.
pub fn is_open(finding: &Finding, is_second: bool) -> bool {
    finding.status == FindingStatus::Triaged && !(is_second && confirmed_by(finding).is_some())
}

pub async fn verify(
    provider: &dyn Provider,
    toolbox: &Toolbox,
    mut findings: Vec<Finding>,
    options: &Options<'_>,
) -> (Vec<Finding>, JudgeSummary) {
    let profile = Profile::load(VERIFIER).expect("a built-in profile").with_limits(&options.limits);
    let (stage, validator) = match options.is_second {
        false => ("judge", REDTEAM_VALIDATOR_ID),
        true => ("second judge", SECOND_JUDGE_ID),
    };
    let mut order: Vec<usize> =
        (0..findings.len()).filter(|i| is_open(&findings[*i], options.is_second)).collect();
    if !options.in_order {
        order.sort_by(|a, b| rank(&findings[*b]).total_cmp(&rank(&findings[*a])));
    }
    let triaged = order.len();
    order.truncate(options.max_findings.unwrap_or(usize::MAX));

    let end = options.total_time.map(|time| Instant::now() + time);
    let (count, checked) = (order.len(), AtomicU64::new(0));
    // Used, or set aside for a check that is running.
    let taken = AtomicU64::new(0);
    let judge = async |at: usize| {
        let left = options.shared_tokens.map(|all| all.saturating_sub(taken.load(Ordering::Relaxed)));
        if end.is_some_and(|end| Instant::now() >= end) || left == Some(0) {
            return None;
        }
        let mut profile = profile.clone();
        let budgets = &mut profile.budgets;
        budgets.max_total_tokens = budgets.max_total_tokens.min(left.unwrap_or(u64::MAX));
        let all_tokens = budgets.max_total_tokens;
        taken.fetch_add(all_tokens, Ordering::Relaxed);
        let own_end = Instant::now() + budgets.max_wall_time();
        let end = end.map_or(own_end, |end| end.min(own_end));
        if let Some(reviewer) = options.reviewer {
            let reviewer = Reviewer { deadline: end, ..reviewer };
            let (talk, decision) = reviewer.examine(&findings[at]).await;
            let number = checked.fetch_add(1, Ordering::Relaxed) + 1;
            (reviewer.progress)(stage, &format!("{number} of {count}"));
            taken.fetch_add(talk.total_tokens, Ordering::Relaxed);
            taken.fetch_sub(all_tokens, Ordering::Relaxed);
            let refused = talk.stop_reason.starts_with("refused");
            return Some(Judged {
                decision,
                refused,
                failed: talk.error.is_some(),
                tokens: talk.total_tokens,
            });
        }
        let mut inspection_end = end;
        if options.asks_again {
            // The inspection may not use up what the decision needs.
            budgets.max_total_tokens = all_tokens / 10 * 7;
            inspection_end = Instant::now() + end.saturating_duration_since(Instant::now()).mul_f64(0.75);
        }
        let mut settings = Settings {
            profile: &profile,
            model: options.model,
            prompt: &challenge(&findings[at], true),
            deadline: inspection_end,
            final_instruction: Some(FINAL_INSTRUCTION),
            wrap_up: None,
            max_output_chars: MAX_OUTPUT_CHARS,
            output_dir: options.output_dir,
            parallel: 4,
        };
        let mut talk = agent_loop::run(provider, toolbox, &settings).await;
        let is_undecided = |talk: &Conversation| {
            talk.error.is_none()
                && !talk.stop_reason.starts_with("refused")
                && read_decision(&talk.text()).rationale.starts_with(NO_DECISION)
        };
        let short = challenge(&findings[at], false);
        for _ in 0..MAX_RESTARTS {
            // Some services block a request for its attack scenario. The question can be asked
            // without one. A model that declines is not asked again.
            let is_blocked = talk.error.is_some() || talk.stop_reason == "refused:content_filter";
            // Who has read nothing cannot decide.
            let has_not_begun = is_undecided(&talk) && talk.tool_calls == 0;
            let mut rest = profile.clone();
            let tokens = &mut rest.budgets.max_total_tokens;
            *tokens = tokens.saturating_sub(talk.total_tokens);
            let has_room = *tokens > 0 && Instant::now() < settings.deadline;
            if !(options.asks_again && has_room && (is_blocked || has_not_begun)) {
                break;
            }
            if is_blocked {
                settings.prompt = &short;
            }
            let used = talk.total_tokens;
            talk = agent_loop::run(provider, toolbox, &Settings { profile: &rest, ..settings }).await;
            talk.total_tokens += used;
        }
        if options.asks_again && talk.tool_calls > 0 && talk.total_tokens < all_tokens && is_undecided(&talk)
        {
            settings.deadline = end;
            agent_loop::ask_again(provider, &settings, &mut talk, DECIDE_NOW).await;
        }
        // The last answer can go over the limit.
        taken.fetch_add(talk.total_tokens, Ordering::Relaxed);
        taken.fetch_sub(all_tokens, Ordering::Relaxed);
        let refused = talk.stop_reason.starts_with("refused");
        let unclear = |rationale| Decision { verdict: Verdict::Inconclusive, rationale };
        let decision = match &talk.error {
            Some(e) => unclear(format!("Red-team verification failed: {e}")),
            None if refused => unclear(format!(
                "Red-team verifier stopped early due to provider safety guardrail ({}).",
                talk.stop_reason
            )),
            None => read_decision(&talk.text()),
        };
        Some(Judged { decision, refused, failed: talk.error.is_some(), tokens: talk.total_tokens })
    };
    let room = options.shared_tokens.map(|all| (all / profile.budgets.max_total_tokens.max(1)) as usize);
    let concurrency = options.concurrency.min(room.unwrap_or(usize::MAX)).max(1);
    // In boxes: otherwise the compiler cannot show that this may move between threads.
    let judges: Vec<Pending<_>> = order.iter().map(|at| Box::pin(judge(*at)) as _).collect();
    let results: Vec<_> = stream::iter(judges).buffered(concurrency).collect().await;

    let mut summary = JudgeSummary {
        provider: Some(provider.name().to_owned()),
        model: Some(options.model.to_owned()),
        judged: 0,
        confirmed: 0,
        rejected: 0,
        inconclusive: 0,
        refusals: 0,
        errors: 0,
        skipped: None,
        total_tokens: None,
        extra: Extra::new(),
    };
    let mut skipped = (triaged - order.len()) as u64;
    let mut total_tokens = 0;
    for (at, result) in order.into_iter().zip(results) {
        let Some(Judged { decision, refused, failed, tokens }) = result else {
            skipped += 1;
            continue;
        };
        summary.judged += 1;
        summary.refusals += u64::from(refused);
        summary.errors += u64::from(failed);
        total_tokens += tokens;
        *match decision.verdict {
            Verdict::Confirmed => &mut summary.confirmed,
            Verdict::Rejected => &mut summary.rejected,
            Verdict::Inconclusive | Verdict::Pending => &mut summary.inconclusive,
        } += 1;
        findings[at].validation.push(ValidationRecord {
            validator: validator.to_owned(),
            verdict: decision.verdict,
            rationale: format!(
                "[advisory red-team verifier; lifecycle status unchanged] {}",
                decision.rationale
            ),
            reproduced_at: None,
            verifier_confidence: None,
            checks: None,
            extra: Extra::new(),
        });
    }
    summary.skipped = Some(skipped);
    summary.total_tokens = Some(total_tokens);
    (findings, summary)
}

/// Severity first, then how sure the evidence check was.
fn rank(finding: &Finding) -> f64 {
    let severity = match finding.severity {
        Severity::Critical => 5.0,
        Severity::High => 4.0,
        Severity::Medium => 3.0,
        Severity::Low => 2.0,
        Severity::Info => 1.0,
    };
    let checked = finding.validation.iter().rev().find_map(|v| v.verifier_confidence);
    severity * 10.0 + checked.unwrap_or(finding.confidence)
}

fn challenge(f: &Finding, with_scenario: bool) -> String {
    let evidence: Vec<String> = f
        .evidence
        .iter()
        .map(|e| {
            let file = e.file.as_deref().filter(|file| !file.is_empty());
            let line = e.line.map_or("?".to_owned(), |line| line.to_string());
            let place = file.map(|file| format!(" ({file}:{line})")).unwrap_or_default();
            let snippet = e.snippet.as_deref().filter(|s| !s.is_empty());
            let snippet =
                snippet.map(|s| format!(" | snippet: {}", utf16_prefix(s, 200))).unwrap_or_default();
            format!("- {}{place}: {}{snippet}", e.kind, e.detail)
        })
        .collect();
    let scenario =
        if with_scenario { format!("Attack scenario: {}\n", f.attack_scenario) } else { String::new() };
    let cwe = f.cwe.as_deref().filter(|c| !c.is_empty()).map(|c| format!(" ({c})")).unwrap_or_default();
    [
        "Independently audit the candidate finding below from a red-team verification standpoint.",
        "Check every cited line directly in source, trace reachability and existing mitigations, and return your final JSON decision object.",
        "",
        &format!("Title: {}", f.title),
        &format!("Category: {}{cwe}", f.category),
        &format!("Severity: {} | Submitter confidence: {}", f.severity, number::to_string(f.confidence)),
        "",
        &format!("Description: {}", f.description),
        &format!("{scenario}Remediation: {}", f.remediation),
        "",
        "Cited evidence:",
        &evidence.join("\n"),
    ]
    .join("\n")
}

/// The decision in everything the verifier wrote. Its text is untrusted: it can quote the
/// repository.
pub fn read_decision(text: &str) -> Decision {
    static LINE: LazyLock<Regex> = LazyLock::new(|| {
        let pattern = format!(r"(?i-u)DECISION:(?u:[{BLANK_CLASS}])*(CONFIRMED|REJECTED|INCONCLUSIVE)");
        Regex::new(&pattern).expect("a valid pattern")
    });
    let or_default = |reason: String| if reason.is_empty() { NO_REASON.to_owned() } else { reason };
    if let Some(Decision { verdict, rationale }) = json_decision(text) {
        return Decision { verdict, rationale: or_default(rationale) };
    }
    if let Some(found) = LINE.captures_iter(text).last() {
        let before = trim_space(&text[..found.get(0).map_or(0, |m| m.start())]);
        let verdict = read_verdict(&found[1]).unwrap_or(Verdict::Inconclusive);
        return Decision { verdict, rationale: or_default(utf16_slice(before, -4000, None)) };
    }
    Decision {
        verdict: Verdict::Inconclusive,
        rationale: format!("{NO_DECISION} Tail of output: {}", utf16_slice(text, -500, None)),
    }
}

fn read_verdict(text: &str) -> Option<Verdict> {
    // `pending` is a verdict too, but not one that the verifier can give.
    trim_space(text).to_lowercase().parse().ok().filter(|v| *v != Verdict::Pending)
}

/// Looks at fenced blocks in the order of the text and then at `{…}` from the end
/// backwards, and takes the last valid one of that list. So with few objects the earliest
/// one wins.
fn json_decision(text: &str) -> Option<Decision> {
    static FENCE: LazyLock<Regex> = LazyLock::new(|| {
        let pattern = format!(r"```(?:(?i-u)json)?[{BLANK_CLASS}]*((?s:.)*?)```");
        Regex::new(&pattern).expect("a valid pattern")
    });
    const MOST: usize = 12;
    let mut candidates: Vec<&str> =
        FENCE.captures_iter(text).filter_map(|c| c.get(1)).map(|m| trim_space(m.as_str())).collect();
    for object in objects(text).into_iter().rev() {
        candidates.push(object);
        if candidates.len() >= MOST {
            break;
        }
    }
    candidates.into_iter().rev().find_map(|candidate| {
        let (parsed, _) = parse_json(candidate).ok()?;
        let verdict = read_verdict(parsed.as_object()?.get("decision")?.as_str()?)?;
        let reason =
            parsed["reason"].as_str().or(parsed["rationale"].as_str()).map(trim_space).unwrap_or_default();
        let checked: Vec<&str> = match &parsed["evidenceChecked"] {
            Value::Array(items) => items.iter().filter_map(Value::as_str).take(MOST).collect(),
            _ => vec![],
        };
        let checked =
            if checked.is_empty() { String::new() } else { format!("Checked: {}. ", checked.join("; ")) };
        let rationale = utf16_prefix(trim_space(&format!("{checked}{reason}")), 4000);
        Some(Decision { verdict, rationale })
    })
}

/// Every `{…}` with matching braces, in the order in which they end. In one
/// pass, so that a text full of `}` takes no longer than another.
fn objects(text: &str) -> Vec<&str> {
    let mut open = vec![];
    let mut found = vec![];
    for (at, byte) in text.bytes().enumerate() {
        match byte {
            b'{' => open.push(at),
            b'}' => found.extend(open.pop().map(|start| &text[start..=at])),
            _ => {}
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_text_ends_in_time() {
        let started = std::time::Instant::now();
        for text in ["}", "} {\"decision\":\"confirmed\"}", &"}".repeat(1_000_000), &"{".repeat(1_000_000)] {
            read_decision(text);
        }
        read_decision(&format!("{}{}", "{".repeat(200_000), "}".repeat(200_000)));
        read_decision(&"```".repeat(200_000));
        assert!(started.elapsed() < Duration::from_secs(20), "{:?}", started.elapsed());
        assert_eq!(read_decision("} {\"decision\":\"confirmed\"}").verdict, Verdict::Confirmed);
    }
}
