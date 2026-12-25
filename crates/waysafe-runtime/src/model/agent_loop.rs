//! One conversation: the model asks for tools, gets their results, and goes on until it
//! is done or a limit is reached.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use tokio::time::{Instant, timeout_at};
use uuid::Uuid;
use waysafe_core::paths::file_in;
use waysafe_core::types::{ContentBlock, Extra, ModelMessage, Role};
use waysafe_core::util::json::compact;
use waysafe_core::util::text::{trim_space, utf16_len, utf16_prefix};

use super::profile::{Budgets, Profile};
use super::tools::{Tool, Toolbox};
use super::{Pending, Provider, Request, text_block, window};

pub const MAX_OUTPUT_CHARS: usize = 100_000;

pub struct Settings<'a> {
    pub profile: &'a Profile,
    pub model: &'a str,
    pub prompt: &'a str,
    pub deadline: Instant,
    /// If set, the last turn has no tools and this instruction, so that the model answers
    /// instead of reading one more file.
    pub final_instruction: Option<&'a str>,
    /// For an agent that submits findings: sent when a limit is near. From then on the model
    /// can only submit. Until then it is told what is left. Without it, the run just stops at a
    /// limit, and whatever the model had verified but not submitted is lost.
    pub wrap_up: Option<&'a str>,
    /// Longer tool output is cut.
    pub max_output_chars: usize,
    /// Where the whole of a cut output is kept.
    pub output_dir: Option<&'a Path>,
    pub parallel: usize,
}

/// The stop reason of a run that was told to finish because of a limit. The model gave its
/// answer, but it did not see all that it wanted to.
pub const WRAPPED_UP: &str = "wrapped_up";

/// The last answer, and one more to correct a submission that was refused.
const WRAP_UP_TURNS: u64 = 2;

/// The limit that is near, if there is one.
fn near_limit(
    budgets: &Budgets,
    talk: &Conversation,
    step: u64,
    last_tokens: u64,
    pace: Duration,
    deadline: Instant,
) -> Option<&'static str> {
    if budgets.max_steps > WRAP_UP_TURNS && step + WRAP_UP_TURNS > budgets.max_steps {
        Some("max_turns")
    } else if talk.tool_calls >= budgets.max_action_calls {
        Some("tool_calls")
    } else if last_tokens > 0
        && talk.total_tokens + last_tokens * (WRAP_UP_TURNS + 1) > budgets.max_total_tokens
    {
        // The next request is a little longer than the last one, so there is one to spare.
        Some("tokens")
    } else if !pace.is_zero() && Instant::now() + pace * 3 > deadline {
        Some("wall_time")
    } else {
        None
    }
}

#[derive(Debug, Clone, Default)]
pub struct Conversation {
    pub messages: Vec<ModelMessage>,
    pub turns: u64,
    pub tool_calls: u64,
    pub stop_reason: String,
    pub total_tokens: u64,
    /// The service failed. Everything up to then is kept.
    pub error: Option<String>,
}

impl Conversation {
    /// Puts another one behind it. The first reason to end early stays.
    pub fn add(&mut self, other: Self) {
        self.messages.extend(other.messages);
        self.turns += other.turns;
        self.tool_calls += other.tool_calls;
        self.total_tokens += other.total_tokens;
        if !self.stop_reason.starts_with("refused") {
            self.stop_reason = other.stop_reason;
        }
        self.error = self.error.take().or(other.error);
    }

    /// Everything the model wrote, in all turns.
    pub fn text(&self) -> String {
        let blocks = self.messages.iter().filter(|m| m.role == Role::Assistant).flat_map(|m| &m.content);
        let texts = blocks.filter_map(|b| match b {
            ContentBlock::Text { text, .. } => Some(text.as_str()),
            _ => None,
        });
        trim_space(&texts.collect::<Vec<_>>().join("\n")).to_owned()
    }

    fn stop(mut self, reason: impl Into<String>) -> Self {
        self.stop_reason = reason.into();
        self
    }
}

fn message(role: Role, content: Vec<ContentBlock>) -> ModelMessage {
    ModelMessage { role, content, extra: Extra::new() }
}

pub async fn run(provider: &dyn Provider, toolbox: &Toolbox, settings: &Settings<'_>) -> Conversation {
    let Settings { profile, deadline, .. } = *settings;
    let budgets = &profile.budgets;
    let tools = Tool::definitions(&profile.capabilities);
    let mut talk = Conversation {
        messages: vec![message(Role::User, vec![text_block(settings.prompt)])],
        stop_reason: "unknown".to_owned(),
        ..Conversation::default()
    };
    let mut no_calls_left = false;
    let mut wrapping_up: Option<&str> = None;
    let mut last_tokens = 0;
    let mut slowest = Duration::ZERO;

    for step in 1..=budgets.max_steps {
        if Instant::now() >= deadline {
            return talk.stop("budget_exhausted:wall_time");
        }
        if talk.total_tokens > budgets.max_total_tokens {
            return talk.stop("budget_exhausted:tokens");
        }
        talk.turns = step;
        if let Some(instruction) = settings.wrap_up
            && wrapping_up.is_none()
            && let Some(limit) = near_limit(budgets, &talk, step, last_tokens, slowest, deadline)
        {
            wrapping_up = Some(limit);
            add_to_last_user_message(&mut talk.messages, instruction);
        }
        let turn_started = Instant::now();

        let is_last = budgets.max_steps > 1 && step == budgets.max_steps;
        let final_instruction = settings.final_instruction.filter(|_| no_calls_left || is_last);
        let mut request = Request {
            model: settings.model.to_owned(),
            system_prompt: profile.system_prompt.clone(),
            messages: window::trim(&talk.messages, budgets.max_context_chars),
            tools: if final_instruction.is_some() { vec![] } else { tools.clone() },
        };
        if let Some(instruction) = final_instruction {
            add_to_last_user_message(&mut request.messages, instruction);
        }
        let reply = match timeout_at(deadline, provider.complete(&request)).await {
            Err(_) => return talk.stop("budget_exhausted:wall_time"),
            Ok(Err(e)) => {
                talk.error = Some(e.clone());
                return talk.stop(format!("error: {e}"));
            }
            Ok(Ok(reply)) => reply,
        };

        let usage = reply.usage.unwrap_or_default();
        last_tokens = usage.input_tokens.unwrap_or(0) + usage.output_tokens.unwrap_or(0);
        talk.total_tokens += last_tokens;
        slowest = slowest.max(turn_started.elapsed());
        let calls: Vec<ContentBlock> =
            reply.content.iter().filter(|b| matches!(b, ContentBlock::ToolCall { .. })).cloned().collect();
        talk.messages.push(message(Role::Assistant, reply.content));
        talk.stop_reason = match reply.stop_reason.as_str() {
            "refusal" => return talk.stop("refused:provider"),
            "content_filter" => return talk.stop("refused:content_filter"),
            _ => reply.stop_reason,
        };
        if calls.is_empty() {
            if let Some(limit) = wrapping_up {
                return talk.stop(format!("{WRAPPED_UP}:{limit}"));
            }
            return talk;
        }
        if final_instruction.is_some() {
            // Asked for a tool although it was offered none. The call is not run.
            return talk.stop(if no_calls_left { "budget_exhausted:tool_calls" } else { "max_turns" });
        }

        talk.tool_calls += calls.len() as u64;
        if let Some(limit) = wrapping_up {
            let results = submit_only(toolbox, settings, &calls).await;
            let is_done =
                !results.iter().any(|r| matches!(r, ContentBlock::ToolResult { is_error: Some(true), .. }));
            talk.messages.push(message(Role::User, results));
            if is_done || step + 1 > budgets.max_steps || talk.total_tokens > budgets.max_total_tokens {
                return talk.stop(format!("{WRAPPED_UP}:{limit}"));
            }
            continue;
        }
        let mut results = run_calls(toolbox, settings, &calls).await;
        if settings.wrap_up.is_some() {
            results.push(text_block(budget_note(budgets, &talk, step)));
        }
        talk.messages.push(message(Role::User, results));
        if settings.wrap_up.is_none() && talk.tool_calls >= budgets.max_action_calls {
            if settings.final_instruction.is_none() || step == budgets.max_steps {
                return talk.stop("budget_exhausted:tool_calls");
            }
            no_calls_left = true;
        }
    }
    talk.stop("max_turns")
}

/// Models plan better when they know what is left.
fn budget_note(budgets: &Budgets, talk: &Conversation, step: u64) -> String {
    let used = |part: u64, all: u64| (part * 100).checked_div(all).unwrap_or(0).min(100);
    let most = used(talk.total_tokens, budgets.max_total_tokens)
        .max(used(talk.tool_calls, budgets.max_action_calls))
        .max(used(step, budgets.max_steps));
    let advice = if most >= 50 { " Submit what you have verified before you open new leads." } else { "" };
    format!("[Budget: turn {step} of {}, about {most}% used.{advice}]", budgets.max_steps)
}

/// At the end only submissions run. The model is still offered every tool: a changed list
/// would make the service process the whole conversation again.
async fn submit_only(
    toolbox: &Toolbox,
    settings: &Settings<'_>,
    calls: &[ContentBlock],
) -> Vec<ContentBlock> {
    let is_submission = |call: &ContentBlock| matches!(call, ContentBlock::ToolCall { name, .. } if name == "findings_submit");
    let submissions: Vec<ContentBlock> = calls.iter().filter(|c| is_submission(c)).cloned().collect();
    let mut answers = run_calls(toolbox, settings, &submissions).await.into_iter();
    let results = calls.iter().filter_map(|call| {
        if is_submission(call) {
            return answers.next();
        }
        let ContentBlock::ToolCall { id, .. } = call else { return None };
        let content =
            "The inspection is over, so this call was not run. Submit what you have verified, or finish.";
        Some(ContentBlock::ToolResult {
            tool_call_id: id.clone(),
            content: content.to_owned(),
            is_error: Some(true),
            extra: Extra::new(),
        })
    });
    results.collect()
}

/// One more answer after the conversation has ended, without tools.
pub async fn ask_again(
    provider: &dyn Provider,
    settings: &Settings<'_>,
    talk: &mut Conversation,
    instruction: &str,
) {
    let mut messages = window::trim(&talk.messages, settings.profile.budgets.max_context_chars);
    add_to_last_user_message(&mut messages, instruction);
    let request = Request {
        model: settings.model.to_owned(),
        system_prompt: settings.profile.system_prompt.clone(),
        messages,
        tools: vec![],
    };
    if let Ok(Ok(reply)) = timeout_at(settings.deadline, provider.complete(&request)).await {
        let usage = reply.usage.unwrap_or_default();
        talk.total_tokens += usage.input_tokens.unwrap_or(0) + usage.output_tokens.unwrap_or(0);
        talk.turns += 1;
        talk.messages.push(message(Role::User, vec![text_block(instruction)]));
        talk.messages.push(message(Role::Assistant, reply.content));
    }
}

/// Keeps user and assistant messages alternating.
fn add_to_last_user_message(messages: &mut Vec<ModelMessage>, instruction: &str) {
    let instruction = text_block(instruction);
    match messages.last_mut() {
        Some(last) if last.role == Role::User => last.content.push(instruction),
        _ => messages.push(message(Role::User, vec![instruction])),
    }
}

/// Every call gets an answer, in the order of the calls.
async fn run_calls(toolbox: &Toolbox, settings: &Settings<'_>, calls: &[ContentBlock]) -> Vec<ContentBlock> {
    let mut outcomes: Vec<Option<Result<Value, String>>> = vec![None; calls.len()];
    let mut ready: Vec<(usize, &Tool, Value)> = vec![];
    for (slot, call) in calls.iter().enumerate() {
        let ContentBlock::ToolCall { name, input, .. } = call else { continue };
        let (tool, problem) = match Tool::find(name, &settings.profile.capabilities) {
            None => (name.as_str(), "Unknown or unauthorized action requested by model.".to_owned()),
            Some(tool) => match tool.check(input) {
                Ok(input) => {
                    ready.push((slot, tool, input));
                    continue;
                }
                Err(e) => (tool.id.as_str(), format!("Invalid action input: {e}")),
            },
        };
        toolbox.ledger().record_failure(tool, &problem);
        outcomes[slot] = Some(Err(problem));
    }

    // Tools that can run side by side do so, up to the next one that cannot.
    let mut failures = vec![];
    for group in ready.chunk_by(|a, b| a.1.is_parallel() && b.1.is_parallel()) {
        // In boxes: otherwise the compiler cannot show that this may move between threads.
        let runs = group.iter().map(|(slot, tool, input)| -> Pending<_> {
            let run = toolbox.run(tool, input.clone(), settings.deadline);
            Box::pin(async move { (*slot, *tool, run.await) })
        });
        let runs: Vec<_> = runs.collect();
        let results: Vec<_> = stream::iter(runs).buffered(settings.parallel).collect().await;
        for (slot, tool, result) in results {
            if let Err(e) = &result {
                failures.push((&tool.id, e.clone()));
            }
            outcomes[slot] = Some(result);
        }
    }
    for (tool, error) in failures {
        toolbox.ledger().record_failure(tool, &error);
    }

    let results = calls.iter().zip(outcomes).filter_map(|(call, outcome)| {
        let ContentBlock::ToolCall { id, .. } = call else { return None };
        let (content, is_error) = match outcome? {
            Ok(data) => (fit(compact(&data), id, settings, toolbox.options.redact_tool_outputs), None),
            Err(e) => (e, Some(true)),
        };
        Some(ContentBlock::ToolResult { tool_call_id: id.clone(), content, is_error, extra: Extra::new() })
    });
    results.collect()
}

/// Cuts long output and keeps the whole in a file, unless the run is redacted.
fn fit(output: String, call_id: &str, settings: &Settings, redact: bool) -> String {
    let total = utf16_len(&output);
    if total <= settings.max_output_chars {
        return output;
    }
    let mut cut = json!({ "clipped": true, "totalChars": total });
    let saved = settings.output_dir.filter(|_| !redact).and_then(|dir| save(dir, call_id, &output).ok());
    match saved {
        Some(path) => cut["artifactPath"] = json!(path),
        None if redact => cut["artifactStatus"] = json!("omitted (redacted run)"),
        None => cut["artifactStatus"] = json!("unavailable"),
    }
    cut["excerpt"] = json!(utf16_prefix(&output, settings.max_output_chars));
    compact(&cut)
}

fn save(dir: &Path, call_id: &str, output: &str) -> std::io::Result<PathBuf> {
    let dir = dir.join("action-outputs");
    fs::create_dir_all(&dir)?;
    let is_plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
    let mut name: String = call_id.chars().map(|c| if is_plain(c) { c } else { '_' }).take(64).collect();
    if name.is_empty() {
        name.push_str("action");
    }
    let path = file_in(&dir, &format!("{name}-{}.json", &Uuid::new_v4().simple().to_string()[..8]));
    fs::write(&path, output)?;
    Ok(path)
}
