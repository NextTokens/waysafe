//! Fits a long conversation into the model's context.

use serde_json::{Map, Value};
use waysafe_core::types::{ContentBlock, ModelMessage, Role};
use waysafe_core::util::json::compact;
use waysafe_core::util::text::{utf16_len, utf16_prefix};

use super::text_block;

/// Room for the list of omitted calls.
const RESERVED: usize = 2000;
const MOST_LISTED: usize = 60;

fn size(messages: &[ModelMessage]) -> usize {
    utf16_len(&compact(messages))
}

/// Keeps the first message and as many of the latest exchanges as fit, at least one. A
/// call and its result stay together. The first message gets a list of the calls that
/// were left out, or the model would read the same files again.
pub fn trim(messages: &[ModelMessage], max_chars: usize) -> Vec<ModelMessage> {
    let Some((first, rest)) = messages.split_first() else { return vec![] };
    if size(messages) <= max_chars {
        return messages.to_vec();
    }
    let mut used = size(std::slice::from_ref(first)) + RESERVED;
    let mut start = rest.len();
    while start > 0 {
        let is_pair =
            start > 1 && rest[start - 1].role == Role::User && rest[start - 2].role == Role::Assistant;
        let from = start - if is_pair { 2 } else { 1 };
        let exchange = size(&rest[from..start]);
        if start < rest.len() && used + exchange > max_chars {
            break;
        }
        used += exchange;
        start = from;
    }

    let mut first = first.clone();
    if first.role == Role::User {
        let omitted = list_calls(&rest[..start]);
        first.content.push(text_block(if omitted.is_empty() {
            "[Earlier inspection turns were omitted from the active window; the complete record remains in the run transcript.]".to_owned()
        } else {
            format!("[Earlier inspection turns were omitted from the active window; complete record remains in the run transcript. Already executed in omitted turns (do NOT re-read unless verifying a specific unquoted line):\n{omitted}]")
        }));
    }
    let mut out = vec![first];
    out.extend_from_slice(&rest[start..]);
    out
}

fn list_calls(messages: &[ModelMessage]) -> String {
    let calls = messages.iter().filter(|m| m.role == Role::Assistant).flat_map(|m| &m.content);
    let mut lines = vec![];
    for block in calls {
        if let ContentBlock::ToolCall { name, input, .. } = block {
            lines.push(format!("- {name}({})", describe(input)));
            if lines.len() == MOST_LISTED {
                lines.push("- ...(more omitted tool calls)".to_owned());
                break;
            }
        }
    }
    lines.join("\n")
}

fn describe(input: &Map<String, Value>) -> String {
    let text = |key: &str| input.get(key).and_then(Value::as_str);
    if let Some(path) = text("path") {
        let (from, to) = (input.get("startLine"), input.get("endLine"));
        if from.is_none() && to.is_none() {
            return path.to_owned();
        }
        let show = |value: Option<&Value>, default: &str| match value {
            None | Some(Value::Null) => default.to_owned(),
            Some(Value::String(text)) => text.clone(),
            Some(other) => compact(other),
        };
        format!("{path}:{}-{}", show(from, "1"), show(to, ""))
    } else if let Some(query) = text("query") {
        format!("query=\"{}\"", utf16_prefix(query, 40))
    } else if let Some(prefix) = text("pathPrefix") {
        format!("prefix={prefix}")
    } else {
        String::new()
    }
}
