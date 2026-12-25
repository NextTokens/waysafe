use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::types::{ContentBlock, Role, Transcript};
use crate::util::text::utf16_len;

static FENCED: LazyLock<Regex> = LazyLock::new(|| Regex::new("(?s)```.*?```").expect("valid pattern"));

/// Keeps every tool call for audit but removes source code: tool output, submitted
/// snippets, search queries, and code the model quoted in its own words.
pub fn redact(mut transcript: Transcript) -> Transcript {
    transcript.redacted = Some(true);
    for message in &mut transcript.messages {
        for block in &mut message.content {
            match block {
                ContentBlock::ToolResult { content, .. } => {
                    *content = format!("[redacted: {} characters of tool output]", utf16_len(content));
                }
                ContentBlock::Text { text, .. } if message.role == Role::Assistant => *text = scrub(text),
                ContentBlock::ToolCall { name, input, .. } if name.ends_with("findings_submit") => {
                    for key in ["description", "attackScenario", "remediation"] {
                        scrub_value(input.get_mut(key));
                    }
                    if let Some(Value::Array(items)) = input.get_mut("evidence") {
                        for item in items {
                            if let Some(Value::String(snippet)) = item.get_mut("snippet") {
                                *snippet = "[redacted]".to_owned();
                            }
                            scrub_value(item.get_mut("detail"));
                        }
                    }
                }
                ContentBlock::ToolCall { name, input, .. } if name.ends_with("search_code") => {
                    if let Some(Value::String(query)) = input.get_mut("query") {
                        *query = "[redacted]".to_owned();
                    }
                }
                _ => {}
            }
        }
    }
    transcript
}

fn scrub_value(value: Option<&mut Value>) {
    if let Some(Value::String(text)) = value {
        *text = scrub(text);
    }
}

fn scrub(text: &str) -> String {
    let text = FENCED.replace_all(text, "```\n[redacted code excerpt]\n```");
    // Inline code of 40 or more UTF-16 units on one line. A regex would count characters.
    let mut out = String::with_capacity(text.len());
    let mut rest = &*text;
    while let Some(open) = rest.find('`') {
        let (before, after) = (&rest[..open], &rest[open + 1..]);
        out.push_str(before);
        match after.find(['`', '\n']) {
            Some(end) if after[end..].starts_with('`') && utf16_len(&after[..end]) >= 40 => {
                out.push_str("`[redacted excerpt]`");
                rest = &after[end + 1..];
            }
            _ => {
                out.push('`');
                rest = after;
            }
        }
    }
    out + rest
}
