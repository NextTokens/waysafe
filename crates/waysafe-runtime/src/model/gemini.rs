//! Google's `generateContent` API.

use std::collections::HashMap;

use serde_json::{Map, Value, json};
use waysafe_core::types::{ContentBlock, Role};

use super::{Reply, Request, new_call_id, read_usage, text_block, tool_call};

pub fn path(model: &str) -> String {
    let model =
        if model.starts_with("models/") { model.to_owned() } else { format!("models/{}", encode(model)) };
    format!("{model}:generateContent")
}

/// Percent-encoding, for one part of an address.
fn encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&byte) {
            out.push(byte.into());
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub fn body(request: &Request) -> Value {
    // A result names its tool, not its call.
    let blocks = request.messages.iter().flat_map(|m| &m.content);
    let names: HashMap<&str, &str> = blocks
        .filter_map(|b| match b {
            ContentBlock::ToolCall { id, name, .. } => Some((id.as_str(), name.as_str())),
            _ => None,
        })
        .collect();
    let part = |block: &ContentBlock| match block {
        ContentBlock::Text { text, .. } => json!({ "text": text }),
        ContentBlock::ToolCall { name, input, .. } => {
            json!({ "functionCall": { "name": name, "args": input } })
        }
        ContentBlock::ToolResult { tool_call_id, content, is_error, .. } => {
            let kind = if *is_error == Some(true) { "error" } else { "output" };
            let name = names.get(tool_call_id.as_str()).unwrap_or(&"tool");
            json!({ "functionResponse": { "name": name, "response": { kind: content } } })
        }
    };
    let contents: Vec<Value> = request
        .messages
        .iter()
        .map(|m| {
            let role = if m.role == Role::Assistant { "model" } else { "user" };
            json!({ "role": role, "parts": m.content.iter().map(part).collect::<Vec<_>>() })
        })
        .collect();
    let mut body = json!({
        "systemInstruction": { "parts": [{ "text": request.system_prompt }] },
        "contents": contents,
    });
    if !request.tools.is_empty() {
        let tools = request.tools.iter().map(|t| {
            json!({ "name": t.name, "description": t.description, "parameters": clean_schema(&t.input_schema) })
        });
        body["tools"] = json!([{ "functionDeclarations": tools.collect::<Vec<_>>() }]);
        body["toolConfig"] = json!({ "functionCallingConfig": { "mode": "AUTO" } });
    }
    body
}

/// Without the JSON Schema words that this API refuses.
fn clean_schema(schema: &Value) -> Value {
    match schema {
        Value::Array(items) => items.iter().map(clean_schema).collect(),
        Value::Object(fields) => fields
            .iter()
            .filter(|(key, _)| {
                !matches!(key.as_str(), "$schema" | "additionalProperties" | "default" | "propertyNames")
            })
            .map(|(key, value)| (key.clone(), clean_schema(value)))
            .collect(),
        other => other.clone(),
    }
}

pub fn read(data: &Value) -> Reply {
    let usage = read_usage(&data["usageMetadata"], "promptTokenCount", "candidatesTokenCount");
    if let Some(reason) = data["promptFeedback"]["blockReason"].as_str().filter(|r| !r.is_empty()) {
        return Reply {
            content: vec![text_block(format!("Gemini blocked the prompt ({reason})."))],
            stop_reason: "refusal".to_owned(),
            usage,
        };
    }
    let candidate = &data["candidates"][0];
    let mut content = vec![];
    let mut has_calls = false;
    for part in candidate["content"]["parts"].as_array().into_iter().flatten() {
        if part["thought"] == true {
            continue;
        }
        let call = &part["functionCall"];
        if let Some(text) = part["text"].as_str().filter(|t| !t.is_empty()) {
            content.push(text_block(text));
        } else if let Some(name) = call["name"].as_str() {
            has_calls = true;
            // Unique in the whole run, or a result could go back under another tool's name.
            let id = call["id"].as_str().filter(|id| !id.trim().is_empty());
            let id = id.map_or_else(new_call_id, str::to_owned);
            content.push(tool_call(id, name, call["args"].as_object().cloned().unwrap_or_else(Map::new)));
        }
    }
    let stop_reason = match candidate["finishReason"].as_str() {
        _ if has_calls => "tool_use",
        Some("SAFETY" | "RECITATION" | "PROHIBITED_CONTENT" | "BLOCKLIST" | "SPII" | "IMAGE_SAFETY") => {
            "refusal"
        }
        Some("MAX_TOKENS") => "max_tokens",
        _ => "end_turn",
    };
    Reply { content, stop_reason: stop_reason.to_owned(), usage }
}
