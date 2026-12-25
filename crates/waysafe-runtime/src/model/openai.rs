//! The OpenAI chat completions API, which many other servers imitate.

use serde_json::{Map, Value, json};
use waysafe_core::documents::parse_json;
use waysafe_core::types::{ContentBlock, ModelMessage, Role};
use waysafe_core::util::json::compact;

use super::{Reply, Request, new_call_id, read_usage, text_block, tool_call};

pub fn body(request: &Request) -> Value {
    let mut messages = vec![json!({ "role": "system", "content": request.system_prompt })];
    for message in &request.messages {
        match message.role {
            Role::Assistant => messages.push(assistant(message)),
            Role::User => user(message, &mut messages),
        }
    }
    let mut body = json!({ "model": request.model, "messages": messages });
    if !request.tools.is_empty() {
        let tools = request.tools.iter().map(|t| {
            // Strict mode would refuse optional fields. Every input is checked here anyway.
            json!({ "type": "function", "function": {
                "name": t.name, "description": t.description, "parameters": t.input_schema, "strict": false,
            } })
        });
        body["tools"] = tools.collect();
        body["tool_choice"] = json!("auto");
    }
    body
}

fn joined_text(message: &ModelMessage) -> String {
    let texts = message.content.iter().filter_map(|b| match b {
        ContentBlock::Text { text, .. } => Some(text.as_str()),
        _ => None,
    });
    texts.collect::<Vec<_>>().join("\n")
}

fn assistant(message: &ModelMessage) -> Value {
    let calls: Vec<Value> = message
        .content
        .iter()
        .filter_map(|b| match b {
            ContentBlock::ToolCall { id, name, input, .. } => Some(json!({
                "id": id, "type": "function", "function": { "name": name, "arguments": compact(input) },
            })),
            _ => None,
        })
        .collect();
    let text = Some(joined_text(message)).filter(|t| !t.is_empty());
    let mut out = json!({ "role": "assistant", "content": text });
    if !calls.is_empty() {
        out["tool_calls"] = json!(calls);
    }
    out
}

/// One message for the text, then one for each tool result.
fn user(message: &ModelMessage, messages: &mut Vec<Value>) {
    let text = joined_text(message);
    if !text.is_empty() {
        messages.push(json!({ "role": "user", "content": text }));
    }
    for block in &message.content {
        if let ContentBlock::ToolResult { tool_call_id, content, .. } = block {
            messages.push(json!({ "role": "tool", "tool_call_id": tool_call_id, "content": content }));
        }
    }
}

/// Puts an answer that came in parts together as if it had come in one piece. `None` if it
/// did come in one piece, as from servers that do not know parts.
pub fn join_parts(body: &str) -> Option<Result<Value, String>> {
    let mut parts = body.lines().filter_map(|line| line.strip_prefix("data:")).map(str::trim).peekable();
    parts.peek()?;
    let (mut text, mut calls, mut reason, mut usage) =
        (String::new(), Vec::<Value>::new(), Value::Null, Value::Null);
    for part in parts.filter(|part| *part != "[DONE]") {
        let Ok((data, _)) = parse_json(part) else {
            return Some(Err("a part of the answer is not valid JSON".to_owned()));
        };
        if !data["error"].is_null() {
            return Some(Err(data["error"].to_string()));
        }
        if data["usage"].is_object() {
            usage = data["usage"].clone();
        }
        let choice = &data["choices"][0];
        text.push_str(choice["delta"]["content"].as_str().unwrap_or_default());
        for new in choice["delta"]["tool_calls"].as_array().into_iter().flatten() {
            let at = new["index"].as_u64().map_or(calls.len(), |at| at as usize);
            // Numbers far apart are a mistake of the service.
            while calls.len() <= at.min(200) {
                calls.push(json!({ "function": { "name": "", "arguments": "" } }));
            }
            let call = &mut calls[at.min(200)];
            if let Some(id) = new["id"].as_str().filter(|id| !id.is_empty()) {
                call["id"] = json!(id);
            }
            if let Some(name) = new["function"]["name"].as_str().filter(|name| !name.is_empty()) {
                call["function"]["name"] = json!(name);
            }
            let more = new["function"]["arguments"].as_str().unwrap_or_default();
            let all = call["function"]["arguments"].as_str().unwrap_or_default().to_owned() + more;
            call["function"]["arguments"] = json!(all);
        }
        if choice["finish_reason"].is_string() {
            reason = choice["finish_reason"].clone();
        }
    }
    // Without its end it must not look like a whole answer.
    if reason.is_null() {
        return Some(Err("the answer broke off".to_owned()));
    }
    let message = json!({ "content": text, "tool_calls": calls });
    Some(Ok(json!({ "choices": [{ "finish_reason": reason, "message": message }], "usage": usage })))
}

pub fn read(data: &Value) -> Reply {
    let choice = &data["choices"][0];
    let message = &choice["message"];
    let mut content = vec![];
    if let Some(text) = message["content"].as_str().filter(|t| !t.is_empty()) {
        content.push(text_block(text));
    }
    for call in message["tool_calls"].as_array().into_iter().flatten() {
        let function = &call["function"];
        let raw = &function["arguments"];
        let input = match raw.as_str().and_then(|text| parse_json(text).ok()) {
            Some((Value::Object(input), _)) => input,
            // The tool refuses this field, and the model sees what it did wrong.
            _ => Map::from_iter([("__invalid_json_arguments".to_owned(), raw.clone())]),
        };
        let id = call["id"].as_str().map_or_else(new_call_id, str::to_owned);
        content.push(tool_call(id, function["name"].as_str().unwrap_or_default(), input));
    }
    Reply {
        content,
        stop_reason: choice["finish_reason"].as_str().unwrap_or("unknown").to_owned(),
        usage: read_usage(&data["usage"], "prompt_tokens", "completion_tokens"),
    }
}
