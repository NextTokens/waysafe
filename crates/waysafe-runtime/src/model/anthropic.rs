//! The Anthropic Messages API.

use serde_json::{Map, Value, json};
use waysafe_core::types::ContentBlock;

use super::{Reply, Request, read_usage, text_block, tool_call};

pub fn body(request: &Request, max_tokens: u64) -> Value {
    let messages: Vec<Value> = request
        .messages
        .iter()
        .map(|m| json!({ "role": m.role, "content": m.content.iter().map(block).collect::<Vec<_>>() }))
        .collect();
    let mut body = json!({
        "model": request.model,
        "max_tokens": max_tokens,
        "system": request.system_prompt,
        "messages": messages,
    });
    if !request.tools.is_empty() {
        body["tools"] = request
            .tools
            .iter()
            .map(|t| json!({ "name": t.name, "description": t.description, "input_schema": t.input_schema }))
            .collect();
        body["tool_choice"] = json!({ "type": "auto" });
    }
    body
}

fn block(block: &ContentBlock) -> Value {
    match block {
        ContentBlock::Text { text, .. } => json!({ "type": "text", "text": text }),
        ContentBlock::ToolCall { id, name, input, .. } => {
            json!({ "type": "tool_use", "id": id, "name": name, "input": input })
        }
        ContentBlock::ToolResult { tool_call_id, content, is_error, .. } => {
            let mut result =
                json!({ "type": "tool_result", "tool_use_id": tool_call_id, "content": content });
            if *is_error == Some(true) {
                result["is_error"] = json!(true);
            }
            result
        }
    }
}

/// Blocks that ask for nothing, such as `thinking`, are left out.
pub fn read(data: &Value) -> Reply {
    let blocks = data["content"].as_array().into_iter().flatten();
    let content = blocks.filter_map(|block| match block["type"].as_str()? {
        "text" => Some(text_block(block["text"].as_str()?)),
        "tool_use" => {
            let input = block["input"].as_object().cloned().unwrap_or_else(Map::new);
            Some(tool_call(block["id"].as_str()?.to_owned(), block["name"].as_str()?, input))
        }
        _ => None,
    });
    Reply {
        content: content.collect(),
        stop_reason: data["stop_reason"].as_str().unwrap_or("unknown").to_owned(),
        usage: read_usage(&data["usage"], "input_tokens", "output_tokens"),
    }
}
