//! Talking to a model: what is sent, what comes back, and what the model may do.

pub mod agent_loop;
mod anthropic;
pub mod endpoint;
mod gemini;
pub mod http;
mod openai;
pub mod profile;
pub mod saved;
pub mod schema;
pub mod tools;
pub mod verifier;
mod window;

use std::pin::Pin;

use serde_json::Value;
use waysafe_core::types::{ContentBlock, ModelMessage};

pub use window::trim as trim_window;

pub type Pending<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, PartialEq)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

#[derive(Debug, Clone)]
pub struct Request {
    pub model: String,
    pub system_prompt: String,
    pub messages: Vec<ModelMessage>,
    pub tools: Vec<ToolDefinition>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Usage {
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Reply {
    pub content: Vec<ContentBlock>,
    pub stop_reason: String,
    pub usage: Option<Usage>,
}

/// A model service. The error is text for the user. Dropping the future cancels the call.
pub trait Provider: Send + Sync {
    fn name(&self) -> &str;
    fn complete<'a>(&'a self, request: &'a Request) -> Pending<'a, Result<Reply, String>>;
}

pub(crate) fn text_block(text: impl Into<String>) -> ContentBlock {
    ContentBlock::Text { text: text.into(), extra: Default::default() }
}

pub(crate) fn tool_call(id: String, name: &str, input: serde_json::Map<String, Value>) -> ContentBlock {
    ContentBlock::ToolCall { id, name: name.to_owned(), input, extra: Default::default() }
}

/// An ID for a call that the service left without one.
fn new_call_id() -> String {
    format!("call-{}", uuid::Uuid::new_v4().simple())
}

fn read_usage(usage: &Value, input: &str, output: &str) -> Option<Usage> {
    let count = |key: &str| usage[key].as_u64().or_else(|| usage[key].as_f64().map(|n| n as u64));
    usage.is_object().then(|| Usage { input_tokens: count(input), output_tokens: count(output) })
}
