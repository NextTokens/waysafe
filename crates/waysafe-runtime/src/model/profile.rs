//! The built-in model agents: their instructions, tools and limits.

use std::time::Duration;

use serde::Deserialize;
use waysafe_core::{Error, Result};

const PROFILES: &str = include_str!("../../assets/model-agents.json");

/// Raise this with every change to a text that a model reads, so that results can be told
/// apart.
pub const PROMPT_VERSION: &str = "8";

pub const RESEARCHER: &str = "security-researcher";
pub const VERIFIER: &str = "redteam-verifier";

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Profile {
    #[serde(skip)]
    pub id: String,
    #[serde(rename = "role")]
    _role: String,
    pub description: String,
    /// IDs of the tools it may use.
    pub capabilities: Vec<String>,
    pub budgets: Budgets,
    pub system_prompt: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Budgets {
    pub max_steps: u64,
    pub max_context_chars: usize,
    pub max_action_calls: u64,
    pub max_total_tokens: u64,
    pub max_wall_time_ms: u64,
}

/// Limits for one run in place of those in the profile.
#[derive(Debug, Clone, Copy, Default)]
pub struct Limits {
    pub max_turns: Option<u64>,
    pub max_tool_calls: Option<u64>,
    pub max_total_tokens: Option<u64>,
    pub max_wall_time_ms: Option<u64>,
}

impl Profile {
    pub fn load(id: &str) -> Result<Self> {
        let mut profiles: indexmap::IndexMap<String, Self> =
            serde_json::from_str(PROFILES).expect("the built-in profiles are valid");
        let profile = profiles.shift_remove(id);
        let profile = profile.ok_or_else(|| Error::new(format!("Unknown model agent profile: {id}")))?;
        Ok(Self { id: id.to_owned(), ..profile })
    }

    pub fn with_limits(mut self, limits: &Limits) -> Self {
        let budgets = &mut self.budgets;
        for (own, limit) in [
            (&mut budgets.max_steps, limits.max_turns),
            (&mut budgets.max_action_calls, limits.max_tool_calls),
            (&mut budgets.max_total_tokens, limits.max_total_tokens),
            (&mut budgets.max_wall_time_ms, limits.max_wall_time_ms),
        ] {
            *own = limit.unwrap_or(*own);
        }
        self
    }
}

impl Budgets {
    pub fn max_wall_time(&self) -> Duration {
        Duration::from_millis(self.max_wall_time_ms)
    }
}
