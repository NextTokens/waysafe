//! Which service gets the source excerpts and the key.

use std::net::IpAddr;

use url::{Host, Url};
use waysafe_core::{Error, Result};

use super::http::{Api, HttpProvider};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderName {
    Anthropic,
    AnthropicCompatible,
    OpenAi,
    OpenAiCompatible,
    Gemini,
}

impl ProviderName {
    pub const ALL: [Self; 5] =
        [Self::Anthropic, Self::AnthropicCompatible, Self::OpenAi, Self::OpenAiCompatible, Self::Gemini];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::AnthropicCompatible => "anthropic-compatible",
            Self::OpenAi => "openai",
            Self::OpenAiCompatible => "openai-compatible",
            Self::Gemini => "gemini",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == name)
    }

    /// The API, its default address, and the variables that override address and key.
    fn defaults(self) -> (Api, &'static str, &'static str, &'static str) {
        match self {
            Self::Anthropic | Self::AnthropicCompatible => {
                (Api::Anthropic, "https://api.anthropic.com", "ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY")
            }
            Self::OpenAi | Self::OpenAiCompatible => {
                (Api::OpenAi, "https://api.openai.com/v1", "OPENAI_BASE_URL", "OPENAI_API_KEY")
            }
            Self::Gemini => (
                Api::Gemini,
                "https://generativelanguage.googleapis.com/v1beta",
                "GEMINI_BASE_URL",
                "GEMINI_API_KEY",
            ),
        }
    }
}

/// How much a model thinks before it answers. That costs as much as the answer itself, and is
/// often most of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reasoning {
    Low,
    Medium,
    High,
}

impl Reasoning {
    pub const ALL: [Self; 3] = [Self::Low, Self::Medium, Self::High];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    pub fn parse(name: &str) -> Result<Self> {
        let level = Self::ALL.into_iter().find(|level| level.as_str() == name);
        level.ok_or_else(|| Error::new("The reasoning must be one of: low, medium, high."))
    }
}

#[derive(Debug, Clone)]
pub struct EndpointOptions {
    pub provider: ProviderName,
    pub api_key: Option<String>,
    pub base_url: Option<String>,
    pub allow_insecure_http: bool,
    /// The service's own choice without it.
    pub reasoning: Option<Reasoning>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub provider: ProviderName,
    pub base_url: String,
    /// With the port, unless it is the usual one.
    pub host: String,
    pub insecure_http: bool,
    /// On this computer.
    pub is_local: bool,
}

impl Endpoint {
    pub fn protocol(&self) -> &'static str {
        if self.insecure_http { "http:" } else { "https:" }
    }
}

/// The variable with the workspace. Anthropic wants one in each request if the key is for a whole
/// organization.
pub const WORKSPACE: &str = "ANTHROPIC_WORKSPACE_ID";

/// Reads environment variables. Tests pass their own.
pub type Environment<'a> = &'a dyn Fn(&str) -> Option<String>;

pub fn process_environment(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// Plain HTTP would show source and key to the network, so it needs explicit consent.
pub fn resolve(options: &EndpointOptions, env: Environment) -> Result<Endpoint> {
    let (_, default, url_variable, _) = options.provider.defaults();
    let base_url =
        options.base_url.clone().or_else(|| env(url_variable)).unwrap_or_else(|| default.to_owned());
    let fail = |text: String| Err(Error::new(text));
    let Ok(parsed) = Url::parse(&base_url) else {
        return fail(format!("Provider base URL is not a valid URL: {base_url}"));
    };
    let insecure_http = match parsed.scheme() {
        "https" => false,
        "http" => true,
        _ => return fail(format!("Provider base URL must use http or https: {base_url}")),
    };
    if insecure_http && !options.allow_insecure_http {
        return fail(format!(
            "Provider base URL uses plain HTTP ({base_url}). Source excerpts and the API key would be sent unencrypted. Pass --allow-insecure-http-base-url to accept this explicitly."
        ));
    }
    let host = parsed.host_str().unwrap_or_default();
    Ok(Endpoint {
        provider: options.provider,
        host: parsed.port().map_or_else(|| host.to_owned(), |port| format!("{host}:{port}")),
        insecure_http,
        is_local: match parsed.host() {
            Some(Host::Domain(name)) => name == "localhost",
            Some(Host::Ipv4(ip)) => IpAddr::from(ip).is_loopback(),
            Some(Host::Ipv6(ip)) => IpAddr::from(ip).is_loopback(),
            None => false,
        },
        base_url,
    })
}

/// Only a local server that imitates another service can do without a key.
pub fn connect(options: &EndpointOptions, env: Environment) -> Result<HttpProvider> {
    let endpoint = resolve(options, env)?;
    let (api, _, _, key_variable) = options.provider.defaults();
    let imitates =
        matches!(options.provider, ProviderName::AnthropicCompatible | ProviderName::OpenAiCompatible);
    let key = options.api_key.clone().or_else(|| env(key_variable)).filter(|key| !key.is_empty());
    let mut provider = match key {
        Some(key) => HttpProvider::new(api, key, endpoint.base_url),
        None if imitates && endpoint.is_local => {
            HttpProvider::new(api, "local-no-key".to_owned(), endpoint.base_url)
        }
        None => Err(Error::new(match api {
            Api::Anthropic => "ANTHROPIC_API_KEY is required.",
            Api::OpenAi => "An OpenAI-compatible API key is required.",
            Api::Gemini => "GEMINI_API_KEY is required.",
        })),
    }?;
    provider.reasoning = options.reasoning;
    if options.provider == ProviderName::Anthropic {
        provider.workspace = env(WORKSPACE).filter(|id| !id.is_empty());
    }
    Ok(provider)
}
