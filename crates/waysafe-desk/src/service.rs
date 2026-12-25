//! Asks a model service which models it has.

use std::time::Duration;

use reqwest::{Client, redirect};
use serde_json::Value;
use waysafe_core::{Error, Result};
use waysafe_runtime::model::endpoint::{EndpointOptions, ProviderName, resolve};
use waysafe_runtime::model::http::WORKSPACE_HEADER;

use crate::settings::Connection;

pub async fn models(
    service: &Connection,
    key: Option<String>,
    workspace: Option<String>,
) -> Result<Vec<String>> {
    service.check()?;
    let provider = ProviderName::parse(&service.provider).ok_or_else(|| Error::new("Unknown service."))?;
    let options = EndpointOptions {
        provider,
        api_key: None,
        base_url: service.base_url.clone(),
        allow_insecure_http: true,
        reasoning: None,
    };
    let base = resolve(&options, &|_| None)?.base_url;
    let base = base.trim_end_matches('/');
    let failed = |e: reqwest::Error| Error::new(format!("No answer: {}", e.without_url()));
    // A redirect could take the key elsewhere.
    let client =
        Client::builder().no_proxy().redirect(redirect::Policy::none()).timeout(Duration::from_secs(20));
    let client = client.build().map_err(failed)?;
    let key = key.unwrap_or_default();
    let request = match provider {
        ProviderName::Anthropic | ProviderName::AnthropicCompatible => {
            let request = client
                .get(format!("{base}/v1/models"))
                .header("x-api-key", &key)
                .header("anthropic-version", "2023-06-01");
            workspace.iter().fold(request, |request, id| request.header(WORKSPACE_HEADER, id))
        }
        ProviderName::Gemini => client.get(format!("{base}/models")).header("x-goog-api-key", &key),
        ProviderName::OpenAi | ProviderName::OpenAiCompatible => {
            let request = client.get(format!("{base}/models"));
            if key.is_empty() { request } else { request.bearer_auth(&key) }
        }
    };
    let answer = request.send().await.map_err(failed)?;
    let status = answer.status().as_u16();
    // Small servers often have no list. They are there all the same.
    if status == 404 && workspace.is_none() {
        return Ok(vec![]);
    }
    let text = answer.text().await.map_err(failed)?;
    if !(200..300).contains(&status) {
        if workspace.is_none() && text.contains(WORKSPACE_HEADER) {
            return Err(Error::new(
                "This key is for your whole organization, so Claude also needs the ID of a workspace. Copy it from platform.claude.com/settings/workspaces, and enter it here under \"Change\".",
            ));
        }
        let what = match status {
            401 | 403 => "The service refused the key".to_owned(),
            _ => format!("The service answered with status {status}"),
        };
        return Err(Error::new(what + &reason(&text, &key)));
    }
    let body: Value = serde_json::from_str(&text)
        .map_err(|_| Error::new("The service answers, but gives no list of models."))?;
    let list = body["data"].as_array().or(body["models"].as_array()).cloned().unwrap_or_default();
    let name = |m: &Value| {
        let name = m["id"].as_str().or(m["name"].as_str()).or(m.as_str())?;
        Some(name.strip_prefix("models/").unwrap_or(name).to_owned())
    };
    Ok(list.iter().filter_map(name).collect())
}

/// What the service itself says about a failure, as the end of a sentence.
fn reason(body: &str, key: &str) -> String {
    let body: Value = serde_json::from_str(body).unwrap_or_default();
    let said = body["error"]["message"].as_str().or(body["message"].as_str()).unwrap_or_default();
    let said = if key.is_empty() { said.to_owned() } else { said.replace(key, "…") };
    let said: String = said.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(400).collect();
    if said.is_empty() { ".".to_owned() } else { format!(": {said}") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_what_the_service_says_without_the_key() {
        let body = r#"{"type": "error", "error": {"message": "The key sk-1 needs\n  a workspace."}}"#;
        assert_eq!(reason(body, "sk-1"), ": The key … needs a workspace.");
        assert_eq!(reason(r#"{"message": "Out of order."}"#, ""), ": Out of order.");
        assert_eq!(reason("<html>", "sk-1"), ".");
    }
}
