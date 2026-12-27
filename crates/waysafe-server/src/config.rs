//! Settings from environment variables. An empty value counts as not set. Values are never printed.

use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;
use waysafe_core::util::number::parse_int;
use waysafe_core::util::text::trim_space;
use waysafe_core::{Error, Result, paths};
use waysafe_runtime::ScanOptions;
use waysafe_runtime::model::endpoint::{EndpointOptions, Environment, ProviderName};
use waysafe_runtime::model::profile::Limits;
use waysafe_runtime::research::{JudgeOptions, Providers, ResearchOptions};

pub const DATA_FOLDER: &str = ".waysafe-data";

/// Not `Debug`, because it holds secrets.
#[derive(Clone)]
pub struct Config {
    pub is_production: bool,
    pub host: String,
    pub port: u16,
    pub data_dir: String,
    pub may_create_state: bool,
    pub public_base_url: Option<String>,
    pub trust_proxy_hops: usize,
    pub provider: ProviderName,
    pub model: String,
    pub base_url: Option<String>,
    pub api_key: Option<String>,
    pub judge_enabled: bool,
    pub judge_provider: Option<ProviderName>,
    pub judge_model: Option<String>,
    pub judge_base_url: Option<String>,
    pub judge_api_key: Option<String>,
    pub python_command: String,
    pub semgrep_config: Option<String>,
    pub allow_insecure_http: bool,
    pub max_repo_kb: u64,
    pub max_clone_bytes: u64,
    pub max_manifest_files: u64,
    pub max_file_bytes: u64,
    pub max_concurrent_scans: usize,
    pub max_queued_scans: usize,
    pub max_daily_trial_scans: u64,
    pub max_waitlist_entries: usize,
    pub trial_max_turns: u64,
    pub trial_max_tool_calls: u64,
    /// For researcher and judge together.
    pub trial_max_total_tokens: u64,
    pub trial_researcher_max_tokens: u64,
    pub trial_max_wall_minutes: u64,
    pub trial_max_judged_findings: usize,
    pub report_ttl_hours: u64,
    pub cookie_secret: Option<String>,
    pub admin_api_key: Option<String>,
    pub github_token: Option<String>,
    pub turnstile_site_key: Option<String>,
    pub turnstile_secret_key: Option<String>,
    /// How long running scans get to finish when the service is told to stop.
    pub shutdown_grace: Duration,
}

impl Config {
    pub fn load(env: Environment) -> Result<Self> {
        let get = |name: &str| env(name).filter(|value| !value.is_empty());
        let value = |name: &str| get(&format!("WAYSAFE_{name}"));
        let model =
            value("MODEL").or_else(|| get("OPENAI_MODEL")).unwrap_or_else(|| "gpt-4.1-mini".to_owned());
        let base_url = value("BASE_URL");
        let own_key = value("API_KEY");
        let judge_enabled = value("JUDGE").as_deref() != Some("false");
        let judge_model = value("JUDGE_MODEL").or_else(|| judge_enabled.then(|| model.clone()));
        let judge_base_url = value("JUDGE_BASE_URL");
        let judge_own_key = value("JUDGE_API_KEY");
        let provider = |name: &str| {
            let parse = |text: String| {
                ProviderName::parse(&text)
                    .ok_or_else(|| Error::new(format!("Invalid WAYSAFE_{name} \"{text}\".")))
            };
            value(name).map(parse).transpose()
        };
        let main_provider = provider("PROVIDER")?.unwrap_or(ProviderName::OpenAi);
        let judge_provider = provider("JUDGE_PROVIDER")?;

        let is_production = value("ENV").as_deref() == Some("production");
        let secret = |name: &str| get(name).map(|v| trim_space(&v).to_owned()).filter(|v| !v.is_empty());
        let cookie_secret = secret("COOKIE_SECRET");
        let is_weak =
            cookie_secret.as_ref().is_none_or(|s| s.encode_utf16().count() < 32 || is_placeholder(s));
        if is_production && is_weak {
            return Err(Error::new(
                "COOKIE_SECRET must be set to a non-placeholder secret of at least 32 characters in production.",
            ));
        }
        if cookie_secret.as_deref().is_some_and(is_placeholder) {
            return Err(Error::new("COOKIE_SECRET appears to be an example placeholder; set a real secret."));
        }
        let admin_api_key = secret("ADMIN_API_KEY");
        if let Some(key) = &admin_api_key
            && (is_placeholder(key) || (is_production && key.encode_utf16().count() < 24))
        {
            return Err(Error::new(
                "ADMIN_API_KEY must be a non-placeholder secret of at least 24 characters in production.",
            ));
        }

        let whole = |name: &str, min: f64, default: u64| {
            let number = get(name).map(|value| parse_int(&value)).filter(|n| n.is_finite() && *n >= min);
            number.map_or(default, |n| n as u64)
        };
        let count = |name: &str, default: u64| whole(name, 1.0, default);
        let provider_key = |provider: ProviderName| match provider {
            ProviderName::Anthropic | ProviderName::AnthropicCompatible => get("ANTHROPIC_API_KEY"),
            ProviderName::Gemini => get("GEMINI_API_KEY"),
            ProviderName::OpenAi | ProviderName::OpenAiCompatible => get("OPENAI_API_KEY"),
        };
        let trial_max_total_tokens = count("TRIAL_MAX_TOTAL_TOKENS", 600_000);
        let data_dir = get("DATA_DIR").unwrap_or_else(|| DATA_FOLDER.to_owned());
        Ok(Self {
            is_production,
            host: get("HOST").unwrap_or_else(|| "0.0.0.0".to_owned()),
            port: u16::try_from(count("PORT", 3000)).map_err(|_| Error::new("PORT must be below 65536."))?,
            data_dir: paths::absolute(&data_dir)?,
            may_create_state: !is_production || get("WAYSAFE_CREATE_STATE").as_deref() == Some("true"),
            public_base_url: get("PUBLIC_BASE_URL")
                .map(|url| url.strip_suffix('/').map(str::to_owned).unwrap_or(url)),
            trust_proxy_hops: whole("TRUST_PROXY_HOPS", 0.0, 1) as usize,
            provider: main_provider,
            model,
            base_url,
            api_key: own_key.or_else(|| provider_key(main_provider)),
            judge_enabled,
            judge_provider,
            judge_model,
            judge_base_url,
            judge_api_key: judge_own_key.or_else(|| provider_key(judge_provider?)),
            python_command: get("PYTHON_COMMAND")
                .unwrap_or_else(|| if cfg!(windows) { "py" } else { "python3" }.to_owned()),
            semgrep_config: get("SEMGREP_CONFIG").map(|path| paths::absolute(&path)).transpose()?,
            allow_insecure_http: get("ALLOW_INSECURE_HTTP").as_deref() == Some("true"),
            max_repo_kb: count("MAX_REPO_KB", 25_000),
            max_clone_bytes: count("MAX_CLONE_MB", 50).saturating_mul(1 << 20),
            max_manifest_files: count("MAX_MANIFEST_FILES", 150),
            max_file_bytes: count("MAX_FILE_BYTES", 512 * 1024),
            max_concurrent_scans: count("MAX_CONCURRENT_SCANS", 2) as usize,
            max_queued_scans: count("MAX_QUEUED_SCANS", 10) as usize,
            max_daily_trial_scans: count("MAX_DAILY_TRIAL_SCANS", 40),
            max_waitlist_entries: count("MAX_WAITLIST_ENTRIES", 10_000) as usize,
            trial_max_turns: count("TRIAL_MAX_TURNS", 14),
            trial_max_tool_calls: count("TRIAL_MAX_TOOL_CALLS", 90),
            trial_max_total_tokens,
            trial_researcher_max_tokens: count(
                "TRIAL_RESEARCHER_MAX_TOKENS",
                (trial_max_total_tokens as f64 * 0.65) as u64,
            )
            .min(trial_max_total_tokens),
            trial_max_wall_minutes: count("TRIAL_MAX_WALL_MINUTES", 6),
            trial_max_judged_findings: count("TRIAL_MAX_JUDGED_FINDINGS", 5) as usize,
            report_ttl_hours: count("REPORT_TTL_HOURS", 72),
            cookie_secret,
            admin_api_key,
            github_token: get("GITHUB_TOKEN"),
            turnstile_site_key: secret("TURNSTILE_SITE_KEY"),
            turnstile_secret_key: secret("TURNSTILE_SECRET_KEY"),
            shutdown_grace: Duration::from_secs(whole("WAYSAFE_SHUTDOWN_SECONDS", 0.0, 8)),
        })
    }

    /// Cookies only over HTTPS.
    pub fn uses_https(&self) -> bool {
        self.is_production || self.public_base_url.as_ref().is_some_and(|url| url.starts_with("https://"))
    }

    /// The limits of one trial. The researcher gets most of the time and tokens.
    pub fn research_options(&self, target: String, output_dir: String) -> ResearchOptions {
        let total_ms = self.trial_max_wall_minutes * 60_000;
        let share = |share: f64, min: u64| Some(((total_ms as f64 * share) as u64).max(min));
        ResearchOptions {
            wrap_up: Some(waysafe_runtime::research::WRAP_UP),
            map: None,
            review: None,
            scan: ScanOptions {
                target,
                output_dir,
                max_file_bytes: self.max_file_bytes,
                python_command: self.python_command.clone(),
                semgrep_config: self.semgrep_config.clone(),
                sarif: true,
                redact_tool_outputs: true,
                ..ScanOptions::default()
            },
            endpoint: EndpointOptions {
                provider: self.provider,
                api_key: self.api_key.clone(),
                base_url: self.base_url.clone(),
                allow_insecure_http: self.allow_insecure_http,
                reasoning: None,
            },
            model: self.model.clone(),
            agent: None,
            prompt: None,
            limits: Limits {
                max_turns: Some(self.trial_max_turns),
                max_tool_calls: Some(self.trial_max_tool_calls),
                max_total_tokens: Some(self.trial_researcher_max_tokens),
                max_wall_time_ms: share(0.65, 30_000),
            },
            judge: self.judge_enabled.then(|| JudgeOptions {
                provider: self.judge_provider,
                model: self.judge_model.clone(),
                base_url: self.judge_base_url.clone(),
                api_key: self.judge_api_key.clone(),
                reasoning: None,
                limits: Limits {
                    max_turns: Some(6),
                    max_tool_calls: Some(24),
                    max_total_tokens: Some(
                        (self.trial_max_total_tokens - self.trial_researcher_max_tokens).max(50_000),
                    ),
                    max_wall_time_ms: share(0.5, 20_000),
                },
                max_findings: Some(self.trial_max_judged_findings),
            }),
            second_judge: None,
            shared_max_total_tokens: Some(self.trial_max_total_tokens),
            total_wall_time: Some(Duration::from_millis(total_ms)),
        }
    }

    /// Finds a wrong address or a missing judge key now, not after a scan has paid for the
    /// researcher.
    pub fn check_models(&self, env: Environment) -> Result<()> {
        if self.api_key.is_some() {
            Providers::connect(&self.research_options(String::new(), String::new()), env)?;
        }
        Ok(())
    }
}

fn is_placeholder(secret: &str) -> bool {
    static PATTERN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new("(?i-u:replace-with|changeme|your-secret|example|placeholder)").expect("a valid pattern")
    });
    PATTERN.is_match(secret)
}
