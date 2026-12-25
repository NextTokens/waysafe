use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use waysafe_core::util::number::{to_fixed, to_grouped};
use waysafe_core::{Error, Result};
use waysafe_runtime::model::endpoint::process_environment;
use waysafe_server::config::Config;
use waysafe_server::http::{Limits, Server};
use waysafe_server::outside::Internet;

pub fn run() -> Result<()> {
    let config = Config::load(&process_environment)?;
    config.check_models(&process_environment)?;
    let runtime = tokio::runtime::Runtime::new().map_err(|e| Error::new(format!("Cannot start: {e}")))?;
    let result = runtime.block_on(async {
        // Before anything else, so that no signal is missed.
        let mut signals = Signals::new()?;
        let outside = Arc::new(Internet::new(&config)?);
        let text = describe(&config);
        let server = Server::start(config, outside, Limits::default()).await?;
        println!("WaySafe trial service listening on http://{} {text}", server.address);
        let name = signals.next().await;
        println!("Received {name}; shutting down gracefully.");
        tokio::select! {
            () = server.stop() => Ok(()),
            name = signals.next() => Err(Error::new(format!("Received {name} again; stopped at once."))),
        }
    });
    // A scanner thread cannot be interrupted, and nobody waits for its result.
    runtime.shutdown_timeout(Duration::from_millis(500));
    result
}

/// Without a program such as curl, which the images do not have.
pub fn check_health() -> Result<()> {
    let port =
        process_environment("PORT").filter(|port| !port.is_empty()).unwrap_or_else(|| "3000".to_owned());
    let ask = || {
        let mut stream = TcpStream::connect(format!("127.0.0.1:{port}"))?;
        stream.set_read_timeout(Some(Duration::from_secs(4)))?;
        stream.write_all(b"GET /health HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer)?;
        Ok(answer)
    };
    let answer =
        ask().map_err(|e: std::io::Error| Error::new(format!("The service does not answer: {e}")))?;
    if answer.starts_with("HTTP/1.1 200 ") { Ok(()) } else { Err(Error::new("The service is not healthy.")) }
}

fn describe(c: &Config) -> String {
    let mode = if c.is_production { "production" } else { "development" };
    let judge = c.judge_enabled.then(|| {
        let provider = c.judge_provider.unwrap_or(c.provider).as_str();
        format!(" (judge: {provider}/{})", c.judge_model.as_ref().unwrap_or(&c.model))
    });
    let captcha = if c.turnstile_secret_key.is_some() { "enabled" } else { "disabled" };
    let grouped = |n: u64| to_grouped(n as f64);
    let mut lines = vec![
        format!("(env={mode})"),
        format!("Provider/model: {}/{}{}", c.provider.as_str(), c.model, judge.unwrap_or_default()),
        format!(
            "Trial guardrails: max {} scans/day, max {} files, max {} MB repo ({} MB unpacked), concurrency {}, queue cap {}",
            c.max_daily_trial_scans,
            c.max_manifest_files,
            to_fixed(c.max_repo_kb as f64 / 1024.0, 1),
            c.max_clone_bytes >> 20,
            c.max_concurrent_scans,
            c.max_queued_scans
        ),
        format!(
            "Token/wall caps: {} shared tokens (researcher {}, max {} judged findings), {} min wall clock, {}h report TTL",
            grouped(c.trial_max_total_tokens),
            grouped(c.trial_researcher_max_tokens),
            c.trial_max_judged_findings,
            c.trial_max_wall_minutes,
            c.report_ttl_hours
        ),
        format!("Proxy/captcha: trustProxyHops={}, turnstile={captcha}", c.trust_proxy_hops),
        format!("Data directory: {}", c.data_dir),
    ];
    if c.api_key.is_none() {
        lines.push("WARNING: API key environment variable is not set; POST /api/scans will return 503 until configured.".to_owned());
    }
    lines.join("\n")
}

#[cfg(unix)]
struct Signals([tokio::signal::unix::Signal; 2]);

#[cfg(unix)]
impl Signals {
    fn new() -> Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        let listen = |kind| signal(kind).map_err(|e| Error::new(format!("Cannot listen for signals: {e}")));
        Ok(Self([listen(SignalKind::interrupt())?, listen(SignalKind::terminate())?]))
    }

    async fn next(&mut self) -> &'static str {
        let [interrupt, terminate] = &mut self.0;
        tokio::select! {
            _ = interrupt.recv() => "SIGINT",
            _ = terminate.recv() => "SIGTERM",
        }
    }
}

#[cfg(not(unix))]
struct Signals;

#[cfg(not(unix))]
impl Signals {
    fn new() -> Result<Self> {
        Ok(Self)
    }

    async fn next(&mut self) -> &'static str {
        let _ = tokio::signal::ctrl_c().await;
        "SIGINT"
    }
}
