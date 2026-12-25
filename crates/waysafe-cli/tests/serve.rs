//! `waysafe serve` as a process: start, health, signals, and refusing to start.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn start(folder: &Path, env: &[(&str, &str)]) -> Child {
    Command::new(env!("CARGO_BIN_EXE_waysafe"))
        .arg("serve")
        .current_dir(folder)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap())
        .envs([("HOST", "127.0.0.1"), ("DATA_DIR", "data")])
        .envs(env.iter().copied())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// Ports are not 0 in the configuration, so take one that is free now.
fn free_port() -> String {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port().to_string()
}

#[test]
fn runs_until_a_signal() {
    for signal in ["TERM", "INT"] {
        let folder = tempfile::tempdir().unwrap();
        let port = free_port();
        let mut child = start(
            folder.path(),
            &[("PORT", &port), ("OPENAI_API_KEY", "secret-key"), ("ADMIN_API_KEY", "secret-admin")],
        );
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut lines = vec![];
        while lines.len() < 6 {
            let mut line = String::new();
            assert!(out.read_line(&mut line).unwrap() > 0, "it has ended: {lines:?}");
            lines.push(line.trim_end().to_owned());
        }
        assert_eq!(lines[..5], [
            format!("WaySafe trial service listening on http://127.0.0.1:{port} (env=development)"),
            "Provider/model: openai/gpt-4.1-mini (judge: openai/gpt-4.1-mini)".to_owned(),
            "Trial guardrails: max 40 scans/day, max 150 files, max 24.4 MB repo (50 MB unpacked), concurrency 2, queue cap 10".to_owned(),
            "Token/wall caps: 600,000 shared tokens (researcher 390,000, max 5 judged findings), 6 min wall clock, 72h report TTL".to_owned(),
            "Proxy/captcha: trustProxyHops=1, turnstile=disabled".to_owned(),
        ]);
        let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        stream.write_all(b"GET /health HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n").unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        assert!(answer.ends_with(r#"{"ok":true,"configured":true}"#), "{answer}");

        let health = |port: &str| {
            let mut command = Command::new(env!("CARGO_BIN_EXE_waysafe"));
            command.arg("health").env("PORT", port).stderr(Stdio::null()).status().unwrap().code()
        };
        assert_eq!((health(&port), health(&free_port())), (Some(0), Some(1)));

        let started = Instant::now();
        assert!(
            Command::new("sh")
                .args(["-c", &format!("kill -s {signal} {}", child.id())])
                .status()
                .unwrap()
                .success()
        );
        assert!(child.wait().unwrap().success());
        assert!(started.elapsed() < Duration::from_secs(4));
        let mut rest = String::new();
        out.read_to_string(&mut rest).unwrap();
        assert_eq!(rest, format!("Received SIG{signal}; shutting down gracefully.\n"));
        assert!(folder.path().join("data/service-state.json").is_file());
        assert!(!lines.concat().contains("secret-"));
    }
}

#[test]
fn refuses_to_start() {
    let folder = tempfile::tempdir().unwrap();
    let secret = "0123456789abcdef0123456789abcdef";
    std::fs::create_dir(folder.path().join("bad")).unwrap();
    std::fs::write(folder.path().join("bad/service-state.json"), "{").unwrap();
    for (env, why) in [
        (vec![("WAYSAFE_ENV", "production")], "COOKIE_SECRET must be set"),
        (vec![("WAYSAFE_ENV", "production"), ("COOKIE_SECRET", secret)], "Is the volume missing?"),
        (vec![("DATA_DIR", "bad")], "not valid JSON"),
        (vec![("WAYSAFE_PROVIDER", "x")], "Invalid WAYSAFE_PROVIDER \"x\"."),
        (vec![("WAYSAFE_API_KEY", "k"), ("WAYSAFE_JUDGE_PROVIDER", "gemini")], "GEMINI_API_KEY is required."),
        (vec![("HOST", "192.0.2.1")], "Cannot listen on"),
    ] {
        let out = start(folder.path(), &env).wait_with_output().unwrap();
        let text = String::from_utf8(out.stderr).unwrap();
        assert!(text.starts_with("Error: ") && text.contains(why), "{text}");
        assert_eq!(out.status.code(), Some(1));
    }
}
