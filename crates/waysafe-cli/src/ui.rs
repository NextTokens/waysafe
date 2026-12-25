use std::path::PathBuf;

use waysafe_core::{Error, Result};
use waysafe_desk::Desk;
use waysafe_desk::runs::Programs;

#[derive(clap::Args)]
pub struct Args {
    /// Where settings and results are kept
    #[arg(long, value_name = "directory")]
    data: Option<PathBuf>,
    /// Port on this computer
    #[arg(long, value_name = "number", default_value_t = 4646)]
    port: u16,
    /// Also show the test results in this folder. Can be repeated
    #[arg(long, value_name = "directory")]
    results: Vec<PathBuf>,
    /// Let other devices in your own network open the page too, with its link. The connection is
    /// not encrypted. `"lan": true` in settings.json does the same at every start
    #[arg(long)]
    lan: bool,
    /// Do not open the browser
    #[arg(long)]
    no_open: bool,
}

fn usual_folder() -> Result<PathBuf> {
    let from = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    let base = if cfg!(windows) {
        from("LOCALAPPDATA")
    } else {
        from("XDG_DATA_HOME").or_else(|| from("HOME").map(|home| home.join(".local/share")))
    };
    base.map(|base| base.join("waysafe"))
        .ok_or_else(|| Error::new("Say where to keep results: --data <directory>"))
}

pub async fn run(args: Args) -> Result<()> {
    let data = args.data.map_or_else(usual_folder, Ok)?;
    let data = std::path::absolute(&data).map_err(|e| Error::new(format!("Cannot use this folder: {e}")))?;
    let waysafe =
        std::env::current_exe().map_err(|e| Error::new(format!("Cannot find this program: {e}")))?;
    let bench = waysafe.with_file_name(format!("waysafe-bench{}", std::env::consts::EXE_SUFFIX));
    let programs = Programs { bench: bench.is_file().then_some(bench), waysafe };
    let desk = Desk::start(&data, programs, args.port, args.results, args.lan).await?;
    let others = &desk.links_from_outside;
    let only = if others.is_empty() { ", only on this computer" } else { "" };
    println!("WaySafe is open at this address{only}:\n\n  {}\n", desk.link);
    if !others.is_empty() {
        println!("On other devices in your network:\n\n  {}\n", others.join("\n  "));
        println!(
            "Whoever has such a link can use WaySafe and its keys. The connection is not encrypted, so use it only in a network that you trust.\n"
        );
    }
    println!(
        "Settings and results: {}\nTo close it, press Ctrl-C. A running test keeps what it has finished.",
        data.display()
    );
    if !args.no_open {
        open(&desk.link);
    }
    stop_signal().await;
    println!("Closing…");
    desk.close().await;
    Ok(())
}

async fn stop_signal() {
    #[cfg(unix)]
    if let Ok(mut end) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = end.recv() => {}
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// If there is no browser, the link is on the screen.
fn open(link: &str) {
    let (program, first) = if cfg!(windows) {
        ("rundll32", Some("url.dll,FileProtocolHandler"))
    } else if cfg!(target_os = "macos") {
        ("open", None)
    } else {
        ("xdg-open", None)
    };
    let quiet = std::process::Stdio::null;
    let mut command = std::process::Command::new(program);
    let _ = command.args(first).arg(link).stdin(quiet()).stdout(quiet()).stderr(quiet()).spawn();
}
