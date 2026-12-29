mod action;
mod agents;
mod case;
mod known;
mod map;
mod report;
mod research;
mod scan;
mod serve;
mod ui;

use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "waysafe",
    version,
    args_override_self = true,
    about = "Evidence-gated vulnerability research for authorized source code"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a source directory without a model
    #[command(args_override_self = true)]
    Scan(scan::SourceArgs),
    /// Show where weaknesses are most likely in a source directory, without a model
    #[command(args_override_self = true)]
    Map(map::Args),
    /// Let a model look for vulnerabilities in a source directory
    #[command(args_override_self = true)]
    Research(Box<research::Args>),
    /// Ask GitHub which flaws of a project are published already
    #[command(args_override_self = true)]
    Known(known::Args),
    /// Manage the research case review queue
    #[command(subcommand)]
    Case(case::Command),
    /// Run an approved reproducer twice, optionally comparing a third run with a control
    #[command(args_override_self = true)]
    Reproduce(case::ReproduceArgs),
    /// Open the control page: check projects, run tests and see the results in a browser
    #[command(args_override_self = true)]
    Ui(ui::Args),
    /// Run the hosted trial. Its settings are environment variables
    Serve,
    /// Ask the service on this computer whether it is running. For container health checks
    Health,
    /// Check a project as a step of GitHub Actions. Its settings are environment variables
    Action,
    /// List the scanners and model agents
    Agents,
    /// Read saved reports. Never changes them
    #[command(subcommand)]
    Report(report::Command),
}

type Outcome = Result<(), Box<dyn std::error::Error>>;

/// Ctrl-C ends the command by dropping it, which also ends every program it started. They
/// are in groups of their own and do not get the signal from the terminal.
fn finish(work: impl Future<Output = waysafe_core::Result<()>>) -> Outcome {
    tokio::runtime::Runtime::new()?.block_on(async {
        tokio::select! {
            result = work => Ok(result?),
            _ = tokio::signal::ctrl_c() => Err("Interrupted.".into()),
        }
    })
}

fn run(command: Command) -> Outcome {
    match command {
        Command::Scan(args) => finish(scan::run(args)),
        Command::Map(args) => Ok(map::run(&args)?),
        Command::Research(args) => finish(research::run(*args)),
        Command::Known(args) => finish(known::run(args)),
        Command::Reproduce(args) => finish(case::run_reproduce(args)),
        Command::Case(command) => Ok(case::run(command)?),
        // It listens for Ctrl-C itself, to stop what it has started.
        Command::Ui(args) => Ok(tokio::runtime::Runtime::new()?.block_on(ui::run(args))?),
        Command::Serve => Ok(serve::run()?),
        Command::Health => Ok(serve::check_health()?),
        Command::Action => finish(action::run()),
        Command::Agents => Ok(agents::run()?),
        Command::Report(command) => report::run(command),
    }
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            let _ = e.print();
            // 1 for every kind of failure; clap would use 2 for a usage error.
            return ExitCode::from(u8::from(e.use_stderr()));
        }
    };
    match run(cli.command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}
