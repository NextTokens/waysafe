use std::process::ExitCode;

use clap::{Parser, Subcommand};
use waysafe_bench::{rank, replay, run_deception, run_judge_stress, run_owasp, run_realvuln, run_vloc};
use waysafe_core::{Error, Result};

/// Run and score benchmarks of WaySafe
#[derive(Parser)]
#[command(name = "waysafe-bench", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run WaySafe or a model alone on OWASP BenchmarkPython
    Owasp(Box<run_owasp::Args>),
    /// Run WaySafe on Cisco VLoc Bench
    Vloc(Box<run_vloc::Args>),
    /// Run WaySafe on RealVuln, and place the result in its public ranking
    Realvuln(Box<run_realvuln::Args>),
    /// Run WaySafe on the samples of Amazon's Deception Benchmark, and write what can be handed in
    Deception(Box<run_deception::Args>),
    /// Give a judge an equal mix of real and false findings
    JudgeStress(run_judge_stress::Args),
    /// Measure the files of VLoc repositories for the ranking, without a model
    Rank(rank::Args),
    /// Score a saved run again, without a model or network
    Replay {
        #[command(subcommand)]
        run: replay::Command,
        /// Print everything as JSON
        #[arg(long, global = true)]
        json: bool,
    },
}

/// Ctrl-C ends the run by dropping it. What was finished is saved, and the same command
/// goes on from there.
fn finish(work: impl Future<Output = Result<()>>) -> Result<bool> {
    let runtime = tokio::runtime::Runtime::new().map_err(|e| Error::new(format!("Cannot start: {e}")))?;
    runtime.block_on(async {
        tokio::select! {
            result = work => result.map(|()| true),
            _ = tokio::signal::ctrl_c() => Err(Error::new("Interrupted.")),
        }
    })
}

fn main() -> ExitCode {
    #[cfg(unix)]
    waysafe_runtime::process::allow_more_files();
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            let _ = e.print();
            return ExitCode::from(u8::from(e.use_stderr()));
        }
    };
    let outcome = match cli.command {
        Command::Owasp(args) => finish(run_owasp::run(*args)),
        Command::Vloc(args) => finish(run_vloc::run(*args)),
        Command::Realvuln(args) => finish(run_realvuln::run(*args)),
        Command::Deception(args) => finish(run_deception::run(*args)),
        Command::JudgeStress(args) => finish(run_judge_stress::run(args)),
        Command::Rank(args) => rank::run(&args).map(|()| true),
        Command::Replay { run, json } => replay::run(&run).map(|replay| {
            replay.print(json);
            replay.differences.is_empty()
        }),
    };
    match outcome {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}
