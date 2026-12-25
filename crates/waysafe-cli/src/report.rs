use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::{Subcommand, ValueEnum};
use serde_json::{Value, json};
use waysafe_core::documents::{self, Document};
use waysafe_core::report::{ReportView, render_markdown, render_sarif};
use waysafe_core::util::json;

use crate::Outcome;

#[derive(Subcommand)]
pub enum Command {
    /// Print a saved report as Markdown
    Show {
        /// A report JSON file
        file: PathBuf,
    },
    /// Write a saved report in another format, to a new file
    Convert {
        /// A report JSON file
        file: PathBuf,
        #[arg(long, value_enum)]
        to: Format,
        /// Where to write. The file must not exist yet
        #[arg(long)]
        output: PathBuf,
        /// SARIF only: keep findings that are validated or confirmed by the judge
        #[arg(long)]
        confirmed_only: bool,
    },
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
pub enum Format {
    Markdown,
    Sarif,
}

pub fn run(command: Command) -> Outcome {
    match command {
        Command::Show { file } => {
            let text = with_report(&file, |report| render_markdown(report))?;
            match io::stdout().write_all(text.as_bytes()) {
                // `waysafe report show … | head` is not an error.
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
                done => Ok(done?),
            }
        }
        Command::Convert { file, to, output, confirmed_only } => {
            if confirmed_only && to != Format::Sarif {
                return Err("--confirmed-only applies to SARIF output only.".into());
            }
            let text = with_report(&file, |report| match to {
                Format::Markdown => render_markdown(report),
                Format::Sarif => json::document(&render_sarif(report, confirmed_only)),
            })?;
            let mut out = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&output)
                .map_err(|e| format!("Cannot create {}: {e}", output.display()))?;
            out.write_all(text.as_bytes())?;
            println!("{}", json::pretty(&summary(&file, &output)));
            Ok(())
        }
    }
}

fn summary(file: &Path, output: &Path) -> Value {
    json!({ "report": file.display().to_string(), "written": output.display().to_string() })
}

fn with_report(
    file: &Path,
    render: impl FnOnce(ReportView) -> String,
) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = fs::read(file).map_err(|e| format!("Cannot read {}: {e}", file.display()))?;
    let opened = documents::open(&String::from_utf8_lossy(&bytes))
        .map_err(|e| format!("Cannot open {}: {e}", file.display()))?;
    for warning in &opened.warnings {
        eprintln!("Warning: {warning}");
    }
    match &opened.document {
        Document::Report(report) => Ok(render((&**report).into())),
        Document::ReportV1(report) => {
            eprintln!("Warning: this report uses schema 1.0, which has no run status and no file manifest.");
            Ok(render((&**report).into()))
        }
        other => Err(format!("{} is a {}, not a report.", file.display(), other.kind()).into()),
    }
}
