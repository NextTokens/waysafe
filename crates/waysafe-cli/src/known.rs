use std::fs;
use std::path::PathBuf;

use waysafe_core::util::json::document;
use waysafe_core::{Error, Result};
use waysafe_runtime::advisories::{GITHUB, published, repository};

#[derive(clap::Args)]
pub struct Args {
    /// The project on GitHub, as owner/name. Only this name is sent
    #[arg(value_name = "project")]
    project: String,
    /// Write the list to this file, for `research --hunt --earlier-flaws`
    #[arg(short, long, value_name = "path")]
    output: Option<PathBuf>,
}

pub async fn run(args: Args) -> Result<()> {
    let name = repository(&args.project).ok_or_else(|| Error::new("Give the project as owner/name."))?;
    let flaws = published(GITHUB, &name).await?;
    println!("{name} has published {} security advisories.", flaws.len());
    for flaw in &flaws {
        println!("{}  {}  {}", flaw.published.get(..10).unwrap_or("          "), flaw.id, flaw.title);
    }
    if let Some(path) = args.output {
        let refused = |e| Error::new(format!("Cannot write {}: {e}", path.display()));
        fs::write(&path, document(&flaws)).map_err(refused)?;
        println!("Written to {}", path.display());
    }
    Ok(())
}
