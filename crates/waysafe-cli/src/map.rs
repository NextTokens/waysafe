use waysafe_core::{Error, Result, inventory, paths};
use waysafe_runtime::ranking::map;

#[derive(clap::Args)]
pub struct Args {
    /// Local source directory to look at
    target: String,
    /// Kinds of weakness, as CWE numbers. All kinds without it
    #[arg(long, value_name = "list", value_delimiter = ',', value_parser = cwe)]
    pub cwe: Vec<u32>,
}

/// `22`, `CWE-22` or `cwe-22`.
pub fn cwe(raw: &str) -> std::result::Result<u32, String> {
    let digits = raw.trim().to_ascii_uppercase();
    let digits = digits.strip_prefix("CWE-").unwrap_or(&digits);
    digits.parse().map_err(|_| "not a CWE number, such as CWE-22".to_owned())
}

pub fn run(args: &Args) -> Result<()> {
    let target = paths::validate_target(&args.target)?;
    let inventory = inventory::build(&target, 2 << 20)?;
    let map = map::draw(&inventory, &args.cwe);
    println!("{}", map.ok_or_else(|| Error::new("There is too little source code for a map."))?);
    Ok(())
}
