use waysafe_runtime::model::profile::{Profile, RESEARCHER, VERIFIER};
use waysafe_runtime::scanners::{JavaScript, Python, Semgrep};

const AGENTS: &[(&str, &str)] = &[
    (JavaScript::NAME, JavaScript::DESCRIPTION),
    (Python::NAME, Python::DESCRIPTION),
    (Semgrep::NAME, Semgrep::DESCRIPTION),
    (
        "independent-evidence-adjudicator",
        "Mandatory candidate filtering, snapshot evidence verification, and state transitions",
    ),
];

pub fn run() -> waysafe_core::Result<()> {
    for (name, description) in AGENTS {
        println!("{name}: {description}");
    }
    for name in [RESEARCHER, VERIFIER] {
        println!("{name}: {}", Profile::load(name)?.description);
    }
    Ok(())
}
