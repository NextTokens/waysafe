//! Answers that a model gave to the questions of a review outside of a run. The judge
//! checks what they report, without a new review.

use std::collections::HashSet;
use std::path::Path;

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use waysafe_core::documents::parse_json;
use waysafe_core::types::Finding;
use waysafe_core::{Error, Result, inventory, paths};
use waysafe_runtime::ranking::project::Project;
use waysafe_runtime::review::{answered, claim, once};

use crate::runs::digest;
use crate::workspace::read;

/// What the judge gets to see after its first question, in bytes, if it asks for more.
const MORE: usize = 40_000;
/// Of source code and English, roughly.
const BYTES_PER_TOKEN: usize = 3;

#[derive(Debug, Clone, Deserialize)]
struct Answer {
    id: String,
    path: String,
    #[serde(default)]
    flaws: Vec<Value>,
    /// Two signs that there was no usable answer.
    #[serde(default)]
    error: Option<Value>,
    #[serde(default)]
    unreadable: Option<Value>,
}

#[derive(Debug)]
pub struct Answers {
    /// Changes with the file.
    pub digest: String,
    /// What was reported about each project: the file, and the flaws in it.
    projects: IndexMap<String, Vec<(String, Vec<Value>)>>,
}

/// What became of the reports about one project.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Reports {
    pub reports: u64,
    /// They name a file or a line that the project does not have.
    pub unusable: u64,
    /// Reports of the same kind about the same place count once. Each is judged.
    pub places: u64,
    /// The model declined to check them.
    pub declined: u64,
}

impl Answers {
    /// One JSON object in each line, with `id` (the project in the benchmark), `path` (the
    /// file that was asked about) and `flaws` (as a review answers).
    pub fn read(path: &Path) -> Result<Self> {
        let text = read(path)?;
        let mut projects: IndexMap<String, Vec<(String, Vec<Value>)>> = IndexMap::new();
        for (at, line) in text.lines().enumerate().filter(|(_, line)| !line.trim().is_empty()) {
            let refused =
                |e: String| Error::new(format!("Cannot use {}, line {}: {e}", path.display(), at + 1));
            let (value, _) = parse_json(line).map_err(|e| refused(e.to_string()))?;
            let answer: Answer = serde_json::from_value(value).map_err(|e| refused(e.to_string()))?;
            if answer.error.is_none() && answer.unreadable.is_none() && !answer.flaws.is_empty() {
                projects.entry(answer.id).or_default().push((answer.path, answer.flaws));
            }
        }
        if projects.is_empty() {
            return Err(Error::new(format!("{} reports no flaw.", path.display())));
        }
        Ok(Self { digest: digest([text.as_str()].into_iter()), projects })
    }

    /// The projects about which something was reported.
    pub fn ids(&self) -> HashSet<String> {
        self.projects.keys().cloned().collect()
    }

    pub fn about(&self, id: &str) -> Vec<(String, Vec<Value>)> {
        self.projects.get(id).cloned().unwrap_or_default()
    }
}

/// The reports as findings in the code of this project.
pub fn findings(project: &Project, said: &[(String, Vec<Value>)]) -> (Vec<Finding>, Reports) {
    let all: Vec<Finding> = said.iter().flat_map(|(path, flaws)| answered(project, path, flaws)).collect();
    let reports = said.iter().map(|(_, flaws)| flaws.len()).sum::<usize>();
    let unusable = reports - all.len();
    let places = once(all);
    let facts = Reports {
        reports: reports as u64,
        unusable: unusable as u64,
        places: places.len() as u64,
        declined: 0,
    };
    (places, facts)
}

pub fn project(folder: &Path, max_file_bytes: u64) -> Result<Project> {
    Ok(Project::read(&inventory::build(&paths::plain(&folder.to_string_lossy()), max_file_bytes)?, &[]))
}

/// About how many tokens the judge reads: with one question for each finding, and if it
/// wants to see more every time.
pub fn size(project: &Project, weakness: &str, findings: &[Finding]) -> (usize, usize) {
    let sizes = findings.iter().filter_map(|f| claim(project, weakness, f)).map(|(_, text)| text.len());
    let (mut least, mut most) = (0, 0);
    for size in sizes {
        least += size;
        most += 2 * size + MORE;
    }
    (least / BYTES_PER_TOKEN, most / BYTES_PER_TOKEN)
}
