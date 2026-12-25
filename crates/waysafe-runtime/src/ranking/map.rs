//! The ranking as a text that a model gets before it starts.

use waysafe_core::types::Inventory;

use super::MeasuredPart;
use super::project::{File, Project};

/// Files with their functions. A changed file was among the first 20 in 91% of the check.
const DETAILED: usize = 20;
/// Files of which only the name is given.
const NAMED: usize = 20;
/// A model sees a smaller repository at a glance.
const FEWEST: usize = 6;
const PARTS: usize = 3;
const LINES: usize = 4;

const INTRODUCTION: &str = "[Map, made by WaySafe before you started and without a model. It orders the source files by how much their code has to do with the weakness in question: the operations it needs, input from outside, names, and how central a file is. Below each file are its most relevant functions, with their first and last line, and after the colon lines with such an operation. In tests, a file that had to be fixed was among the first 5 in seven of ten repositories and among the first 20 in nine of ten, so do not stop at the first ones. The map says where to look, not that something is wrong there: most places on it are fine. Read the listed functions of several files with one source:read_file call (`ranges`), judge what you see, and follow the code to where it leads.]";

/// None if there is too little code to need a map. `cwes` can be empty.
pub fn draw(inventory: &Inventory, cwes: &[u32]) -> Option<String> {
    let files = Project::read(inventory, cwes).files;
    if files.len() < FEWEST {
        return None;
    }
    let mut out = format!("{INTRODUCTION}\n");
    for (at, file) in files.iter().take(DETAILED).enumerate() {
        describe(&mut out, at + 1, file);
    }
    let rest: Vec<&str> = files.iter().skip(DETAILED).take(NAMED).map(|f| &*f.path).collect();
    if !rest.is_empty() {
        out.push_str(&format!("\nThen: {}\n", rest.join(", ")));
    }
    let left = files.len().saturating_sub(DETAILED + NAMED);
    if left > 0 {
        out.push_str(&format!("{left} more source files are not on the map.\n"));
    }
    Some(out)
}

/// The most likely files with some of their lines, and the names of as many others as fit
/// into `names` bytes, to choose from.
pub fn choices(project: &Project, detailed: usize, names: usize) -> (String, String) {
    let mut out = String::new();
    for (at, file) in project.files.iter().take(detailed).enumerate() {
        out.push_str(&format!("{}. {} ({} lines)\n", at + 1, file.path, file.lines.len()));
        let line = |number: usize| {
            let text = file.lines.get(number - 1).map_or("", |l| l.trim());
            format!("   {number}: {}\n", text.chars().take(SHOWN_CHARS).collect::<String>())
        };
        for part in file.parts.iter().filter(|p| p.function.is_some()).take(SHOWN_PARTS) {
            let first = part.function.as_ref().map_or(1, |f| f.first);
            out.push_str(&line(first));
            for number in part.operations.iter().filter(|n| **n != first).take(SHOWN_LINES) {
                out.push_str(&line(*number));
            }
        }
    }
    let mut rest = String::new();
    let others = project.files.get(detailed..).unwrap_or_default();
    for (at, file) in others.iter().enumerate() {
        if rest.len() + file.path.len() > names {
            rest.push_str(&format!("and {} more", others.len() - at));
            break;
        }
        rest.push_str(&format!("{}\n", file.path));
    }
    if !rest.is_empty() {
        rest = format!("Further files, only by name:\n{rest}\n");
    }
    (out, rest)
}

const SHOWN_PARTS: usize = 4;
const SHOWN_LINES: usize = 2;
const SHOWN_CHARS: usize = 120;

fn describe(out: &mut String, place: usize, file: &File) {
    out.push_str(&format!(
        "\n{place}. {} ({} lines)\n",
        file.path,
        file.lines.len() - usize::from(file.lines.last().is_some_and(String::is_empty))
    ));
    let is_useful = |p: &&MeasuredPart| p.function.is_some() || !p.operations.is_empty();
    for part in file.parts.iter().filter(is_useful).take(PARTS) {
        let name = part.function.as_ref().map_or("outside of functions".to_owned(), |f| {
            format!("{} {}-{}", f.name.chars().take(80).collect::<String>(), f.first, f.last)
        });
        let lines: Vec<String> = part.operations.iter().take(LINES).map(usize::to_string).collect();
        let lines = if lines.is_empty() { String::new() } else { format!(": {}", lines.join(", ")) };
        out.push_str(&format!("   {name}{lines}\n"));
    }
}
