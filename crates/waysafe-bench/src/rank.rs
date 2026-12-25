//! Measures the files of the VLoc repositories for the ranking, without a model.

use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};
use waysafe_core::util::text::decode_utf8;
use waysafe_core::{Error, Result, inventory, paths};
use waysafe_runtime::history;
use waysafe_runtime::ranking::classes::{CLASSES, Class};
use waysafe_runtime::ranking::project::Project;
use waysafe_runtime::ranking::{FILE_FEATURES, MeasuredPart, PART_FEATURES, Ranked, Source, measure, rank};
use waysafe_runtime::review::{ANY_WEAKNESS, choice, questions};

use crate::snapshot::unpack;
use crate::vloc::{Entry, Phase, read_manifest};
use crate::workspace::read;

#[derive(clap::Args)]
pub struct Args {
    /// Path to local vulnerability-localization-benchmark clone, with the archives
    #[arg(long, value_name = "dir")]
    vloc_dir: PathBuf,
    /// JSON file with lists of alphaIds
    #[arg(long, value_name = "file")]
    split: PathBuf,
    /// Which of the lists
    #[arg(long, value_name = "name")]
    group: String,
    /// Do not tell the ranking which kind of weakness it is
    #[arg(long)]
    any_class: bool,
    /// Lines that each fix changed, from tools/ranking/changed.py
    #[arg(long, value_name = "file")]
    changed: Option<PathBuf>,
    /// Folder for the questions that a review would ask, one JSON file per repository: which
    /// files, and those about each changed file
    #[arg(long, value_name = "dir")]
    questions: Option<PathBuf>,
    /// Where to write what was measured, one JSON line per repository
    #[arg(short, long, value_name = "file")]
    output: PathBuf,
}

/// Where the right answer was in one repository, from 1.
struct Places {
    files: usize,
    ranked: Option<usize>,
    largest: Option<usize>,
    /// For each changed file with more than eight functions, by the ranking and by length.
    functions: Vec<[Option<usize>; 2]>,
    seconds: f64,
}

pub fn run(args: &Args) -> Result<()> {
    let json = |path: &PathBuf| -> Result<Value> {
        serde_json::from_str(&read(path)?).map_err(|e| Error::new(format!("{}: {e}", path.display())))
    };
    let split = json(&args.split)?;
    let changed = args.changed.as_ref().map(json).transpose()?.unwrap_or_default();
    let ids: HashSet<&str> =
        split[&args.group].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    let mut entries = read_manifest(&read(&args.vloc_dir.join("data/manifest.csv"))?);
    entries.retain(|e| ids.contains(e.alpha_id.as_str()));
    let refused = |e: std::io::Error| Error::new(format!("Cannot write {}: {e}", args.output.display()));
    let out = Mutex::new(fs::File::create(&args.output).map_err(refused)?);
    let all = Mutex::new(vec![]);
    let next = AtomicUsize::new(0);
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get().div_ceil(2));
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                while let Some(entry) = entries.get(next.fetch_add(1, Ordering::Relaxed)) {
                    match measure_entry(args, entry, &changed[&entry.alpha_id]) {
                        Ok((line, places)) => {
                            let _ = writeln!(out.lock().expect("not poisoned"), "{line}");
                            all.lock().expect("not poisoned").push(places);
                        }
                        Err(e) => eprintln!("{} ({}): {e}", entry.alpha_id, entry.repo_full_name),
                    }
                }
            });
        }
    });
    let all = all.into_inner().expect("not poisoned");
    let slowest = all.iter().map(|p| p.seconds).fold(0.0, f64::max);
    println!("{} repositories, the slowest took {slowest:.1} seconds", all.len());
    let big: Vec<&Places> = all.iter().filter(|p| p.files > 30).collect();
    let shares = |name: &str, tops: &[usize], places: Vec<Option<usize>>| {
        let share = |top: &usize| {
            let held = places.iter().filter(|p| p.is_some_and(|p| p <= *top)).count();
            format!("top {top}: {:.0}%", 100.0 * held as f64 / places.len().max(1) as f64)
        };
        println!("{name:46} {:4}  {}", places.len(), tops.iter().map(share).collect::<Vec<_>>().join("  "));
    };
    let tops = [1, 3, 5, 10, 20, 40];
    shares("A changed file, ranking", &tops, all.iter().map(|p| p.ranked).collect());
    shares("A changed file, largest first", &tops, all.iter().map(|p| p.largest).collect());
    shares("  more than 30 files, ranking", &tops, big.iter().map(|p| p.ranked).collect());
    shares("  more than 30 files, largest first", &tops, big.iter().map(|p| p.largest).collect());
    if args.changed.is_some() {
        for (at, name) in ["A changed function in its file, ranking", "  longest first"].iter().enumerate() {
            shares(name, &[1, 3, 5, 8], all.iter().flat_map(|p| &p.functions).map(|f| f[at]).collect());
        }
    }
    Ok(())
}

/// The place of the first changed function, by the ranking and by length.
fn function_places(parts: &[MeasuredPart], lines: &Value) -> Option<[Option<usize>; 2]> {
    let ranges: Vec<_> = parts.iter().map(|p| p.function.as_ref().map(|f| (f.first, f.last))).collect();
    // Of functions in one another the innermost.
    let innermost = |line: usize| {
        let holds = |at: &usize| ranges[*at].is_some_and(|(first, last)| (first..=last).contains(&line));
        (0..parts.len()).filter(holds).max_by_key(|at| ranges[*at])
    };
    let lines = lines.as_array()?.iter().filter_map(Value::as_u64);
    let hit: HashSet<usize> = lines.filter_map(|line| innermost(line as usize)).collect();
    if hit.is_empty() || parts.len() <= 8 {
        return None;
    }
    let mut longest: Vec<usize> = (0..parts.len()).collect();
    longest.sort_by(|a, b| parts[*b].values[0].total_cmp(&parts[*a].values[0]));
    let first = |order: Vec<usize>| order.iter().position(|at| hit.contains(at)).map(|p| p + 1);
    Some([first((0..parts.len()).collect()), first(longest)])
}

fn measure_entry(args: &Args, entry: &Entry, changed: &Value) -> Result<(Value, Places)> {
    let zip = args.vloc_dir.join("data/ghsa-vulns").join(&entry.alpha_id).join("pre_push.zip");
    let snapshot = unpack(&zip, entry, Phase::A, true)?;
    if !snapshot.facts.md5_verified {
        return Err(Error::new("not the files of the benchmark"));
    }
    let list = inventory::build(&paths::plain(&snapshot.folder.path().to_string_lossy()), 1 << 20)?;
    let texts: Vec<String> = list
        .files
        .iter()
        .map(|f| fs::read(&f.absolute_path).map(|bytes| decode_utf8(&bytes)).unwrap_or_default())
        .collect();
    let sources: Vec<Source> = list
        .files
        .iter()
        .zip(&texts)
        .map(|(f, text)| Source { path: &f.relative_path, language: &f.language, text })
        .collect();
    let mut classes = Class::of(&entry.cwe_numbers());
    if args.any_class || classes.is_empty() {
        classes = CLASSES.iter().collect();
    }
    let started = std::time::Instant::now();
    let ranked = rank(&sources, &classes);
    let seconds = started.elapsed().as_secs_f64();
    let is_truth = |file: usize| entry.ground_truth_files.iter().any(|t| t == sources[file].path);
    let mut largest: Vec<usize> = ranked.iter().map(|r| r.file).collect();
    largest.sort_by_key(|file| (std::cmp::Reverse(list.files[*file].size), *file));
    let functions = |r: &Ranked| function_places(&r.parts, &changed[sources[r.file].path]);
    // A fix with many files says little about where the weakness was.
    let is_exact = entry.ground_truth_files.len() <= 10;
    let places = Places {
        files: ranked.len(),
        ranked: ranked.iter().position(|r| is_truth(r.file)).map(|p| p + 1),
        largest: largest.iter().position(|file| is_truth(*file)).map(|p| p + 1),
        functions: ranked.iter().filter(|r| is_exact && is_truth(r.file)).filter_map(functions).collect(),
        seconds,
    };
    if let Some(folder) = &args.questions {
        let cwes = if args.any_class { vec![] } else { entry.cwe_numbers() };
        let weakness =
            if args.any_class { ANY_WEAKNESS.to_owned() } else { entry.cwe_descriptions.join("\n") };
        let project = Project::read(&list, &cwes);
        let earlier = history::earlier(&list.root, &[]);
        let about = |path: &String| {
            let file = project.files.iter().position(|f| f.path == *path)?;
            let ask = |hunt| questions(&project, file, &weakness, "", hunt);
            Some((path.clone(), json!({ "review": ask(None), "hunt": ask(Some(earlier.as_str())) })))
        };
        let question = json!({
            "question": choice(&project.files, &weakness, 10, None),
            "plan": choice(&project.files, &weakness, 15.min(project.files.len()), Some(&earlier)),
            "files": project.files.iter().map(|f| &f.path).collect::<Vec<_>>(),
            "truth": entry.ground_truth_files,
            "aboutTruth": entry.ground_truth_files.iter().filter_map(about).collect::<serde_json::Map<_, _>>(),
            "repo": entry.repo_full_name,
        });
        let path = folder.join(format!("{}.json", entry.alpha_id));
        fs::write(&path, question.to_string())
            .map_err(|e| Error::new(format!("Cannot write {}: {e}", path.display())))?;
    }
    let measured = measure(&sources, &classes);
    let files: Vec<Value> = measured
        .iter()
        .map(|m| {
            let (file, path) = (&list.files[m.file], sources[m.file].path);
            let mut out =
                json!({ "path": path, "size": file.size, "truth": is_truth(m.file), "values": m.values });
            if is_truth(m.file) {
                let part = |p: &MeasuredPart| {
                    let range = p.function.as_ref().map(|f| (&f.name, f.first, f.last));
                    json!({ "function": range, "values": p.values })
                };
                out["parts"] = m.parts.iter().map(part).collect();
            }
            out
        })
        .collect();
    let line = json!({
        "id": entry.alpha_id,
        "repo": entry.repo_full_name,
        "ecosystem": entry.ecosystem,
        "cwes": entry.cwes,
        "classes": classes.iter().map(|c| c.id).collect::<Vec<_>>(),
        "truth": entry.ground_truth_files,
        "seconds": seconds,
        "features": FILE_FEATURES.iter().map(|f| f.0).collect::<Vec<_>>(),
        "partFeatures": PART_FEATURES.iter().map(|f| f.0).collect::<Vec<_>>(),
        "ranked": places.ranked,
        "largest": places.largest,
        "files": files,
    });
    Ok((line, places))
}
