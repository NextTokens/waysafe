//! Reviews every file of a project for every kind of weakness, in bundles that fit into
//! one question. Made for small projects and for people who want a list of everything. It
//! finds more than a review for one weakness, and more of it is minor or wrong. It can also
//! read only a part, such as what a pull request changes.

use std::collections::HashSet;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

use futures_util::{StreamExt, stream};
use serde_json::Value;
use waysafe_core::types::*;
use waysafe_core::util::text::{decode_utf8, split_lines};

use crate::model::Pending;
use crate::model::agent_loop::Conversation;
use crate::ranking::is_test;
use crate::ranking::project::{Place, Project};
use crate::review::{
    ONLY_JSON, Part, Reviewed, Reviewer, as_finding, fill, number, once, or_none, place, read_cwe,
    read_object,
};

const QUESTION: &str = include_str!("../assets/audit.txt");
const FINAL_LIST: &str = include_str!("../assets/consolidate.txt");

/// Sizes in bytes.
const BUNDLE: usize = 45_000;
const CONTEXT: usize = 14_000;
const TREE: usize = 6_000;
const LINE_CHARS: usize = 400;
/// Data and not code or settings.
const LARGEST_CONFIG: u64 = 60_000;
const PARALLEL: usize = 6;
/// In one question about the final list.
const REPORTS: usize = 150;

/// What each pass looks for. One question about everything finds less.
const PASSES: &[&str] = &[
    "what happens to data from outside. Injection of every kind (SQL, NoSQL, commands, code, templates, expressions, XPath, LDAP, XML entities, headers, logs, cross-site scripting), unsafe deserialization, paths and uploads, requests to addresses that a user chooses, open redirects, unsafe parsing, regular expressions and loops that a user can make slow, missing limits on size and number, weak or home-made cryptography, predictable random values, races.",
    "who may do what, and how the project is set up. Routes and functions without a login or a check of rights, access to records of other users or tenants, fields that a user must not set, steps of a business process that can be skipped or repeated, missing protection against cross-site requests, password rules and password storage, missing limits on attempts, sessions and tokens (creation, end, checks, cookies), passwords and keys in the code or in settings, debug mode, error messages and answers that tell too much, secrets in logs, missing records of security events, headers and cross-origin rules, connections without encryption, unsafe defaults in configuration and container files.",
];

/// Some files, or a part of one, as one text.
struct Bundle {
    text: String,
    paths: Vec<String>,
}

/// Whether a file can hold a weakness that a reader would see.
fn is_relevant(file: &InventoryFile) -> bool {
    let is_data = matches!(file.language.as_str(), "config" | "sql");
    let is_plain = !file.relative_path.chars().any(char::is_control);
    is_plain && !is_test(&file.relative_path) && !(is_data && file.size > LARGEST_CONFIG)
}

fn bundles(files: &[(&InventoryFile, Vec<String>)]) -> Vec<Bundle> {
    let mut all: Vec<Bundle> = vec![];
    let mut now = Bundle { text: String::new(), paths: vec![] };
    let mut close = |now: &mut Bundle| {
        let full = std::mem::replace(now, Bundle { text: String::new(), paths: vec![] });
        if !full.paths.is_empty() {
            all.push(full);
        }
    };
    for (file, lines) in files {
        let path = &file.relative_path;
        let numbered = |(at, line): (usize, &String)| {
            let end = line.char_indices().nth(LINE_CHARS).map_or(line.len(), |(at, _)| at);
            format!("{}: {}\n", at + 1, &line[..end])
        };
        let numbered: Vec<String> = lines.iter().enumerate().map(numbered).collect();
        let size: usize = numbered.iter().map(String::len).sum();
        if !now.paths.is_empty() && now.text.len() + size > BUNDLE {
            close(&mut now);
        }
        let begin = |now: &mut Bundle, more: &str| {
            now.text.push_str(&format!("=== {path}{more}\n"));
            now.paths.push(path.clone());
        };
        begin(&mut now, "");
        for (at, line) in numbered.iter().enumerate() {
            // A long file goes on in the next bundle, with a few lines twice.
            if now.text.len() + line.len() > BUNDLE {
                close(&mut now);
                begin(&mut now, " (continued)");
                now.text.push_str(&numbered[at.saturating_sub(15)..at].concat());
            }
            now.text.push_str(line);
        }
        now.text.push('\n');
    }
    close(&mut now);
    all
}

pub async fn audit(reviewer: Reviewer<'_>, inventory: &Inventory, part: &Part, max_tokens: u64) -> Reviewed {
    let read = |f: &InventoryFile| {
        let text = fs::read(&f.absolute_path).map(|bytes| decode_utf8(&bytes)).unwrap_or_default();
        split_lines(&text).into_iter().map(str::to_owned).collect::<Vec<_>>()
    };
    let all: Vec<&InventoryFile> = inventory.files.iter().filter(|f| is_relevant(f)).collect();
    let mut tree = String::new();
    for file in &all {
        if tree.len() > TREE {
            tree.push_str("…\n");
            break;
        }
        tree.push_str(&format!("{}\n", file.relative_path));
    }
    let files: Vec<(&InventoryFile, Vec<String>)> =
        part.of(all, reviewer.project).into_iter().map(|f| (f, read(f))).collect();
    let bundles = bundles(&files);
    let questions: Vec<(String, &Bundle)> = bundles
        .iter()
        .flat_map(|bundle| {
            let called = or_none(called(reviewer.project, bundle));
            let tree = &tree;
            PASSES.iter().map(move |focus| {
                let values =
                    [("tree", tree.as_str()), ("files", &bundle.text), ("called", &called), ("focus", focus)];
                (fill(QUESTION, &values), bundle)
            })
        })
        .collect();

    let (used, reviewed, count) = (AtomicU64::new(0), AtomicU64::new(0), questions.len());
    let one = async |question: &str| {
        if used.load(Ordering::Relaxed) >= max_tokens {
            return None;
        }
        let mut talk = Conversation::default();
        let mut answer = reviewer.ask(&mut talk, question).await;
        if let Ok(text) = &answer
            && read_flaws(text).is_none()
            && !talk.stop_reason.starts_with("refused")
        {
            answer = reviewer.ask(&mut talk, ONLY_JSON).await;
        }
        used.fetch_add(talk.total_tokens, Ordering::Relaxed);
        let number = reviewed.fetch_add(1, Ordering::Relaxed) + 1;
        (reviewer.progress)("review", &format!("{number} of {count} parts of the project"));
        Some((talk, answer))
    };
    type Answered = Option<(Conversation, Result<String, String>)>;
    // In boxes: otherwise the compiler cannot show that this may move between threads.
    let all: Vec<Pending<Answered>> = questions.iter().map(|(q, _)| Box::pin(one(q)) as _).collect();
    let results: Vec<Answered> = stream::iter(all).buffered(PARALLEL).collect().await;

    let mut done = Reviewed::again(vec![]);
    let mut reviewed: HashSet<&String> = files.iter().map(|(f, _)| &f.relative_path).collect();
    let mut flaws: Vec<Finding> = vec![];
    for (result, (_, bundle)) in results.into_iter().zip(&questions) {
        let fail = |done: &mut Reviewed, why: String| {
            done.talk.stop_reason = format!("error: {why}");
            done.talk.error.get_or_insert(format!("No answer about {}: {why}", bundle.paths[0]));
        };
        let Some((talk, answer)) = result else {
            if done.talk.error.is_none() {
                done.talk.stop_reason = "budget_exhausted:tokens".to_owned();
            }
            reviewed.retain(|path| !bundle.paths.contains(path));
            continue;
        };
        done.talk.turns += talk.turns;
        done.talk.total_tokens += talk.total_tokens;
        done.talk.messages.extend(talk.messages);
        let is_refused = talk.stop_reason.starts_with("refused");
        match answer.map(|text| read_flaws(&text)) {
            Ok(Some(found)) => flaws.extend(found.iter().filter_map(|flaw| {
                let path = flaw["file"].as_str()?.trim().trim_start_matches("./");
                // Only files that it was shown.
                bundle.paths.iter().find(|p| *p == path)?;
                let (_, lines) = files.iter().find(|(f, _)| f.relative_path == path)?;
                as_finding(
                    path,
                    lines,
                    serde_json::from_value(flaw.clone()).ok()?,
                    read_cwe(&flaw["cwe"]),
                    None,
                )
            })),
            other => {
                reviewed.retain(|path| !bundle.paths.contains(path));
                if is_refused {
                    if done.talk.error.is_none() {
                        done.talk.stop_reason = talk.stop_reason;
                    }
                } else {
                    fail(
                        &mut done,
                        other.err().unwrap_or_else(|| "the model gave no readable answer".to_owned()),
                    );
                }
            }
        }
    }
    done.files = reviewed.into_iter().cloned().collect();
    done.findings = once(flaws);
    if done.talk.error.is_none() {
        consolidate(reviewer, &mut done).await;
    }
    done
}

/// Leaves one report for each cause, and leaves out what is no weakness of its own. The
/// transcript still holds everything.
async fn consolidate(reviewer: Reviewer<'_>, done: &mut Reviewed) {
    let mut all = std::mem::take(&mut done.findings);
    // Reports of one kind come together, because they can have the same cause.
    all.sort_by(|a, b| a.category.cmp(&b.category));
    let one = async |findings: Vec<Finding>| {
        let mut talk = Conversation::default();
        if findings.len() < 2 {
            return (talk, Ok(findings));
        }
        let describe = |(at, f): (usize, &Finding)| {
            let sink = f.evidence.iter().find(|e| e.kind == EvidenceKind::Sink);
            let text = |t: Option<&String>, most: usize| {
                t.map(|t| t.chars().take(most).collect::<String>()).unwrap_or_default()
            };
            format!(
                "{}. {} {}:{} `{}` {} (certainty {:.0}, {})\n   {}\n",
                at + 1,
                f.cwe.as_deref().unwrap_or("CWE ?"),
                text(sink.and_then(|e| e.file.as_ref()), 200),
                sink.and_then(|e| e.line).unwrap_or_default(),
                text(sink.and_then(|e| e.snippet.as_ref()), 140),
                f.title,
                f.confidence * 100.0,
                f.severity,
                text(Some(&f.description), 260)
            )
        };
        let reports: String = findings.iter().enumerate().map(describe).collect();
        let question = fill(FINAL_LIST, &[("reports", &reports)]);
        let mut answer = reviewer.ask(&mut talk, &question).await;
        if matches!(&answer, Ok(text) if read_kept(text).is_none())
            && !talk.stop_reason.starts_with("refused")
        {
            answer = reviewer.ask(&mut talk, ONLY_JSON).await;
        }
        let kept = match answer {
            Ok(text) => read_kept(&text),
            Err(e) => return (talk, Err(e)),
        };
        // Without an answer that can be read the list stays as it is.
        let Some(kept) = kept else { return (talk, Ok(findings)) };
        let mut findings: Vec<Option<Finding>> = findings.into_iter().map(Some).collect();
        let take = |item: &Value| {
            let at = number(&item["report"]).and_then(|n| usize::try_from(n - 1).ok())?;
            let mut finding = findings.get_mut(at)?.take()?;
            if let Some(cwe) = read_cwe(&item["cwe"]) {
                finding.cwe = Some(format!("CWE-{cwe}"));
            }
            if let Some(certainty) = number(&item["certainty"]) {
                finding.confidence = certainty.clamp(0, 100) as f64 / 100.0;
            }
            Some(finding)
        };
        (talk, Ok(kept.iter().filter_map(take).collect()))
    };
    let mut groups: Vec<Vec<Finding>> = vec![];
    while !all.is_empty() {
        let rest = all.split_off(all.len().min(REPORTS));
        groups.push(std::mem::replace(&mut all, rest));
    }
    type Answered = (Conversation, Result<Vec<Finding>, String>);
    let all: Vec<Pending<Answered>> = groups.into_iter().map(|g| Box::pin(one(g)) as _).collect();
    let results: Vec<Answered> = stream::iter(all).buffered(PARALLEL).collect().await;
    for (talk, findings) in results {
        done.talk.turns += talk.turns;
        done.talk.total_tokens += talk.total_tokens;
        done.talk.messages.extend(talk.messages);
        match findings {
            Ok(findings) => done.findings.extend(findings),
            Err(why) => {
                done.talk.stop_reason = format!("error: {why}");
                done.talk.error.get_or_insert(format!("No answer about the final list: {why}"));
            }
        }
    }
    done.findings.sort_by_key(place);
}

fn read_kept(text: &str) -> Option<Vec<Value>> {
    read_object(text)?.get("keep")?.as_array().cloned()
}

/// Functions of files outside of the bundle that its files call.
fn called(project: &Project, bundle: &Bundle) -> String {
    let own: Vec<usize> =
        (0..project.files.len()).filter(|i| bundle.paths.contains(&project.files[*i].path)).collect();
    let mut seen = HashSet::new();
    let mut places: Vec<Place> = own
        .iter()
        .flat_map(|file| {
            project.called(Place { file: *file, first: 1, last: project.files[*file].lines.len() })
        })
        .collect();
    places.retain(|p| !own.contains(&p.file) && seen.insert(*p));
    project.excerpts(&places, 40, CONTEXT)
}

fn read_flaws(text: &str) -> Option<Vec<Value>> {
    read_object(text)?.get("flaws")?.as_array().cloned()
}
