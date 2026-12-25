//! Every saved result opens and survives a round trip. The files are private, so this
//! runs only where `.work/reports-snapshot` exists.

mod common;

use std::path::{Path, PathBuf};

use common::root;
use waysafe_core::documents::{Document, open, parse_json};
use waysafe_core::report::{render_markdown, render_sarif};
use waysafe_core::util::json;

fn json_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            json_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "json") {
            out.push(path);
        }
    }
}

#[test]
fn saved_reports_open_and_round_trip() {
    let dir = root().join(".work/reports-snapshot");
    if !dir.is_dir() {
        eprintln!("skipped: no saved results on this machine");
        return;
    }
    let mut files = Vec::new();
    json_files(&dir, &mut files);
    let (mut current, mut schema_1, mut other) = (0, 0, 0);
    let mut unknown = Vec::new();
    let mut reordered = Vec::new();
    for path in files {
        let text = std::fs::read_to_string(&path).unwrap();
        let opened = match open(&text) {
            Ok(opened) => opened,
            Err(e) => {
                unknown.push(format!("{}: {e}", path.strip_prefix(&dir).unwrap().display()));
                continue;
            }
        };
        let (written, markdown) = match &opened.document {
            Document::Report(r) => {
                current += 1;
                render_sarif(&**r, false);
                (json::compact(r), render_markdown(&**r))
            }
            Document::ReportV1(r) => {
                schema_1 += 1;
                render_sarif(&**r, false);
                (json::compact(r), render_markdown(&**r))
            }
            _ => {
                other += 1;
                continue;
            }
        };
        let before = parse_json(&text).unwrap().0;
        if written != json::compact(&before) {
            let after = parse_json(&written).unwrap().0;
            assert!(after == before, "a value changed: {}", path.display());
            reordered.push(path.strip_prefix(&dir).unwrap().display().to_string());
        }
        assert!(markdown.starts_with("# Vulnerability Research Report\n"), "{}", path.display());
    }
    println!("{current} reports, {schema_1} reports of schema 1.0, {other} other documents");
    println!("not recognised:\n{}", unknown.join("\n"));
    println!("only the field order changed in {}: {:?}", reordered.len(), reordered.first());
    assert_eq!((current, schema_1), (252, 8));
}
