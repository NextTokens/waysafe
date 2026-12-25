//! The scanner's findings in small programs, real files and hostile ones.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const SCANNER: &str = "javascript-ast-taint-hunter";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Rust text cannot hold half of a surrogate pair, so U+FFFD stands for it.
fn stored(path: &str) -> Value {
    let text = fs::read_to_string(root().join("tests/expected/scanner").join(path)).unwrap();
    waysafe_core::documents::parse_json(&text).unwrap().0
}

fn scan(text: &str, path: &str) -> Result<Value, String> {
    waysafe_js::scan(text, path, SCANNER).map(|findings| json!(findings))
}

/// Not valid programs. Such a file is reported as skipped.
const REFUSED: &[&str] = &[
    "form-feed.js",
    "not-code.js",
    "missing-brace.js",
    "missing-paren.js",
    "stray-tokens.js",
    "open-string.js",
    "open-template.js",
    "conflict-markers.js",
    "reserved-words.js",
    "flow-in-js.js",
];

#[test]
fn edge_cases() {
    let mut refused = vec![];
    for case in stored("edge.json").as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        match scan(case["text"].as_str().unwrap(), name) {
            Err(e) => {
                assert!(e.starts_with("Syntax error: "), "{name}: {e}");
                refused.push(name.to_owned());
            }
            Ok(found) => assert_eq!(found.to_string(), case["findings"].to_string(), "{name}"),
        }
    }
    assert_eq!(refused, REFUSED);
}

#[test]
fn fixtures() {
    for file in [
        "accuracy/component-positive.tsx",
        "accuracy/javascript-negative.ts",
        "accuracy/javascript-positive.ts",
        "sample-app/vulnerable.ts",
    ] {
        let text = fs::read_to_string(root().join("tests/fixtures").join(file)).unwrap();
        let path = file.split_once('/').unwrap().1;
        let expected = stored(&format!("{file}.json"));
        assert_eq!(scan(&text, path).unwrap().to_string(), expected["findings"].to_string(), "{file}");
    }
}

#[test]
fn a_file_read_in_part_is_not_reported_as_analyzed() {
    for text in ["eval(1)\n\u{1}eval(req.body)\n", "eval(1)\n\u{1b}\n", "'use strict'\n\u{7f} eval(req.body)"]
    {
        assert!(scan(text, "a.js").is_err(), "{text:?}");
    }
    for text in [
        "",
        " // x",
        "'use strict' /* a */ // b",
        "a\n\u{a0}/* open",
        "#!/bin/node\n\u{feff}\u{2028}",
        "\u{feff}a",
    ] {
        assert_eq!(scan(text, "a.js"), Ok(json!([])), "{text:?}");
    }
}

#[test]
fn hostile_nesting_is_refused_and_the_process_survives() {
    let deep = |open: &str, close: &str, n: usize| format!("{}q{}", open.repeat(n), close.repeat(n));
    let started = Instant::now();
    for (open, close) in [
        ("(", ")"),
        ("[", "]"),
        ("{", "}"),
        ("!", ""),
        ("a=>", ""),
        ("f(", ")"),
        ("q+", ""),
        ("typeof ", ""),
        ("if(a);else ", ""),
        ("(function(){", "})"),
        ("`${", "}`"),
        ("a?b:", ""),
        ("new ", ""),
        ("a=", ""),
        // Brackets in strings hide the depth from the quick check.
        ("(\")\",", ")"),
    ] {
        assert!(scan(&deep(open, close, 100_000), "a.js").is_err(), "{open}");
        assert!(scan(&deep(open, close, 300), "a.js").is_ok(), "{open}");
    }
    for chain in [".a", ".a()", "[0]"] {
        let text = |n| format!("q{}", chain.repeat(n));
        assert!(scan(&text(500_000), "a.js").is_err(), "{chain}");
        assert!(scan(&text(4_000), "a.js").is_ok(), "{chain}");
    }
    assert!(started.elapsed() < Duration::from_secs(60), "{:?}", started.elapsed());
}
