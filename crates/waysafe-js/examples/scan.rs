//! Reads `{"path", "text"}` lines and writes the findings, or the reason for refusing a
//! file, one line each. Used by `tools/compare/scanner.mjs`.

use std::io::{BufWriter, Write, stdin, stdout};

use serde_json::{Value, json};

fn main() {
    let mut out = BufWriter::new(stdout().lock());
    for line in stdin().lines() {
        let case: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let text = |key: &str| case[key].as_str().unwrap().to_owned();
        let result = match waysafe_js::scan(&text("text"), &text("path"), "javascript-ast-taint-hunter") {
            Ok(findings) => json!({ "findings": findings }),
            Err(error) => json!({ "error": error }),
        };
        writeln!(out, "{result}").unwrap();
    }
}
