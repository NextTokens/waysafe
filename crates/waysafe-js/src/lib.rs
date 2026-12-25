//! Finds attacker-controlled data that reaches a dangerous call in one JavaScript or
//! TypeScript file. The code is parsed, never run.

mod parse;
mod rules;
mod scan;
mod source;
mod taint;

use waysafe_core::types::Finding;

/// Scans one file. The error says why the file could not be read; it must then be
/// reported as skipped, never as free of findings.
pub fn scan(text: &str, path: &str, scanner: &str) -> Result<Vec<Finding>, String> {
    parse::with_program(text, path, |program| scan::run(program, text, path, scanner))
}
