//! Reads the expected results in `tests/expected`.
#![allow(dead_code)]

use std::path::PathBuf;

use serde_json::Value;

pub fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

pub fn stored_text(name: &str) -> String {
    let path = root().join("tests/expected").join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

pub fn stored(name: &str) -> Value {
    serde_json::from_str(&stored_text(name)).unwrap()
}

pub fn list(value: &Value) -> &[Value] {
    value.as_array().expect("an array")
}

/// Text in such a file. Text with lone surrogates is stored as `{"utf16": [...]}`.
pub fn units(value: &Value) -> Vec<u16> {
    match value {
        Value::String(s) => s.encode_utf16().collect(),
        other => list(&other["utf16"]).iter().map(|u| u.as_u64().unwrap() as u16).collect(),
    }
}

/// The same text as Rust holds it, with U+FFFD for each lone surrogate.
pub fn text(value: &Value) -> String {
    String::from_utf16_lossy(&units(value))
}

/// A number in such a file. NaN, infinities and -0 are stored as text.
pub fn num(value: &Value) -> f64 {
    value.as_f64().unwrap_or_else(|| value.as_str().unwrap().parse().unwrap())
}

pub fn same_number(a: f64, b: f64) -> bool {
    a.is_nan() && b.is_nan() || a.to_bits() == b.to_bits()
}
