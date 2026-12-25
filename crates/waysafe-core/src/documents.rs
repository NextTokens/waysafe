//! Opening saved files. They are told apart by shape, because reports and cases both
//! have a schema version 1.0.

use std::fmt;

use serde_json::Value;

use crate::types::{ReportV1, ResearchCase, ScanReport};

#[derive(Debug, Clone, PartialEq)]
pub enum Document {
    Report(Box<ScanReport>),
    /// Schema 1.0: no run status and no manifest.
    ReportV1(Box<ReportV1>),
    Case(Box<ResearchCase>),
    Transcript(Value),
    ServiceState(Value),
    BenchmarkSummary(Value),
}

impl Document {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Report(_) => "report",
            Self::ReportV1(_) => "report (schema 1.0)",
            Self::Case(_) => "case",
            Self::Transcript(_) => "transcript",
            Self::ServiceState(_) => "service state",
            Self::BenchmarkSummary(_) => "benchmark summary",
        }
    }
}

#[derive(Debug)]
pub enum OpenError {
    Json(serde_json::Error),
    /// Valid JSON, but none of the known documents.
    Unknown,
    UnsupportedVersion {
        kind: &'static str,
        version: String,
    },
    Shape {
        kind: &'static str,
        error: serde_json::Error,
    },
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(e) => write!(f, "Not valid JSON: {e}"),
            Self::Unknown => {
                f.write_str("Not a report, case, transcript, service state or benchmark summary.")
            }
            Self::UnsupportedVersion { kind, version } => {
                write!(f, "Unsupported {kind} schema version: {version}")
            }
            Self::Shape { kind, error } => write!(f, "Damaged {kind}: {error}"),
        }
    }
}

impl std::error::Error for OpenError {}

#[derive(Debug, Clone, PartialEq)]
pub struct Opened {
    pub document: Document,
    pub warnings: Vec<String>,
}

/// Parse JSON that may contain `\ud83d` without its other half. JSON allows it;
/// Rust strings cannot hold it. It becomes U+FFFD and is counted.
pub fn parse_json(text: &str) -> Result<(Value, usize), serde_json::Error> {
    let (clean, replaced) = replace_lone_surrogates(text);
    Ok((serde_json::from_str(clean.as_deref().unwrap_or(text))?, replaced))
}

fn replace_lone_surrogates(text: &str) -> (Option<String>, usize) {
    let bytes = text.as_bytes();
    let unit = |at: usize| -> Option<u16> {
        let hex = bytes.get(at..at + 6)?.strip_prefix(b"\\u")?;
        u16::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()
    };
    let mut lone = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\\' {
            i += 1;
            continue;
        }
        match unit(i) {
            Some(0xd800..=0xdbff) if matches!(unit(i + 6), Some(0xdc00..=0xdfff)) => i += 12,
            Some(0xd800..=0xdfff) => {
                lone.push(i);
                i += 6;
            }
            // Any other escape: step over the escaped character as well.
            _ => i += 2,
        }
    }
    if lone.is_empty() {
        return (None, 0);
    }
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    for &at in &lone {
        out.push_str(&text[from..at]);
        out.push_str("\\ufffd");
        from = at + 6;
    }
    out.push_str(&text[from..]);
    (Some(out), lone.len())
}

pub fn open(text: &str) -> Result<Opened, OpenError> {
    let (value, replaced) = parse_json(text).map_err(OpenError::Json)?;
    let mut warnings = Vec::new();
    if replaced > 0 {
        warnings.push(format!("{replaced} broken character(s) were replaced."));
    }
    let has = |key: &str| value.get(key).is_some();
    let version = value.get("schemaVersion").map(|v| match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    });
    let unsupported =
        |kind| OpenError::UnsupportedVersion { kind, version: version.clone().unwrap_or_default() };

    let document = if has("origin") && has("hypothesis") && has("finding") {
        if version.as_deref() != Some("1.0") {
            return Err(unsupported("case"));
        }
        Document::Case(Box::new(shape("case", value)?))
    } else if has("runId") && has("messages") {
        Document::Transcript(value)
    } else if has("runId") && has("findings") {
        match version.as_deref() {
            Some("1.2" | "1.3") => Document::Report(Box::new(shape("report", value)?)),
            Some("1.0") => Document::ReportV1(Box::new(shape("report", value)?)),
            _ => return Err(unsupported("report")),
        }
    } else if has("scans") && has("schemaVersion") {
        if version.as_deref() != Some("2") {
            return Err(unsupported("service state"));
        }
        Document::ServiceState(value)
    } else if has("generatedAt") && (has("benchmark") || has("vlocCommit") || has("judgeModel")) {
        Document::BenchmarkSummary(value)
    } else {
        return Err(OpenError::Unknown);
    };
    Ok(Opened { document, warnings })
}

fn shape<T: serde::de::DeserializeOwned>(kind: &'static str, value: Value) -> Result<T, OpenError> {
    serde_json::from_value(value).map_err(|error| OpenError::Shape { kind, error })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_only_lone_surrogates() {
        let (value, n) = parse_json(r#"["\ud83d\ude00","\ud83d","x\udc00y","\\ud83d","\ud83dz"]"#).unwrap();
        assert_eq!(value, serde_json::json!(["😀", "\u{fffd}", "x\u{fffd}y", "\\ud83d", "\u{fffd}z"]));
        assert_eq!(n, 3);
    }

    #[test]
    fn refuses_what_it_does_not_know() {
        assert!(matches!(open("{"), Err(OpenError::Json(_))));
        assert!(matches!(open("[]"), Err(OpenError::Unknown)));
        assert!(matches!(open("null"), Err(OpenError::Unknown)));
        let future = r#"{"schemaVersion":"9","runId":"r","findings":[]}"#;
        assert!(matches!(open(future), Err(OpenError::UnsupportedVersion { kind: "report", .. })));
        let damaged = r#"{"schemaVersion":"1.2","runId":"r","findings":[]}"#;
        assert!(matches!(open(damaged), Err(OpenError::Shape { kind: "report", .. })));
    }
}
