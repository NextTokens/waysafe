//! Flaws of a project that are public already, as a list in a JSON file. A review can use
//! it to look for what an earlier fix did not reach.

use std::fs;

use serde::{Deserialize, Serialize};

use crate::documents::parse_json;
use crate::{Error, Result};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct KnownFlaw {
    /// Such as `GHSA-…` or `CVE-…`.
    pub id: String,
    pub title: String,
    pub description: String,
    pub published: String,
    pub cwes: Vec<String>,
    pub url: String,
}

pub fn read(path: &str) -> Result<Vec<KnownFlaw>> {
    let refused = |e: String| Error::new(format!("Cannot read the list of known flaws {path}: {e}"));
    let text = fs::read_to_string(path).map_err(|e| refused(e.to_string()))?;
    let (value, _) = parse_json(&text).map_err(|e| refused(e.to_string()))?;
    serde_json::from_value(value).map_err(|e| refused(e.to_string()))
}
