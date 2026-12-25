//! Finding identity, lifecycle and deduplication.

use std::cmp::Ordering;
use std::fmt;

use indexmap::{IndexMap, IndexSet};
use sha2::{Digest, Sha256};

use crate::types::{Evidence, EvidenceKind, Finding, FindingStatus};
use crate::util::{collate::locale_compare, json, text::cmp_utf16};

/// The first 16 hex digits of SHA-256 over the parts joined by NUL. Saved results refer
/// to these IDs, so this must never change.
pub fn finding_id(parts: &[&str]) -> String {
    hex(&Sha256::digest(parts.join("\0").as_bytes()))[..16].to_owned()
}

pub fn hex(bytes: &[u8]) -> String {
    use fmt::Write;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidTransition {
    pub from: FindingStatus,
    pub to: FindingStatus,
}

impl fmt::Display for InvalidTransition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Invalid finding transition: {} -> {}", self.from, self.to)
    }
}

impl std::error::Error for InvalidTransition {}

fn next_statuses(from: FindingStatus) -> &'static [FindingStatus] {
    use FindingStatus::*;
    match from {
        Candidate => &[Triaged, Rejected],
        Triaged => &[Reproduced, Rejected],
        Reproduced => &[Validated, Rejected],
        Validated => &[NoveltyChecked, Known, Rejected],
        NoveltyChecked => &[ProbableZeroDay, Known, Rejected],
        ProbableZeroDay => &[Known, Rejected],
        Known | Rejected => &[],
    }
}

/// Tag of the place that a comparison gave to a finding.
pub const PRIORITY: &str = "priority-";

impl Finding {
    pub fn transition(mut self, to: FindingStatus) -> Result<Self, InvalidTransition> {
        if self.status != to && !next_statuses(self.status).contains(&to) {
            return Err(InvalidTransition { from: self.status, to });
        }
        self.status = to;
        Ok(self)
    }

    /// Takes back what only a proof can give, and says whether there was any. The evidence
    /// stays as it is.
    pub fn withdraw_proof(&mut self) -> bool {
        use FindingStatus::*;
        let had_proof = matches!(self.status, Reproduced | Validated | NoveltyChecked | ProbableZeroDay);
        if had_proof {
            self.status = Triaged;
        }
        had_proof
    }

    /// The place, from 1, that a comparison of all findings gave this one.
    pub fn priority(&self) -> Option<usize> {
        self.tags.iter().find_map(|t| t.strip_prefix(PRIORITY)?.parse().ok())
    }

    /// The evidence item that stands for the finding: its sink, or else the first item
    /// with a file.
    pub fn primary_evidence(&self) -> Option<&Evidence> {
        self.evidence
            .iter()
            .find(|e| e.kind == EvidenceKind::Sink && e.has_file())
            .or_else(|| self.evidence.iter().find(|e| e.has_file()))
    }

    /// Two sinks fed by one source are separate issues, so the sink is the location.
    pub fn sink_location(&self) -> Option<(&str, i64)> {
        self.primary_evidence().and_then(|e| Some((e.file.as_deref()?, e.line.unwrap_or(0))))
    }
}

impl Evidence {
    /// An empty file name counts as no file.
    pub fn has_file(&self) -> bool {
        self.file.as_ref().is_some_and(|f| !f.is_empty())
    }
}

/// Sort by location, merge equal IDs, and link different IDs at the same sink.
pub fn deduplicate(mut findings: Vec<Finding>) -> Vec<Finding> {
    findings.sort_by(compare);
    let mut by_id: IndexMap<String, Finding> = IndexMap::new();
    for finding in findings {
        match by_id.entry(finding.id.clone()) {
            indexmap::map::Entry::Vacant(slot) => {
                slot.insert(finding);
            }
            indexmap::map::Entry::Occupied(mut slot) => {
                let kept = slot.get_mut();
                kept.confidence = kept.confidence.max(finding.confidence);
                let mut seen = IndexSet::new();
                kept.evidence.extend(finding.evidence);
                kept.evidence.retain(|e| seen.insert(json::compact(e)));
                let tags: IndexSet<String> = kept.tags.drain(..).chain(finding.tags).collect();
                kept.tags = tags.into_iter().collect();
                let sources: IndexSet<&str> =
                    kept.source.split(',').chain([finding.source.as_str()]).collect();
                kept.source = sources.into_iter().collect::<Vec<_>>().join(",");
            }
        }
    }

    let mut merged: Vec<Finding> = by_id.into_values().collect();
    let mut groups: IndexMap<(String, String, i64), Vec<usize>> = IndexMap::new();
    for (i, finding) in merged.iter().enumerate() {
        if let Some((file, line)) = finding.sink_location() {
            groups.entry((finding.category.clone(), file.to_owned(), line)).or_default().push(i);
        }
    }
    for members in groups.values().filter(|m| m.len() > 1) {
        let mut ids: Vec<String> = members.iter().map(|&i| merged[i].id.clone()).collect();
        ids.sort_by(|a, b| cmp_utf16(a, b));
        for &i in members {
            let related = ids.iter().filter(|id| **id != merged[i].id).cloned().collect();
            merged[i].related_findings = Some(related);
        }
    }
    merged
}

fn compare(a: &Finding, b: &Finding) -> Ordering {
    let (file_a, line_a) = a.sink_location().unwrap_or(("", 0));
    let (file_b, line_b) = b.sink_location().unwrap_or(("", 0));
    locale_compare(file_a, file_b).then(line_a.cmp(&line_b)).then_with(|| locale_compare(&a.id, &b.id))
}
