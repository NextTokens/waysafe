//! Reports, findings and cases as they are stored. Field order is the order on disk.
//!
//! Every document keeps fields it does not know in `extra`, so nothing saved by another
//! version is lost when a file is read and written again.

use std::fmt;

use indexmap::IndexMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _, ser::SerializeMap};
use serde_json::{Map, Value};

pub type Extra = Map<String, Value>;

macro_rules! names {
    ($(#[$meta:meta])* $type:ident { $($variant:ident = $name:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum $type { $(#[serde(rename = $name)] $variant),+ }

        impl $type {
            pub const ALL: &[Self] = &[$(Self::$variant),+];
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $name),+ }
            }
        }
        impl fmt::Display for $type {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) }
        }
        impl std::str::FromStr for $type {
            type Err = ();
            fn from_str(s: &str) -> Result<Self, ()> {
                match s { $($name => Ok(Self::$variant),)+ _ => Err(()) }
            }
        }
    };
}

names!(FindingStatus {
    Candidate = "candidate",
    Triaged = "triaged",
    Reproduced = "reproduced",
    Validated = "validated",
    NoveltyChecked = "novelty_checked",
    ProbableZeroDay = "probable_zero_day",
    Known = "known",
    Rejected = "rejected",
});
names!(Severity { Critical = "critical", High = "high", Medium = "medium", Low = "low", Info = "info" });
names!(EvidenceKind {
    Source = "source",
    Sink = "sink",
    DataFlow = "data_flow",
    ToolOutput = "tool_output",
    Reproduction = "reproduction",
    Novelty = "novelty",
});
names!(
    /// Who produced an evidence item. Trusted code assigns it; it is never read from
    /// a model's tool call or a scanner's output.
    Provenance {
        Scanner = "scanner",
        Model = "model",
        ReproductionWorker = "reproduction-worker",
        Adjudicator = "adjudicator",
    }
);
names!(Verdict {
    Pending = "pending",
    Confirmed = "confirmed",
    Rejected = "rejected",
    Inconclusive = "inconclusive",
});
names!(NoveltyStatus {
    NotChecked = "not_checked",
    NoMatchFound = "no_match_found",
    Known = "known",
    Inconclusive = "inconclusive",
});
names!(RunStatus { Complete = "complete", Partial = "partial", Failed = "failed" });
names!(CaseStatus {
    Queued = "queued",
    Approved = "approved",
    Rejected = "rejected",
    Failed = "failed",
    // The reproducer says that it worked, and nothing else has seen it.
    Unproven = "unproven",
    Validated = "validated",
    Closed = "closed",
});

/// The order in which a producer writes the fields of an evidence item. It is kept
/// because duplicates are found by comparing the written form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EvidenceLayout {
    /// `kind tool detail provenance file line snippet`: model submissions, reproduction.
    #[default]
    Submitted,
    /// `kind tool provenance file line snippet detail`: the JavaScript scanner.
    Traced,
    /// `kind tool detail file line snippet provenance`: the Python worker and Semgrep.
    Stamped,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Evidence {
    pub kind: EvidenceKind,
    pub tool: String,
    pub detail: String,
    pub provenance: Option<Provenance>,
    pub file: Option<String>,
    pub line: Option<i64>,
    pub snippet: Option<String>,
    pub layout: EvidenceLayout,
    pub extra: Extra,
}

impl Serialize for Evidence {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        fn put<M: SerializeMap, T: Serialize>(m: &mut M, k: &str, v: &Option<T>) -> Result<(), M::Error> {
            v.as_ref().map_or(Ok(()), |v| m.serialize_entry(k, v))
        }
        let mut m = serializer.serialize_map(None)?;
        m.serialize_entry("kind", &self.kind)?;
        m.serialize_entry("tool", &self.tool)?;
        match self.layout {
            EvidenceLayout::Submitted => {
                m.serialize_entry("detail", &self.detail)?;
                put(&mut m, "provenance", &self.provenance)?;
            }
            EvidenceLayout::Traced => put(&mut m, "provenance", &self.provenance)?,
            EvidenceLayout::Stamped => m.serialize_entry("detail", &self.detail)?,
        }
        put(&mut m, "file", &self.file)?;
        put(&mut m, "line", &self.line)?;
        put(&mut m, "snippet", &self.snippet)?;
        match self.layout {
            EvidenceLayout::Submitted => {}
            EvidenceLayout::Traced => m.serialize_entry("detail", &self.detail)?,
            EvidenceLayout::Stamped => put(&mut m, "provenance", &self.provenance)?,
        }
        for (key, value) in &self.extra {
            m.serialize_entry(key, value)?;
        }
        m.end()
    }
}

impl<'de> Deserialize<'de> for Evidence {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Fields {
            kind: EvidenceKind,
            tool: String,
            detail: String,
            provenance: Option<Provenance>,
            file: Option<String>,
            line: Option<i64>,
            snippet: Option<String>,
            #[serde(flatten)]
            extra: Extra,
        }
        let map = Map::deserialize(deserializer)?;
        let at = |key: &str| map.keys().position(|k| k == key);
        let layout = match (at("detail"), at("provenance"), at("file")) {
            (Some(detail), _, Some(file)) if detail > file => EvidenceLayout::Traced,
            (Some(_), Some(provenance), Some(file)) if provenance > file => EvidenceLayout::Stamped,
            _ => EvidenceLayout::Submitted,
        };
        let f: Fields = serde_json::from_value(Value::Object(map)).map_err(D::Error::custom)?;
        Ok(Self {
            kind: f.kind,
            tool: f.tool,
            detail: f.detail,
            provenance: f.provenance,
            file: f.file,
            line: f.line,
            snippet: f.snippet,
            layout,
            extra: f.extra,
        })
    }
}

/// A stored object: camel case, absent optional fields left out, unknown fields kept.
macro_rules! object {
    ($(#[$meta:meta])* $name:ident { $($(#[$fmeta:meta])* $field:ident: $ty:ty),* $(,)? }
     $(optional { $($(#[$ometa:meta])* $opt:ident: $oty:ty),* $(,)? })?) => {
        object!(@build [$(#[$meta])*] $name { $($(#[$fmeta])* $field: $ty,)*
            $($($(#[$ometa])* #[serde(skip_serializing_if = "Option::is_none")] $opt: Option<$oty>,)*)? });
    };
    (@build [$(#[$meta:meta])*] $name:ident { $($(#[$fmeta:meta])* $field:ident: $ty:ty,)* }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
        #[serde(rename_all = "camelCase")]
        pub struct $name {
            $($(#[$fmeta])* pub $field: $ty,)*
            #[serde(flatten)]
            pub extra: Extra,
        }
    };
}

object!(
    #[derive(Default)]
    EvidenceChecks {
        paths_checked: u64,
        locations_checked: u64,
        snippets_checked: u64,
        unknown_paths: u64,
        line_mismatches: u64,
        snippet_mismatches: u64,
        changed_files: u64,
    }
);

object!(ValidationRecord { validator: String, verdict: Verdict, rationale: String }
optional {
    reproduced_at: String,
    /// Set by the adjudicator after checking the cited evidence. Not the submitter's.
    verifier_confidence: f64,
    checks: EvidenceChecks,
});

object!(NoveltyRecord { status: NoveltyStatus, sources: Vec<String> }
optional { checked_at: String, rationale: String });

impl Default for NoveltyRecord {
    fn default() -> Self {
        Self {
            status: NoveltyStatus::NotChecked,
            sources: vec![],
            checked_at: None,
            rationale: None,
            extra: Extra::new(),
        }
    }
}

object!(Finding {
    id: String,
    title: String,
    category: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    cwe: Option<String>,
    severity: Severity,
    confidence: f64,
    status: FindingStatus,
    description: String,
    attack_scenario: String,
    remediation: String,
    source: String,
    evidence: Vec<Evidence>,
    validation: Vec<ValidationRecord>,
    novelty: NoveltyRecord,
    tags: Vec<String>,
}
optional {
    /// Findings from other tools at the same place. They are linked, not merged.
    related_findings: Vec<String>,
});

object!(InventoryFile {
    absolute_path: String,
    relative_path: String,
    extension: String,
    language: String,
    size: u64,
});

object!(Inventory {
    root: String,
    files: Vec<InventoryFile>,
    skipped_files: u64,
    languages: IndexMap<String, u64>,
}
optional {
    /// Since schema 1.3.
    unreadable_folders: Vec<String>,
});

object!(ManifestFile {
    relative_path: String,
    absolute_path: String,
    language: String,
    extension: String,
    size: u64,
    sha256: String,
});

object!(
    /// What a run may analyse, fixed when it starts.
    RunManifest { root: String, created_at: String, files: Vec<ManifestFile> }
);

object!(ScannerCoverage {
    scanner: String,
    languages: Vec<String>,
    eligible_files: u64,
    /// Absent when the engine does not report coverage per file.
    #[serde(skip_serializing_if = "Option::is_none")]
    analyzed_files: Option<u64>,
    skipped_files: u64,
    skip_reasons: Vec<String>,
    failed: bool,
    timed_out: bool,
});

object!(AgentRunResult {
    agent: String,
    findings: Vec<Finding>,
    notes: Vec<String>,
    duration_ms: u64,
    available: bool,
}
optional { coverage: ScannerCoverage });

object!(ToolFailure { tool: String, error: String });

object!(ModelCoverage {
    list_calls: u64,
    search_calls: u64,
    files_read: u64,
    files_listed: u64,
    scanner_runs: IndexMap<String, u64>,
    tool_failures: Vec<ToolFailure>,
    uninspected_files: Vec<String>,
});

object!(ModelRunSummary {
    /// Public reports leave provider and model out.
    #[serde(skip_serializing_if = "Option::is_none")]
    provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    model: Option<String>,
    agent: String,
    turns: u64,
    tool_calls: u64,
    stop_reason: String,
}
optional { total_tokens: u64, coverage: ModelCoverage, prompt_version: String });

object!(ReportEnvironment { captured_at: String, platform: String }
optional {
    waysafe_version: String,
    python_worker_version: String,
    python_command: String,
    python_version: String,
    semgrep_version: String,
    git_commit: String,
});

object!(
    /// The model judge's opinions. They never change a finding's status.
    JudgeSummary {
        #[serde(skip_serializing_if = "Option::is_none")]
        provider: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        model: Option<String>,
        judged: u64,
        confirmed: u64,
        rejected: u64,
        inconclusive: u64,
        refusals: u64,
        errors: u64,
    }
    optional { skipped: u64, total_tokens: u64 }
);

object!(ReportManifest {
    file_count: u64,
    total_bytes: u64,
    changed_files: Vec<String>,
    files: Vec<ManifestFile>,
});

object!(ScanReport {
    schema_version: String,
    run_id: String,
    started_at: String,
    completed_at: String,
    target: String,
    run_status: RunStatus,
    run_status_reasons: Vec<String>,
    inventory: Inventory,
    manifest: ReportManifest,
    #[serde(skip_serializing_if = "Option::is_none")]
    environment: Option<ReportEnvironment>,
    agents: Vec<AgentRunResult>,
    findings: Vec<Finding>,
    limitations: Vec<String>,
}
optional {
    model: ModelRunSummary,
    judges: JudgeSummary,
    /// Another model, which only got what the first judge had not confirmed.
    second_judge: JudgeSummary,
});

object!(
    /// Schema 1.0: without the status of the run and without a manifest. Only read.
    ReportV1 {
        schema_version: String,
        run_id: String,
        started_at: String,
        completed_at: String,
        target: String,
        inventory: Inventory,
        agents: Vec<AgentRunResult>,
        findings: Vec<Finding>,
        limitations: Vec<String>,
    }
);

object!(ReproducerSpec { command: String, args: Vec<String>, expected_effect: String });

object!(Observation { effect_observed: bool, observed: String } optional { preconditions: String });

object!(ReproductionAttempt {
    at: String,
    environment: String,
    role: String,
    command: String,
    exit_code: Option<i64>,
    timed_out: bool,
    duration_ms: u64,
    stdout_tail: String,
    stderr_tail: String,
}
optional { observation: Observation, observation_error: String });

object!(CaseOrigin { run_id: String, report_path: String, finding_id: String, agent: String });
object!(CaseNote { at: String, actor: String, note: String });

object!(ResearchCase {
    schema_version: String,
    id: String,
    created_at: String,
    updated_at: String,
    origin: CaseOrigin,
    target: String,
    status: CaseStatus,
    hypothesis: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    entry_point: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    trust_boundary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    call_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    invariant: Option<String>,
    finding: Finding,
    manifest: RunManifest,
    #[serde(skip_serializing_if = "Option::is_none")]
    environment: Option<ReportEnvironment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reproducer: Option<ReproducerSpec>,
    attempts: Vec<ReproductionAttempt>,
    notes: Vec<CaseNote>,
});

names!(Role { User = "user", Assistant = "assistant" });

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", rename_all_fields = "camelCase")]
pub enum ContentBlock {
    Text {
        text: String,
        #[serde(flatten)]
        extra: Extra,
    },
    ToolCall {
        id: String,
        name: String,
        input: Map<String, Value>,
        #[serde(flatten)]
        extra: Extra,
    },
    ToolResult {
        tool_call_id: String,
        content: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        is_error: Option<bool>,
        #[serde(flatten)]
        extra: Extra,
    },
}

object!(ModelMessage { role: Role, content: Vec<ContentBlock> });

object!(Transcript {
    run_id: String,
    provider: String,
    model: String,
    agent: String,
    turns: u64,
    tool_calls: u64,
    stop_reason: String,
    messages: Vec<ModelMessage>,
}
optional { redacted: bool });
