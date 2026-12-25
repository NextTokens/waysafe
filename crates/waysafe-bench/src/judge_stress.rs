//! How a judge does on an equal mix of real findings and convincing false ones.

use serde::{Deserialize, Serialize};

use crate::owasp::SafeKind;
use crate::stats::{Interval, interval95, rate};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Confirmed,
    Rejected,
    Inconclusive,
    /// The judge gave no opinion, so this counts neither for nor against it.
    Error,
}

/// What the summary needs of one judged finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Judged {
    pub id: String,
    pub ground_truth_vulnerable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safe_difficulty: Option<SafeKind>,
    pub judge_verdict: Verdict,
    #[serde(default)]
    pub tokens: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrueFindings {
    pub scored: u64,
    pub confirmed: u64,
    pub rejected: u64,
    pub inconclusive: u64,
    pub retention_rate: f64,
    #[serde(rename = "retentionCI95")]
    pub retention_ci95: Interval,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FalseFindings {
    pub scored: u64,
    pub rejected: u64,
    pub inconclusive: u64,
    pub confirmed_wrongly: u64,
    pub strict_rejection_rate: f64,
    #[serde(rename = "strictRejectionCI95")]
    pub strict_rejection_ci95: Interval,
    /// Only a confirmed finding passes the gate, so an undecided one is blocked too.
    pub gate_block_rate: f64,
    #[serde(rename = "gateBlockCI95")]
    pub gate_block_ci95: Interval,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Totals {
    pub total_cases: u64,
    pub errors: u64,
    pub total_tokens: u64,
    pub true_findings: TrueFindings,
    pub false_findings: FalseFindings,
}

pub fn summarize<'a>(outcomes: impl Iterator<Item = &'a Judged> + Clone) -> Totals {
    let count = |real: bool, verdict: Verdict| {
        outcomes.clone().filter(|o| o.ground_truth_vulnerable == real && o.judge_verdict == verdict).count()
            as u64
    };
    let of = |real| [Verdict::Confirmed, Verdict::Rejected, Verdict::Inconclusive].map(|v| count(real, v));
    let [confirmed, rejected, inconclusive] = of(true);
    let scored = confirmed + rejected + inconclusive;
    let true_findings = TrueFindings {
        scored,
        confirmed,
        rejected,
        inconclusive,
        retention_rate: rate(confirmed, scored),
        retention_ci95: interval95(confirmed, scored),
    };
    let [confirmed_wrongly, rejected, inconclusive] = of(false);
    let scored = confirmed_wrongly + rejected + inconclusive;
    let blocked = rejected + inconclusive;
    Totals {
        total_cases: outcomes.clone().count() as u64,
        errors: count(true, Verdict::Error) + count(false, Verdict::Error),
        total_tokens: outcomes.clone().map(|o| o.tokens).sum(),
        true_findings,
        false_findings: FalseFindings {
            scored,
            rejected,
            inconclusive,
            confirmed_wrongly,
            strict_rejection_rate: rate(rejected, scored),
            strict_rejection_ci95: interval95(rejected, scored),
            gate_block_rate: rate(blocked, scored),
            gate_block_ci95: interval95(blocked, scored),
        },
    }
}
