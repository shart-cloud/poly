//! Mandatory coverage & enforcement fidelity report (`coverage.v1`, ADR 0004).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::common::Cloud;

/// Schema version for `CoverageReport`.
pub const COVERAGE_REPORT_VERSION: &str = "coverage.v1";

/// Honest classification of how faithfully a target cloud enforces a control preventively.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Fidelity {
    /// Fully enforced preventively at control-plane admission/API time.
    PreventiveFull,
    /// Enforced preventively with known semantic gaps (must carry a rationale).
    PreventivePartial,
    /// Cannot be enforced preventively on this cloud engine.
    Unsupported,
}

/// Outcome for a single `(policy_id, cloud, scope)` tuple during compilation.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    Enforced,
    Skipped,
    Failed,
}

/// Coverage accounting record for one `(policy_id, cloud, scope)` tuple.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CoverageEntry {
    pub policy_id: String,
    pub cloud: Cloud,
    pub scope: String,
    pub fidelity: Fidelity,
    pub status: CoverageStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    pub artifact_logical_ids: Vec<String>,
}

/// Complete coverage matrix emitted on every compile so nothing is silently dropped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CoverageReport {
    pub schema_version: String,
    pub generated_at_utc: String,
    pub entries: Vec<CoverageEntry>,
}
