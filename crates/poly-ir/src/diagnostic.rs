//! Structured compiler diagnostics (operating errors and warnings).
//!
//! Per `docs/contributing/assertions.md`, all external input errors, expired waivers,
//! schema drift, and cloud quota overflows MUST be returned as `Diagnostic` values
//! and never trigger Rust panics.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::common::{Cloud, SourceSpan};

/// Canonical machine-readable diagnostic codes.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[allow(non_camel_case_types)]
pub enum DiagnosticCode {
    /// Emitted symbol (action, condition key, Azure alias/GUID, GCP constraint/CEL field)
    /// does not match the active live-fetched `SchemaPack` (ADR 0003).
    E_SCHEMA_DRIFT,
    /// Policy requested `mode = "audit"` in preventive-only v0.1 (ADR 0004).
    E_PREVENTIVE_ONLY,
    /// Control cannot be enforced preventively on target cloud and `onUnsupported = "error"`.
    E_UNSUPPORTED_CONTROL,
    /// Control is only partially enforceable preventively (`preventive_partial`).
    W_PARTIAL_ENFORCEMENT,
    /// A waiver's `expiresAt` timestamp is at or before the compiler's injected `now_utc`.
    E_WAIVER_EXPIRED,
    /// Packed AWS SCP/RCP statements exceed the 5,120-byte or max-policies-per-target budget.
    E_AWS_SCP_BUDGET_EXCEEDED,
    /// Multiple GCP policies targeting the same managed constraint on the same scope conflict.
    E_GCP_CONSTRAINT_CONFLICT,
    /// Structural `PolicySpec` validation failure (cycles, dangling scope, duplicate ID, etc.).
    E_INVALID_SPEC,
    /// An active waiver expires within the configured forecast window (`poly check`).
    W_WAIVER_EXPIRING_SOON,
    /// An AWS SCP/RCP slot exceeds the configured byte-budget utilization threshold (`poly check`).
    W_SCP_BUDGET_HIGH,
    /// A waiver cannot be enforced on this cloud or artifact type and remains fail-closed.
    W_WAIVER_NOT_ENFORCEABLE,
}

/// Severity of a compiler diagnostic.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Error,
    Warning,
    Info,
}

/// Structured compiler diagnostic emitted during validation, lowering, packing, or schema gating.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Diagnostic {
    pub code: DiagnosticCode,
    pub severity: DiagnosticSeverity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud: Option<Cloud>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_span: Option<SourceSpan>,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

impl Diagnostic {
    /// Returns true if this diagnostic blocks compilation.
    pub const fn is_error(&self) -> bool {
        matches!(self.severity, DiagnosticSeverity::Error)
    }
}
