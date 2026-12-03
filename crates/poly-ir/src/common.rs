//! Shared primitives used across `PolicySpec`, `PolicyBundle`, `CoverageReport`, and `Diagnostic`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Supported cloud providers for v0.1 preventive guardrails.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Cloud {
    Aws,
    Azure,
    Gcp,
}

impl Cloud {
    /// Canonical lowercase identifier for this cloud.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aws => "aws",
            Self::Azure => "azure",
            Self::Gcp => "gcp",
        }
    }
}

/// Source location captured from the TypeScript fluent DSL for compiler diagnostics.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceSpan {
    pub file: String,
    pub line: u32,
    pub col: u32,
}

/// Requested enforcement mode on a policy.
///
/// Note: v0.1 is preventive-only (ADR 0004). `Audit` is accepted in `PolicySpec`
/// so the compiler can emit a structured `E_PREVENTIVE_ONLY` diagnostic rather
/// than a raw JSON parse failure.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementMode {
    #[default]
    Enforce,
    Audit,
}

/// How the compiler responds when a cloud supports a control only partially (`preventive_partial`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PartialPolicyBehavior {
    #[default]
    AllowWithWarning,
    Error,
}

/// How the compiler responds when a cloud cannot enforce a control preventively (`unsupported`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UnsupportedPolicyBehavior {
    #[default]
    Error,
    Skip,
}

/// Storage classes targeted by `block_public_storage`.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum StorageType {
    Object,
    Block,
    File,
}

/// Encryption scopes targeted by `require_cmk_encryption`.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionScope {
    ObjectStorage,
    BlockStorage,
    Database,
    Secrets,
}

/// Audit/governance planes targeted by `protect_audit_logging`.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum AuditTarget {
    CloudTrail,
    ActivityLog,
    AuditLogSink,
    OrgMembership,
}

/// Service planes targeted by `require_tls_in_transit`.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum TlsService {
    /// Object storage data plane (S3, Azure Storage Accounts, GCS).
    ObjectStorage,
    /// Managed relational databases (RDS, Azure SQL, Cloud SQL).
    Database,
    /// Generic control/data-plane API endpoints.
    Api,
}

/// Network exposure targets blocked by `block_public_network`.
#[derive(
    Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum PublicNetworkTarget {
    /// Public IPs attached to virtual machines / NICs.
    ComputeVm,
    /// Public endpoints on managed databases.
    Database,
    /// Internet gateways and elastic/public IP associations.
    InternetGateway,
}

/// GCP Custom Org Policy enforcement action.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GcpActionType {
    Allow,
    Deny,
}
