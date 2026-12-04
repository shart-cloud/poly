//! Compiled IaC-agnostic `PolicyBundle` contract (`policy-bundle.v1`, ADR 0002).
//!
//! This is the sole artifact consumed by `poly-emit-tf`, `@poly/pulumi`,
//! `@poly/alchemy`, and `poly-sim`.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::GcpActionType;
use crate::coverage::CoverageReport;
use crate::diagnostic::Diagnostic;
use crate::lockfile::Lockfile;
use crate::spec::AzureTargetKind;

fn is_management_group(kind: &AzureTargetKind) -> bool {
    *kind == AzureTargetKind::ManagementGroup
}

/// Schema version for `PolicyBundle`.
pub const POLICY_BUNDLE_VERSION: &str = "policy-bundle.v1";

/// Top-level output returned by `poly-core::compile`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompileOutput {
    /// Present when compilation succeeded with zero error diagnostics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<PolicyBundle>,
    pub coverage: CoverageReport,
    pub diagnostics: Vec<Diagnostic>,
    pub lockfile: Lockfile,
}

/// Versioned, deterministic, IaC-agnostic compiled policy bundle.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyBundle {
    pub schema_version: String,
    pub schema_lock: BundleSchemaLock,
    pub aws: AwsBundle,
    pub azure: AzureBundle,
    pub gcp: GcpBundle,
    pub coverage: CoverageReport,
}

/// Exact `SchemaPack` provenance pinned into a compiled `PolicyBundle`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BundleSchemaLock {
    pub schema_pack_version: String,
    pub digest_sha256: String,
    pub fetched_at_utc: String,
}

// ---------------------------------------------------------------------------
// AWS Bundle
// ---------------------------------------------------------------------------

/// AWS Organizations policy type.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AwsPolicyType {
    ServiceControlPolicy,
    ResourceControlPolicy,
}

/// Finalized AWS Organizations policies (already minified & packed) and attachment edges.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AwsBundle {
    #[serde(default)]
    pub scps: Vec<AwsPolicyDoc>,
    #[serde(default)]
    pub rcps: Vec<AwsPolicyDoc>,
    #[serde(default)]
    pub attachments: Vec<AwsPolicyAttachment>,
}

/// One packed AWS SCP or RCP ready to be provisioned by any IaC adapter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AwsPolicyDoc {
    pub logical_id: String,
    pub name: String,
    pub description: String,
    pub policy_type: AwsPolicyType,
    /// Canonically minified IAM policy JSON string (`byte_len <= 5120`).
    pub document_json: String,
    pub byte_len: usize,
    pub source_policy_ids: Vec<String>,
    pub statement_ids: Vec<String>,
}

/// Attachment edge binding one AWS SCP/RCP to a Root, OU, or Account target ID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AwsPolicyAttachment {
    pub logical_id: String,
    pub policy_logical_id: String,
    pub target_id: String,
    pub policy_type: AwsPolicyType,
}

// ---------------------------------------------------------------------------
// Azure Bundle
// ---------------------------------------------------------------------------

/// Finalized Azure Policy definitions, Initiatives, assignments, and time-bound exemptions.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AzureBundle {
    #[serde(default)]
    pub custom_definitions: Vec<AzureCustomDefinition>,
    #[serde(default)]
    pub initiatives: Vec<AzureInitiative>,
    #[serde(default)]
    pub assignments: Vec<AzureAssignment>,
    #[serde(default)]
    pub exemptions: Vec<AzureExemption>,
}

/// Custom Azure Policy Definition (only emitted when no verified built-in covers the control).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AzureCustomDefinition {
    pub logical_id: String,
    pub name: String,
    pub display_name: String,
    pub description: String,
    pub mode: String,
    pub management_group_id: String,
    #[serde(default, skip_serializing_if = "is_management_group")]
    pub scope_kind: AzureTargetKind,
    pub policy_rule: Value,
    #[serde(default)]
    pub parameters: BTreeMap<String, Value>,
    pub source_policy_id: String,
}

/// Reference to either a verified Azure built-in Policy ID or a custom definition in this bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AzurePolicyRef {
    #[serde(rename_all = "camelCase")]
    Builtin { definition_id: String, guid: String },
    #[serde(rename_all = "camelCase")]
    Custom { logical_id: String },
    #[serde(rename_all = "camelCase")]
    Initiative { logical_id: String },
}

/// One member policy inside an Azure Policy Initiative (`PolicySetDefinition`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AzureInitiativeMember {
    pub reference_id: String,
    pub policy_ref: AzurePolicyRef,
    #[serde(default)]
    pub parameter_values: BTreeMap<String, Value>,
}

/// Azure Policy Set Definition (Initiative) grouping multiple preventive policies on a scope.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AzureInitiative {
    pub logical_id: String,
    pub name: String,
    pub display_name: String,
    pub description: String,
    pub management_group_id: String,
    #[serde(default, skip_serializing_if = "is_management_group")]
    pub scope_kind: AzureTargetKind,
    pub members: Vec<AzureInitiativeMember>,
    pub source_policy_ids: Vec<String>,
}

/// Azure Policy enforcement mode on an assignment.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "PascalCase")]
pub enum AzureEnforcementMode {
    Default,
    DoNotEnforce,
}

/// Assignment binding a built-in definition, custom definition, or Initiative to an Azure scope.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AzureAssignment {
    pub logical_id: String,
    pub name: String,
    pub display_name: String,
    pub scope_id: String,
    #[serde(default, skip_serializing_if = "is_management_group")]
    pub scope_kind: AzureTargetKind,
    pub policy_ref: AzurePolicyRef,
    pub enforcement_mode: AzureEnforcementMode,
    #[serde(default)]
    pub parameter_values: BTreeMap<String, Value>,
    pub source_policy_ids: Vec<String>,
}

/// Time-bound Azure Policy Exemption generated from an active `Waiver`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AzureExemption {
    pub logical_id: String,
    pub name: String,
    pub scope_id: String,
    #[serde(default, skip_serializing_if = "is_management_group")]
    pub scope_kind: AzureTargetKind,
    pub assignment_logical_id: String,
    pub category: String,
    pub expires_on: String,
    pub description: String,
    pub waiver_id: String,
    /// Optional member `referenceId`s inside an Initiative assignment exempted by this waiver.
    /// Empty means the entire assignment is exempted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_definition_reference_ids: Vec<String>,
}

// ---------------------------------------------------------------------------
// GCP Bundle
// ---------------------------------------------------------------------------

/// Finalized GCP Organization Policies and Custom Org Policy CEL constraints.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GcpBundle {
    #[serde(default)]
    pub custom_constraints: Vec<GcpCustomConstraint>,
    #[serde(default)]
    pub org_policies: Vec<GcpOrgPolicy>,
}

/// GCP Custom Organization Policy constraint backed by a validated CEL expression.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GcpCustomConstraint {
    pub logical_id: String,
    /// Full resource name (e.g., `"organizations/123456789/customConstraints/custom.requireCmk"`).
    pub name: String,
    pub parent_org: String,
    pub display_name: String,
    pub description: String,
    pub resource_types: Vec<String>,
    pub method_types: Vec<String>,
    pub condition_cel: String,
    pub action_type: GcpActionType,
    pub source_policy_id: String,
}

/// One rule inside a GCP Org Policy spec.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GcpOrgPolicyRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enforce: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_all: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny_all: Option<bool>,
    #[serde(default)]
    pub allowed_values: Vec<String>,
    #[serde(default)]
    pub denied_values: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition_cel: Option<String>,
}

/// GCP Organization Policy binding a managed or custom constraint to an org/folder/project.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GcpOrgPolicy {
    pub logical_id: String,
    pub parent_target: String,
    pub constraint_name: String,
    #[serde(default)]
    pub inherit_from_parent: bool,
    #[serde(default)]
    pub reset: bool,
    pub rules: Vec<GcpOrgPolicyRule>,
    pub source_policy_ids: Vec<String>,
}
