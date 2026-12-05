//! Canonical input specification (`policy-spec.v1`) produced by `@poly/dsl`.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::common::{
    AuditTarget, Cloud, EncryptionScope, EnforcementMode, GcpActionType, PartialPolicyBehavior,
    PublicNetworkTarget, SourceSpan, StorageType, TlsService, UnsupportedPolicyBehavior,
};

/// Schema version for `PolicySpec`.
pub const POLICY_SPEC_VERSION: &str = "policy-spec.v1";

/// Top-level input specification accepted by `poly-core::compile`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicySpec {
    pub schema_version: String,
    pub org: OrgGraph,
    pub policies: Vec<PolicyDefinition>,
}

/// Cloud-agnostic organizational hierarchy and emergency break-glass exclusions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OrgGraph {
    /// AWS Organizations ID (e.g., `"o-a1b2c3d4e5"`). Required when AWS policies emit an
    /// org-perimeter RCP (`aws:PrincipalOrgID`) or OU-scoped waivers (`aws:PrincipalOrgPaths`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_org_id: Option<String>,
    pub break_glass: BreakGlassConfig,
    /// Logical scope name (e.g., `"root"`, `"prod"`, `"sandbox"`) -> scope node.
    pub scopes: BTreeMap<String, ScopeNode>,
}

/// Emergency / IaC deployer principals excluded from preventive deny statements.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BreakGlassConfig {
    #[serde(default)]
    pub aws_principal_arns: Vec<String>,
    #[serde(default)]
    pub azure_principal_ids: Vec<String>,
    #[serde(default)]
    pub gcp_principals: Vec<String>,
    /// AWS only: when true, emit a dedicated `ProtectBreakGlassRoles` SCP statement denying
    /// member accounts from creating or modifying IAM roles matching `awsPrincipalArns`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub protect_aws_role_creation: bool,
}

const fn is_false(b: &bool) -> bool {
    !*b
}

/// One node in the logical `OrgGraph` mapped onto concrete cloud targets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScopeNode {
    #[serde(default)]
    pub parent: Option<String>,
    pub targets: CloudTargets,
}

/// Concrete cloud targets bound to a logical scope.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CloudTargets {
    #[serde(default)]
    pub aws: Vec<AwsTarget>,
    #[serde(default)]
    pub azure: Vec<AzureTarget>,
    #[serde(default)]
    pub gcp: Vec<GcpTarget>,
}

/// AWS Organizations target level.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AwsTargetKind {
    Root,
    Ou,
    Account,
}

/// Concrete AWS target binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AwsTarget {
    pub kind: AwsTargetKind,
    pub id: String,
}

/// Azure Resource Manager scope level.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AzureTargetKind {
    #[default]
    ManagementGroup,
    Subscription,
}

/// Concrete Azure target binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AzureTarget {
    pub kind: AzureTargetKind,
    pub id: String,
}

/// GCP Resource Manager hierarchy level.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GcpTargetKind {
    Organization,
    Folder,
    Project,
}

/// Concrete GCP target binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GcpTarget {
    pub kind: GcpTargetKind,
    pub id: String,
}

/// Compliance and ownership metadata attached to a policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyMetadata {
    #[serde(default)]
    pub frameworks: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
}

/// A single preventive governance policy declaration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyDefinition {
    pub id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub metadata: PolicyMetadata,
    pub scopes: Vec<String>,
    pub clouds: Vec<Cloud>,
    #[serde(default)]
    pub mode: EnforcementMode,
    #[serde(default)]
    pub on_partial: PartialPolicyBehavior,
    #[serde(default)]
    pub on_unsupported: UnsupportedPolicyBehavior,
    /// Portable cloud-agnostic control intent (optional if `escapeHatches` covers all clouds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent: Option<ControlIntent>,
    /// Optional per-cloud provider-native escape hatches overriding or supplementing `intent`.
    #[serde(default)]
    pub escape_hatches: BTreeMap<Cloud, EscapeHatch>,
    #[serde(default)]
    pub waivers: Vec<Waiver>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_span: Option<SourceSpan>,
}

/// Constraint on a single mandatory tag key for `require_tags_on_create`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TagConstraint {
    /// If present, the tag value must be one of these allowed values; otherwise any non-empty value is accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_values: Option<Vec<String>>,
}

/// Strongly typed, cloud-agnostic semantic preventive control primitives (Golden 5 in v0.1, +5 in v0.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ControlIntent {
    /// Restrict cloud resource creation/API calls to approved regions/locations.
    #[serde(rename_all = "camelCase")]
    RestrictRegions {
        regions: Vec<String>,
        #[serde(default = "default_true")]
        exempt_global_services: bool,
    },
    /// Prevent public access to storage services (and optionally enforce org perimeter RCP on AWS).
    #[serde(rename_all = "camelCase")]
    BlockPublicStorage {
        storage_types: Vec<StorageType>,
        #[serde(default)]
        require_org_perimeter_rcp: bool,
    },
    /// Require mandatory tags/labels at resource creation time.
    #[serde(rename_all = "camelCase")]
    RequireTagsOnCreate {
        required_tags: BTreeMap<String, TagConstraint>,
        resource_types: Vec<String>,
    },
    /// Require customer-managed encryption keys (CMK/KMS) for targeted scopes.
    #[serde(rename_all = "camelCase")]
    RequireCmkEncryption {
        scopes: Vec<EncryptionScope>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kms_key_pattern: Option<String>,
    },
    /// Prevent disabling or tampering with org audit logging and governance trails.
    #[serde(rename_all = "camelCase")]
    ProtectAuditLogging { targets: Vec<AuditTarget> },
    /// Require encrypted transport (TLS) for data-plane access to targeted services.
    #[serde(rename_all = "camelCase")]
    RequireTlsInTransit {
        services: Vec<TlsService>,
        /// Minimum TLS protocol version (`"1.2"` or `"1.3"`); omitted means provider default floor.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        min_tls_version: Option<String>,
        /// AWS only: additionally emit an RCP denying non-TLS access on RCP-supported services.
        #[serde(default)]
        enforce_rcp: bool,
    },
    /// Prevent workloads from acquiring public internet-facing network endpoints.
    #[serde(rename_all = "camelCase")]
    BlockPublicNetwork { targets: Vec<PublicNetworkTarget> },
    /// Prevent creation/use of long-lived static credentials (root usage, access keys, shared keys).
    #[serde(rename_all = "camelCase")]
    RestrictStaticCredentials {
        #[serde(default = "default_true")]
        block_root_usage: bool,
        #[serde(default = "default_true")]
        block_long_lived_keys: bool,
        #[serde(default = "default_true")]
        block_storage_shared_keys: bool,
    },
    /// Deny-list or allow-list cloud services (mutually exclusive).
    #[serde(rename_all = "camelCase")]
    RestrictServices {
        #[serde(default)]
        denied_services: Vec<String>,
        #[serde(default)]
        allowed_services: Vec<String>,
    },
    /// Enforce an identity/data perimeter: only principals from approved orgs/domains may access data.
    #[serde(rename_all = "camelCase")]
    EnforceDataPerimeter {
        /// AWS Organizations IDs (`o-...`) trusted by the perimeter (defaults to `org.awsOrgId`).
        #[serde(default)]
        allowed_org_ids: Vec<String>,
        /// GCP `iam.allowedPolicyMemberDomains` values (Cloud Identity customer IDs, e.g. `C0xxxxxxx`).
        #[serde(default)]
        allowed_domains: Vec<String>,
        /// Optional service filter (provider service prefixes, e.g. `s3`, `kms`); empty means all supported.
        #[serde(default)]
        services: Vec<String>,
        #[serde(default = "default_true")]
        require_secure_transport: bool,
    },
    /// Prevent cryptographic key destruction, disabling, or deletion-protection bypass.
    #[serde(rename_all = "camelCase")]
    ProtectKmsKeys {
        /// AWS only: additionally deny `kms:PutKeyPolicy` by non-break-glass principals.
        #[serde(default)]
        protect_key_policy: bool,
    },
    /// Require IMDSv2 token-authenticated instance metadata (prevents SSRF credential theft).
    #[serde(rename_all = "camelCase")]
    RequireImdsv2 {
        /// Optional maximum PUT response hop limit (`ec2:MetadataHttpPutResponseHopLimit`, e.g. 1 or 2).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_hop_limit: Option<u32>,
    },
    /// Harden compute runtime defaults: block default VPCs, public snapshots/disk export, and require Shielded VMs.
    #[serde(rename_all = "camelCase")]
    HardenComputeRuntime {
        #[serde(default = "default_true")]
        block_default_vpc: bool,
        #[serde(default = "default_true")]
        block_public_snapshots: bool,
        #[serde(default = "default_true")]
        require_shielded_vm: bool,
    },
}

const fn default_true() -> bool {
    true
}

impl ControlIntent {
    /// Canonical snake_case slug matching `conformance/<slug>.json`.
    pub const fn slug(&self) -> &'static str {
        match self {
            Self::RestrictRegions { .. } => "restrict_regions",
            Self::BlockPublicStorage { .. } => "block_public_storage",
            Self::RequireTagsOnCreate { .. } => "require_tags_on_create",
            Self::RequireCmkEncryption { .. } => "require_cmk_encryption",
            Self::ProtectAuditLogging { .. } => "protect_audit_logging",
            Self::RequireTlsInTransit { .. } => "require_tls_in_transit",
            Self::BlockPublicNetwork { .. } => "block_public_network",
            Self::RestrictStaticCredentials { .. } => "restrict_static_credentials",
            Self::RestrictServices { .. } => "restrict_services",
            Self::EnforceDataPerimeter { .. } => "enforce_data_perimeter",
            Self::ProtectKmsKeys { .. } => "protect_kms_keys",
            Self::RequireImdsv2 { .. } => "require_imdsv2",
            Self::HardenComputeRuntime { .. } => "harden_compute_runtime",
        }
    }

    /// All canonical control slugs (Golden 5 + v0.2 + v0.7 preventive controls; used by architecture guardrails).
    pub const ALL_SLUGS: &'static [&'static str] = &[
        "restrict_regions",
        "block_public_storage",
        "require_tags_on_create",
        "require_cmk_encryption",
        "protect_audit_logging",
        "require_tls_in_transit",
        "block_public_network",
        "restrict_static_credentials",
        "restrict_services",
        "enforce_data_perimeter",
        "protect_kms_keys",
        "require_imdsv2",
        "harden_compute_runtime",
    ];
}

/// Provider-native escape hatch participating in scoping, waivers, packing, and schema gating.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EscapeHatch {
    #[serde(rename_all = "camelCase")]
    AwsScp { statements: Vec<Value> },
    #[serde(rename_all = "camelCase")]
    AwsRcp { statements: Vec<Value> },
    #[serde(rename_all = "camelCase")]
    AzurePolicy {
        mode: String,
        policy_rule: Value,
        #[serde(default)]
        parameters: BTreeMap<String, Value>,
    },
    #[serde(rename_all = "camelCase")]
    GcpOrgPolicy {
        constraint: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enforce: Option<bool>,
        #[serde(default)]
        allowed_values: Vec<String>,
        #[serde(default)]
        denied_values: Vec<String>,
        /// Optional ordered GCP org policy rules (including conditional rules via `conditionCel`).
        /// When non-empty, supersedes the shorthand `enforce`/`allowedValues`/`deniedValues` fields.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        rules: Vec<crate::GcpOrgPolicyRule>,
    },
    #[serde(rename_all = "camelCase")]
    GcpCel {
        resource_types: Vec<String>,
        method_types: Vec<String>,
        condition_cel: String,
        action_type: GcpActionType,
    },
}

/// Time-bound exemption evaluated deterministically against the injected compiler clock.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Waiver {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    pub owner: String,
    pub reason: String,
    /// RFC 3339 UTC timestamp (e.g., `"2026-09-01T00:00:00Z"`).
    pub expires_at: String,
}
