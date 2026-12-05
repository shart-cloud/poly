//! Multi-cloud desired-vs-observed state drift detector (`poly drift`, ticket `v0.6-03`).
//!
//! Pure, deterministic, Sans-IO comparison of a compiled `PolicyBundle` (desired state)
//! against a [`LiveOrgSnapshot`] (observed state exported from AWS Organizations,
//! Azure Policy, and GCP Org Policy):
//! `detect_drift(desired, observed, opts) -> DriftReport`, plus text and Markdown
//! renderers for terminals, PR comments, and scheduled alerts.
//!
//! # Matching
//!
//! | Cloud | Resource | Key |
//! |---|---|---|
//! | AWS | SCP / RCP | `(policyType, name)`; attachments via `attachedTargetIds` |
//! | Azure | definitions, initiatives, assignments, exemptions | `(normalized ARM scope, name)` (case-insensitive) |
//! | GCP | custom constraints | full constraint `name` |
//! | GCP | org policies | `(parentTarget, constraintName)` (`constraints/` prefix ignored) |
//!
//! Azure scopes are normalized respecting `scopeKind`: `mg-prod` ==
//! `/providers/Microsoft.Management/managementGroups/mg-prod` and a subscription `sub-id`
//! == `/subscriptions/sub-id`.
//!
//! # Semantic comparison (no false positives from cloud reformatting)
//!
//! - AWS documents are parsed and canonicalized: object keys sorted, statements keyed by
//!   `Sid`, single-string vs array `Action`/`NotAction`/`Resource`/`NotResource`/`Principal`
//!   and condition values normalized to sorted, de-duplicated sets.
//! - Azure JSON (`policyRule`, `parameters`, `parameterValues`) is compared with object
//!   keys lowercased (Azure Policy is case-insensitive on property names) and the `effect`
//!   value lowercased; ARM IDs and names are compared case-insensitively.
//! - GCP CEL is whitespace-normalized outside string literals; rule order, `allowedValues` /
//!   `deniedValues` order, and the `is:` value prefix are ignored.
//! - Cosmetic metadata (`displayName`, `description`) is never compared.
//!
//! Field-level notes read `field: desired -> observed`.
//!
//! # Severity
//!
//! | Kind | Severity |
//! |---|---|
//! | `missing_in_cloud` | critical — a guardrail is absent |
//! | `content_drifted` | critical — a guardrail was weakened or altered (including Azure `notScopes` / `overrides` / `resourceSelectors` on a managed assignment) |
//! | `attachment_drifted` | critical when a desired attachment is detached; warning when only extra attachments exist |
//! | `content_drifted` (GCP child scope) | critical — an unmanaged org policy on a folder/project overrides a constraint the bundle manages at an ancestor scope (reported even when `!include_unmanaged`) |
//! | `exemption_drifted` | critical when an exemption was **widened** (later/no expiry, broader member scope, re-targeted, or an unmanaged exemption on a managed assignment); warning otherwise (narrowed, re-categorized, or a desired exemption absent — enforcement is stricter than intended) |
//! | `unmanaged_in_cloud` | info — shadow/click-ops policy not managed by this bundle (omitted when `!include_unmanaged`) |
//!
//! AWS-managed default policies (`FullAWSAccess`, `RCPFullAWSAccess`) are never reported
//! as unmanaged.
//!
//! # Declared coverage
//!
//! A snapshot may declare `capturedClouds`. Clouds it omits are not evaluated: their desired
//! resources are excluded from `desiredTotal` (never reported `missing_in_cloud`), their
//! observed state is ignored, and clouds the bundle manages are listed in
//! `DriftReport::skipped_clouds`. Without `capturedClouds` every cloud is evaluated.
//!
//! Severity thresholds (`DriftReport::has_finding_at_or_above`) rank
//! `critical` > `warning` > `info` explicitly via `DriftSeverity::rank`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use poly_ir::{
    AwsPolicyType, AzureAssignment, AzureCustomDefinition, AzureEnforcementMode, AzureExemption,
    AzureInitiative, AzurePolicyRef, AzureTargetKind, Cloud, GcpActionType, GcpCustomConstraint,
    GcpOrgPolicy, GcpOrgPolicyRule, PolicyBundle,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::time::UtcTimestamp;

/// Schema version for [`LiveOrgSnapshot`].
pub const LIVE_SNAPSHOT_VERSION: &str = "live-snapshot.v1";

/// AWS-managed default policies attached to every organization; never reported as unmanaged.
pub const AWS_MANAGED_DEFAULT_POLICIES: &[&str] = &["FullAWSAccess", "RCPFullAWSAccess"];

/// Maximum field-level notes emitted per JSON comparison before eliding.
const MAX_JSON_NOTES: usize = 8;

/// Maximum characters of inline JSON rendered in a note.
const MAX_INLINE_CHARS: usize = 160;

const ARM_MG_PREFIX: &str = "/providers/Microsoft.Management/managementGroups/";
const ARM_SUB_PREFIX: &str = "/subscriptions/";
const ARM_AUTHZ: &str = "/providers/Microsoft.Authorization";

// ---------------------------------------------------------------------------
// Observed state snapshot
// ---------------------------------------------------------------------------

fn default_snapshot_version() -> String {
    LIVE_SNAPSHOT_VERSION.to_owned()
}

fn default_enforcement_mode() -> AzureEnforcementMode {
    AzureEnforcementMode::Default
}

fn is_management_group(kind: &AzureTargetKind) -> bool {
    *kind == AzureTargetKind::ManagementGroup
}

/// Observed policy state exported from live cloud control planes (`live-snapshot.v1`).
///
/// Every section defaults to empty, so single-cloud or partial snapshots deserialize cleanly.
///
/// `capturedClouds` declares which clouds the export actually covers. When absent, every
/// cloud is treated as captured (an empty section means "nothing deployed there", so desired
/// resources are reported `missing_in_cloud`). When present, clouds not listed are skipped:
/// their desired resources are neither counted nor reported missing, and their observed
/// state is ignored (see [`DriftReport::skipped_clouds`]).
///
/// Every snapshot struct rejects unknown fields: a cloud-side field this detector does not
/// model (and so cannot compare) must fail loudly rather than be silently dropped, since it
/// may narrow or weaken a guardrail.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LiveOrgSnapshot {
    #[serde(default = "default_snapshot_version")]
    pub schema_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured_at_utc: Option<String>,
    /// Clouds this snapshot covers (`None` = all clouds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured_clouds: Option<Vec<Cloud>>,
    #[serde(default)]
    pub aws: ObservedAwsState,
    #[serde(default)]
    pub azure: ObservedAzureState,
    #[serde(default)]
    pub gcp: ObservedGcpState,
}

impl Default for LiveOrgSnapshot {
    fn default() -> Self {
        Self {
            schema_version: default_snapshot_version(),
            captured_at_utc: None,
            captured_clouds: None,
            aws: ObservedAwsState::default(),
            azure: ObservedAzureState::default(),
            gcp: ObservedGcpState::default(),
        }
    }
}

/// Observed AWS Organizations policies.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObservedAwsState {
    #[serde(default)]
    pub policies: Vec<ObservedAwsPolicy>,
}

/// One observed SCP or RCP with its attachment targets (Root, OU, or Account IDs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObservedAwsPolicy {
    pub name: String,
    pub policy_type: AwsPolicyType,
    /// Policy document as returned by the Organizations API (any whitespace/key order).
    pub document_json: String,
    #[serde(default)]
    pub attached_target_ids: Vec<String>,
}

/// Observed Azure Policy custom definitions, initiatives, assignments, and exemptions.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObservedAzureState {
    #[serde(default)]
    pub custom_definitions: Vec<ObservedAzureDefinition>,
    #[serde(default)]
    pub initiatives: Vec<ObservedAzureInitiative>,
    #[serde(default)]
    pub assignments: Vec<ObservedAzureAssignment>,
    #[serde(default)]
    pub exemptions: Vec<ObservedAzureExemption>,
}

/// Observed custom Azure Policy definition.
///
/// `scope` is either a full ARM scope path or a bare ID interpreted via `scopeKind`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObservedAzureDefinition {
    pub name: String,
    pub scope: String,
    #[serde(default, skip_serializing_if = "is_management_group")]
    pub scope_kind: AzureTargetKind,
    /// Empty is treated as Azure's default `Indexed`.
    #[serde(default)]
    pub mode: String,
    pub policy_rule: Value,
    #[serde(default)]
    pub parameters: BTreeMap<String, Value>,
}

/// Observed Azure Policy Set Definition (Initiative).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObservedAzureInitiative {
    pub name: String,
    pub scope: String,
    #[serde(default, skip_serializing_if = "is_management_group")]
    pub scope_kind: AzureTargetKind,
    #[serde(default)]
    pub members: Vec<ObservedAzureInitiativeMember>,
}

/// One observed member of an Azure Initiative.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObservedAzureInitiativeMember {
    pub reference_id: String,
    /// Full ARM ID of the member definition (built-in or custom).
    pub policy_definition_id: String,
    #[serde(default)]
    pub parameter_values: BTreeMap<String, Value>,
}

/// Observed Azure Policy assignment.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObservedAzureAssignment {
    pub name: String,
    pub scope: String,
    #[serde(default, skip_serializing_if = "is_management_group")]
    pub scope_kind: AzureTargetKind,
    /// Full ARM ID of the assigned definition or Initiative.
    pub policy_definition_id: String,
    #[serde(default = "default_enforcement_mode")]
    pub enforcement_mode: AzureEnforcementMode,
    #[serde(default)]
    pub parameter_values: BTreeMap<String, Value>,
    /// ARM scopes excluded from the assignment. Poly never emits `notScopes`, so any entry
    /// narrows the guardrail.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_scopes: Vec<String>,
    /// Effect/property overrides (e.g. an `Audit` effect override). Poly never emits
    /// `overrides`, so any entry weakens the guardrail.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overrides: Vec<Value>,
    /// Resource selectors limiting the assignment to a subset of resources. Poly never
    /// emits `resourceSelectors`, so any entry narrows the guardrail.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_selectors: Vec<Value>,
}

/// Observed Azure Policy exemption.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObservedAzureExemption {
    pub name: String,
    pub scope: String,
    #[serde(default, skip_serializing_if = "is_management_group")]
    pub scope_kind: AzureTargetKind,
    /// Full ARM ID of the exempted assignment.
    pub policy_assignment_id: String,
    #[serde(default)]
    pub category: String,
    /// `None` means the exemption never expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_on: Option<String>,
    /// Empty means the entire assignment is exempted.
    #[serde(default)]
    pub policy_definition_reference_ids: Vec<String>,
}

/// Observed GCP custom constraints and Org Policies.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObservedGcpState {
    #[serde(default)]
    pub custom_constraints: Vec<ObservedGcpCustomConstraint>,
    #[serde(default)]
    pub org_policies: Vec<ObservedGcpOrgPolicy>,
}

/// Observed GCP custom Org Policy constraint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObservedGcpCustomConstraint {
    /// Full resource name (`organizations/<id>/customConstraints/custom.<name>`).
    pub name: String,
    #[serde(default)]
    pub resource_types: Vec<String>,
    #[serde(default)]
    pub method_types: Vec<String>,
    #[serde(default)]
    pub condition_cel: String,
    pub action_type: GcpActionType,
}

/// Observed GCP Organization Policy on an org/folder/project.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObservedGcpOrgPolicy {
    pub parent_target: String,
    pub constraint_name: String,
    #[serde(default)]
    pub inherit_from_parent: bool,
    #[serde(default)]
    pub reset: bool,
    #[serde(default)]
    pub rules: Vec<GcpOrgPolicyRule>,
}

impl LiveOrgSnapshot {
    /// Whether this snapshot declares coverage of `cloud` (always true without
    /// `capturedClouds`).
    pub fn covers(&self, cloud: Cloud) -> bool {
        self.captured_clouds
            .as_ref()
            .is_none_or(|clouds| clouds.contains(&cloud))
    }

    /// Synthesize the observed state a perfectly applied `bundle` would produce (zero drift).
    ///
    /// Azure scopes and definition/assignment references are emitted as full ARM IDs, exactly
    /// as the Azure control plane reports them.
    pub fn from_bundle(bundle: &PolicyBundle) -> Self {
        let mut targets: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for a in &bundle.aws.attachments {
            targets
                .entry(a.policy_logical_id.as_str())
                .or_default()
                .push(a.target_id.clone());
        }
        let policies = bundle
            .aws
            .scps
            .iter()
            .chain(&bundle.aws.rcps)
            .map(|p| ObservedAwsPolicy {
                name: p.name.clone(),
                policy_type: p.policy_type,
                document_json: p.document_json.clone(),
                attached_target_ids: targets
                    .get(p.logical_id.as_str())
                    .cloned()
                    .unwrap_or_default(),
            })
            .collect();

        let idx = AzureIndex::new(bundle);
        let az = &bundle.azure;
        let azure = ObservedAzureState {
            custom_definitions: az
                .custom_definitions
                .iter()
                .map(|d| ObservedAzureDefinition {
                    name: d.name.clone(),
                    scope: azure_scope_path(&d.management_group_id, d.scope_kind),
                    scope_kind: d.scope_kind,
                    mode: d.mode.clone(),
                    policy_rule: d.policy_rule.clone(),
                    parameters: d.parameters.clone(),
                })
                .collect(),
            initiatives: az
                .initiatives
                .iter()
                .map(|i| ObservedAzureInitiative {
                    name: i.name.clone(),
                    scope: azure_scope_path(&i.management_group_id, i.scope_kind),
                    scope_kind: i.scope_kind,
                    members: i
                        .members
                        .iter()
                        .map(|m| ObservedAzureInitiativeMember {
                            reference_id: m.reference_id.clone(),
                            policy_definition_id: idx.definition_id(&m.policy_ref),
                            parameter_values: m.parameter_values.clone(),
                        })
                        .collect(),
                })
                .collect(),
            assignments: az
                .assignments
                .iter()
                .map(|a| ObservedAzureAssignment {
                    name: a.name.clone(),
                    scope: azure_scope_path(&a.scope_id, a.scope_kind),
                    scope_kind: a.scope_kind,
                    policy_definition_id: idx.definition_id(&a.policy_ref),
                    enforcement_mode: a.enforcement_mode,
                    parameter_values: a.parameter_values.clone(),
                    not_scopes: Vec::new(),
                    overrides: Vec::new(),
                    resource_selectors: Vec::new(),
                })
                .collect(),
            exemptions: az
                .exemptions
                .iter()
                .map(|e| ObservedAzureExemption {
                    name: e.name.clone(),
                    scope: azure_scope_path(&e.scope_id, e.scope_kind),
                    scope_kind: e.scope_kind,
                    policy_assignment_id: idx.assignment_id(&e.assignment_logical_id),
                    category: e.category.clone(),
                    expires_on: Some(e.expires_on.clone()),
                    policy_definition_reference_ids: e.policy_definition_reference_ids.clone(),
                })
                .collect(),
        };

        let gcp = ObservedGcpState {
            custom_constraints: bundle
                .gcp
                .custom_constraints
                .iter()
                .map(|c| ObservedGcpCustomConstraint {
                    name: c.name.clone(),
                    resource_types: c.resource_types.clone(),
                    method_types: c.method_types.clone(),
                    condition_cel: c.condition_cel.clone(),
                    action_type: c.action_type,
                })
                .collect(),
            org_policies: bundle
                .gcp
                .org_policies
                .iter()
                .map(|p| ObservedGcpOrgPolicy {
                    parent_target: p.parent_target.clone(),
                    constraint_name: p.constraint_name.clone(),
                    inherit_from_parent: p.inherit_from_parent,
                    reset: p.reset,
                    rules: p.rules.clone(),
                })
                .collect(),
        };

        Self {
            schema_version: default_snapshot_version(),
            captured_at_utc: None,
            captured_clouds: None,
            aws: ObservedAwsState { policies },
            azure,
            gcp,
        }
    }
}

// ---------------------------------------------------------------------------
// Drift model
// ---------------------------------------------------------------------------

/// Options controlling drift detection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DriftOptions {
    /// Report observed policies that are not managed by the bundle (`UnmanagedInCloud`).
    pub include_unmanaged: bool,
}

impl Default for DriftOptions {
    fn default() -> Self {
        Self {
            include_unmanaged: true,
        }
    }
}

/// Classification of one drift finding.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftKind {
    /// Desired resource is absent from the cloud.
    MissingInCloud,
    /// Resource exists but its effective content differs from the bundle.
    ContentDrifted,
    /// AWS policy exists but its attachment targets differ from the bundle.
    AttachmentDrifted,
    /// Azure exemption differs from, is absent from, or was added outside the bundle.
    ExemptionDrifted,
    /// Observed resource not managed by this bundle (shadow / click-ops policy).
    UnmanagedInCloud,
}

impl DriftKind {
    /// Snake-case label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingInCloud => "missing_in_cloud",
            Self::ContentDrifted => "content_drifted",
            Self::AttachmentDrifted => "attachment_drifted",
            Self::ExemptionDrifted => "exemption_drifted",
            Self::UnmanagedInCloud => "unmanaged_in_cloud",
        }
    }

    /// Baseline severity (attachment and exemption findings may be downgraded/escalated).
    pub const fn default_severity(self) -> DriftSeverity {
        match self {
            Self::MissingInCloud | Self::ContentDrifted | Self::AttachmentDrifted => {
                DriftSeverity::Critical
            }
            Self::ExemptionDrifted => DriftSeverity::Warning,
            Self::UnmanagedInCloud => DriftSeverity::Info,
        }
    }
}

/// Severity of one drift finding.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftSeverity {
    Critical,
    Warning,
    Info,
}

impl DriftSeverity {
    /// Lowercase label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::Warning => "warning",
            Self::Info => "info",
        }
    }

    /// Explicit gravity rank (higher is more severe): `info` 1 < `warning` 2 < `critical` 3.
    ///
    /// Severity thresholds compare ranks, never the derived `Ord` (which follows declaration
    /// order and is only used for deterministic sorting).
    pub const fn rank(self) -> u8 {
        match self {
            Self::Critical => 3,
            Self::Warning => 2,
            Self::Info => 1,
        }
    }

    /// Whether `self` is at least as severe as `min`.
    pub const fn is_at_least(self, min: Self) -> bool {
        self.rank() >= min.rank()
    }
}

/// Kind of cloud resource a finding concerns.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftResourceKind {
    AwsScp,
    AwsRcp,
    AzureCustomDefinition,
    AzureInitiative,
    AzureAssignment,
    AzureExemption,
    GcpCustomConstraint,
    GcpOrgPolicy,
}

impl DriftResourceKind {
    /// Short human-readable label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::AwsScp => "SCP",
            Self::AwsRcp => "RCP",
            Self::AzureCustomDefinition => "Policy definition",
            Self::AzureInitiative => "Initiative",
            Self::AzureAssignment => "Assignment",
            Self::AzureExemption => "Exemption",
            Self::GcpCustomConstraint => "Custom constraint",
            Self::GcpOrgPolicy => "Org policy",
        }
    }

    fn for_aws(t: AwsPolicyType) -> Self {
        match t {
            AwsPolicyType::ServiceControlPolicy => Self::AwsScp,
            AwsPolicyType::ResourceControlPolicy => Self::AwsRcp,
        }
    }
}

/// One desired-vs-observed discrepancy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DriftFinding {
    pub cloud: Cloud,
    pub resource_kind: DriftResourceKind,
    /// Bundle `logicalId` of the desired resource (`None` for unmanaged observed resources).
    pub logical_id: Option<String>,
    /// Cloud-side identity (AWS policy name, `name @ scope`, `constraint @ parent`, ...).
    pub name: String,
    pub kind: DriftKind,
    pub severity: DriftSeverity,
    /// One-line description.
    pub summary: String,
    /// Field-level notes (`field: desired -> observed`).
    pub details: Vec<String>,
}

impl DriftFinding {
    /// Deterministic ordering key: `(cloud, resourceKind, logicalId-or-name, kind)`.
    pub fn sort_key(&self) -> (Cloud, DriftResourceKind, &str, DriftKind) {
        (
            self.cloud,
            self.resource_kind,
            self.logical_id.as_deref().unwrap_or(&self.name),
            self.kind,
        )
    }
}

/// Aggregate drift counts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DriftSummary {
    /// Desired resources in the bundle (AWS policies, Azure definitions/initiatives/
    /// assignments/exemptions, GCP custom constraints/org policies).
    pub desired_total: usize,
    /// Desired resources with zero findings.
    pub in_sync: usize,
    pub missing: usize,
    pub content_drifted: usize,
    pub attachment_drifted: usize,
    pub exemption_drifted: usize,
    pub unmanaged: usize,
}

/// Complete drift report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DriftReport {
    /// True when any finding is reported.
    pub has_drift: bool,
    /// True when any reported finding is `critical`.
    pub has_critical_drift: bool,
    /// `capturedAtUtc` copied from the observed snapshot.
    pub captured_at_utc: Option<String>,
    /// Clouds with desired resources that were not evaluated because the snapshot's
    /// `capturedClouds` does not list them (sorted; empty when every cloud was evaluated).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_clouds: Vec<Cloud>,
    pub summary: DriftSummary,
    pub findings: Vec<DriftFinding>,
}

impl DriftReport {
    /// Number of reported findings at `severity`.
    pub fn count_severity(&self, severity: DriftSeverity) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == severity)
            .count()
    }

    /// True when any reported finding is at least as severe as `min_severity`
    /// (`critical` > `warning` > `info`, via [`DriftSeverity::rank`]).
    pub fn has_finding_at_or_above(&self, min_severity: DriftSeverity) -> bool {
        self.findings
            .iter()
            .any(|f| f.severity.is_at_least(min_severity))
    }
}

// ---------------------------------------------------------------------------
// Drift engine
// ---------------------------------------------------------------------------

/// Detect drift between a compiled bundle and an observed snapshot. Pure and deterministic.
pub fn detect_drift(
    desired: &PolicyBundle,
    observed: &LiveOrgSnapshot,
    opts: &DriftOptions,
) -> DriftReport {
    let mut out = Collector::default();
    let mut skipped_clouds = Vec::new();
    for cloud in [Cloud::Aws, Cloud::Azure, Cloud::Gcp] {
        if observed.covers(cloud) {
            cloud_drift(cloud, desired, observed, &mut out);
        } else {
            // Uncaptured cloud: evaluate against nothing purely to learn whether the bundle
            // manages anything there, then discard the result.
            let mut scratch = Collector::default();
            cloud_drift(cloud, desired, &LiveOrgSnapshot::default(), &mut scratch);
            if scratch.desired_total > 0 {
                skipped_clouds.push(cloud);
            }
        }
    }

    let mut findings = out.findings;
    if !opts.include_unmanaged {
        findings.retain(|f| f.kind != DriftKind::UnmanagedInCloud);
    }
    findings.sort_by(|a, b| {
        a.sort_key()
            .cmp(&b.sort_key())
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.details.cmp(&b.details))
            .then_with(|| a.summary.cmp(&b.summary))
    });

    let drifted: BTreeSet<(DriftResourceKind, &str)> = findings
        .iter()
        .filter_map(|f| f.logical_id.as_deref().map(|id| (f.resource_kind, id)))
        .collect();
    let count = |k: DriftKind| findings.iter().filter(|f| f.kind == k).count();
    let summary = DriftSummary {
        desired_total: out.desired_total,
        in_sync: out.desired_total.saturating_sub(drifted.len()),
        missing: count(DriftKind::MissingInCloud),
        content_drifted: count(DriftKind::ContentDrifted),
        attachment_drifted: count(DriftKind::AttachmentDrifted),
        exemption_drifted: count(DriftKind::ExemptionDrifted),
        unmanaged: count(DriftKind::UnmanagedInCloud),
    };
    let has_critical_drift = findings
        .iter()
        .any(|f| f.severity == DriftSeverity::Critical);

    DriftReport {
        has_drift: !findings.is_empty(),
        has_critical_drift,
        captured_at_utc: observed.captured_at_utc.clone(),
        skipped_clouds,
        summary,
        findings,
    }
}

fn cloud_drift(
    cloud: Cloud,
    desired: &PolicyBundle,
    observed: &LiveOrgSnapshot,
    out: &mut Collector,
) {
    match cloud {
        Cloud::Aws => aws_drift(desired, &observed.aws, out),
        Cloud::Azure => azure_drift(desired, &observed.azure, out),
        Cloud::Gcp => gcp_drift(desired, &observed.gcp, out),
    }
}

#[derive(Default)]
struct Collector {
    findings: Vec<DriftFinding>,
    desired_total: usize,
}

/// The resource a finding is about.
struct Subject {
    cloud: Cloud,
    resource_kind: DriftResourceKind,
    logical_id: Option<String>,
    name: String,
}

impl Subject {
    fn desired(
        cloud: Cloud,
        resource_kind: DriftResourceKind,
        logical_id: &str,
        name: String,
    ) -> Self {
        Self {
            cloud,
            resource_kind,
            logical_id: Some(logical_id.to_owned()),
            name,
        }
    }

    fn observed(cloud: Cloud, resource_kind: DriftResourceKind, name: String) -> Self {
        Self {
            cloud,
            resource_kind,
            logical_id: None,
            name,
        }
    }

    fn finding(
        &self,
        kind: DriftKind,
        severity: DriftSeverity,
        summary: String,
        details: Vec<String>,
    ) -> DriftFinding {
        DriftFinding {
            cloud: self.cloud,
            resource_kind: self.resource_kind,
            logical_id: self.logical_id.clone(),
            name: self.name.clone(),
            kind,
            severity,
            summary,
            details,
        }
    }

    fn missing(&self, details: Vec<String>) -> DriftFinding {
        let summary = format!("{} not found in cloud", self.resource_kind.label());
        self.finding(
            DriftKind::MissingInCloud,
            DriftKind::MissingInCloud.default_severity(),
            summary,
            details,
        )
    }

    fn content(&self, details: Vec<String>) -> DriftFinding {
        let summary = headline(&details);
        self.finding(
            DriftKind::ContentDrifted,
            DriftKind::ContentDrifted.default_severity(),
            summary,
            details,
        )
    }

    fn unmanaged(&self, details: Vec<String>) -> DriftFinding {
        let summary = format!(
            "{} exists in cloud but is not managed by this bundle",
            self.resource_kind.label()
        );
        self.finding(
            DriftKind::UnmanagedInCloud,
            DriftKind::UnmanagedInCloud.default_severity(),
            summary,
            details,
        )
    }
}

/// First note, with a count of the remainder.
fn headline(details: &[String]) -> String {
    match details {
        [] => "content differs".to_owned(),
        [only] => only.clone(),
        [first, rest @ ..] => format!("{first} (+{} more)", rest.len()),
    }
}

// --- Shared helpers --------------------------------------------------------

fn clip(s: &str) -> String {
    if s.chars().count() <= MAX_INLINE_CHARS {
        s.to_owned()
    } else {
        let head: String = s.chars().take(MAX_INLINE_CHARS).collect();
        format!("{head}…")
    }
}

fn compact(v: &Value) -> String {
    clip(&v.to_string())
}

fn list<S: AsRef<str>>(values: impl IntoIterator<Item = S>) -> String {
    let items: Vec<String> = values.into_iter().map(|s| s.as_ref().to_owned()).collect();
    format!("[{}]", items.join(", "))
}

fn scalar_str(v: &Value) -> String {
    v.as_str().map_or_else(|| v.to_string(), str::to_owned)
}

/// `label: -[removed] +[added]` for two string sets; nothing if equal.
fn set_change(out: &mut Vec<String>, label: &str, desired: &[String], observed: &[String]) {
    let d: BTreeSet<&String> = desired.iter().collect();
    let o: BTreeSet<&String> = observed.iter().collect();
    let removed: Vec<&String> = d.difference(&o).copied().collect();
    let added: Vec<&String> = o.difference(&d).copied().collect();
    let mut parts = Vec::new();
    if !removed.is_empty() {
        parts.push(format!("-{}", list(&removed)));
    }
    if !added.is_empty() {
        parts.push(format!("+{}", list(&added)));
    }
    if !parts.is_empty() {
        out.push(format!("{label}: {}", parts.join(" ")));
    }
}

fn values_as_strings(values: &[Value]) -> Vec<String> {
    values.iter().map(scalar_str).collect()
}

/// Leaf-level JSON diff producing `path: desired -> observed` notes.
fn json_diff(path: &str, desired: &Value, observed: &Value, out: &mut Vec<String>) {
    if desired == observed {
        return;
    }
    match (desired, observed) {
        (Value::Object(d), Value::Object(o)) => {
            let keys: BTreeSet<&String> = d.keys().chain(o.keys()).collect();
            for key in keys {
                let p = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                match (d.get(key), o.get(key)) {
                    (Some(a), Some(b)) => json_diff(&p, a, b, out),
                    (None, Some(b)) => out.push(format!("{p}: unexpected {}", compact(b))),
                    (Some(a), None) => out.push(format!("{p}: missing (desired {})", compact(a))),
                    (None, None) => {}
                }
            }
        }
        (Value::Array(d), Value::Array(o)) if d.len() == o.len() => {
            for (i, (a, b)) in d.iter().zip(o).enumerate() {
                json_diff(&format!("{path}[{i}]"), a, b, out);
            }
        }
        _ => out.push(format!(
            "{path}: {} -> {}",
            compact(desired),
            compact(observed)
        )),
    }
}

fn capped(mut notes: Vec<String>) -> Vec<String> {
    if notes.len() > MAX_JSON_NOTES {
        let extra = notes.len() - MAX_JSON_NOTES;
        notes.truncate(MAX_JSON_NOTES);
        notes.push(format!("… {extra} more difference(s)"));
    }
    notes
}

fn map_value(m: &BTreeMap<String, Value>) -> Value {
    Value::Object(m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
}

/// Recursively rebuild objects with sorted keys.
fn canonical_value(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let sorted: BTreeMap<&String, Value> =
                m.iter().map(|(k, v)| (k, canonical_value(v))).collect();
            Value::Object(sorted.into_iter().map(|(k, v)| (k.clone(), v)).collect())
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical_value).collect()),
        other => other.clone(),
    }
}

// --- AWS -------------------------------------------------------------------

fn aws_type_str(t: AwsPolicyType) -> &'static str {
    match t {
        AwsPolicyType::ServiceControlPolicy => "SCP",
        AwsPolicyType::ResourceControlPolicy => "RCP",
    }
}

fn aws_drift(desired: &PolicyBundle, observed: &ObservedAwsState, out: &mut Collector) {
    let mut obs: BTreeMap<(&'static str, &str), &ObservedAwsPolicy> = BTreeMap::new();
    for p in &observed.policies {
        obs.entry((aws_type_str(p.policy_type), p.name.trim()))
            .or_insert(p);
    }
    let mut targets: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for a in &desired.aws.attachments {
        targets
            .entry(a.policy_logical_id.as_str())
            .or_default()
            .insert(a.target_id.trim().to_owned());
    }

    let mut matched = BTreeSet::new();
    for p in desired.aws.scps.iter().chain(&desired.aws.rcps) {
        out.desired_total += 1;
        let subject = Subject::desired(
            Cloud::Aws,
            DriftResourceKind::for_aws(p.policy_type),
            &p.logical_id,
            p.name.clone(),
        );
        let expected_targets = targets
            .get(p.logical_id.as_str())
            .cloned()
            .unwrap_or_default();
        let key = (aws_type_str(p.policy_type), p.name.trim());
        let Some(o) = obs.get(&key) else {
            let details = if expected_targets.is_empty() {
                Vec::new()
            } else {
                vec![format!("expected attachments: {}", list(&expected_targets))]
            };
            out.findings.push(subject.missing(details));
            continue;
        };
        matched.insert(key);

        let content = aws_document_changes(&p.document_json, &o.document_json);
        if !content.is_empty() {
            out.findings.push(subject.content(content));
        }

        let actual: BTreeSet<String> = o
            .attached_target_ids
            .iter()
            .map(|t| t.trim().to_owned())
            .collect();
        let detached: Vec<&String> = expected_targets.difference(&actual).collect();
        let extra: Vec<&String> = actual.difference(&expected_targets).collect();
        if detached.is_empty() && extra.is_empty() {
            continue;
        }
        let mut details: Vec<String> = detached
            .iter()
            .map(|t| format!("detached from {t}"))
            .collect();
        details.extend(
            extra
                .iter()
                .map(|t| format!("unexpectedly attached to {t}")),
        );
        let (severity, summary) = if detached.is_empty() {
            (
                DriftSeverity::Warning,
                format!("attached to {} unexpected target(s)", extra.len()),
            )
        } else {
            (
                DriftSeverity::Critical,
                format!("detached from {} desired target(s)", detached.len()),
            )
        };
        out.findings.push(subject.finding(
            DriftKind::AttachmentDrifted,
            severity,
            summary,
            details,
        ));
    }

    for (key, o) in &obs {
        if matched.contains(key) || AWS_MANAGED_DEFAULT_POLICIES.contains(&key.1) {
            continue;
        }
        let subject = Subject::observed(
            Cloud::Aws,
            DriftResourceKind::for_aws(o.policy_type),
            o.name.clone(),
        );
        let mut attached: Vec<&str> = o.attached_target_ids.iter().map(String::as_str).collect();
        attached.sort_unstable();
        let details = if attached.is_empty() {
            Vec::new()
        } else {
            vec![format!("attached to {}", list(&attached))]
        };
        out.findings.push(subject.unmanaged(details));
    }
}

/// Canonical IAM document: non-statement top-level fields plus statements keyed by `Sid`
/// (or by canonical JSON for statements without one).
struct CanonicalIamDoc {
    header: Value,
    statements: BTreeMap<String, Value>,
}

fn canonical_iam_doc(raw: &str) -> Option<CanonicalIamDoc> {
    let doc: Value = serde_json::from_str(raw).ok()?;
    let obj = doc.as_object()?;
    let statements: Vec<&Value> = match obj.get("Statement") {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(single @ Value::Object(_)) => vec![single],
        None => Vec::new(),
        Some(_) => return None,
    };
    let mut header = obj.clone();
    header.remove("Statement");
    let mut keyed = BTreeMap::new();
    for stmt in statements {
        let canonical = canonical_statement(stmt);
        let key = match canonical.get("Sid").and_then(Value::as_str) {
            Some(sid) if !sid.is_empty() && !keyed.contains_key(sid) => sid.to_owned(),
            _ => canonical.to_string(),
        };
        keyed.insert(key, canonical);
    }
    Some(CanonicalIamDoc {
        header: canonical_value(&Value::Object(header)),
        statements: keyed,
    })
}

/// Normalize a scalar-or-array into a sorted, de-duplicated array of strings.
fn string_set(v: &Value) -> Value {
    let items: Vec<&Value> = match v {
        Value::Array(items) => items.iter().collect(),
        other => vec![other],
    };
    let set: BTreeSet<String> = items.into_iter().map(scalar_str).collect();
    Value::Array(set.into_iter().map(Value::String).collect())
}

fn canonical_statement(stmt: &Value) -> Value {
    let Some(obj) = stmt.as_object() else {
        return canonical_value(stmt);
    };
    let mut out = Map::new();
    let sorted: BTreeMap<&String, &Value> = obj.iter().collect();
    for (key, value) in sorted {
        let normalized = match key.as_str() {
            "Action" | "NotAction" | "Resource" | "NotResource" => string_set(value),
            "Principal" | "NotPrincipal" => match value {
                Value::Object(m) => {
                    let sorted: BTreeMap<&String, Value> =
                        m.iter().map(|(k, v)| (k, string_set(v))).collect();
                    Value::Object(sorted.into_iter().map(|(k, v)| (k.clone(), v)).collect())
                }
                other => other.clone(),
            },
            "Condition" => canonical_condition(value),
            _ => canonical_value(value),
        };
        out.insert(key.clone(), normalized);
    }
    Value::Object(out)
}

fn canonical_condition(v: &Value) -> Value {
    let Some(ops) = v.as_object() else {
        return canonical_value(v);
    };
    let sorted: BTreeMap<&String, Value> = ops
        .iter()
        .map(|(op, keys)| {
            let normalized = match keys.as_object() {
                Some(m) => {
                    let inner: BTreeMap<&String, Value> =
                        m.iter().map(|(k, v)| (k, string_set(v))).collect();
                    Value::Object(inner.into_iter().map(|(k, v)| (k.clone(), v)).collect())
                }
                None => canonical_value(keys),
            };
            (op, normalized)
        })
        .collect();
    Value::Object(sorted.into_iter().map(|(k, v)| (k.clone(), v)).collect())
}

fn statement_label(key: &str) -> String {
    if key.starts_with('{') {
        format!("unnamed statement {}", clip(key))
    } else {
        format!("statement {key:?}")
    }
}

/// Semantic notes describing how the observed IAM document differs from the desired one.
fn aws_document_changes(desired: &str, observed: &str) -> Vec<String> {
    let (Some(d), Some(o)) = (canonical_iam_doc(desired), canonical_iam_doc(observed)) else {
        if desired.trim() == observed.trim() {
            return Vec::new();
        }
        let side = if canonical_iam_doc(desired).is_none() {
            "desired"
        } else {
            "observed"
        };
        return vec![format!("{side} documentJson is not a parseable IAM policy")];
    };
    let mut out = Vec::new();
    json_diff("document", &d.header, &o.header, &mut out);
    let keys: BTreeSet<&String> = d.statements.keys().chain(o.statements.keys()).collect();
    for key in keys {
        let label = statement_label(key);
        match (d.statements.get(key), o.statements.get(key)) {
            (Some(_), None) => out.push(format!("{label} missing")),
            (None, Some(_)) => out.push(format!("{label} unexpected (not in bundle)")),
            (Some(a), Some(b)) if a != b => statement_changes(&label, a, b, &mut out),
            _ => {}
        }
    }
    out
}

fn as_strings(v: Option<&Value>) -> Option<Vec<String>> {
    match v? {
        Value::Array(items) => Some(values_as_strings(items)),
        _ => None,
    }
}

fn statement_changes(label: &str, desired: &Value, observed: &Value, out: &mut Vec<String>) {
    let (Some(d), Some(o)) = (desired.as_object(), observed.as_object()) else {
        out.push(format!(
            "{label}: {} -> {}",
            compact(desired),
            compact(observed)
        ));
        return;
    };
    let keys: BTreeSet<&String> = d.keys().chain(o.keys()).collect();
    for key in keys {
        let (dv, ov) = (d.get(key), o.get(key));
        if dv == ov {
            continue;
        }
        if key == "Condition" {
            condition_changes(label, dv, ov, out);
            continue;
        }
        let field = format!("{label} {key}");
        match (dv, ov) {
            (Some(a), Some(b)) => match (as_strings(Some(a)), as_strings(Some(b))) {
                (Some(x), Some(y)) => set_change(out, &field, &x, &y),
                _ => out.push(format!("{field}: {} -> {}", compact(a), compact(b))),
            },
            (None, Some(b)) => out.push(format!("{field} unexpected: {}", compact(b))),
            (Some(a), None) => out.push(format!("{field} missing (desired {})", compact(a))),
            (None, None) => {}
        }
    }
}

fn flatten_condition(v: Option<&Value>) -> BTreeMap<String, Value> {
    let mut flat = BTreeMap::new();
    let Some(Value::Object(ops)) = v else {
        return flat;
    };
    for (op, keys) in ops {
        match keys.as_object() {
            Some(m) => {
                for (k, val) in m {
                    flat.insert(format!("{op} {k}"), val.clone());
                }
            }
            None => {
                flat.insert(op.clone(), keys.clone());
            }
        }
    }
    flat
}

fn condition_changes(
    label: &str,
    desired: Option<&Value>,
    observed: Option<&Value>,
    out: &mut Vec<String>,
) {
    let d = flatten_condition(desired);
    let o = flatten_condition(observed);
    let keys: BTreeSet<&String> = d.keys().chain(o.keys()).collect();
    for key in keys {
        let field = format!("{label} Condition {key}");
        match (d.get(key), o.get(key)) {
            (Some(a), Some(b)) if a != b => match (as_strings(Some(a)), as_strings(Some(b))) {
                (Some(x), Some(y)) => set_change(out, &field, &x, &y),
                _ => out.push(format!("{field}: {} -> {}", compact(a), compact(b))),
            },
            (Some(a), None) => out.push(format!("{field} missing (desired {})", compact(a))),
            (None, Some(b)) => out.push(format!("{field} unexpected: {}", compact(b))),
            _ => {}
        }
    }
}

// --- Azure -----------------------------------------------------------------

/// Full ARM scope path for a bare or already-qualified Azure scope ID.
fn azure_scope_path(id: &str, kind: AzureTargetKind) -> String {
    let id = id.trim().trim_end_matches('/');
    if id.starts_with('/') {
        return id.to_owned();
    }
    match kind {
        AzureTargetKind::ManagementGroup => format!("{ARM_MG_PREFIX}{id}"),
        AzureTargetKind::Subscription => format!("{ARM_SUB_PREFIX}{id}"),
    }
}

/// Case-insensitive ARM comparison key.
fn arm_key(s: &str) -> String {
    s.trim().trim_end_matches('/').to_ascii_lowercase()
}

/// Compact display form of an ARM scope (`mg-prod`, `subscriptions/<id>`).
fn short_scope(path: &str) -> String {
    let lower = path.to_ascii_lowercase();
    let mg = ARM_MG_PREFIX.to_ascii_lowercase();
    if lower.starts_with(&mg) {
        return path[mg.len()..].to_owned();
    }
    if lower.starts_with(ARM_SUB_PREFIX) {
        return path[1..].to_owned();
    }
    path.to_owned()
}

/// True when an observed ARM ID refers to the expected one (full ID or bare trailing name).
fn arm_id_matches(expected: &str, observed: &str) -> bool {
    let e = arm_key(expected);
    let o = arm_key(observed);
    if e == o {
        return true;
    }
    !o.contains('/') && e.rsplit('/').next() == Some(o.as_str())
}

/// Azure Policy JSON is case-insensitive on property names; `effect` values too.
fn azure_canonical(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let sorted: BTreeMap<String, Value> = m
                .iter()
                .map(|(k, v)| {
                    let key = k.to_ascii_lowercase();
                    let value = match (key.as_str(), v) {
                        ("effect", Value::String(s)) => Value::String(s.to_ascii_lowercase()),
                        _ => azure_canonical(v),
                    };
                    (key, value)
                })
                .collect();
            Value::Object(sorted.into_iter().collect())
        }
        Value::Array(items) => Value::Array(items.iter().map(azure_canonical).collect()),
        other => other.clone(),
    }
}

fn azure_json_changes(field: &str, desired: &Value, observed: &Value, out: &mut Vec<String>) {
    let mut notes = Vec::new();
    json_diff(
        field,
        &azure_canonical(desired),
        &azure_canonical(observed),
        &mut notes,
    );
    out.extend(capped(notes));
}

fn enforcement_str(m: AzureEnforcementMode) -> &'static str {
    match m {
        AzureEnforcementMode::Default => "Default",
        AzureEnforcementMode::DoNotEnforce => "DoNotEnforce",
    }
}

type ArmKey = (String, String);

fn azure_key(scope: &str, kind: AzureTargetKind, name: &str) -> ArmKey {
    (
        arm_key(&azure_scope_path(scope, kind)),
        name.trim().to_ascii_lowercase(),
    )
}

fn azure_display(name: &str, scope: &str, kind: AzureTargetKind) -> String {
    format!("{name} @ {}", short_scope(&azure_scope_path(scope, kind)))
}

fn index_observed<T>(items: &[T], key: impl Fn(&T) -> ArmKey) -> BTreeMap<ArmKey, &T> {
    let mut map = BTreeMap::new();
    for item in items {
        map.entry(key(item)).or_insert(item);
    }
    map
}

/// Bundle-side lookups resolving logical references to ARM IDs.
struct AzureIndex<'a> {
    definitions: BTreeMap<&'a str, &'a AzureCustomDefinition>,
    initiatives: BTreeMap<&'a str, &'a AzureInitiative>,
    assignments: BTreeMap<&'a str, &'a AzureAssignment>,
}

impl<'a> AzureIndex<'a> {
    fn new(bundle: &'a PolicyBundle) -> Self {
        let az = &bundle.azure;
        Self {
            definitions: az
                .custom_definitions
                .iter()
                .map(|d| (d.logical_id.as_str(), d))
                .rev()
                .collect(),
            initiatives: az
                .initiatives
                .iter()
                .map(|i| (i.logical_id.as_str(), i))
                .rev()
                .collect(),
            assignments: az
                .assignments
                .iter()
                .map(|a| (a.logical_id.as_str(), a))
                .rev()
                .collect(),
        }
    }

    /// Expected ARM ID of the definition or Initiative a reference points to.
    fn definition_id(&self, r: &AzurePolicyRef) -> String {
        match r {
            AzurePolicyRef::Builtin { definition_id, .. } => definition_id.clone(),
            AzurePolicyRef::Custom { logical_id } => {
                match self.definitions.get(logical_id.as_str()) {
                    Some(d) => format!(
                        "{}{ARM_AUTHZ}/policyDefinitions/{}",
                        azure_scope_path(&d.management_group_id, d.scope_kind),
                        d.name
                    ),
                    None => format!("unresolved custom definition {logical_id}"),
                }
            }
            AzurePolicyRef::Initiative { logical_id } => {
                match self.initiatives.get(logical_id.as_str()) {
                    Some(i) => format!(
                        "{}{ARM_AUTHZ}/policySetDefinitions/{}",
                        azure_scope_path(&i.management_group_id, i.scope_kind),
                        i.name
                    ),
                    None => format!("unresolved initiative {logical_id}"),
                }
            }
        }
    }

    /// Expected ARM ID of an assignment in this bundle.
    fn assignment_id(&self, logical_id: &str) -> String {
        match self.assignments.get(logical_id) {
            Some(a) => assignment_arm_id(a),
            None => format!("unresolved assignment {logical_id}"),
        }
    }
}

fn assignment_arm_id(a: &AzureAssignment) -> String {
    format!(
        "{}{ARM_AUTHZ}/policyAssignments/{}",
        azure_scope_path(&a.scope_id, a.scope_kind),
        a.name
    )
}

fn azure_drift(desired: &PolicyBundle, observed: &ObservedAzureState, out: &mut Collector) {
    let idx = AzureIndex::new(desired);
    azure_definitions(desired, observed, out);
    azure_initiatives(desired, observed, &idx, out);
    azure_assignments(desired, observed, &idx, out);
    azure_exemptions(desired, observed, &idx, out);
}

fn normalized_mode(mode: &str) -> String {
    let m = mode.trim();
    if m.is_empty() {
        "indexed".to_owned()
    } else {
        m.to_ascii_lowercase()
    }
}

fn azure_definitions(desired: &PolicyBundle, observed: &ObservedAzureState, out: &mut Collector) {
    let obs = index_observed(&observed.custom_definitions, |d| {
        azure_key(&d.scope, d.scope_kind, &d.name)
    });
    let mut matched = BTreeSet::new();
    for d in &desired.azure.custom_definitions {
        out.desired_total += 1;
        let subject = Subject::desired(
            Cloud::Azure,
            DriftResourceKind::AzureCustomDefinition,
            &d.logical_id,
            azure_display(&d.name, &d.management_group_id, d.scope_kind),
        );
        let key = azure_key(&d.management_group_id, d.scope_kind, &d.name);
        let Some(o) = obs.get(&key) else {
            out.findings.push(subject.missing(Vec::new()));
            continue;
        };
        matched.insert(key);
        let mut details = Vec::new();
        if normalized_mode(&d.mode) != normalized_mode(&o.mode) {
            details.push(format!("mode: {:?} -> {:?}", d.mode, o.mode));
        }
        azure_json_changes("policyRule", &d.policy_rule, &o.policy_rule, &mut details);
        azure_json_changes(
            "parameters",
            &map_value(&d.parameters),
            &map_value(&o.parameters),
            &mut details,
        );
        if !details.is_empty() {
            out.findings.push(subject.content(details));
        }
    }
    for (key, o) in &obs {
        if !matched.contains(key) {
            let subject = Subject::observed(
                Cloud::Azure,
                DriftResourceKind::AzureCustomDefinition,
                azure_display(&o.name, &o.scope, o.scope_kind),
            );
            out.findings.push(subject.unmanaged(Vec::new()));
        }
    }
}

fn azure_initiatives(
    desired: &PolicyBundle,
    observed: &ObservedAzureState,
    idx: &AzureIndex<'_>,
    out: &mut Collector,
) {
    let obs = index_observed(&observed.initiatives, |i| {
        azure_key(&i.scope, i.scope_kind, &i.name)
    });
    let mut matched = BTreeSet::new();
    for i in &desired.azure.initiatives {
        out.desired_total += 1;
        let subject = Subject::desired(
            Cloud::Azure,
            DriftResourceKind::AzureInitiative,
            &i.logical_id,
            azure_display(&i.name, &i.management_group_id, i.scope_kind),
        );
        let key = azure_key(&i.management_group_id, i.scope_kind, &i.name);
        let Some(o) = obs.get(&key) else {
            out.findings.push(subject.missing(Vec::new()));
            continue;
        };
        matched.insert(key);

        let mut details = Vec::new();
        let observed_members: BTreeMap<&str, &ObservedAzureInitiativeMember> = o
            .members
            .iter()
            .rev()
            .map(|m| (m.reference_id.as_str(), m))
            .collect();
        let mut seen = BTreeSet::new();
        let mut desired_members: Vec<_> = i.members.iter().collect();
        desired_members.sort_by(|a, b| a.reference_id.cmp(&b.reference_id));
        for m in desired_members {
            seen.insert(m.reference_id.as_str());
            let Some(om) = observed_members.get(m.reference_id.as_str()) else {
                details.push(format!("member {:?} missing", m.reference_id));
                continue;
            };
            let expected = idx.definition_id(&m.policy_ref);
            if !arm_id_matches(&expected, &om.policy_definition_id) {
                details.push(format!(
                    "member {:?} policyDefinitionId: {expected} -> {}",
                    m.reference_id, om.policy_definition_id
                ));
            }
            azure_json_changes(
                &format!("member {:?} parameterValues", m.reference_id),
                &map_value(&m.parameter_values),
                &map_value(&om.parameter_values),
                &mut details,
            );
        }
        for (ref_id, _) in observed_members {
            if !seen.contains(ref_id) {
                details.push(format!("member {ref_id:?} unexpected (not in bundle)"));
            }
        }
        if !details.is_empty() {
            out.findings.push(subject.content(details));
        }
    }
    for (key, o) in &obs {
        if !matched.contains(key) {
            let subject = Subject::observed(
                Cloud::Azure,
                DriftResourceKind::AzureInitiative,
                azure_display(&o.name, &o.scope, o.scope_kind),
            );
            let refs: Vec<&str> = o.members.iter().map(|m| m.reference_id.as_str()).collect();
            out.findings
                .push(subject.unmanaged(vec![format!("members: {}", list(refs))]));
        }
    }
}

fn azure_assignments(
    desired: &PolicyBundle,
    observed: &ObservedAzureState,
    idx: &AzureIndex<'_>,
    out: &mut Collector,
) {
    let obs = index_observed(&observed.assignments, |a| {
        azure_key(&a.scope, a.scope_kind, &a.name)
    });
    let mut matched = BTreeSet::new();
    for a in &desired.azure.assignments {
        out.desired_total += 1;
        let subject = Subject::desired(
            Cloud::Azure,
            DriftResourceKind::AzureAssignment,
            &a.logical_id,
            azure_display(&a.name, &a.scope_id, a.scope_kind),
        );
        let key = azure_key(&a.scope_id, a.scope_kind, &a.name);
        let Some(o) = obs.get(&key) else {
            out.findings.push(subject.missing(Vec::new()));
            continue;
        };
        matched.insert(key);

        let mut details = assignment_narrowing(o);
        match (a.enforcement_mode, o.enforcement_mode) {
            (AzureEnforcementMode::Default, AzureEnforcementMode::DoNotEnforce) => details.push(
                "enforcementMode: Default -> DoNotEnforce (enforcement downgraded to audit-only)"
                    .to_owned(),
            ),
            (d, o) if d != o => details.push(format!(
                "enforcementMode: {} -> {}",
                enforcement_str(d),
                enforcement_str(o)
            )),
            _ => {}
        }
        let expected = idx.definition_id(&a.policy_ref);
        if !arm_id_matches(&expected, &o.policy_definition_id) {
            details.push(format!(
                "policyDefinitionId: {expected} -> {}",
                o.policy_definition_id
            ));
        }
        azure_json_changes(
            "parameterValues",
            &map_value(&a.parameter_values),
            &map_value(&o.parameter_values),
            &mut details,
        );
        if !details.is_empty() {
            out.findings.push(subject.content(details));
        }
    }
    for (key, o) in &obs {
        if !matched.contains(key) {
            let subject = Subject::observed(
                Cloud::Azure,
                DriftResourceKind::AzureAssignment,
                azure_display(&o.name, &o.scope, o.scope_kind),
            );
            let mut details = vec![
                format!("policyDefinitionId: {}", o.policy_definition_id),
                format!("enforcementMode: {}", enforcement_str(o.enforcement_mode)),
            ];
            details.extend(assignment_narrowing(o));
            out.findings.push(subject.unmanaged(details));
        }
    }
}

/// Notes for assignment modifiers that narrow or weaken a guardrail in place.
///
/// Poly never emits `notScopes`, `overrides`, or `resourceSelectors`, so any observed entry
/// hollows out the managed assignment (excluded scopes, an `Audit`/`Disabled` effect
/// override, or enforcement limited to a resource subset) while it still looks assigned.
fn assignment_narrowing(o: &ObservedAzureAssignment) -> Vec<String> {
    let mut notes = Vec::new();
    if !o.not_scopes.is_empty() {
        notes.push(format!(
            "notScopes: [] -> {} (assignment excludes {} scope(s))",
            list(o.not_scopes.iter().map(|s| clip(s))),
            o.not_scopes.len()
        ));
    }
    if !o.overrides.is_empty() {
        notes.push(format!(
            "overrides: [] -> {} (effect/property overridden on {} selector(s))",
            compact(&Value::Array(o.overrides.clone())),
            o.overrides.len()
        ));
    }
    if !o.resource_selectors.is_empty() {
        notes.push(format!(
            "resourceSelectors: [] -> {} (assignment limited to a resource subset)",
            compact(&Value::Array(o.resource_selectors.clone()))
        ));
    }
    notes
}

/// Parse an exemption expiry, accepting `Z` or `+00:00` UTC suffixes.
fn parse_expiry(raw: &str) -> Option<UtcTimestamp> {
    let t = raw.trim();
    let t = t
        .strip_suffix("+00:00")
        .map_or_else(|| t.to_owned(), |head| format!("{head}Z"));
    UtcTimestamp::parse_rfc3339_utc(&t).ok()
}

/// Compare one desired exemption to its observed counterpart.
/// Returns `(notes, widened)`; widened exemptions are critical.
fn exemption_changes(
    d: &AzureExemption,
    o: &ObservedAzureExemption,
    expected_assignment: &str,
) -> (Vec<String>, bool) {
    let mut notes = Vec::new();
    let mut widened = false;

    if !arm_id_matches(expected_assignment, &o.policy_assignment_id) {
        widened = true;
        notes.push(format!(
            "policyAssignmentId: {expected_assignment} -> {} (exemption re-targeted)",
            o.policy_assignment_id
        ));
    }

    match &o.expires_on {
        None => {
            widened = true;
            notes.push(format!(
                "expiresOn: {} -> (none) (exemption made permanent)",
                d.expires_on
            ));
        }
        Some(obs) => match (parse_expiry(&d.expires_on), parse_expiry(obs)) {
            (Some(a), Some(b)) if b > a => {
                widened = true;
                notes.push(format!(
                    "expiresOn: {} -> {obs} (exemption extended)",
                    d.expires_on
                ));
            }
            (Some(a), Some(b)) if b < a => {
                notes.push(format!(
                    "expiresOn: {} -> {obs} (exemption shortened)",
                    d.expires_on
                ));
            }
            (Some(_), Some(_)) => {}
            _ if d.expires_on.trim() != obs.trim() => {
                widened = true;
                notes.push(format!(
                    "expiresOn: {} -> {obs} (unparseable expiry)",
                    d.expires_on
                ));
            }
            _ => {}
        },
    }

    let desired_refs: BTreeSet<&String> = d.policy_definition_reference_ids.iter().collect();
    let observed_refs: BTreeSet<&String> = o.policy_definition_reference_ids.iter().collect();
    if desired_refs != observed_refs {
        let broadened = (!desired_refs.is_empty() && observed_refs.is_empty())
            || (!desired_refs.is_empty() && !observed_refs.is_subset(&desired_refs));
        widened |= broadened;
        let show = |s: &BTreeSet<&String>| {
            if s.is_empty() {
                "all members".to_owned()
            } else {
                list(s.iter())
            }
        };
        notes.push(format!(
            "policyDefinitionReferenceIds: {} -> {} ({})",
            show(&desired_refs),
            show(&observed_refs),
            if broadened {
                "exemption broadened"
            } else {
                "exemption narrowed"
            }
        ));
    }

    if !d.category.trim().eq_ignore_ascii_case(o.category.trim()) {
        notes.push(format!("category: {:?} -> {:?}", d.category, o.category));
    }
    (notes, widened)
}

fn azure_exemptions(
    desired: &PolicyBundle,
    observed: &ObservedAzureState,
    idx: &AzureIndex<'_>,
    out: &mut Collector,
) {
    let obs = index_observed(&observed.exemptions, |e| {
        azure_key(&e.scope, e.scope_kind, &e.name)
    });
    let mut matched = BTreeSet::new();
    for e in &desired.azure.exemptions {
        out.desired_total += 1;
        let subject = Subject::desired(
            Cloud::Azure,
            DriftResourceKind::AzureExemption,
            &e.logical_id,
            azure_display(&e.name, &e.scope_id, e.scope_kind),
        );
        let key = azure_key(&e.scope_id, e.scope_kind, &e.name);
        let Some(o) = obs.get(&key) else {
            out.findings.push(
                subject.finding(
                    DriftKind::ExemptionDrifted,
                    DriftSeverity::Warning,
                    "approved exemption not found in cloud (enforcement stricter than intended)"
                        .to_owned(),
                    vec![format!("expected until {}", e.expires_on)],
                ),
            );
            continue;
        };
        matched.insert(key);
        let expected = idx.assignment_id(&e.assignment_logical_id);
        let (details, widened) = exemption_changes(e, o, &expected);
        if details.is_empty() {
            continue;
        }
        let severity = if widened {
            DriftSeverity::Critical
        } else {
            DriftSeverity::Warning
        };
        let summary = headline(&details);
        out.findings
            .push(subject.finding(DriftKind::ExemptionDrifted, severity, summary, details));
    }

    for (key, o) in &obs {
        if matched.contains(key) {
            continue;
        }
        let name = azure_display(&o.name, &o.scope, o.scope_kind);
        let weakened = desired
            .azure
            .assignments
            .iter()
            .find(|a| arm_id_matches(&assignment_arm_id(a), &o.policy_assignment_id));
        let expiry = o.expires_on.clone().unwrap_or_else(|| "(never)".to_owned());
        match weakened {
            Some(a) => {
                let subject =
                    Subject::observed(Cloud::Azure, DriftResourceKind::AzureExemption, name);
                out.findings.push(subject.finding(
                    DriftKind::ExemptionDrifted,
                    DriftSeverity::Critical,
                    format!(
                        "unmanaged exemption weakens managed assignment {}",
                        a.logical_id
                    ),
                    vec![
                        format!("policyAssignmentId: {}", o.policy_assignment_id),
                        format!("expiresOn: {expiry}"),
                    ],
                ));
            }
            None => {
                let subject =
                    Subject::observed(Cloud::Azure, DriftResourceKind::AzureExemption, name);
                out.findings.push(subject.unmanaged(vec![
                    format!("policyAssignmentId: {}", o.policy_assignment_id),
                    format!("expiresOn: {expiry}"),
                ]));
            }
        }
    }
}

// --- GCP -------------------------------------------------------------------

fn action_str(a: GcpActionType) -> &'static str {
    match a {
        GcpActionType::Allow => "ALLOW",
        GcpActionType::Deny => "DENY",
    }
}

fn is_word_byte(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Normalize CEL whitespace outside string literals: whitespace is dropped unless it
/// separates two word characters, where it collapses to a single space.
pub fn normalize_cel(cel: &str) -> String {
    let mut out = String::with_capacity(cel.len());
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut pending_space = false;
    for c in cel.trim().chars() {
        if let Some(q) = quote {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        if c.is_whitespace() {
            pending_space = true;
            continue;
        }
        if pending_space && out.chars().last().is_some_and(is_word_byte) && is_word_byte(c) {
            out.push(' ');
        }
        pending_space = false;
        if c == '\'' || c == '"' {
            quote = Some(c);
        }
        out.push(c);
    }
    out
}

fn sorted_set(values: &[String], upper: bool) -> Vec<String> {
    let set: BTreeSet<String> = values
        .iter()
        .map(|v| {
            let t = v.trim();
            if upper {
                t.to_ascii_uppercase()
            } else {
                t.to_owned()
            }
        })
        .collect();
    set.into_iter().collect()
}

fn gcp_drift(desired: &PolicyBundle, observed: &ObservedGcpState, out: &mut Collector) {
    gcp_constraints(&desired.gcp.custom_constraints, observed, out);
    gcp_org_policies(&desired.gcp.org_policies, observed, out);
}

fn gcp_constraints(
    desired: &[GcpCustomConstraint],
    observed: &ObservedGcpState,
    out: &mut Collector,
) {
    let mut obs: BTreeMap<&str, &ObservedGcpCustomConstraint> = BTreeMap::new();
    for c in &observed.custom_constraints {
        obs.entry(c.name.trim()).or_insert(c);
    }
    let mut matched = BTreeSet::new();
    for c in desired {
        out.desired_total += 1;
        let subject = Subject::desired(
            Cloud::Gcp,
            DriftResourceKind::GcpCustomConstraint,
            &c.logical_id,
            c.name.clone(),
        );
        let Some(o) = obs.get(c.name.trim()) else {
            out.findings.push(subject.missing(Vec::new()));
            continue;
        };
        matched.insert(c.name.trim());
        let mut details = Vec::new();
        set_change(
            &mut details,
            "resourceTypes",
            &sorted_set(&c.resource_types, false),
            &sorted_set(&o.resource_types, false),
        );
        set_change(
            &mut details,
            "methodTypes",
            &sorted_set(&c.method_types, true),
            &sorted_set(&o.method_types, true),
        );
        if normalize_cel(&c.condition_cel) != normalize_cel(&o.condition_cel) {
            details.push(format!(
                "conditionCel: {:?} -> {:?}",
                clip(&c.condition_cel),
                clip(&o.condition_cel)
            ));
        }
        if c.action_type != o.action_type {
            details.push(format!(
                "actionType: {} -> {}",
                action_str(c.action_type),
                action_str(o.action_type)
            ));
        }
        if !details.is_empty() {
            out.findings.push(subject.content(details));
        }
    }
    for (name, o) in &obs {
        if !matched.contains(name) {
            let subject = Subject::observed(
                Cloud::Gcp,
                DriftResourceKind::GcpCustomConstraint,
                o.name.clone(),
            );
            out.findings.push(subject.unmanaged(vec![format!(
                "{} {} on {}",
                action_str(o.action_type),
                list(&o.resource_types),
                list(&o.method_types)
            )]));
        }
    }
}

fn constraint_key(name: &str) -> &str {
    let n = name.trim();
    n.strip_prefix("constraints/").unwrap_or(n)
}

fn org_policy_key<'a>(parent: &'a str, constraint: &'a str) -> (&'a str, &'a str) {
    (
        parent.trim().trim_end_matches('/'),
        constraint_key(constraint),
    )
}

/// Order- and formatting-insensitive form of one Org Policy rule.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct NormRule {
    condition: Option<String>,
    enforce: Option<bool>,
    allow_all: bool,
    deny_all: bool,
    allowed: Vec<String>,
    denied: Vec<String>,
}

fn norm_values(values: &[String]) -> Vec<String> {
    let set: BTreeSet<String> = values
        .iter()
        .map(|v| {
            let t = v.trim();
            t.strip_prefix("is:").unwrap_or(t).to_owned()
        })
        .collect();
    set.into_iter().collect()
}

fn norm_rule(r: &GcpOrgPolicyRule) -> NormRule {
    NormRule {
        condition: r
            .condition_cel
            .as_deref()
            .map(normalize_cel)
            .filter(|c| !c.is_empty()),
        enforce: r.enforce,
        allow_all: r.allow_all.unwrap_or(false),
        deny_all: r.deny_all.unwrap_or(false),
        allowed: norm_values(&r.allowed_values),
        denied: norm_values(&r.denied_values),
    }
}

fn norm_rules(rules: &[GcpOrgPolicyRule]) -> Vec<NormRule> {
    let mut out: Vec<NormRule> = rules.iter().map(norm_rule).collect();
    out.sort();
    out
}

fn summarize_norm_rule(r: &NormRule) -> String {
    let mut parts = Vec::new();
    match r.enforce {
        Some(true) => parts.push("enforce".to_owned()),
        Some(false) => parts.push("enforce=false".to_owned()),
        None => {}
    }
    if r.allow_all {
        parts.push("allow_all".to_owned());
    }
    if r.deny_all {
        parts.push("deny_all".to_owned());
    }
    if !r.allowed.is_empty() {
        parts.push(format!("allowed={}", list(&r.allowed)));
    }
    if !r.denied.is_empty() {
        parts.push(format!("denied={}", list(&r.denied)));
    }
    if parts.is_empty() {
        parts.push("(empty rule)".to_owned());
    }
    let mut out = parts.join(" ");
    if let Some(cel) = &r.condition {
        let _ = write!(out, " when {}", clip(cel));
    }
    out
}

fn rule_label(condition: Option<&String>) -> String {
    match condition {
        Some(cel) => format!("rule[when {}]", clip(cel)),
        None => "rule".to_owned(),
    }
}

fn opt_bool(b: Option<bool>) -> String {
    b.map_or_else(|| "unset".to_owned(), |v| v.to_string())
}

fn rule_field_changes(d: &NormRule, o: &NormRule, out: &mut Vec<String>) {
    let label = rule_label(d.condition.as_ref());
    match (d.enforce, o.enforce) {
        (Some(true), obs) if obs != Some(true) => out.push(format!(
            "{label} enforce: true -> {} (enforcement disabled)",
            opt_bool(obs)
        )),
        (a, b) if a != b => out.push(format!(
            "{label} enforce: {} -> {}",
            opt_bool(a),
            opt_bool(b)
        )),
        _ => {}
    }
    if d.allow_all != o.allow_all {
        out.push(format!(
            "{label} allowAll: {} -> {}",
            d.allow_all, o.allow_all
        ));
    }
    if d.deny_all != o.deny_all {
        out.push(format!("{label} denyAll: {} -> {}", d.deny_all, o.deny_all));
    }
    set_change(
        out,
        &format!("{label} allowedValues"),
        &d.allowed,
        &o.allowed,
    );
    set_change(out, &format!("{label} deniedValues"), &d.denied, &o.denied);
}

fn rules_changes(desired: &[NormRule], observed: &[NormRule], out: &mut Vec<String>) {
    let group = |rules: &[NormRule]| {
        let mut m: BTreeMap<Option<String>, Vec<NormRule>> = BTreeMap::new();
        for r in rules {
            m.entry(r.condition.clone()).or_default().push(r.clone());
        }
        m
    };
    let d = group(desired);
    let o = group(observed);
    let conditions: BTreeSet<&Option<String>> = d.keys().chain(o.keys()).collect();
    let empty = Vec::new();
    for cond in conditions {
        let dr = d.get(cond).unwrap_or(&empty);
        let or = o.get(cond).unwrap_or(&empty);
        if dr == or {
            continue;
        }
        if let ([a], [b]) = (dr.as_slice(), or.as_slice()) {
            rule_field_changes(a, b, out);
            continue;
        }
        for r in dr.iter().filter(|r| !or.contains(r)) {
            out.push(format!("rule missing: {}", summarize_norm_rule(r)));
        }
        for r in or.iter().filter(|r| !dr.contains(r)) {
            out.push(format!("rule unexpected: {}", summarize_norm_rule(r)));
        }
    }
}

fn gcp_org_policies(desired: &[GcpOrgPolicy], observed: &ObservedGcpState, out: &mut Collector) {
    let mut obs: BTreeMap<(&str, &str), &ObservedGcpOrgPolicy> = BTreeMap::new();
    for p in &observed.org_policies {
        obs.entry(org_policy_key(&p.parent_target, &p.constraint_name))
            .or_insert(p);
    }
    let mut matched = BTreeSet::new();
    for p in desired {
        out.desired_total += 1;
        let subject = Subject::desired(
            Cloud::Gcp,
            DriftResourceKind::GcpOrgPolicy,
            &p.logical_id,
            format!("{} @ {}", p.constraint_name, p.parent_target),
        );
        let key = org_policy_key(&p.parent_target, &p.constraint_name);
        let Some(o) = obs.get(&key) else {
            out.findings.push(subject.missing(Vec::new()));
            continue;
        };
        matched.insert(key);
        let mut details = Vec::new();
        if p.inherit_from_parent != o.inherit_from_parent {
            details.push(format!(
                "inheritFromParent: {} -> {}",
                p.inherit_from_parent, o.inherit_from_parent
            ));
        }
        if p.reset != o.reset {
            details.push(format!("reset: {} -> {}", p.reset, o.reset));
        }
        let dr = norm_rules(&p.rules);
        let or = norm_rules(&o.rules);
        if dr != or {
            rules_changes(&dr, &or, &mut details);
        }
        if !details.is_empty() {
            out.findings.push(subject.content(details));
        }
    }
    for (key, o) in &obs {
        if matched.contains(key) {
            continue;
        }
        let name = format!("{} @ {}", o.constraint_name, o.parent_target);
        let rules: Vec<String> = norm_rules(&o.rules)
            .iter()
            .map(summarize_norm_rule)
            .collect();
        let mut details = vec![format!("rules: {}", rules.join("; "))];
        let ancestors = managing_ancestors(desired, key.0, key.1);
        let Some(first) = ancestors.first() else {
            let subject = Subject::observed(Cloud::Gcp, DriftResourceKind::GcpOrgPolicy, name);
            out.findings.push(subject.unmanaged(details));
            continue;
        };
        // An unmanaged policy on a descendant scope replaces or merges with the managed
        // ancestor policy for every resource beneath it (`enforce: false`, `reset: true`,
        // widened allow lists, ...). It weakens a managed guardrail, so it is critical and
        // never hidden by `include_unmanaged == false`.
        if o.reset {
            details.insert(
                0,
                "reset: true (inherited managed policy discarded)".to_owned(),
            );
        }
        if !o.inherit_from_parent {
            details.push("inheritFromParent: false (managed ancestor rules replaced)".to_owned());
        }
        details.push(format!(
            "constraint managed at {}",
            list(
                ancestors
                    .iter()
                    .map(|p| format!("{} ({})", p.parent_target, p.logical_id))
            )
        ));
        let subject = Subject {
            cloud: Cloud::Gcp,
            resource_kind: DriftResourceKind::GcpOrgPolicy,
            logical_id: Some(first.logical_id.clone()),
            name,
        };
        out.findings.push(subject.finding(
            DriftKind::ContentDrifted,
            DriftSeverity::Critical,
            format!(
                "unmanaged child-scope override of managed constraint {} (managed at {})",
                key.1, first.parent_target
            ),
            details,
        ));
    }
}

/// GCP resource-hierarchy rank of an Org Policy parent (`organizations` < `folders` <
/// `projects`), or `None` for an unrecognized parent.
fn gcp_parent_rank(parent: &str) -> Option<u8> {
    let (kind, id) = parent.split_once('/')?;
    if id.is_empty() || id.contains('/') {
        return None;
    }
    match kind {
        "organizations" => Some(0),
        "folders" => Some(1),
        "projects" => Some(2),
        _ => None,
    }
}

/// Desired policies managing `constraint` on a scope that may be an ancestor of `parent`.
///
/// A snapshot does not carry the resource hierarchy, so every managed scope of a strictly
/// higher rank is treated as a potential ancestor (an organization-level policy governs
/// every folder and project; a folder-level policy may govern any project). Sorted by rank
/// then parent for deterministic attribution.
fn managing_ancestors<'a>(
    desired: &'a [GcpOrgPolicy],
    parent: &str,
    constraint: &str,
) -> Vec<&'a GcpOrgPolicy> {
    let Some(child_rank) = gcp_parent_rank(parent) else {
        return Vec::new();
    };
    let mut found: Vec<(u8, &str, &GcpOrgPolicy)> = desired
        .iter()
        .filter_map(|p| {
            let (dp, dc) = org_policy_key(&p.parent_target, &p.constraint_name);
            let rank = gcp_parent_rank(dp)?;
            (dc == constraint && rank < child_rank).then_some((rank, dp, p))
        })
        .collect();
    found.sort_by(|a, b| (a.0, a.1, &a.2.logical_id).cmp(&(b.0, b.1, &b.2.logical_id)));
    found.into_iter().map(|(_, _, p)| p).collect()
}

// ---------------------------------------------------------------------------
// Text renderer
// ---------------------------------------------------------------------------

fn cloud_title(c: Cloud) -> &'static str {
    match c {
        Cloud::Aws => "AWS",
        Cloud::Azure => "Azure",
        Cloud::Gcp => "GCP",
    }
}

/// `No drift detected (N/N resources in sync).`
pub fn no_drift_text(summary: &DriftSummary) -> String {
    format!(
        "No drift detected ({}/{} resources in sync).",
        summary.in_sync, summary.desired_total
    )
}

fn counts_line(s: &DriftSummary) -> String {
    format!(
        "{} missing, {} content drifted, {} attachment drifted, {} exemption drifted, {} unmanaged",
        s.missing, s.content_drifted, s.attachment_drifted, s.exemption_drifted, s.unmanaged
    )
}

fn finding_subject(f: &DriftFinding) -> String {
    match &f.logical_id {
        Some(id) => format!("{} {id} ({})", f.resource_kind.label(), f.name),
        None => format!("{} {}", f.resource_kind.label(), f.name),
    }
}

/// `skipped uncaptured clouds: aws, azure` (`None` when every cloud was evaluated).
fn skipped_clouds_note(report: &DriftReport) -> Option<String> {
    if report.skipped_clouds.is_empty() {
        return None;
    }
    let names: Vec<&str> = report.skipped_clouds.iter().map(|c| c.as_str()).collect();
    Some(format!("skipped uncaptured clouds: {}", names.join(", ")))
}

/// Crisp terminal rendering of a `DriftReport`.
pub fn format_drift_text(report: &DriftReport) -> String {
    let s = &report.summary;
    let skipped = skipped_clouds_note(report);
    if !report.has_drift {
        return match skipped {
            Some(note) => format!("{} ({note})\n", no_drift_text(s)),
            None => format!("{}\n", no_drift_text(s)),
        };
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Drift detected: {} critical, {} warning, {} info ({}/{} resources in sync)",
        report.count_severity(DriftSeverity::Critical),
        report.count_severity(DriftSeverity::Warning),
        report.count_severity(DriftSeverity::Info),
        s.in_sync,
        s.desired_total
    );
    let _ = writeln!(out, "  {}", counts_line(s));
    if let Some(note) = skipped {
        let _ = writeln!(out, "  ({note})");
    }
    if let Some(at) = &report.captured_at_utc {
        let _ = writeln!(out, "  observed at {at}");
    }
    let mut current: Option<Cloud> = None;
    for f in &report.findings {
        if current != Some(f.cloud) {
            current = Some(f.cloud);
            let _ = writeln!(out, "\n{}", cloud_title(f.cloud));
        }
        let _ = writeln!(
            out,
            "  [{}] {}  {}",
            f.severity.as_str().to_ascii_uppercase(),
            f.kind.as_str(),
            finding_subject(f)
        );
        let _ = writeln!(out, "      {}", f.summary);
        if f.details.len() > 1 || f.details.first() != Some(&f.summary) {
            for d in &f.details {
                let _ = writeln!(out, "      - {d}");
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Markdown renderer
// ---------------------------------------------------------------------------

/// Keep a value inside one Markdown table cell: escape backslashes and pipes (the GFM table
/// splitter honours `\\|` even inside code spans) and flatten line breaks.
fn table_safe(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace(['\r', '\n'], " ")
}

/// Escape untrusted text (observed cloud names, rules, IDs) for a plain Markdown table cell
/// so it renders literally: no emphasis, links, images, code spans, raw HTML, or entities.
fn cell(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '|' | '~' | '&' => {
                out.push('\\');
                out.push(c);
            }
            '\r' | '\n' => out.push(' '),
            _ => out.push(c),
        }
    }
    out
}

/// Inline-code cell content. The fence is one backtick longer than the longest backtick
/// run in `s`, so embedded backticks can never close the span early.
fn code(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    let mut longest = 0;
    let mut run = 0;
    for c in s.chars() {
        if c == '`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    let fence = "`".repeat(longest + 1);
    let body = table_safe(s);
    // CommonMark strips one leading/trailing space; pad when the body touches a backtick.
    let pad = if body.starts_with('`') || body.ends_with('`') {
        " "
    } else {
        ""
    };
    format!("{fence}{pad}{body}{pad}{fence}")
}

fn severity_badge(s: DriftSeverity) -> &'static str {
    match s {
        DriftSeverity::Critical => "🚨 critical",
        DriftSeverity::Warning => "⚠️ warning",
        DriftSeverity::Info => "ℹ️ info",
    }
}

/// `_Skipped uncaptured clouds: `aws`, `azure` (not in the snapshot's `capturedClouds`)._`
fn skipped_clouds_markdown(report: &DriftReport) -> Option<String> {
    if report.skipped_clouds.is_empty() {
        return None;
    }
    let names: Vec<String> = report
        .skipped_clouds
        .iter()
        .map(|c| code(c.as_str()))
        .collect();
    Some(format!(
        "_Skipped uncaptured clouds: {} (not in the snapshot's `capturedClouds`)._",
        names.join(", ")
    ))
}

/// PR-comment / scheduled-alert Markdown rendering of a `DriftReport`.
pub fn format_drift_markdown(report: &DriftReport) -> String {
    let s = &report.summary;
    let mut out = String::from("## Poly drift report\n\n");
    let skipped = skipped_clouds_markdown(report);
    if !report.has_drift {
        let _ = writeln!(out, "✅ {}", no_drift_text(s));
        if let Some(note) = &skipped {
            let _ = writeln!(out, "\n{note}");
        }
        if let Some(at) = &report.captured_at_utc {
            let _ = writeln!(out, "\n_Observed at {}._", code(at));
        }
        return out;
    }

    let critical = report.count_severity(DriftSeverity::Critical);
    let (alert, headline) = if critical > 0 {
        (
            "CAUTION",
            format!(
                "**{critical} critical drift finding(s)**: desired guardrails are missing, weakened, or detached."
            ),
        )
    } else {
        ("NOTE", "Drift detected (no critical findings).".to_owned())
    };
    let _ = writeln!(out, "> [!{alert}]\n> {headline}\n");
    out.push_str(
        "| Desired | In sync | Missing | Content drifted | Attachment drifted | Exemption drifted | Unmanaged |\n\
         |---:|---:|---:|---:|---:|---:|---:|\n",
    );
    let _ = writeln!(
        out,
        "| {} | {} | {} | {} | {} | {} | {} |\n",
        s.desired_total,
        s.in_sync,
        s.missing,
        s.content_drifted,
        s.attachment_drifted,
        s.exemption_drifted,
        s.unmanaged
    );
    if let Some(note) = &skipped {
        let _ = writeln!(out, "{note}\n");
    }
    if let Some(at) = &report.captured_at_utc {
        let _ = writeln!(out, "_Observed at {}._\n", code(at));
    }

    for cloud in [Cloud::Aws, Cloud::Azure, Cloud::Gcp] {
        let findings: Vec<&DriftFinding> = report
            .findings
            .iter()
            .filter(|f| f.cloud == cloud)
            .collect();
        if findings.is_empty() {
            continue;
        }
        let _ = writeln!(out, "### {} ({})\n", cloud_title(cloud), findings.len());
        out.push_str(
            "| Severity | Kind | Resource | Logical ID | Name | Details |\n\
             |---|---|---|---|---|---|\n",
        );
        for f in findings {
            let mut lines = vec![cell(&f.summary)];
            if f.details.len() > 1 || f.details.first() != Some(&f.summary) {
                lines.extend(f.details.iter().map(|d| format!("• {}", cell(d))));
            }
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} |",
                severity_badge(f.severity),
                code(f.kind.as_str()),
                f.resource_kind.label(),
                f.logical_id.as_deref().map(code).unwrap_or_default(),
                code(&f.name),
                lines.join("<br>")
            );
        }
        out.push('\n');
    }
    while out.ends_with("\n\n") {
        out.pop();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cel_whitespace_is_normalized_outside_literals() {
        assert_eq!(
            normalize_cel("  resource.name.startsWith( 'org  audit' ) ||\n x in y "),
            "resource.name.startsWith('org  audit')||x in y"
        );
        assert_ne!(normalize_cel("a == 'x y'"), normalize_cel("a == 'x  y'"));
    }

    #[test]
    fn azure_scopes_normalize_by_kind() {
        assert_eq!(
            arm_key(&azure_scope_path(
                "mg-prod",
                AzureTargetKind::ManagementGroup
            )),
            arm_key("/providers/microsoft.management/managementGroups/MG-PROD/")
        );
        assert_eq!(
            azure_scope_path("sub-1", AzureTargetKind::Subscription),
            "/subscriptions/sub-1"
        );
        assert_eq!(short_scope("/subscriptions/sub-1"), "subscriptions/sub-1");
    }
}
