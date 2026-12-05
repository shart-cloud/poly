//! GCP Org Policy brownfield importer & audit scaffolder (`poly import --cloud gcp`, ticket
//! `v0.6-02`).
//!
//! Pure, deterministic, Sans-IO: callers hand in raw `gcloud org-policies` v2 JSON exports and
//! receive an audit report, the canonical `PolicySpec`, and a directly compilable `@poly/dsl`
//! starter file.
//!
//! Accepted shapes per input document: a single Policy object, a single CustomConstraint object,
//! a JSON array of either (`gcloud org-policies list --format=json` /
//! `gcloud org-policies list-custom-constraints --format=json`), or a wrapper object
//! `{ "policies": [...], "customConstraints": [...] }`.
//!
//! The importer:
//! 1. derives the GCP hierarchy target of every policy from its resource `name`
//!    (`organizations/<id>`, `folders/<id>`, `projects/<id>`) and builds one OrgGraph scope each,
//! 2. audits dry-run-only and unenforced policies, managed constraints missing from the live
//!    `SchemaPack`, unsupported custom-constraint resource types / methods / fields, and every CEL
//!    expression through `poly_ir::cel`,
//! 3. lifts recognized preventive constraints into portable `controls.*` intents and keeps every
//!    other constraint verbatim behind `escapeHatch.gcpOrgPolicy(...)` (managed constraints and
//!    custom-constraint exemptions) or `escapeHatch.gcpCel(...)` (custom constraints),
//! 4. renders the result as TypeScript (`generated_ts`) plus text / Markdown / JSON reports.
//!
//! Lifting is conservative: only a policy whose single unconditional rule matches a known shape
//! is lifted. A conditional managed-constraint policy (tag-based exemptions, `request.time`
//! windows) is never lifted: its ordered rules are preserved verbatim behind
//! `escapeHatch.gcpOrgPolicy({ constraint, rules })`. Conditions that cannot be carried (invalid
//! CEL, conditional bindings of custom constraints) are dropped and reported (`ConditionalRule`).
//! A custom constraint that no imported policy binds is never enforced in the source estate, so
//! it is audited but skipped (`UnboundCustomConstraint`) rather than enforced org-wide. Custom
//! constraints are lifted only when their CEL is a disjunction of known clauses that the Poly
//! template fully covers, so a lift never weakens the source constraint.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use poly_ir::cel::{
    GCP_CUSTOM_CONSTRAINT_ROOTS, GCP_ORG_POLICY_CONDITION_ROOTS, field_path_allowed,
    resource_field_paths, validate_cel_expression,
};
use poly_ir::{
    AuditTarget, BreakGlassConfig, Cloud, CloudTargets, ControlIntent, EncryptionScope,
    EnforcementMode, EscapeHatch, Fidelity, GcpActionType, GcpOrgPolicyRule, GcpTarget,
    GcpTargetKind, OrgGraph, POLICY_SPEC_VERSION, PartialPolicyBehavior, PolicyDefinition,
    PolicyMetadata, PolicySpec, PublicNetworkTarget, SchemaPack, ScopeNode, StorageType,
    TlsService, UnsupportedPolicyBehavior,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::capability::intent_fidelity;
pub use crate::import::FindingSeverity;
use crate::packing::aws_scp::canonical_json;
use crate::regions::REGION_TABLE;

/// Placeholder GCP organization used when no document names its parent.
pub const DEFAULT_GCP_TARGET_ID: &str = "organizations/000000000000";

const RESOURCE_LOCATIONS: &str = "constraints/gcp.resourceLocations";
const PUBLIC_ACCESS_PREVENTION: &str = "constraints/storage.publicAccessPrevention";
const VM_EXTERNAL_IP_ACCESS: &str = "constraints/compute.vmExternalIpAccess";
const SQL_RESTRICT_PUBLIC_IP: &str = "constraints/sql.restrictPublicIp";
const DISABLE_SA_KEY_CREATION: &str = "constraints/iam.disableServiceAccountKeyCreation";
const ALLOWED_POLICY_MEMBER_DOMAINS: &str = "constraints/iam.allowedPolicyMemberDomains";
const RESTRICT_SERVICE_USAGE: &str = "constraints/gcp.restrictServiceUsage";

const TS_WIDTH: usize = 80;
const MAX_POLICY_ID_LEN: usize = 64;
/// GCP limits custom constraint names (`custom.<id>`) to 70 characters in total.
const CUSTOM_CONSTRAINT_NAME_MAX: usize = 70;

// ---------------------------------------------------------------------------
// Public inputs, options, and report types
// ---------------------------------------------------------------------------

/// One exported GCP Org Policy JSON document to import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GcpImportInput {
    /// Display name or file stem (e.g. "org-policies.json").
    pub name: String,
    /// Raw JSON content (`gcloud org-policies ... --format=json`).
    pub document_json: String,
}

/// Options shaping the generated `@poly/dsl` org graph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GcpImportOptions {
    /// Logical scope name of the primary GCP target (default `"root"`).
    pub target_scope: String,
    /// Hierarchy level of the fallback target used when a document names no parent.
    pub target_kind: GcpTargetKind,
    /// Fallback GCP resource name (`organizations/<id>`, `folders/<id>`, `projects/<id>`).
    pub target_id: String,
    /// Org-wide GCP break-glass principals (`org.breakGlass.gcpPrincipals`).
    pub break_glass_principals: Vec<String>,
}

impl Default for GcpImportOptions {
    fn default() -> Self {
        Self {
            target_scope: "root".to_owned(),
            target_kind: GcpTargetKind::Organization,
            target_id: DEFAULT_GCP_TARGET_ID.to_owned(),
            break_glass_principals: Vec::new(),
        }
    }
}

/// Classification of one GCP import audit finding.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GcpFindingKind {
    /// Malformed JSON, a missing `name`, or an invalid policy / custom-constraint shape.
    InvalidDocument,
    /// The policy carries only a `dryRunSpec` (audit-only, never preventive).
    DryRunOnly,
    /// `spec.reset`, empty `spec.rules`, `allowAll`, or only `enforce: false` rules.
    UnenforcedPolicy,
    /// Constraint, resource type, method, field, or CEL missing from / invalid against the
    /// live `SchemaPack` and `poly_ir::cel`.
    SchemaDrift,
    /// A conditional rule (`condition.expression`) that could not be preserved verbatim (invalid
    /// CEL, or a conditional binding of a custom constraint); dropped.
    ConditionalRule,
    /// A rule shape (`denyAll` on an unrecognized constraint, `parameters`, several
    /// unconditional rules, `inheritFromParent: true`) that Poly cannot reproduce exactly.
    UnrepresentableRule,
    /// A custom constraint without any binding policy in the inputs; it is never enforced in
    /// the source estate, so it is skipped (not generated) instead of being enforced org-wide.
    UnboundCustomConstraint,
    /// A valid constraint preserved verbatim behind an escape hatch (no portable control).
    UnsupportedPattern,
}

impl GcpFindingKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidDocument => "invalid_document",
            Self::DryRunOnly => "dry_run_only",
            Self::UnenforcedPolicy => "unenforced_policy",
            Self::SchemaDrift => "schema_drift",
            Self::ConditionalRule => "conditional_rule",
            Self::UnrepresentableRule => "unrepresentable_rule",
            Self::UnboundCustomConstraint => "unbound_custom_constraint",
            Self::UnsupportedPattern => "unsupported_pattern",
        }
    }

    /// Fixed severity of this finding kind.
    pub const fn severity(self) -> FindingSeverity {
        match self {
            Self::InvalidDocument => FindingSeverity::Error,
            Self::DryRunOnly
            | Self::UnenforcedPolicy
            | Self::SchemaDrift
            | Self::ConditionalRule
            | Self::UnrepresentableRule
            | Self::UnboundCustomConstraint => FindingSeverity::Warning,
            Self::UnsupportedPattern => FindingSeverity::Info,
        }
    }
}

/// One audit finding about an imported document, policy, or custom constraint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcpImportFinding {
    pub document: String,
    /// GCP resource name of the policy / custom constraint (when known).
    pub item: Option<String>,
    pub severity: FindingSeverity,
    pub kind: GcpFindingKind,
    pub message: String,
    pub remediation: Option<String>,
}

/// Per-document import summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcpImportedDocumentSummary {
    pub name: String,
    pub raw_bytes: usize,
    pub policy_count: usize,
    pub custom_constraint_count: usize,
    pub invalid_items: usize,
    pub lifted_controls: usize,
    pub escape_hatches: usize,
}

/// How one source policy / custom constraint maps into the generated policy set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GcpImportMappingKind {
    /// Lifted into a portable `controls.*` intent (`slug` is the control slug).
    PortableControl { slug: String },
    /// Preserved verbatim (`kind` is `"gcp_org_policy"` or `"gcp_cel"`).
    EscapeHatch { kind: String },
}

/// One generated Poly policy and the GCP items it came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcpImportedPolicyEntry {
    pub id: String,
    pub scopes: Vec<String>,
    pub source_document: String,
    /// GCP resource names of the source policy / custom constraint / binding policies.
    pub source_names: Vec<String>,
    /// Constraint name (`constraints/...` or `custom....`).
    pub constraint: String,
    pub mapping: GcpImportMappingKind,
}

/// Aggregate import counters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcpImportSummary {
    pub documents: usize,
    pub policies_read: usize,
    pub custom_constraints_read: usize,
    pub scopes: usize,
    pub generated_policies: usize,
    pub lifted_controls: usize,
    pub escape_hatches: usize,
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
    pub has_errors: bool,
    pub has_warnings: bool,
}

/// Full GCP import + audit result.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcpImportReport {
    pub summary: GcpImportSummary,
    pub documents: Vec<GcpImportedDocumentSummary>,
    pub policies: Vec<GcpImportedPolicyEntry>,
    pub findings: Vec<GcpImportFinding>,
    /// Canonical `PolicySpec` that `generated_ts` evaluates to (input for `poly_core::compile`).
    pub spec: PolicySpec,
    pub generated_ts: String,
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/// Audit exported GCP Org Policies / custom constraints and scaffold a compilable policy set.
pub fn import_gcp_policies(
    inputs: &[GcpImportInput],
    schemas: Option<&SchemaPack>,
    opts: &GcpImportOptions,
) -> GcpImportReport {
    let mut plan = Plan::default();
    let parsed = parse_inputs(inputs, &mut plan);
    plan_items(&parsed, schemas, opts, &mut plan);

    let spec = build_spec(&plan, opts);
    let generated_ts = render_ts(inputs, &plan, opts);
    let policies: Vec<GcpImportedPolicyEntry> = plan
        .policies
        .iter()
        .map(|p| GcpImportedPolicyEntry {
            id: p.id.clone(),
            scopes: p.scopes.clone(),
            source_document: p.source_document.clone(),
            source_names: p.source_names.clone(),
            constraint: p.constraint.clone(),
            mapping: match &p.mapping {
                Mapping::Control(intent) => GcpImportMappingKind::PortableControl {
                    slug: intent.slug().to_owned(),
                },
                Mapping::Hatch(hatch) => GcpImportMappingKind::EscapeHatch {
                    kind: hatch_kind(hatch).to_owned(),
                },
            },
        })
        .collect();

    let mut documents = plan.documents.clone();
    for p in &plan.policies {
        if let Some(doc) = documents.get_mut(p.doc_idx) {
            match p.mapping {
                Mapping::Control(_) => doc.lifted_controls += 1,
                Mapping::Hatch(_) => doc.escape_hatches += 1,
            }
        }
    }

    let count = |s: FindingSeverity| plan.findings.iter().filter(|f| f.severity == s).count();
    let lifted = policies
        .iter()
        .filter(|p| matches!(p.mapping, GcpImportMappingKind::PortableControl { .. }))
        .count();
    let summary = GcpImportSummary {
        documents: documents.len(),
        policies_read: documents.iter().map(|d| d.policy_count).sum(),
        custom_constraints_read: documents.iter().map(|d| d.custom_constraint_count).sum(),
        scopes: spec.org.scopes.len(),
        generated_policies: policies.len(),
        lifted_controls: lifted,
        escape_hatches: policies.len() - lifted,
        errors: count(FindingSeverity::Error),
        warnings: count(FindingSeverity::Warning),
        infos: count(FindingSeverity::Info),
        has_errors: count(FindingSeverity::Error) > 0,
        has_warnings: count(FindingSeverity::Warning) > 0,
    };
    assert!(
        documents.len() == inputs.len() && spec.policies.len() == policies.len(),
        "every input is summarized and every planned policy is reported"
    );
    GcpImportReport {
        summary,
        documents,
        policies,
        findings: plan.findings,
        spec,
        generated_ts,
    }
}

// ---------------------------------------------------------------------------
// Parsed model
// ---------------------------------------------------------------------------

/// A GCP Resource Manager parent (`organizations/1`, `folders/2`, `projects/3`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Parent {
    kind_rank: u8,
    id: String,
}

impl Parent {
    fn new(kind: GcpTargetKind, id: String) -> Self {
        let kind_rank = match kind {
            GcpTargetKind::Organization => 0,
            GcpTargetKind::Folder => 1,
            GcpTargetKind::Project => 2,
        };
        Self { kind_rank, id }
    }

    const fn kind(&self) -> GcpTargetKind {
        match self.kind_rank {
            0 => GcpTargetKind::Organization,
            1 => GcpTargetKind::Folder,
            _ => GcpTargetKind::Project,
        }
    }
}

/// One rule of a policy `spec` / `dryRunSpec`.
#[derive(Clone, Debug, Default)]
struct Rule {
    enforce: Option<bool>,
    allow_all: bool,
    deny_all: bool,
    allowed: Vec<String>,
    denied: Vec<String>,
    condition: Option<String>,
    has_parameters: bool,
}

impl Rule {
    fn has_values(&self) -> bool {
        !self.allowed.is_empty() || !self.denied.is_empty()
    }

    /// `true` when the rule sets exactly one effect that `GcpOrgPolicyRule` can carry.
    fn is_verbatim_representable(&self) -> bool {
        let effects = [
            self.enforce.is_some(),
            self.allow_all,
            self.deny_all,
            self.has_values(),
        ]
        .into_iter()
        .filter(|set| *set)
        .count();
        effects == 1
            && !self.has_parameters
            && !(!self.allowed.is_empty() && !self.denied.is_empty())
    }

    fn to_ir(&self) -> GcpOrgPolicyRule {
        GcpOrgPolicyRule {
            enforce: self.enforce,
            allow_all: self.allow_all.then_some(true),
            deny_all: self.deny_all.then_some(true),
            allowed_values: self.allowed.clone(),
            denied_values: self.denied.clone(),
            condition_cel: self.condition.clone(),
        }
    }
}

#[derive(Clone, Debug)]
struct PolicyBody {
    reset: bool,
    inherit_from_parent: bool,
    rules: Vec<Rule>,
}

#[derive(Clone, Debug)]
struct ParsedPolicy {
    doc_idx: usize,
    name: String,
    /// `None` when the name carries no parent (falls back to the options target).
    parent: Option<Parent>,
    constraint: String,
    spec: Option<PolicyBody>,
    dry_run: Option<PolicyBody>,
}

#[derive(Clone, Debug)]
struct ParsedCustom {
    doc_idx: usize,
    name: String,
    /// `organizations/<id>` parsed from `name`, when present.
    org: Option<String>,
    /// `custom.<id>`.
    short: String,
    resource_types: Vec<String>,
    method_types: Vec<String>,
    condition: String,
    action_type: GcpActionType,
}

#[derive(Clone, Debug)]
enum Item {
    Policy(ParsedPolicy),
    Custom(ParsedCustom),
}

// ---------------------------------------------------------------------------
// Plan
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Mapping {
    Control(ControlIntent),
    Hatch(EscapeHatch),
}

#[derive(Clone, Debug)]
struct PlannedPolicy {
    id: String,
    description: String,
    doc_idx: usize,
    source_document: String,
    source_names: Vec<String>,
    constraint: String,
    scopes: Vec<String>,
    /// Review notes rendered as `//` comments above the policy (sanitized at render time).
    notes: Vec<String>,
    mapping: Mapping,
}

/// One concrete GCP target bound to a generated scope.
#[derive(Clone, Debug)]
struct ScopeEntry {
    name: String,
    parent: Parent,
}

#[derive(Debug, Default)]
struct Plan {
    documents: Vec<GcpImportedDocumentSummary>,
    findings: Vec<GcpImportFinding>,
    policies: Vec<PlannedPolicy>,
    used_ids: BTreeSet<String>,
    /// Target resource name -> scope, in registration order (`BTreeMap` keyed by id).
    scopes: BTreeMap<String, ScopeEntry>,
    used_scope_names: BTreeSet<String>,
    /// Custom templates already produced by a lift (each template may be lifted once).
    lifted_templates: BTreeSet<&'static str>,
    /// `(document, custom constraint name)` of custom constraints skipped because nothing binds
    /// them; rendered as a NOTE comment in `generated_ts`.
    unbound_customs: Vec<(String, String)>,
}

impl Plan {
    fn finding(
        &mut self,
        document: &str,
        item: Option<&str>,
        kind: GcpFindingKind,
        message: String,
        remediation: Option<&str>,
    ) {
        self.findings.push(GcpImportFinding {
            document: document.to_owned(),
            item: item.map(str::to_owned),
            severity: kind.severity(),
            kind,
            message,
            remediation: remediation.map(str::to_owned),
        });
    }

    fn unique_id(&mut self, base: &str) -> String {
        let base = truncate_id(base);
        let base = if base.is_empty() {
            "imported-gcp-policy".to_owned()
        } else {
            base
        };
        let mut candidate = base.clone();
        let mut n = 2usize;
        while self.used_ids.contains(&candidate) {
            candidate = format!("{base}-{n}");
            n += 1;
        }
        self.used_ids.insert(candidate.clone());
        candidate
    }

    /// Scope name for `parent`, registering it on first use.
    fn scope_for(&mut self, parent: &Parent, primary: &Parent, primary_name: &str) -> String {
        if let Some(entry) = self.scopes.get(&parent.id) {
            return entry.name.clone();
        }
        let base = if parent == primary {
            primary_name.to_owned()
        } else {
            derived_scope_name(parent)
        };
        let mut name = base.clone();
        let mut n = 2usize;
        while self.used_scope_names.contains(&name) || (parent != primary && name == primary_name) {
            name = format!("{base}_{n}");
            n += 1;
        }
        self.used_scope_names.insert(name.clone());
        self.scopes.insert(
            parent.id.clone(),
            ScopeEntry {
                name: name.clone(),
                parent: parent.clone(),
            },
        );
        name
    }
}

fn hatch_kind(hatch: &EscapeHatch) -> &'static str {
    match hatch {
        EscapeHatch::GcpOrgPolicy { .. } => "gcp_org_policy",
        EscapeHatch::GcpCel { .. } => "gcp_cel",
        EscapeHatch::AwsScp { .. } => "aws_scp",
        EscapeHatch::AwsRcp { .. } => "aws_rcp",
        EscapeHatch::AzurePolicy { .. } => "azure_policy",
    }
}

/// `folders/456` -> `folder_456`; non-identifier characters become `_`.
fn derived_scope_name(parent: &Parent) -> String {
    let (prefix, rest) = match parent.kind() {
        GcpTargetKind::Organization => ("org", parent.id.trim_start_matches("organizations/")),
        GcpTargetKind::Folder => ("folder", parent.id.trim_start_matches("folders/")),
        GcpTargetKind::Project => ("project", parent.id.trim_start_matches("projects/")),
    };
    let suffix: String = rest
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("{prefix}_{suffix}")
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

const REMEDIATE_EXPORT: &str = "Export policies with `gcloud org-policies list --show-unset=false --format=json` (then `describe <constraint> --format=json`) and custom constraints with `gcloud org-policies list-custom-constraints --format=json`.";

fn parse_inputs(inputs: &[GcpImportInput], plan: &mut Plan) -> Vec<Item> {
    let mut items = Vec::new();
    for (doc_idx, input) in inputs.iter().enumerate() {
        let mut summary = GcpImportedDocumentSummary {
            name: input.name.clone(),
            raw_bytes: input.document_json.len(),
            policy_count: 0,
            custom_constraint_count: 0,
            invalid_items: 0,
            lifted_controls: 0,
            escape_hatches: 0,
        };
        let name = input.name.as_str();
        match serde_json::from_str::<Value>(&input.document_json) {
            Err(e) => {
                plan.finding(
                    name,
                    None,
                    GcpFindingKind::InvalidDocument,
                    format!("`{name}` is not valid JSON: {e}"),
                    Some(REMEDIATE_EXPORT),
                );
                summary.invalid_items += 1;
            }
            Ok(value) => {
                for (ordinal, raw) in document_items(&value, name, plan, &mut summary) {
                    match parse_item(doc_idx, name, ordinal, raw, plan) {
                        Some(Item::Policy(p)) => {
                            summary.policy_count += 1;
                            items.push(Item::Policy(p));
                        }
                        Some(Item::Custom(c)) => {
                            summary.custom_constraint_count += 1;
                            items.push(Item::Custom(c));
                        }
                        None => summary.invalid_items += 1,
                    }
                }
            }
        }
        plan.documents.push(summary);
    }
    assert!(
        plan.documents.len() == inputs.len(),
        "every input document is summarized"
    );
    items
}

/// Flatten one document into `(ordinal, item)` pairs.
fn document_items<'a>(
    value: &'a Value,
    name: &str,
    plan: &mut Plan,
    summary: &mut GcpImportedDocumentSummary,
) -> Vec<(usize, &'a Value)> {
    match value {
        Value::Array(items) => items.iter().enumerate().map(|(i, v)| (i + 1, v)).collect(),
        Value::Object(map)
            if !map.contains_key("name")
                && (map.contains_key("policies") || map.contains_key("customConstraints")) =>
        {
            let mut out = Vec::new();
            for key in ["policies", "customConstraints"] {
                match map.get(key) {
                    None | Some(Value::Null) => {}
                    Some(Value::Array(list)) => out.extend(list.iter()),
                    Some(_) => {
                        plan.finding(
                            name,
                            None,
                            GcpFindingKind::InvalidDocument,
                            format!("`{name}` field `{key}` is not a JSON array"),
                            Some(REMEDIATE_EXPORT),
                        );
                        summary.invalid_items += 1;
                    }
                }
            }
            out.into_iter()
                .enumerate()
                .map(|(i, v)| (i + 1, v))
                .collect()
        }
        Value::Object(_) => vec![(1, value)],
        _ => {
            plan.finding(
                name,
                None,
                GcpFindingKind::InvalidDocument,
                format!(
                    "`{name}` must be a Policy / CustomConstraint object, an array of them, or `{{ \"policies\": [...], \"customConstraints\": [...] }}`"
                ),
                Some(REMEDIATE_EXPORT),
            );
            summary.invalid_items += 1;
            Vec::new()
        }
    }
}

fn parse_item(
    doc_idx: usize,
    doc: &str,
    ordinal: usize,
    raw: &Value,
    plan: &mut Plan,
) -> Option<Item> {
    let invalid = |plan: &mut Plan, item: Option<&str>, msg: String| {
        plan.finding(
            doc,
            item,
            GcpFindingKind::InvalidDocument,
            msg,
            Some(REMEDIATE_EXPORT),
        );
    };
    let Some(obj) = raw.as_object() else {
        invalid(
            plan,
            None,
            format!("`{doc}` item #{ordinal} is not a JSON object"),
        );
        return None;
    };
    let name = match obj.get("name") {
        Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_owned(),
        _ => {
            invalid(
                plan,
                None,
                format!("`{doc}` item #{ordinal} has no non-empty string `name`"),
            );
            return None;
        }
    };
    let is_custom = name.contains("/customConstraints/")
        || (!name.contains("/policies/")
            && (obj.contains_key("resourceTypes")
                || obj.contains_key("actionType")
                || obj.contains_key("methodTypes")));
    let parsed = if is_custom {
        parse_custom(doc_idx, &name, obj).map(Item::Custom)
    } else if name.contains("/policies/")
        || obj.contains_key("spec")
        || obj.contains_key("dryRunSpec")
    {
        parse_policy(doc_idx, &name, obj).map(Item::Policy)
    } else {
        Err("is neither an Org Policy (`spec` / `dryRunSpec`) nor a custom constraint (`resourceTypes`, `methodTypes`, `condition`, `actionType`)".to_owned())
    };
    match parsed {
        Ok(item) => Some(item),
        Err(msg) => {
            invalid(plan, Some(&name), format!("`{doc}` item `{name}` {msg}"));
            None
        }
    }
}

/// Split `<parent>/<collection>/<leaf>` into a parsed parent and the leaf.
fn split_parent(name: &str, collection: &str) -> Result<(Option<Parent>, String), String> {
    let marker = format!("/{collection}/");
    let Some((prefix, leaf)) = name.split_once(&marker) else {
        return Ok((None, name.to_owned()));
    };
    let (kind_seg, id) = prefix
        .split_once('/')
        .ok_or_else(|| format!("has an unrecognized parent `{prefix}`"))?;
    let kind = match kind_seg {
        "organizations" => GcpTargetKind::Organization,
        "folders" => GcpTargetKind::Folder,
        "projects" => GcpTargetKind::Project,
        _ => return Err(format!("has an unrecognized parent `{prefix}`")),
    };
    if id.is_empty() || id.contains('/') || id.chars().any(char::is_whitespace) {
        return Err(format!("has an invalid parent `{prefix}`"));
    }
    if leaf.is_empty() || leaf.contains('/') {
        return Err(format!("has an invalid {collection} id `{leaf}`"));
    }
    Ok((Some(Parent::new(kind, prefix.to_owned())), leaf.to_owned()))
}

/// `gcp.resourceLocations` / `constraints/gcp.resourceLocations` -> `constraints/gcp...`;
/// `custom.x` stays `custom.x`.
fn normalize_constraint(leaf: &str) -> Result<String, String> {
    let valid_chars = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    };
    if let Some(rest) = leaf.strip_prefix("custom.") {
        return if valid_chars(rest) {
            Ok(leaf.to_owned())
        } else {
            Err(format!("names an invalid custom constraint `{leaf}`"))
        };
    }
    let short = leaf.strip_prefix("constraints/").unwrap_or(leaf);
    if valid_chars(short) && short.contains('.') {
        Ok(format!("constraints/{short}"))
    } else {
        Err(format!("names an invalid constraint `{leaf}`"))
    }
}

fn parse_policy(
    doc_idx: usize,
    name: &str,
    obj: &Map<String, Value>,
) -> Result<ParsedPolicy, String> {
    let (parent, leaf) = split_parent(name, "policies")?;
    let constraint = normalize_constraint(&leaf)?;
    let spec = parse_body(obj.get("spec"), "spec")?;
    let dry_run = parse_body(obj.get("dryRunSpec"), "dryRunSpec")?;
    Ok(ParsedPolicy {
        doc_idx,
        name: name.to_owned(),
        parent,
        constraint,
        spec,
        dry_run,
    })
}

fn parse_body(value: Option<&Value>, field: &str) -> Result<Option<PolicyBody>, String> {
    let obj = match value {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Object(obj)) => obj,
        Some(_) => return Err(format!("has a `{field}` that is not a JSON object")),
    };
    let flag = |key: &str| -> Result<bool, String> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(format!("has a non-boolean `{field}.{key}`")),
        }
    };
    let reset = flag("reset")?;
    let inherit_from_parent = flag("inheritFromParent")?;
    let rules = match obj.get("rules") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .enumerate()
            .map(|(i, r)| parse_rule(r).map_err(|m| format!("`{field}.rules[{i}]` {m}")))
            .collect::<Result<Vec<_>, _>>()?,
        Some(_) => return Err(format!("has a `{field}.rules` that is not a JSON array")),
    };
    Ok(Some(PolicyBody {
        reset,
        inherit_from_parent,
        rules,
    }))
}

fn parse_rule(raw: &Value) -> Result<Rule, String> {
    let Some(obj) = raw.as_object() else {
        return Err("is not a JSON object".to_owned());
    };
    let flag = |key: &str| -> Result<Option<bool>, String> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            Some(_) => Err(format!("has a non-boolean `{key}`")),
        }
    };
    let mut rule = Rule {
        enforce: flag("enforce")?,
        allow_all: flag("allowAll")?.unwrap_or(false),
        deny_all: flag("denyAll")?.unwrap_or(false),
        has_parameters: obj.get("parameters").is_some_and(|v| !v.is_null()),
        ..Rule::default()
    };
    match obj.get("values") {
        None | Some(Value::Null) => {}
        Some(Value::Object(values)) => {
            rule.allowed = string_array(values.get("allowedValues"))
                .ok_or("has a non-string-array `values.allowedValues`")?;
            rule.denied = string_array(values.get("deniedValues"))
                .ok_or("has a non-string-array `values.deniedValues`")?;
        }
        Some(_) => return Err("has a `values` that is not a JSON object".to_owned()),
    }
    match obj.get("condition") {
        None | Some(Value::Null) => {}
        Some(Value::Object(cond)) => match cond.get("expression") {
            Some(Value::String(expr)) if !expr.trim().is_empty() => {
                rule.condition = Some(expr.clone());
            }
            _ => return Err("has a `condition` without a non-empty `expression`".to_owned()),
        },
        Some(_) => return Err("has a `condition` that is not a JSON object".to_owned()),
    }
    Ok(rule)
}

/// Missing / null -> empty; string array -> owned strings; anything else -> `None`.
fn string_array(value: Option<&Value>) -> Option<Vec<String>> {
    match value {
        None | Some(Value::Null) => Some(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| v.as_str().map(str::to_owned))
            .collect(),
        Some(_) => None,
    }
}

fn parse_custom(
    doc_idx: usize,
    name: &str,
    obj: &Map<String, Value>,
) -> Result<ParsedCustom, String> {
    let (parent, leaf) = split_parent(name, "customConstraints")?;
    let org = match parent {
        None => None,
        Some(p) if p.kind() == GcpTargetKind::Organization => Some(p.id),
        Some(p) => {
            return Err(format!(
                "is defined under `{}`; GCP custom constraints live only at `organizations/<id>`",
                p.id
            ));
        }
    };
    let suffix = leaf.strip_prefix("custom.").ok_or_else(|| {
        format!("has a custom constraint id `{leaf}` without the `custom.` prefix")
    })?;
    let suffix_ok = suffix
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic())
        && suffix.chars().all(|c| c.is_ascii_alphanumeric());
    if !suffix_ok || leaf.len() > CUSTOM_CONSTRAINT_NAME_MAX {
        return Err(format!(
            "has an invalid custom constraint id `{leaf}` (expected `custom.` + up to {} alphanumerics starting with a letter)",
            CUSTOM_CONSTRAINT_NAME_MAX - "custom.".len()
        ));
    }
    let list = |key: &str| -> Result<Vec<String>, String> {
        match string_array(obj.get(key)) {
            Some(v) if !v.is_empty() => Ok(v),
            _ => Err(format!("must declare a non-empty string array `{key}`")),
        }
    };
    let resource_types = list("resourceTypes")?;
    let method_types = list("methodTypes")?;
    let condition = match obj.get("condition") {
        Some(Value::String(s)) if !s.trim().is_empty() => s.clone(),
        _ => return Err("must declare a non-empty string `condition`".to_owned()),
    };
    let action_type = match obj.get("actionType").and_then(Value::as_str) {
        Some("DENY") => GcpActionType::Deny,
        Some("ALLOW") => GcpActionType::Allow,
        _ => return Err("must declare `actionType` as \"ALLOW\" or \"DENY\"".to_owned()),
    };
    Ok(ParsedCustom {
        doc_idx,
        name: name.to_owned(),
        org,
        short: leaf,
        resource_types,
        method_types,
        condition,
        action_type,
    })
}

// ---------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------

struct Ctx<'a> {
    schemas: Option<&'a SchemaPack>,
    docs: Vec<String>,
    /// Fallback / primary target and its scope name.
    primary: Parent,
    primary_name: String,
}

impl Ctx<'_> {
    fn doc(&self, idx: usize) -> &str {
        self.docs.get(idx).map_or("", String::as_str)
    }
}

/// Primary target: the options target when a document names it; otherwise, for the default
/// organization-level options, the single organization the documents name; otherwise the
/// options target.
fn primary_target(items: &[Item], opts: &GcpImportOptions) -> Parent {
    let fallback = Parent::new(opts.target_kind, opts.target_id.clone());
    let mut orgs = BTreeSet::new();
    for item in items {
        let parent = match item {
            Item::Policy(p) => p.parent.clone(),
            Item::Custom(c) => c
                .org
                .clone()
                .map(|o| Parent::new(GcpTargetKind::Organization, o)),
        };
        if let Some(parent) = parent {
            if parent.id == fallback.id {
                return fallback;
            }
            if parent.kind() == GcpTargetKind::Organization {
                orgs.insert(parent.id);
            }
        }
    }
    match (opts.target_kind, orgs.len()) {
        (GcpTargetKind::Organization, 1) => orgs
            .into_iter()
            .next()
            .map_or(fallback, |id| Parent::new(GcpTargetKind::Organization, id)),
        _ => fallback,
    }
}

/// Effective shape of one policy `spec`.
enum Reduced {
    /// The single unconditional rule (plus conditional rules that were dropped).
    Rule { rule: Rule, dropped: Vec<String> },
    /// Every rule (one unconditional default plus conditional rules), in source order, preserved
    /// verbatim for `escapeHatch.gcpOrgPolicy({ rules })`.
    Verbatim { rules: Vec<GcpOrgPolicyRule> },
    /// Nothing preventive / representable to generate.
    Skip,
}

fn plan_items(
    items: &[Item],
    schemas: Option<&SchemaPack>,
    opts: &GcpImportOptions,
    plan: &mut Plan,
) {
    let primary = primary_target(items, opts);
    let ctx = Ctx {
        schemas,
        docs: plan.documents.iter().map(|d| d.name.clone()).collect(),
        primary,
        primary_name: opts.target_scope.clone(),
    };

    let mut customs: BTreeMap<&str, &ParsedCustom> = BTreeMap::new();
    for item in items {
        if let Item::Custom(c) = item {
            if customs.contains_key(c.short.as_str()) {
                plan.finding(
                    ctx.doc(c.doc_idx),
                    Some(&c.name),
                    GcpFindingKind::InvalidDocument,
                    format!("custom constraint `{}` is defined more than once; only the first definition is imported", c.short),
                    Some("Import each custom constraint exactly once."),
                );
                continue;
            }
            customs.insert(c.short.as_str(), c);
        }
    }
    // Binding policies per custom constraint.
    let mut bindings: BTreeMap<&str, Vec<&ParsedPolicy>> = BTreeMap::new();
    for item in items {
        if let Item::Policy(p) = item
            && customs.contains_key(p.constraint.as_str())
        {
            bindings.entry(p.constraint.as_str()).or_default().push(p);
        }
    }

    let mut done_customs: BTreeSet<&str> = BTreeSet::new();
    for item in items {
        match item {
            Item::Policy(p) => {
                if customs.contains_key(p.constraint.as_str()) {
                    continue; // planned together with its custom constraint
                }
                plan_managed(&ctx, p, plan);
            }
            Item::Custom(c) => {
                let is_first = customs
                    .get(c.short.as_str())
                    .is_some_and(|first| std::ptr::eq(*first, c));
                if !is_first || !done_customs.insert(c.short.as_str()) {
                    continue;
                }
                let binds = bindings.get(c.short.as_str()).cloned().unwrap_or_default();
                plan_custom(&ctx, c, &binds, plan);
            }
        }
    }
    // Always keep at least the primary scope so the org graph is never empty.
    if plan.scopes.is_empty() {
        let primary = ctx.primary.clone();
        plan.scope_for(&primary, &ctx.primary, &ctx.primary_name);
    }
}

/// Audit one policy and reduce its `spec` to a single unconditional rule, or (when
/// `preserve_conditions`) to its full verbatim rule list when it carries valid conditional rules.
fn reduce_policy(
    ctx: &Ctx<'_>,
    p: &ParsedPolicy,
    plan: &mut Plan,
    preserve_conditions: bool,
) -> Reduced {
    let doc = ctx.doc(p.doc_idx);
    let item = Some(p.name.as_str());
    let mut spec_cel_ok = true;
    for (field, body) in [("spec", &p.spec), ("dryRunSpec", &p.dry_run)] {
        let Some(body) = body else { continue };
        for (i, rule) in body.rules.iter().enumerate() {
            let Some(expr) = &rule.condition else {
                continue;
            };
            if let Err(errors) = validate_cel_expression(expr, GCP_ORG_POLICY_CONDITION_ROOTS) {
                if field == "spec" {
                    spec_cel_ok = false;
                }
                let detail: Vec<String> = errors.iter().map(ToString::to_string).collect();
                plan.finding(
                    doc,
                    item,
                    GcpFindingKind::SchemaDrift,
                    format!(
                        "`{}` `{field}.rules[{i}]` condition `{expr}` is invalid CEL: {}",
                        p.name,
                        detail.join("; ")
                    ),
                    Some("Org Policy rule conditions support tag tests (`resource.matchTag`, `resource.matchTagId`, `resource.hasTagKey`, `resource.hasTagKeyId`) and `request.time` comparisons."),
                );
            }
        }
    }

    let Some(spec) = &p.spec else {
        if p.dry_run.is_some() {
            plan.finding(
                doc,
                item,
                GcpFindingKind::DryRunOnly,
                format!(
                    "`{}` has only a `dryRunSpec` (audit-only, non-preventive); nothing is generated",
                    p.name
                ),
                Some("Promote the dry-run spec to `spec` once its violations are reviewed, then re-import (or author the control directly in Poly)."),
            );
        } else {
            plan.finding(
                doc,
                item,
                GcpFindingKind::UnenforcedPolicy,
                format!(
                    "`{}` has no `spec`; nothing is enforced or generated",
                    p.name
                ),
                None,
            );
        }
        return Reduced::Skip;
    };
    if spec.reset {
        plan.finding(
            doc,
            item,
            GcpFindingKind::UnenforcedPolicy,
            format!(
                "`{}` sets `spec.reset: true` (restores the constraint default); nothing is generated",
                p.name
            ),
            Some("Poly emits explicit preventive bindings only; drop the reset policy or author the control in Poly."),
        );
        return Reduced::Skip;
    }
    if spec.rules.is_empty() {
        plan.finding(
            doc,
            item,
            GcpFindingKind::UnenforcedPolicy,
            format!(
                "`{}` has empty `spec.rules`; nothing is enforced or generated",
                p.name
            ),
            None,
        );
        return Reduced::Skip;
    }

    let mut dropped = Vec::new();
    let mut unconditional = Vec::new();
    for rule in &spec.rules {
        match &rule.condition {
            Some(expr) => dropped.push(expr.clone()),
            None => unconditional.push(rule.clone()),
        }
    }
    if preserve_conditions && spec_cel_ok && !dropped.is_empty() && unconditional.len() == 1 {
        return reduce_verbatim(doc, p, spec, plan);
    }
    for expr in &dropped {
        plan.finding(
            doc,
            item,
            GcpFindingKind::ConditionalRule,
            format!(
                "`{}` has a conditional rule (`{expr}`) that no Poly construct can carry; it is dropped and the policy is not lifted",
                p.name
            ),
            Some("Re-create the tag/time-scoped exemption as a Poly waiver or a dedicated scope, or keep managing this policy outside Poly."),
        );
    }
    let rule = match unconditional.as_slice() {
        [] => {
            plan.finding(
                doc,
                item,
                GcpFindingKind::UnrepresentableRule,
                format!(
                    "`{}` has only conditional rules; nothing is generated",
                    p.name
                ),
                Some("Migrate this policy manually."),
            );
            return Reduced::Skip;
        }
        [only] => only.clone(),
        _ => {
            plan.finding(
                doc,
                item,
                GcpFindingKind::UnrepresentableRule,
                format!(
                    "`{}` has {} unconditional rules; Poly escape hatches carry exactly one, so nothing is generated",
                    p.name,
                    unconditional.len()
                ),
                Some("Merge the rules into one unconditional rule and re-import."),
            );
            return Reduced::Skip;
        }
    };
    if rule.allow_all || (rule.enforce == Some(false) && !rule.has_values() && !rule.deny_all) {
        let what = if rule.allow_all {
            "`allowAll: true`"
        } else {
            "`enforce: false`"
        };
        let preserved = !rule.allow_all;
        plan.finding(
            doc,
            item,
            GcpFindingKind::UnenforcedPolicy,
            if preserved {
                format!(
                    "`{}` sets {what} (no preventive enforcement); kept as an explicit `enforce: false` exemption where its constraint is generated",
                    p.name
                )
            } else {
                format!(
                    "`{}` sets {what} (no preventive enforcement); not representable by `escapeHatch.gcpOrgPolicy`, nothing is generated",
                    p.name
                )
            },
            Some("Confirm the exemption is intended; prefer a time-bound Poly waiver over a permanent exemption."),
        );
        if !preserved {
            return Reduced::Skip;
        }
    }
    if rule.has_parameters {
        plan.finding(
            doc,
            item,
            GcpFindingKind::UnrepresentableRule,
            format!(
                "`{}` sets managed-constraint `parameters`, which Poly escape hatches cannot carry; nothing is generated",
                p.name
            ),
            Some("Migrate this policy manually."),
        );
        return Reduced::Skip;
    }
    if spec.inherit_from_parent {
        plan.finding(
            doc,
            item,
            GcpFindingKind::UnrepresentableRule,
            format!(
                "`{}` sets `inheritFromParent: true`; Poly emits `inheritFromParent: false`, so values inherited from ancestors are no longer merged at this target",
                p.name
            ),
            Some("Import the ancestor policies too, or fold the inherited values into this policy."),
        );
    }
    Reduced::Rule { rule, dropped }
}

/// Preserve a conditional policy's ordered rules verbatim, when every rule fits `GcpOrgPolicyRule`.
fn reduce_verbatim(doc: &str, p: &ParsedPolicy, spec: &PolicyBody, plan: &mut Plan) -> Reduced {
    let item = Some(p.name.as_str());
    if let Some((i, rule)) = spec
        .rules
        .iter()
        .enumerate()
        .find(|(_, r)| !r.is_verbatim_representable())
    {
        let shape = if rule.has_parameters {
            "sets managed-constraint `parameters`".to_owned()
        } else {
            format!("has shape ({})", describe_rule(rule))
        };
        plan.finding(
            doc,
            item,
            GcpFindingKind::UnrepresentableRule,
            format!(
                "`{}` `spec.rules[{i}]` {shape}, which `escapeHatch.gcpOrgPolicy` rules cannot carry (exactly one of `enforce`, `allowAll`, `denyAll`, `allowedValues` or `deniedValues`); nothing is generated",
                p.name
            ),
            Some("Migrate this policy manually."),
        );
        return Reduced::Skip;
    }
    if spec.inherit_from_parent {
        plan.finding(
            doc,
            item,
            GcpFindingKind::UnrepresentableRule,
            format!(
                "`{}` sets `inheritFromParent: true`; Poly emits `inheritFromParent: false`, so values inherited from ancestors are no longer merged at this target",
                p.name
            ),
            Some("Import the ancestor policies too, or fold the inherited values into this policy."),
        );
    }
    Reduced::Verbatim {
        rules: spec.rules.iter().map(Rule::to_ir).collect(),
    }
}

fn audit_managed_schema(ctx: &Ctx<'_>, p: &ParsedPolicy, plan: &mut Plan) {
    let doc = ctx.doc(p.doc_idx);
    if p.constraint.starts_with("custom.") {
        plan.finding(
            doc,
            Some(&p.name),
            GcpFindingKind::SchemaDrift,
            format!(
                "`{}` binds custom constraint `{}`, which is not defined in the imported inputs; `poly compile` will reject the unknown constraint",
                p.name, p.constraint
            ),
            Some("Import its CustomConstraint as well (`gcloud org-policies list-custom-constraints --format=json`)."),
        );
        return;
    }
    if let Some(schemas) = ctx.schemas
        && let Err(msg) = schemas.validate_gcp_managed_constraint(&p.constraint)
    {
        plan.finding(
            doc,
            Some(&p.name),
            GcpFindingKind::SchemaDrift,
            format!("`{}`: {msg}", p.name),
            Some("Fix the constraint name or refresh the SchemaPack with `make schemas-live` if Google added it recently."),
        );
    }
}

fn plan_managed(ctx: &Ctx<'_>, p: &ParsedPolicy, plan: &mut Plan) {
    audit_managed_schema(ctx, p, plan);
    let (rule, dropped) = match reduce_policy(ctx, p, plan, true) {
        Reduced::Skip => return,
        Reduced::Verbatim { rules } => {
            plan_managed_verbatim(ctx, p, rules, plan);
            return;
        }
        Reduced::Rule { rule, dropped } => (rule, dropped),
    };
    let doc = ctx.doc(p.doc_idx).to_owned();
    let parent = p.parent.clone().unwrap_or_else(|| ctx.primary.clone());
    let scope = plan.scope_for(&parent, &ctx.primary, &ctx.primary_name);
    let scope_suffix = (scope != ctx.primary_name).then(|| kebab_case(&scope));
    let inherit = p.spec.as_ref().is_some_and(|s| s.inherit_from_parent);

    if dropped.is_empty()
        && !inherit
        && let Some(intent) = lift_managed(&p.constraint, &rule)
    {
        let slug = intent.slug();
        let base = with_suffix(&slug.replace('_', "-"), scope_suffix.as_deref());
        let id = plan.unique_id(&base);
        plan.policies.push(PlannedPolicy {
            id,
            description: format!(
                "Lifted from GCP Org Policy `{}` (`{}`) into portable `{slug}`.",
                p.name, p.constraint
            ),
            doc_idx: p.doc_idx,
            source_document: doc,
            source_names: vec![p.name.clone()],
            constraint: p.constraint.clone(),
            scopes: vec![scope],
            notes: Vec::new(),
            mapping: Mapping::Control(intent),
        });
        return;
    }

    // Escape hatch: boolean `enforce` or list values; `denyAll` only lifts.
    if rule.deny_all
        || (rule.enforce.is_none() && !rule.has_values())
        || (rule.enforce.is_some() && rule.has_values())
    {
        plan.finding(
            &doc,
            Some(&p.name),
            GcpFindingKind::UnrepresentableRule,
            format!(
                "`{}` rule shape ({}) is not representable by `escapeHatch.gcpOrgPolicy` (boolean `enforce` or `allowedValues` / `deniedValues` only); nothing is generated",
                p.name,
                describe_rule(&rule)
            ),
            Some("Migrate this policy manually."),
        );
        return;
    }
    let hatch = EscapeHatch::GcpOrgPolicy {
        constraint: p.constraint.clone(),
        enforce: if rule.has_values() {
            None
        } else {
            rule.enforce
        },
        allowed_values: rule.allowed.clone(),
        denied_values: rule.denied.clone(),
        rules: Vec::new(),
    };
    plan.finding(
        &doc,
        Some(&p.name),
        GcpFindingKind::UnsupportedPattern,
        format!(
            "`{}` (`{}`) has no portable control match; preserved verbatim via `escapeHatch.gcpOrgPolicy`",
            p.name, p.constraint
        ),
        None,
    );
    let short = p.constraint.trim_start_matches("constraints/");
    let base = with_suffix(&kebab_case(short), scope_suffix.as_deref());
    let id = plan.unique_id(&base);
    let notes = dropped
        .iter()
        .map(|expr| format!("dropped conditional rule `{expr}` (see ConditionalRule finding)"))
        .collect();
    plan.policies.push(PlannedPolicy {
        id,
        description: format!(
            "Preserved verbatim from GCP Org Policy `{}` (no portable control matches).",
            p.name
        ),
        doc_idx: p.doc_idx,
        source_document: doc,
        source_names: vec![p.name.clone()],
        constraint: p.constraint.clone(),
        scopes: vec![scope],
        notes,
        mapping: Mapping::Hatch(hatch),
    });
}

/// Emit a conditional managed-constraint policy as `escapeHatch.gcpOrgPolicy({ rules })`.
fn plan_managed_verbatim(
    ctx: &Ctx<'_>,
    p: &ParsedPolicy,
    rules: Vec<GcpOrgPolicyRule>,
    plan: &mut Plan,
) {
    let doc = ctx.doc(p.doc_idx).to_owned();
    let parent = p.parent.clone().unwrap_or_else(|| ctx.primary.clone());
    let scope = plan.scope_for(&parent, &ctx.primary, &ctx.primary_name);
    let scope_suffix = (scope != ctx.primary_name).then(|| kebab_case(&scope));
    let conditional = rules.iter().filter(|r| r.condition_cel.is_some()).count();
    plan.finding(
        &doc,
        Some(&p.name),
        GcpFindingKind::UnsupportedPattern,
        format!(
            "`{}` (`{}`) has {conditional} conditional rule(s); its {} ordered rules are preserved verbatim via `escapeHatch.gcpOrgPolicy({{ rules }})`",
            p.name,
            p.constraint,
            rules.len()
        ),
        None,
    );
    let short = p.constraint.trim_start_matches("constraints/");
    let base = with_suffix(&kebab_case(short), scope_suffix.as_deref());
    let id = plan.unique_id(&base);
    plan.policies.push(PlannedPolicy {
        id,
        description: format!(
            "Preserved verbatim (including conditional rules) from GCP Org Policy `{}`.",
            p.name
        ),
        doc_idx: p.doc_idx,
        source_document: doc,
        source_names: vec![p.name.clone()],
        constraint: p.constraint.clone(),
        scopes: vec![scope],
        notes: vec![format!(
            "{conditional} conditional rule(s) preserved verbatim; review tag / time conditions before applying"
        )],
        mapping: Mapping::Hatch(EscapeHatch::GcpOrgPolicy {
            constraint: p.constraint.clone(),
            enforce: None,
            allowed_values: Vec::new(),
            denied_values: Vec::new(),
            rules,
        }),
    });
}

fn describe_rule(rule: &Rule) -> String {
    let mut parts = Vec::new();
    if let Some(e) = rule.enforce {
        parts.push(format!("enforce: {e}"));
    }
    if rule.deny_all {
        parts.push("denyAll: true".to_owned());
    }
    if rule.allow_all {
        parts.push("allowAll: true".to_owned());
    }
    if !rule.allowed.is_empty() {
        parts.push(format!("allowedValues: [{}]", rule.allowed.join(", ")));
    }
    if !rule.denied.is_empty() {
        parts.push(format!("deniedValues: [{}]", rule.denied.join(", ")));
    }
    if parts.is_empty() {
        "empty rule".to_owned()
    } else {
        parts.join(", ")
    }
}

fn with_suffix(base: &str, suffix: Option<&str>) -> String {
    match suffix {
        Some(s) if !s.is_empty() => format!("{base}-{s}"),
        _ => base.to_owned(),
    }
}

// ---------------------------------------------------------------------------
// Managed constraint lifting
// ---------------------------------------------------------------------------

/// `true` for a rule that is exactly `{ enforce: true }`.
fn is_enforce_true(rule: &Rule) -> bool {
    rule.enforce == Some(true) && !rule.has_values() && !rule.deny_all && !rule.allow_all
}

/// `true` for a rule that is exactly `{ values: { allowedValues: [...] } }`.
fn is_allow_list(rule: &Rule) -> bool {
    rule.enforce.is_none()
        && !rule.allowed.is_empty()
        && rule.denied.is_empty()
        && !rule.deny_all
        && !rule.allow_all
}

fn lift_managed(constraint: &str, rule: &Rule) -> Option<ControlIntent> {
    match constraint {
        RESOURCE_LOCATIONS => lift_resource_locations(rule),
        PUBLIC_ACCESS_PREVENTION => {
            is_enforce_true(rule).then(|| ControlIntent::BlockPublicStorage {
                storage_types: vec![StorageType::Object],
                require_org_perimeter_rcp: false,
            })
        }
        VM_EXTERNAL_IP_ACCESS => {
            let deny_all_only =
                rule.deny_all && rule.enforce.is_none() && !rule.has_values() && !rule.allow_all;
            deny_all_only.then(|| ControlIntent::BlockPublicNetwork {
                targets: vec![PublicNetworkTarget::ComputeVm],
            })
        }
        SQL_RESTRICT_PUBLIC_IP => {
            is_enforce_true(rule).then(|| ControlIntent::BlockPublicNetwork {
                targets: vec![PublicNetworkTarget::Database],
            })
        }
        DISABLE_SA_KEY_CREATION => {
            is_enforce_true(rule).then_some(ControlIntent::RestrictStaticCredentials {
                block_root_usage: false,
                block_long_lived_keys: true,
                block_storage_shared_keys: false,
            })
        }
        ALLOWED_POLICY_MEMBER_DOMAINS => {
            if !is_allow_list(rule) || rule.allowed.iter().any(|d| !is_plain_value(d)) {
                return None;
            }
            let domains: BTreeSet<String> = rule.allowed.iter().cloned().collect();
            Some(ControlIntent::EnforceDataPerimeter {
                allowed_org_ids: Vec::new(),
                allowed_domains: domains.into_iter().collect(),
                services: Vec::new(),
                require_secure_transport: false,
            })
        }
        RESTRICT_SERVICE_USAGE => lift_restrict_service_usage(rule),
        _ => None,
    }
}

/// Non-empty, no whitespace, and identical after the lowering's trim.
fn is_plain_value(v: &str) -> bool {
    !v.is_empty() && !v.chars().any(char::is_whitespace)
}

/// `in:us-east1-locations` -> `us-east-1` via the canonical region table; any unmappable value
/// (multi-region groups like `in:us-locations`, zones, bare regions) keeps the escape hatch.
fn lift_resource_locations(rule: &Rule) -> Option<ControlIntent> {
    if !is_allow_list(rule) {
        return None;
    }
    let mut regions = BTreeSet::new();
    for value in &rule.allowed {
        let mapping = REGION_TABLE.iter().find(|m| m.gcp_location == value)?;
        regions.insert(mapping.canonical.to_owned());
    }
    Some(ControlIntent::RestrictRegions {
        regions: regions.into_iter().collect(),
        exempt_global_services: true,
    })
}

fn lift_restrict_service_usage(rule: &Rule) -> Option<ControlIntent> {
    if rule.enforce.is_some() || rule.deny_all || rule.allow_all {
        return None;
    }
    let clean = |values: &[String]| {
        values.iter().all(|v| {
            v.ends_with(".googleapis.com")
                && v.len() > ".googleapis.com".len()
                && v.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-'))
        })
    };
    let sorted = |values: &[String]| -> Vec<String> {
        values
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    match (rule.allowed.is_empty(), rule.denied.is_empty()) {
        (false, true) if clean(&rule.allowed) => Some(ControlIntent::RestrictServices {
            denied_services: Vec::new(),
            allowed_services: sorted(&rule.allowed),
        }),
        (true, false) if clean(&rule.denied) => Some(ControlIntent::RestrictServices {
            denied_services: sorted(&rule.denied),
            allowed_services: Vec::new(),
        }),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Custom constraints
// ---------------------------------------------------------------------------

/// Known custom-constraint shapes Poly lowers from a portable intent (see `lowering/gcp.rs`).
struct CustomTemplate {
    /// Poly template short name the lowering emits (lifted once per import).
    poly_name: &'static str,
    resource_type: &'static str,
    methods: &'static [&'static str],
    /// The Poly template's condition is the OR of these clause groups; each group lists the
    /// whitespace-free, single-quoted spellings of one equivalent clause. A source constraint
    /// is lifted only when it covers every group with exactly `methods`, so lifting never
    /// broadens enforcement.
    clauses: &'static [&'static [&'static str]],
    intent: fn() -> ControlIntent,
}

const CUSTOM_TEMPLATES: &[CustomTemplate] = &[
    CustomTemplate {
        poly_name: "custom.requireCmkStorageBucket",
        resource_type: "storage.googleapis.com/Bucket",
        methods: &["CREATE", "UPDATE"],
        clauses: &[
            &["!has(resource.encryption.defaultKmsKeyName)"],
            &["resource.encryption.defaultKmsKeyName==''"],
        ],
        intent: || ControlIntent::RequireCmkEncryption {
            scopes: vec![EncryptionScope::ObjectStorage],
            kms_key_pattern: None,
        },
    },
    CustomTemplate {
        poly_name: "custom.requireCmkSqlInstance",
        resource_type: "sqladmin.googleapis.com/Instance",
        methods: &["CREATE", "UPDATE"],
        clauses: &[
            &["!has(resource.diskEncryptionConfiguration.kmsKeyName)"],
            &["resource.diskEncryptionConfiguration.kmsKeyName==''"],
        ],
        intent: || ControlIntent::RequireCmkEncryption {
            scopes: vec![EncryptionScope::Database],
            kms_key_pattern: None,
        },
    },
    CustomTemplate {
        poly_name: "custom.requireSslCloudSql",
        resource_type: "sqladmin.googleapis.com/Instance",
        methods: &["CREATE", "UPDATE"],
        clauses: &[
            &["!has(resource.settings.ipConfiguration.requireSsl)"],
            &[
                "resource.settings.ipConfiguration.requireSsl==false",
                "!resource.settings.ipConfiguration.requireSsl",
                "resource.settings.ipConfiguration.requireSsl!=true",
            ],
        ],
        intent: || ControlIntent::RequireTlsInTransit {
            services: vec![TlsService::Database],
            min_tls_version: None,
            enforce_rcp: false,
        },
    },
    CustomTemplate {
        poly_name: "custom.protectAuditLogSink",
        resource_type: "logging.googleapis.com/LogSink",
        methods: &["UPDATE", "DELETE"],
        clauses: &[
            &["resource.disabled==true", "resource.disabled"],
            &["resource.name.startsWith('org-audit-')"],
            &["resource.name.contains('/sinks/org-audit-')"],
        ],
        intent: || ControlIntent::ProtectAuditLogging {
            targets: vec![AuditTarget::AuditLogSink],
        },
    },
];

/// Remove whitespace, normalize `"` to `'`, and strip redundant outer parentheses.
fn canonical_clause(raw: &str) -> String {
    let mut s: String = raw
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| if c == '"' { '\'' } else { c })
        .collect();
    while s.starts_with('(') && s.ends_with(')') && wraps_whole(&s) {
        s = s[1..s.len() - 1].to_owned();
    }
    s
}

/// `true` when the first `(` of `s` closes at its last character.
fn wraps_whole(s: &str) -> bool {
    let mut depth = 0usize;
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i + 1 == s.len();
                }
            }
            _ => {}
        }
    }
    false
}

/// How a custom constraint relates to a Poly template.
enum TemplateMatch {
    /// Same resource type, methods, and clause coverage: lifting is exact.
    Exact(&'static CustomTemplate),
    /// Every clause and method is covered by the template, but the source is narrower
    /// (fewer methods or clauses): lifting would broaden enforcement, so it is not lifted.
    Narrower(&'static CustomTemplate, String),
}

fn match_template(c: &ParsedCustom) -> Option<TemplateMatch> {
    if c.action_type != GcpActionType::Deny {
        return None;
    }
    let [resource_type] = c.resource_types.as_slice() else {
        return None;
    };
    let canonical = canonical_clause(&c.condition);
    let clauses: Vec<String> = canonical.split("||").map(canonical_clause).collect();
    let methods: BTreeSet<String> = c
        .method_types
        .iter()
        .map(|m| m.trim().to_ascii_uppercase())
        .collect();
    let template = CUSTOM_TEMPLATES.iter().find(|t| {
        t.resource_type == resource_type
            && methods.iter().all(|m| t.methods.contains(&m.as_str()))
            && !clauses.is_empty()
            && clauses
                .iter()
                .all(|cl| t.clauses.iter().any(|group| group.contains(&cl.as_str())))
    })?;

    let mut widened = Vec::new();
    let missing_methods: Vec<&str> = template
        .methods
        .iter()
        .copied()
        .filter(|m| !methods.contains(*m))
        .collect();
    if !missing_methods.is_empty() {
        widened.push(format!(
            "methodTypes {} would become {}",
            fmt_list(methods.iter().map(String::as_str)),
            fmt_list(template.methods.iter().copied())
        ));
    }
    let missing_clauses: Vec<&str> = template
        .clauses
        .iter()
        .filter(|group| !clauses.iter().any(|cl| group.contains(&cl.as_str())))
        .filter_map(|group| group.first().copied())
        .collect();
    if !missing_clauses.is_empty() {
        widened.push(format!(
            "the condition would gain {}",
            fmt_list(missing_clauses.iter().map(|cl| format!("`{cl}`")))
        ));
    }
    Some(if widened.is_empty() {
        TemplateMatch::Exact(template)
    } else {
        TemplateMatch::Narrower(template, widened.join(" and "))
    })
}

fn fmt_list<S: AsRef<str>>(items: impl IntoIterator<Item = S>) -> String {
    let parts: Vec<String> = items.into_iter().map(|s| s.as_ref().to_owned()).collect();
    format!("[{}]", parts.join(", "))
}

/// Audit resource types, methods, fields, and CEL; `true` when the CEL is valid.
fn audit_custom(ctx: &Ctx<'_>, c: &ParsedCustom, plan: &mut Plan) -> bool {
    let doc = ctx.doc(c.doc_idx);
    let item = Some(c.name.as_str());
    let remediation = Some(
        "Verify against the GCP Custom Org Policy supported resources (refresh the SchemaPack with `make schemas-live`) and fix the CEL condition.",
    );
    let mut messages: BTreeSet<String> = BTreeSet::new();
    let fields = match validate_cel_expression(&c.condition, GCP_CUSTOM_CONSTRAINT_ROOTS) {
        Ok(expr) => Some(resource_field_paths(&expr)),
        Err(errors) => {
            let detail: Vec<String> = errors.iter().map(ToString::to_string).collect();
            messages.insert(format!("condition is invalid CEL: {}", detail.join("; ")));
            None
        }
    };
    if let Some(schemas) = ctx.schemas {
        for rt in &c.resource_types {
            if let Err(msg) = schemas.validate_gcp_custom_resource(rt, std::iter::empty()) {
                messages.insert(msg);
                continue;
            }
            for method in &c.method_types {
                if let Err(msg) = schemas.validate_gcp_custom_resource(rt, [method.as_str()]) {
                    messages.insert(msg);
                }
            }
            let Some(schema) = schemas.gcp.custom_resources.get(rt) else {
                continue;
            };
            if schema.fields.is_empty() {
                continue;
            }
            for path in fields.iter().flatten() {
                if !field_path_allowed(&schema.fields, path) {
                    messages.insert(format!(
                        "condition references field `{path}` unknown on `{rt}`"
                    ));
                }
            }
        }
    }
    let cel_ok = fields.is_some();
    for msg in messages {
        plan.finding(
            doc,
            item,
            GcpFindingKind::SchemaDrift,
            format!("custom constraint `{}`: {msg}", c.short),
            remediation,
        );
    }
    cel_ok
}

fn plan_custom(ctx: &Ctx<'_>, c: &ParsedCustom, binds: &[&ParsedPolicy], plan: &mut Plan) {
    let doc = ctx.doc(c.doc_idx).to_owned();
    let cel_ok = audit_custom(ctx, c, plan);
    let org = Parent::new(
        GcpTargetKind::Organization,
        c.org.clone().unwrap_or_else(|| {
            if ctx.primary.kind() == GcpTargetKind::Organization {
                ctx.primary.id.clone()
            } else {
                DEFAULT_GCP_TARGET_ID.to_owned()
            }
        }),
    );

    // Classify bindings.
    let mut enforcing: Vec<(&ParsedPolicy, Vec<String>)> = Vec::new();
    let mut exemptions: Vec<&ParsedPolicy> = Vec::new();
    for p in binds {
        match reduce_policy(ctx, p, plan, false) {
            Reduced::Skip | Reduced::Verbatim { .. } => {}
            Reduced::Rule { rule, dropped } => {
                if is_enforce_true(&rule) {
                    enforcing.push((p, dropped));
                } else if rule.enforce == Some(false) && !rule.has_values() && !rule.deny_all {
                    exemptions.push(p);
                } else {
                    plan.finding(
                        ctx.doc(p.doc_idx),
                        Some(&p.name),
                        GcpFindingKind::UnrepresentableRule,
                        format!(
                            "`{}` binds custom constraint `{}` with a non-boolean rule ({}); nothing is generated for it",
                            p.name,
                            c.short,
                            describe_rule(&rule)
                        ),
                        Some("Custom constraints are boolean: use `enforce: true` / `enforce: false`."),
                    );
                }
            }
        }
    }

    let mut scope_parents: Vec<Parent> = Vec::new();
    if binds.is_empty() {
        // Never enforced in the source estate: emitting it would enforce it org-wide on compile.
        plan.finding(
            &doc,
            Some(&c.name),
            GcpFindingKind::UnboundCustomConstraint,
            format!(
                "custom constraint `{}` has no binding Org Policy in the imported inputs, so it is not enforced anywhere in the source estate; it was not imported (binding it implicitly could enforce it across `{}`)",
                c.short, org.id
            ),
            Some("Import the binding policies too (`gcloud org-policies list --format=json`), or bind the constraint to a scope manually in the generated policy set if it should be enforced."),
        );
        plan.unbound_customs.push((doc, c.name.clone()));
        return;
    } else if enforcing.is_empty() {
        plan.finding(
            &doc,
            Some(&c.name),
            GcpFindingKind::UnenforcedPolicy,
            format!(
                "custom constraint `{}` is not enforced by any imported policy; nothing is generated",
                c.short
            ),
            None,
        );
        return;
    } else {
        for (p, _) in &enforcing {
            let parent = p.parent.clone().unwrap_or_else(|| ctx.primary.clone());
            if !scope_parents.contains(&parent) {
                scope_parents.push(parent);
            }
        }
    }

    // Custom constraints resolve their organization from the OrgGraph: register it.
    plan.scope_for(&org, &ctx.primary, &ctx.primary_name);
    let scopes: Vec<String> = scope_parents
        .iter()
        .map(|parent| plan.scope_for(parent, &ctx.primary, &ctx.primary_name))
        .collect();
    let any_dropped = enforcing.iter().any(|(_, d)| !d.is_empty());
    let mut source_names = vec![c.name.clone()];
    source_names.extend(enforcing.iter().map(|(p, _)| p.name.clone()));

    let matched = (cel_ok && exemptions.is_empty() && !any_dropped)
        .then(|| match_template(c))
        .flatten();
    let (template, narrower) = match matched {
        Some(TemplateMatch::Exact(t)) => (Some(t), None),
        Some(TemplateMatch::Narrower(t, why)) => (None, Some((t, why))),
        None => (None, None),
    };
    let template = template.filter(|t| !plan.lifted_templates.contains(t.poly_name));
    if let Some(template) = template {
        plan.lifted_templates.insert(template.poly_name);
        let intent = (template.intent)();
        let slug = intent.slug();
        let first_scope = scopes.first().cloned().unwrap_or_default();
        let suffix = (first_scope != ctx.primary_name).then(|| kebab_case(&first_scope));
        let id = plan.unique_id(&with_suffix(&slug.replace('_', "-"), suffix.as_deref()));
        plan.policies.push(PlannedPolicy {
            id,
            description: format!(
                "Lifted from GCP custom constraint `{}` into portable `{slug}` (emitted as `{}`).",
                c.short, template.poly_name
            ),
            doc_idx: c.doc_idx,
            source_document: doc,
            source_names,
            constraint: c.short.clone(),
            scopes,
            notes: Vec::new(),
            mapping: Mapping::Control(intent),
        });
        return;
    }

    let message = match &narrower {
        Some((t, why)) => format!(
            "custom constraint `{}` is narrower than Poly's `{}` template ({why}); lifting it would broaden enforcement, so it is preserved verbatim via `escapeHatch.gcpCel`",
            c.short, t.poly_name
        ),
        None => format!(
            "custom constraint `{}` has no portable control match; preserved verbatim via `escapeHatch.gcpCel`",
            c.short
        ),
    };
    plan.finding(
        &doc,
        Some(&c.name),
        GcpFindingKind::UnsupportedPattern,
        message,
        None,
    );
    // `lowering/gcp.rs` names a `gcp_cel` constraint `custom.<lowerCamel(policy id)>`: using the
    // source suffix as the policy id keeps the constraint name (and its exemptions) stable.
    let suffix = c.short.trim_start_matches("custom.");
    let id = plan.unique_id(suffix);
    if lower_camel_case(&id) != suffix {
        plan.finding(
            &doc,
            Some(&c.name),
            GcpFindingKind::UnrepresentableRule,
            format!(
                "custom constraint `{}` will be emitted as `custom.{}` (policy id `{id}`); bindings outside Poly that reference the old name must be updated",
                c.short,
                lower_camel_case(&id)
            ),
            Some("Rename the custom constraint so it starts with a lowercase letter and is unique."),
        );
    }
    let notes = enforcing
        .iter()
        .flat_map(|(p, d)| {
            d.iter()
                .map(move |expr| format!("dropped conditional rule `{expr}` from `{}`", p.name))
        })
        .collect();
    plan.policies.push(PlannedPolicy {
        id: id.clone(),
        description: format!(
            "Preserved verbatim from GCP custom constraint `{}`.",
            c.name
        ),
        doc_idx: c.doc_idx,
        source_document: doc.clone(),
        source_names,
        constraint: c.short.clone(),
        scopes,
        notes,
        mapping: Mapping::Hatch(EscapeHatch::GcpCel {
            resource_types: c.resource_types.clone(),
            method_types: c.method_types.clone(),
            condition_cel: c.condition.clone(),
            action_type: c.action_type,
        }),
    });

    let emitted = format!("custom.{}", lower_camel_case(&id));
    for p in exemptions {
        let parent = p.parent.clone().unwrap_or_else(|| ctx.primary.clone());
        let scope = plan.scope_for(&parent, &ctx.primary, &ctx.primary_name);
        let base = format!("{}-exemption-{}", kebab_case(suffix), kebab_case(&scope));
        let ex_id = plan.unique_id(&base);
        plan.policies.push(PlannedPolicy {
            id: ex_id,
            description: format!(
                "Preserved verbatim from GCP Org Policy `{}` (`enforce: false` exemption of `{emitted}`).",
                p.name
            ),
            doc_idx: p.doc_idx,
            source_document: ctx.doc(p.doc_idx).to_owned(),
            source_names: vec![p.name.clone()],
            constraint: emitted.clone(),
            scopes: vec![scope],
            notes: Vec::new(),
            mapping: Mapping::Hatch(EscapeHatch::GcpOrgPolicy {
                constraint: emitted.clone(),
                enforce: Some(false),
                allowed_values: Vec::new(),
                denied_values: Vec::new(),
                rules: Vec::new(),
            }),
        });
    }
}

// ---------------------------------------------------------------------------
// Naming helpers
// ---------------------------------------------------------------------------

/// `storage.publicAccessPrevention` -> `storage-public-access-prevention`.
fn kebab_case(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len() + 4);
    for (i, &c) in chars.iter().enumerate() {
        if c.is_ascii_alphanumeric() {
            if c.is_ascii_uppercase() && i > 0 {
                let prev = chars.get(i - 1).copied().unwrap_or('-');
                let next_lower = chars.get(i + 1).is_some_and(char::is_ascii_lowercase);
                if prev.is_ascii_lowercase()
                    || prev.is_ascii_digit()
                    || (prev.is_ascii_uppercase() && next_lower)
                {
                    out.push('-');
                }
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    let collapsed: Vec<&str> = out.split('-').filter(|s| !s.is_empty()).collect();
    collapsed.join("-")
}

fn truncate_id(id: &str) -> String {
    let mut out: String = id.chars().take(MAX_POLICY_ID_LEN).collect();
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Mirror of the GCP lowering's custom-constraint naming (`deny-external-ip` -> `denyExternalIp`).
fn lower_camel_case(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut upper_next = false;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            if out.is_empty() {
                if !ch.is_ascii_alphabetic() {
                    out.push('p');
                }
                out.push(ch.to_ascii_lowercase());
            } else if upper_next {
                out.push(ch.to_ascii_uppercase());
            } else {
                out.push(ch);
            }
            upper_next = false;
        } else {
            upper_next = true;
        }
    }
    if out.is_empty() {
        out.push_str("polyPolicy");
    }
    out
}

// ---------------------------------------------------------------------------
// PolicySpec
// ---------------------------------------------------------------------------

fn build_spec(plan: &Plan, opts: &GcpImportOptions) -> PolicySpec {
    let mut scopes = BTreeMap::new();
    for entry in plan.scopes.values() {
        scopes.insert(
            entry.name.clone(),
            ScopeNode {
                parent: None,
                targets: CloudTargets {
                    aws: Vec::new(),
                    azure: Vec::new(),
                    gcp: vec![GcpTarget {
                        kind: entry.parent.kind(),
                        id: entry.parent.id.clone(),
                    }],
                },
            },
        );
    }
    let org = OrgGraph {
        aws_org_id: None,
        break_glass: BreakGlassConfig {
            aws_principal_arns: Vec::new(),
            azure_principal_ids: Vec::new(),
            gcp_principals: opts.break_glass_principals.clone(),
            protect_aws_role_creation: false,
        },
        scopes,
    };
    let policies = plan
        .policies
        .iter()
        .map(|p| {
            let (intent, escape_hatches) = match &p.mapping {
                Mapping::Control(intent) => (Some(intent.clone()), BTreeMap::new()),
                Mapping::Hatch(hatch) => {
                    (None, [(Cloud::Gcp, hatch.clone())].into_iter().collect())
                }
            };
            PolicyDefinition {
                id: p.id.clone(),
                description: p.description.clone(),
                metadata: PolicyMetadata::default(),
                scopes: p.scopes.clone(),
                clouds: vec![Cloud::Gcp],
                mode: EnforcementMode::Enforce,
                on_partial: PartialPolicyBehavior::AllowWithWarning,
                on_unsupported: UnsupportedPolicyBehavior::Error,
                intent,
                escape_hatches,
                waivers: Vec::new(),
                source_span: None,
            }
        })
        .collect();
    PolicySpec {
        schema_version: POLICY_SPEC_VERSION.to_owned(),
        org,
        policies,
    }
}

// ---------------------------------------------------------------------------
// TypeScript rendering
// ---------------------------------------------------------------------------

const fn target_kind_str(kind: GcpTargetKind) -> &'static str {
    match kind {
        GcpTargetKind::Organization => "organization",
        GcpTargetKind::Folder => "folder",
        GcpTargetKind::Project => "project",
    }
}

fn is_identifier(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'$')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}

fn ts_string(s: &str) -> String {
    canonical_json(&Value::String(s.to_owned()))
}

/// Object-literal key. `__proto__` is emitted as a computed key: a plain (even quoted)
/// `__proto__:` in an object literal sets the prototype instead of creating a property.
fn ts_key(key: &str) -> String {
    if key == "__proto__" {
        return format!("[{}]", ts_string(key));
    }
    if is_identifier(key) {
        key.to_owned()
    } else {
        ts_string(key)
    }
}

fn ts_inline(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => ts_string(s),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(ts_inline).collect();
            format!("[{}]", parts.join(", "))
        }
        Value::Object(map) if map.is_empty() => "{}".to_owned(),
        Value::Object(map) => {
            let parts: Vec<String> = map
                .iter()
                .map(|(k, v)| format!("{}: {}", ts_key(k), ts_inline(v)))
                .collect();
            format!("{{ {} }}", parts.join(", "))
        }
    }
}

/// Render a JSON value as a TypeScript literal; multi-line when wider than `TS_WIDTH`.
fn ts_literal(value: &Value, indent: usize) -> String {
    let inline = ts_inline(value);
    if indent + inline.len() <= TS_WIDTH {
        return inline;
    }
    let pad = " ".repeat(indent + 2);
    let close = " ".repeat(indent);
    match value {
        Value::Array(items) if !items.is_empty() => {
            let mut out = String::from("[\n");
            for item in items {
                let _ = writeln!(out, "{pad}{},", ts_literal(item, indent + 2));
            }
            let _ = write!(out, "{close}]");
            out
        }
        Value::Object(map) if !map.is_empty() => {
            let mut out = String::from("{\n");
            for (k, v) in map {
                let _ = writeln!(out, "{pad}{}: {},", ts_key(k), ts_literal(v, indent + 2));
            }
            let _ = write!(out, "{close}}}");
            out
        }
        _ => inline,
    }
}

/// `restrict_regions` -> `restrictRegions`.
fn camel_case(slug: &str) -> String {
    let mut out = String::with_capacity(slug.len());
    let mut upper = false;
    for c in slug.chars() {
        if c == '_' {
            upper = true;
        } else if upper {
            out.push(c.to_ascii_uppercase());
            upper = false;
        } else {
            out.push(c);
        }
    }
    out
}

/// Builder options: canonical camelCase JSON minus `kind`, empty lists, nulls, and `false`
/// flags whose DSL default is already `false`.
fn builder_options<T: Serialize>(value: &T) -> Value {
    let Ok(Value::Object(mut map)) = serde_json::to_value(value) else {
        return Value::Object(Map::new());
    };
    map.remove("kind");
    map.retain(|key, value| match value {
        Value::Array(items) => !items.is_empty(),
        Value::Bool(false) => !matches!(key.as_str(), "enforceRcp" | "requireOrgPerimeterRcp"),
        Value::Null => false,
        _ => true,
    });
    Value::Object(map)
}

/// Make untrusted text safe inside a single-line `//` comment (control characters and the JS
/// line terminators U+2028 / U+2029 become spaces).
fn sanitize_comment(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn scope_ref(name: &str) -> String {
    if is_identifier(name) && name != "__proto__" {
        format!("org.scopes.{name}")
    } else {
        format!("org.scopes[{}]", ts_string(name))
    }
}

fn render_ts(inputs: &[GcpImportInput], plan: &Plan, opts: &GcpImportOptions) -> String {
    let has_controls = plan
        .policies
        .iter()
        .any(|p| matches!(p.mapping, Mapping::Control(_)));
    let has_hatches = plan
        .policies
        .iter()
        .any(|p| matches!(p.mapping, Mapping::Hatch(_)));

    let mut out = String::new();
    out.push_str("// Generated by `poly import --cloud gcp` from exported GCP Org Policies:\n");
    for input in inputs {
        let _ = writeln!(out, "//   - {}", sanitize_comment(&input.name));
    }
    out.push_str(
        "// Review before applying: lifted portable controls lower to Poly's canonical constraints\n\
         // (custom constraints are renamed to Poly templates); conditional managed-constraint rules\n\
         // are kept verbatim, but conditions on custom-constraint bindings are not imported.\n",
    );
    if !plan.unbound_customs.is_empty() {
        out.push_str(
            "//\n// NOTE: unbound custom constraints were skipped (no imported Org Policy binds them, so\n\
             // the source never enforced them); bind each to a scope manually if needed:\n",
        );
        for (doc, name) in &plan.unbound_customs {
            let _ = writeln!(
                out,
                "//   - custom constraint {} ({})",
                sanitize_comment(name),
                sanitize_comment(doc)
            );
        }
    }

    let mut imports: Vec<&str> = Vec::new();
    if has_controls {
        imports.push("controls");
    }
    imports.extend(["defineOrg", "definePolicySet"]);
    if has_hatches {
        imports.push("escapeHatch");
    }
    if !plan.policies.is_empty() {
        imports.push("policy");
    }
    let _ = writeln!(
        out,
        "import {{ {} }} from \"@poly/dsl\";\n",
        imports.join(", ")
    );

    out.push_str("export const org = defineOrg({\n");
    let principals = Value::Array(
        opts.break_glass_principals
            .iter()
            .map(|a| Value::String(a.clone()))
            .collect(),
    );
    let _ = writeln!(
        out,
        "  breakGlass: {{\n    gcpPrincipals: {},\n  }},",
        ts_literal(&principals, 4)
    );
    out.push_str("  scopes: {\n");
    let mut entries: Vec<&ScopeEntry> = plan.scopes.values().collect();
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    for entry in entries {
        let _ = writeln!(
            out,
            "    {}: {{\n      gcp: [{{ kind: {}, id: {} }}],\n    }},",
            ts_key(&entry.name),
            ts_string(target_kind_str(entry.parent.kind())),
            ts_string(&entry.parent.id)
        );
    }
    out.push_str("  },\n});\n\n");

    out.push_str("export default definePolicySet({\n  org,\n");
    if plan.policies.is_empty() {
        out.push_str("  policies: [],\n");
    } else {
        out.push_str("  policies: [\n");
        for p in &plan.policies {
            render_policy(&mut out, p);
        }
        out.push_str("  ],\n");
    }
    out.push_str("});\n");
    out
}

fn render_policy(out: &mut String, p: &PlannedPolicy) {
    for note in &p.notes {
        let _ = writeln!(out, "    // NOTE: {}", sanitize_comment(note));
    }
    let _ = writeln!(out, "    policy({})", ts_string(&p.id));
    let _ = writeln!(out, "      .description({})", ts_string(&p.description));
    let refs: Vec<String> = p.scopes.iter().map(|s| scope_ref(s)).collect();
    let _ = writeln!(out, "      .in({})", refs.join(", "));
    out.push_str("      .clouds(\"gcp\")\n");
    match &p.mapping {
        Mapping::Control(intent) => {
            if intent_fidelity(intent, Cloud::Gcp).0 == Fidelity::PreventivePartial {
                out.push_str("      .onPartial(\"allow_with_warning\")\n");
            }
            let _ = writeln!(
                out,
                "      .prevent(controls.{}({})),",
                camel_case(intent.slug()),
                ts_literal(&builder_options(intent), 6)
            );
        }
        Mapping::Hatch(hatch) => {
            let builder = match hatch {
                EscapeHatch::GcpCel { .. } => "gcpCel",
                _ => "gcpOrgPolicy",
            };
            let _ = writeln!(
                out,
                "      .escapeHatch(\"gcp\", escapeHatch.{builder}({})),",
                ts_literal(&builder_options(hatch), 6)
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Report formatters
// ---------------------------------------------------------------------------

fn headline(report: &GcpImportReport) -> String {
    let s = &report.summary;
    format!(
        "{} document(s), {} policy(ies) + {} custom constraint(s) read -> {} Poly policy(ies) ({} lifted, {} escape hatch(es)) across {} scope(s), {} error(s), {} warning(s), {} info",
        s.documents,
        s.policies_read,
        s.custom_constraints_read,
        s.generated_policies,
        s.lifted_controls,
        s.escape_hatches,
        s.scopes,
        s.errors,
        s.warnings,
        s.infos
    )
}

fn mapping_label(mapping: &GcpImportMappingKind) -> String {
    match mapping {
        GcpImportMappingKind::PortableControl { slug } => format!("portable control `{slug}`"),
        GcpImportMappingKind::EscapeHatch { kind } => format!("escape hatch `{kind}`"),
    }
}

/// Human-readable plain-text audit report.
pub fn format_gcp_import_text(report: &GcpImportReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "poly import --cloud gcp: {}", headline(report));

    out.push_str("\nDocuments:\n");
    if report.documents.is_empty() {
        out.push_str("  (none)\n");
    }
    for d in &report.documents {
        let _ = writeln!(
            out,
            "  {} {} B, {} policy(ies), {} custom constraint(s), {} invalid, {} lifted, {} escape hatch(es)",
            sanitize_comment(&d.name),
            d.raw_bytes,
            d.policy_count,
            d.custom_constraint_count,
            d.invalid_items,
            d.lifted_controls,
            d.escape_hatches
        );
    }

    out.push_str("\nScopes:\n");
    for (name, node) in &report.spec.org.scopes {
        for t in &node.targets.gcp {
            let _ = writeln!(out, "  {name} -> {} ({})", t.id, target_kind_str(t.kind));
        }
    }

    out.push_str("\nPolicies:\n");
    if report.policies.is_empty() {
        out.push_str("  (none)\n");
    }
    for p in &report.policies {
        let _ = writeln!(
            out,
            "  {} [{}] <- {} `{}`: {}",
            p.id,
            p.scopes.join(", "),
            sanitize_comment(&p.source_document),
            sanitize_comment(&p.constraint),
            mapping_label(&p.mapping)
        );
    }

    out.push_str("\nFindings:\n");
    if report.findings.is_empty() {
        out.push_str("  (none)\n");
    }
    for f in &report.findings {
        let _ = writeln!(
            out,
            "  [{}] {} {}{}: {}",
            f.severity.as_str(),
            f.kind.as_str(),
            sanitize_comment(&f.document),
            f.item
                .as_deref()
                .map(|s| format!(" ({})", sanitize_comment(s)))
                .unwrap_or_default(),
            sanitize_comment(&f.message)
        );
        if let Some(r) = &f.remediation {
            let _ = writeln!(out, "      remediation: {r}");
        }
    }
    out
}

fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

/// GitHub-flavored Markdown audit report.
pub fn format_gcp_import_markdown(report: &GcpImportReport) -> String {
    let mut out = String::new();
    out.push_str("# Poly GCP import report\n\n");
    let _ = writeln!(out, "{}.\n", headline(report));

    out.push_str("## Documents\n\n");
    if report.documents.is_empty() {
        out.push_str("_No documents._\n\n");
    } else {
        out.push_str("| Document | Bytes | Policies | Custom constraints | Invalid | Lifted | Escape hatches |\n");
        out.push_str("|---|---:|---:|---:|---:|---:|---:|\n");
        for d in &report.documents {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} |",
                md_cell(&d.name),
                d.raw_bytes,
                d.policy_count,
                d.custom_constraint_count,
                d.invalid_items,
                d.lifted_controls,
                d.escape_hatches
            );
        }
        out.push('\n');
    }

    out.push_str("## Scopes\n\n| Scope | GCP target | Kind |\n|---|---|---|\n");
    for (name, node) in &report.spec.org.scopes {
        for t in &node.targets.gcp {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | {} |",
                md_cell(name),
                md_cell(&t.id),
                target_kind_str(t.kind)
            );
        }
    }
    out.push('\n');

    out.push_str("## Policies\n\n");
    if report.policies.is_empty() {
        out.push_str("_No policies generated._\n\n");
    } else {
        out.push_str("| Policy | Scopes | Source document | Constraint | Mapping |\n");
        out.push_str("|---|---|---|---|---|\n");
        for p in &report.policies {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | `{}` | {} |",
                md_cell(&p.id),
                md_cell(&p.scopes.join(", ")),
                md_cell(&p.source_document),
                md_cell(&p.constraint),
                md_cell(&mapping_label(&p.mapping))
            );
        }
        out.push('\n');
    }

    out.push_str("## Findings\n\n");
    if report.findings.is_empty() {
        out.push_str("_No findings._\n");
    } else {
        out.push_str("| Severity | Kind | Document | Item | Message | Remediation |\n");
        out.push_str("|---|---|---|---|---|---|\n");
        for f in &report.findings {
            let _ = writeln!(
                out,
                "| {} | `{}` | {} | {} | {} | {} |",
                f.severity.as_str(),
                f.kind.as_str(),
                md_cell(&f.document),
                md_cell(f.item.as_deref().unwrap_or("")),
                md_cell(&f.message),
                md_cell(f.remediation.as_deref().unwrap_or(""))
            );
        }
    }
    out
}

/// Pretty-printed JSON audit report (`GcpImportReport` serialized with camelCase fields).
pub fn format_gcp_import_json(report: &GcpImportReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proto_keys_and_scopes_are_emitted_safely() {
        assert_eq!(ts_key("__proto__"), "[\"__proto__\"]");
        assert_eq!(ts_key("plain"), "plain");
        assert_eq!(ts_key("needs-quote"), "\"needs-quote\"");
        assert_eq!(scope_ref("__proto__"), "org.scopes[\"__proto__\"]");
        let mut map = Map::new();
        map.insert("__proto__".to_owned(), Value::from(1));
        assert_eq!(ts_inline(&Value::Object(map)), "{ [\"__proto__\"]: 1 }");
    }
}
