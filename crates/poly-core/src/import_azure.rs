//! Azure Policy brownfield importer & audit scaffolder (`poly import --cloud azure`, ticket
//! `v0.6-01`).
//!
//! Pure, deterministic, Sans-IO: callers hand in raw Azure Policy JSON exports (`az policy
//! assignment list`, `az policy definition show`, ARM `Microsoft.Authorization/*` resources, or
//! REST `{ "value": [...] }` pages) and receive an audit report, the canonical `PolicySpec`, and a
//! directly compilable `@poly/dsl` starter file.
//!
//! The importer:
//! 1. flattens every input into assignment / definition entries and joins each assignment with
//!    the custom (or exported built-in) definition it references when that definition is in the
//!    same batch,
//! 2. audits enforcement (`DoNotEnforce`, non-`deny` effects), assignment scope (resource-group /
//!    resource scopes, `notScopes`, `overrides`, `resourceSelectors`, unrecognized scopes), and
//!    the live `SchemaPack` (built-in GUIDs, parameters, and
//!    `policyRule` field aliases),
//! 3. lifts recognized preventive patterns into portable `controls.*` intents and keeps every
//!    other custom `deny` rule verbatim behind `escapeHatch.azurePolicy(...)`,
//! 4. renders the result as TypeScript (`generated_ts`) plus text / Markdown / JSON reports.
//!
//! Lifting is conservative: only `deny` effects under `Default` enforcement are imported (Poly is
//! preventive-only, ADR 0004), and an `Allowed locations` list is lifted only when every location
//! maps onto Poly's canonical region table; otherwise the exact built-in rule is preserved as an
//! escape hatch so no location is silently dropped or added.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use poly_ir::{
    AzureTarget, BreakGlassConfig, Cloud, CloudTargets, ControlIntent, EncryptionScope,
    EnforcementMode, EscapeHatch, OrgGraph, POLICY_SPEC_VERSION, PartialPolicyBehavior,
    PolicyDefinition, PolicyMetadata, PolicySpec, PublicNetworkTarget, SchemaPack, ScopeNode,
    StorageType, TagConstraint, TlsService, UnsupportedPolicyBehavior,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

pub use crate::import::{FindingSeverity, ImportMappingKind};
pub use poly_ir::AzureTargetKind;

use crate::regions::REGION_TABLE;

/// Default logical scope the imported policies attach to.
pub const DEFAULT_AZURE_TARGET_SCOPE: &str = "root";
/// Default placeholder Management Group bound to the default scope.
pub const DEFAULT_AZURE_TARGET_ID: &str = "mg-root";

/// Built-in `Allowed locations`.
pub const GUID_ALLOWED_LOCATIONS: &str = "e56962a6-4747-49cd-b67b-bf8b01975c4c";
/// Built-in `Storage accounts should disable public network access` (effect default `Audit`).
pub const GUID_STORAGE_PUBLIC_NETWORK: &str = "b2982f36-99f2-4db5-8eff-283140c09693";
/// Built-in `Require a tag on resources`.
pub const GUID_REQUIRE_TAG: &str = "871b6d14-10aa-478d-b590-94f262ecfa99";
/// Built-in `Require a tag and its value on resources`.
pub const GUID_REQUIRE_TAG_AND_VALUE: &str = "1e30110a-5ceb-460c-a204-c1c3969c6d62";
/// Built-in `Network interfaces should not have public IPs`.
pub const GUID_NIC_NO_PUBLIC_IP: &str = "83a86a26-fd1f-447c-b59d-e51f44264114";

/// `ImportMappingKind::EscapeHatch.kind` for preserved Azure rules.
pub const AZURE_HATCH_KIND: &str = "azure_policy";

const STORAGE_ACCOUNT_TYPE: &str = "Microsoft.Storage/storageAccounts";
/// ARM's default definition `mode` when an export omits it.
const DEFAULT_DEFINITION_MODE: &str = "Indexed";
const TS_WIDTH: usize = 80;
const MAX_POLICY_ID_LEN: usize = 64;

/// Built-ins the importer can lift, with their `effect` used when the assignment sets none.
const LIFTABLE_BUILTINS: &[(&str, &str)] = &[
    (GUID_ALLOWED_LOCATIONS, "deny"),
    (GUID_STORAGE_PUBLIC_NETWORK, "Audit"),
    (GUID_REQUIRE_TAG, "deny"),
    (GUID_REQUIRE_TAG_AND_VALUE, "deny"),
    (GUID_NIC_NO_PUBLIC_IP, "deny"),
];

// ---------------------------------------------------------------------------
// Public inputs, options, and report types
// ---------------------------------------------------------------------------

/// One exported Azure Policy JSON document (single object, array, or list wrapper).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AzureImportInput {
    /// Display name or file stem (e.g. "assignments.json").
    pub name: String,
    /// Raw JSON content of the export.
    pub document_json: String,
}

/// Options shaping the generated `@poly/dsl` org graph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AzureImportOptions {
    /// Logical scope name used when an entry carries no recognizable assignment scope.
    pub target_scope: String,
    /// Azure scope level bound to `target_scope`.
    pub target_kind: AzureTargetKind,
    /// Management Group id or bare subscription id bound to `target_scope`.
    pub target_id: String,
    /// Org-wide break-glass Entra object ids (`org.breakGlass.azurePrincipalIds`).
    pub break_glass_principal_ids: Vec<String>,
}

impl Default for AzureImportOptions {
    fn default() -> Self {
        Self {
            target_scope: DEFAULT_AZURE_TARGET_SCOPE.to_owned(),
            target_kind: AzureTargetKind::ManagementGroup,
            target_id: DEFAULT_AZURE_TARGET_ID.to_owned(),
            break_glass_principal_ids: Vec::new(),
        }
    }
}

/// Classification of one Azure import audit finding.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AzureFindingKind {
    /// Malformed JSON, an unrecognized entry, or a missing / invalid required field.
    InvalidDocument,
    /// `DoNotEnforce`, or an effect other than `deny` / `denyAction` (not imported, ADR 0004).
    NonPreventiveEffect,
    /// Assignment scoped to a resource group or single resource (generated policy is broader).
    NarrowScope,
    /// Assignment carries `notScopes` exclusions the generated policy does not reproduce.
    ScopeExclusions,
    /// Assignment carries `overrides` (e.g. an `Audit` effect override) or `resourceSelectors`
    /// that narrow or weaken it; the generated policy does not reproduce them.
    AssignmentModifiers,
    /// Assignment `scope` is missing or is not a Management Group, subscription, resource
    /// group, or resource path; the generated policy is bound to the default scope instead.
    UnrecognizedScope,
    /// Built-in GUID / parameter or `policyRule` field alias missing from the live `SchemaPack`.
    SchemaDrift,
    /// `Allowed locations` entry outside Poly's canonical region table (preserved verbatim).
    UnmappedLocation,
    /// Initiative, exemption, or built-in assignment Poly can neither lift nor preserve.
    UnsupportedAssignment,
    /// Assignment references a custom definition that is not part of the input batch.
    UnresolvedDefinition,
    /// Preserved definition parameter has neither an assignment value nor a `defaultValue`.
    MissingParameterValue,
    /// Valid custom `deny` rule with no portable control, preserved via `escapeHatch.azurePolicy`.
    UnsupportedPattern,
    /// Custom definition with no assignment in the batch. It is never imported: binding it to
    /// the default scope could enforce a rule (e.g. "deny all VMs") org-wide that the source
    /// never enforced anywhere.
    UnassignedDefinition,
}

impl AzureFindingKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidDocument => "invalid_document",
            Self::NonPreventiveEffect => "non_preventive_effect",
            Self::NarrowScope => "narrow_scope",
            Self::ScopeExclusions => "scope_exclusions",
            Self::AssignmentModifiers => "assignment_modifiers",
            Self::UnrecognizedScope => "unrecognized_scope",
            Self::SchemaDrift => "schema_drift",
            Self::UnmappedLocation => "unmapped_location",
            Self::UnsupportedAssignment => "unsupported_assignment",
            Self::UnresolvedDefinition => "unresolved_definition",
            Self::MissingParameterValue => "missing_parameter_value",
            Self::UnsupportedPattern => "unsupported_pattern",
            Self::UnassignedDefinition => "unassigned_definition",
        }
    }

    /// Fixed severity of this finding kind.
    pub const fn severity(self) -> FindingSeverity {
        match self {
            Self::InvalidDocument => FindingSeverity::Error,
            Self::NonPreventiveEffect
            | Self::NarrowScope
            | Self::ScopeExclusions
            | Self::AssignmentModifiers
            | Self::UnrecognizedScope
            | Self::SchemaDrift
            | Self::UnmappedLocation
            | Self::UnsupportedAssignment
            | Self::UnresolvedDefinition
            | Self::MissingParameterValue
            | Self::UnassignedDefinition => FindingSeverity::Warning,
            Self::UnsupportedPattern => FindingSeverity::Info,
        }
    }
}

/// One audit finding about an exported document or entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AzureImportFinding {
    pub document: String,
    /// Entry label (`name`, else `displayName`, else `#<ordinal>`).
    pub source: Option<String>,
    pub severity: FindingSeverity,
    pub kind: AzureFindingKind,
    pub message: String,
    pub remediation: Option<String>,
}

/// Which kind of Azure resource a generated policy came from.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AzureSourceKind {
    Assignment,
    Definition,
}

impl AzureSourceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Assignment => "assignment",
            Self::Definition => "definition",
        }
    }
}

/// Per-document migration summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AzureImportedDocumentSummary {
    pub name: String,
    pub raw_bytes: usize,
    pub entries: usize,
    pub assignments: usize,
    pub definitions: usize,
    pub lifted_controls: usize,
    pub escape_hatches: usize,
    /// Entries that produced no policy (excluding definitions joined into an assignment).
    pub skipped: usize,
}

/// One logical scope of the generated org graph.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AzureImportedScope {
    pub name: String,
    pub kind: AzureTargetKind,
    pub id: String,
}

/// One generated policy and the Azure resource it came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AzureImportedPolicyEntry {
    pub id: String,
    pub source_document: String,
    pub source_name: String,
    pub source_kind: AzureSourceKind,
    pub scope: String,
    pub mapping: ImportMappingKind,
}

/// Aggregate counts over the whole import.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AzureImportSummary {
    pub documents: usize,
    pub assignments: usize,
    pub definitions: usize,
    pub policies: usize,
    pub lifted_controls: usize,
    pub escape_hatches: usize,
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
    pub has_errors: bool,
    pub has_warnings: bool,
}

/// Full import + audit result.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AzureImportReport {
    pub summary: AzureImportSummary,
    pub documents: Vec<AzureImportedDocumentSummary>,
    pub scopes: Vec<AzureImportedScope>,
    pub policies: Vec<AzureImportedPolicyEntry>,
    pub findings: Vec<AzureImportFinding>,
    /// Canonical `PolicySpec` that `generated_ts` evaluates to (for `poly_core::compile`).
    pub spec: PolicySpec,
    pub generated_ts: String,
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/// Audit exported Azure Policy assignments / definitions and scaffold a compilable policy set.
pub fn import_azure_policies(
    inputs: &[AzureImportInput],
    schemas: Option<&SchemaPack>,
    opts: &AzureImportOptions,
) -> AzureImportReport {
    let plan = plan_import(inputs, schemas, opts);
    let spec = build_spec(&plan, opts);
    let generated_ts = render_ts(inputs, &plan, opts);

    let policies: Vec<AzureImportedPolicyEntry> = plan
        .policies
        .iter()
        .map(|p| AzureImportedPolicyEntry {
            id: p.id.clone(),
            source_document: p.source_document.clone(),
            source_name: p.source_name.clone(),
            source_kind: p.source_kind,
            scope: p.scope.clone(),
            mapping: match &p.mapping {
                Mapping::Control(intent) => ImportMappingKind::PortableControl {
                    slug: intent.slug().to_owned(),
                },
                Mapping::Hatch { .. } => ImportMappingKind::EscapeHatch {
                    kind: AZURE_HATCH_KIND.to_owned(),
                },
            },
        })
        .collect();
    let scopes: Vec<AzureImportedScope> = sorted_scopes(&plan)
        .into_iter()
        .map(|s| AzureImportedScope {
            name: s.name.clone(),
            kind: s.kind,
            id: s.id.clone(),
        })
        .collect();

    let count = |s: FindingSeverity| plan.findings.iter().filter(|f| f.severity == s).count();
    let (errors, warnings, infos) = (
        count(FindingSeverity::Error),
        count(FindingSeverity::Warning),
        count(FindingSeverity::Info),
    );
    let lifted_controls = plan
        .policies
        .iter()
        .filter(|p| matches!(p.mapping, Mapping::Control(_)))
        .count();
    let summary = AzureImportSummary {
        documents: plan.documents.len(),
        assignments: plan.documents.iter().map(|d| d.assignments).sum(),
        definitions: plan.documents.iter().map(|d| d.definitions).sum(),
        policies: policies.len(),
        lifted_controls,
        escape_hatches: policies.len() - lifted_controls,
        errors,
        warnings,
        infos,
        has_errors: errors > 0,
        has_warnings: warnings > 0,
    };

    assert!(
        spec.policies.len() == policies.len(),
        "every planned policy is reported and present in the spec"
    );
    assert!(
        summary.documents == inputs.len(),
        "every input document is summarized"
    );
    AzureImportReport {
        summary,
        documents: plan.documents,
        scopes,
        policies,
        findings: plan.findings,
        spec,
        generated_ts,
    }
}

// ---------------------------------------------------------------------------
// Planning state
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Mapping {
    Control(ControlIntent),
    Hatch {
        mode: String,
        policy_rule: Value,
        parameters: BTreeMap<String, Value>,
    },
}

#[derive(Clone, Debug)]
struct PlannedPolicy {
    id: String,
    description: String,
    source_document: String,
    source_name: String,
    source_kind: AzureSourceKind,
    scope: String,
    mapping: Mapping,
}

#[derive(Clone, Debug)]
struct ScopeBinding {
    name: String,
    kind: AzureTargetKind,
    id: String,
}

#[derive(Debug)]
struct ImportPlan {
    documents: Vec<AzureImportedDocumentSummary>,
    findings: Vec<AzureImportFinding>,
    policies: Vec<PlannedPolicy>,
    used_ids: BTreeSet<String>,
    /// `scopes[0]` is always the default (`opts.target_*`) scope.
    scopes: Vec<ScopeBinding>,
    /// `(document, label)` of custom definitions skipped because nothing assigns them.
    unassigned: Vec<(String, String)>,
}

impl ImportPlan {
    fn new(opts: &AzureImportOptions) -> Self {
        Self {
            documents: Vec::new(),
            findings: Vec::new(),
            policies: Vec::new(),
            used_ids: BTreeSet::new(),
            scopes: vec![ScopeBinding {
                name: opts.target_scope.clone(),
                kind: opts.target_kind,
                id: opts.target_id.clone(),
            }],
            unassigned: Vec::new(),
        }
    }

    fn finding(
        &mut self,
        document: &str,
        source: Option<&str>,
        kind: AzureFindingKind,
        message: String,
        remediation: Option<&str>,
    ) {
        self.findings.push(AzureImportFinding {
            document: document.to_owned(),
            source: source.map(str::to_owned),
            severity: kind.severity(),
            kind,
            message,
            remediation: remediation.map(str::to_owned),
        });
    }

    fn unique_id(&mut self, base: &str) -> String {
        let base = if base.is_empty() {
            "imported-azure-policy"
        } else {
            base
        };
        let mut candidate = base.to_owned();
        let mut n = 2usize;
        while self.used_ids.contains(&candidate) {
            candidate = format!("{base}-{n}");
            n += 1;
        }
        self.used_ids.insert(candidate.clone());
        candidate
    }

    /// Logical scope name for `target` (the default scope when `None`), registering it on first use.
    fn scope_for(&mut self, target: Option<&TargetChoice>) -> String {
        let Some(t) = target else {
            return self
                .scopes
                .first()
                .map(|s| s.name.clone())
                .unwrap_or_default();
        };
        if let Some(s) = self
            .scopes
            .iter()
            .find(|s| s.kind == t.kind && s.id.eq_ignore_ascii_case(&t.id))
        {
            return s.name.clone();
        }
        let prefix = match t.kind {
            AzureTargetKind::ManagementGroup => "mg",
            AzureTargetKind::Subscription => "sub",
        };
        let tail = ident(&t.id);
        let base = if tail.is_empty() {
            format!("{prefix}_scope")
        } else {
            format!("{prefix}_{tail}")
        };
        let mut name = base.clone();
        let mut n = 2usize;
        while self.scopes.iter().any(|s| s.name == name) {
            name = format!("{base}_{n}");
            n += 1;
        }
        // Every detected scope is a root: Poly cannot know how imported Management Groups and
        // subscriptions nest, so custom definitions are stored per target (always valid ARM).
        self.scopes.push(ScopeBinding {
            name: name.clone(),
            kind: t.kind,
            id: t.id.clone(),
        });
        name
    }
}

/// Assignment scope detected from an ARM scope path.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TargetChoice {
    kind: AzureTargetKind,
    id: String,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum EntryKind {
    Assignment,
    Definition,
    Initiative,
    Exemption,
    Unknown,
}

/// One flattened assignment / definition object from an input document.
#[derive(Clone, Debug)]
struct Entry {
    doc: usize,
    ordinal: usize,
    obj: Map<String, Value>,
    kind: EntryKind,
}

impl Entry {
    fn label(&self) -> String {
        str_prop(&self.obj, "name")
            .or_else(|| str_prop(&self.obj, "displayName"))
            .map_or_else(|| format!("#{}", self.ordinal), str::to_owned)
    }
}

/// Shared, read-only import context.
struct Ctx<'a> {
    inputs: &'a [AzureImportInput],
    schemas: Option<&'a SchemaPack>,
    entries: &'a [Entry],
}

impl Ctx<'_> {
    fn doc_name(&self, entry: &Entry) -> &str {
        self.inputs
            .get(entry.doc)
            .map_or("", |input| input.name.as_str())
    }
}

/// Result of planning one assignment or standalone definition.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Outcome {
    Lifted,
    Hatch,
    Skipped,
}

/// Provenance of the policy being planned.
struct Unit<'a> {
    doc: &'a str,
    label: &'a str,
    kind: AzureSourceKind,
    /// Candidate id seeds (assignment / definition names and display names), in preference order.
    id_seeds: Vec<String>,
    scope: Option<TargetChoice>,
}

// ---------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------

fn plan_import(
    inputs: &[AzureImportInput],
    schemas: Option<&SchemaPack>,
    opts: &AzureImportOptions,
) -> ImportPlan {
    let mut plan = ImportPlan::new(opts);
    let entries = collect_entries(inputs, &mut plan);
    let ctx = Ctx {
        inputs,
        schemas,
        entries: &entries,
    };
    let mut consumed = vec![false; entries.len()];

    // Pass 1: assignments (joining referenced definitions) and unsupported resource kinds.
    for (index, entry) in entries.iter().enumerate() {
        let outcome = match entry.kind {
            EntryKind::Assignment => plan_assignment(&ctx, index, &mut consumed, &mut plan),
            EntryKind::Definition => continue,
            EntryKind::Initiative | EntryKind::Exemption => {
                report_unsupported_kind(&ctx, entry, &mut plan);
                Outcome::Skipped
            }
            EntryKind::Unknown => {
                let doc = ctx.doc_name(entry);
                plan.finding(
                    doc,
                    Some(&entry.label()),
                    AzureFindingKind::InvalidDocument,
                    format!(
                        "`{doc}` entry #{} is neither an Azure Policy assignment (`policyDefinitionId`) nor a definition (`policyRule`)",
                        entry.ordinal
                    ),
                    Some("Export with `az policy assignment list -o json` / `az policy definition show -o json`, or the ARM `Microsoft.Authorization/policyAssignments|policyDefinitions` resources."),
                );
                Outcome::Skipped
            }
        };
        record_outcome(&mut plan, entry.doc, outcome);
    }

    // Pass 2: custom definitions no assignment in the batch referenced.
    for (index, entry) in entries.iter().enumerate() {
        if entry.kind != EntryKind::Definition {
            continue;
        }
        if consumed.get(index).copied().unwrap_or(false) {
            continue;
        }
        let outcome = if is_builtin_definition(&entry.obj) {
            // Built-in catalog entries (e.g. a full `az policy definition list`) are not
            // org-owned policies; they only matter when an assignment references them.
            Outcome::Skipped
        } else {
            plan_standalone_definition(&ctx, entry, &mut plan)
        };
        record_outcome(&mut plan, entry.doc, outcome);
    }

    assert!(
        plan.documents.len() == inputs.len(),
        "every input document is summarized"
    );
    plan
}

fn record_outcome(plan: &mut ImportPlan, doc: usize, outcome: Outcome) {
    let Some(summary) = plan.documents.get_mut(doc) else {
        return;
    };
    match outcome {
        Outcome::Lifted => summary.lifted_controls += 1,
        Outcome::Hatch => summary.escape_hatches += 1,
        Outcome::Skipped => summary.skipped += 1,
    }
}

/// Parse every input and flatten it into classified entries (one summary per input).
fn collect_entries(inputs: &[AzureImportInput], plan: &mut ImportPlan) -> Vec<Entry> {
    let mut entries = Vec::new();
    for (doc, input) in inputs.iter().enumerate() {
        let name = input.name.as_str();
        let mut summary = AzureImportedDocumentSummary {
            name: input.name.clone(),
            raw_bytes: input.document_json.len(),
            entries: 0,
            assignments: 0,
            definitions: 0,
            lifted_controls: 0,
            escape_hatches: 0,
            skipped: 0,
        };
        let items = match serde_json::from_str::<Value>(&input.document_json) {
            Ok(parsed) => flatten_document(parsed),
            Err(e) => Err(format!("`{name}` is not valid JSON: {e}")),
        };
        let items = match items {
            Ok(items) => items,
            Err(message) => {
                plan.finding(
                    name,
                    None,
                    AzureFindingKind::InvalidDocument,
                    message,
                    Some("Re-export with `az policy assignment list -o json` / `az policy definition list -o json` and fix the JSON syntax."),
                );
                summary.skipped += 1;
                plan.documents.push(summary);
                continue;
            }
        };
        for (index, item) in items.into_iter().enumerate() {
            let ordinal = index + 1;
            summary.entries += 1;
            let Value::Object(obj) = item else {
                plan.finding(
                    name,
                    None,
                    AzureFindingKind::InvalidDocument,
                    format!("`{name}` entry #{ordinal} is not a JSON object"),
                    Some("Every exported assignment / definition must be a JSON object."),
                );
                summary.skipped += 1;
                continue;
            };
            let kind = classify(&obj);
            match kind {
                EntryKind::Assignment => summary.assignments += 1,
                EntryKind::Definition => summary.definitions += 1,
                EntryKind::Initiative | EntryKind::Exemption | EntryKind::Unknown => {}
            }
            entries.push(Entry {
                doc,
                ordinal,
                obj,
                kind,
            });
        }
        plan.documents.push(summary);
    }
    entries
}

/// Single object, bare array, REST `{ "value": [...] }` page, or `{ assignments, definitions }`.
fn flatten_document(parsed: Value) -> Result<Vec<Value>, String> {
    match parsed {
        Value::Array(items) => Ok(items),
        Value::Object(mut map) => {
            if classify(&map) == EntryKind::Unknown {
                if let Some(Value::Array(items)) = map.get("value") {
                    return Ok(items.clone());
                }
                let assignments = map.remove("assignments");
                let definitions = map.remove("definitions");
                if assignments.is_some() || definitions.is_some() {
                    let mut out = Vec::new();
                    for (key, list) in [("assignments", assignments), ("definitions", definitions)]
                    {
                        match list {
                            None | Some(Value::Null) => {}
                            Some(Value::Array(items)) => out.extend(items),
                            Some(_) => return Err(format!("`{key}` is not a JSON array")),
                        }
                    }
                    return Ok(out);
                }
            }
            Ok(vec![Value::Object(map)])
        }
        _ => Err("document is not a JSON object or array".to_owned()),
    }
}

fn classify(obj: &Map<String, Value>) -> EntryKind {
    let ty = obj
        .get("type")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    match ty.as_str() {
        "microsoft.authorization/policyassignments" => return EntryKind::Assignment,
        "microsoft.authorization/policydefinitions" => return EntryKind::Definition,
        "microsoft.authorization/policysetdefinitions" => return EntryKind::Initiative,
        "microsoft.authorization/policyexemptions" => return EntryKind::Exemption,
        _ => {}
    }
    if prop(obj, "policyDefinitionId").is_some() {
        EntryKind::Assignment
    } else if prop(obj, "policyRule").is_some() {
        EntryKind::Definition
    } else if prop(obj, "policyDefinitions").is_some() {
        EntryKind::Initiative
    } else if prop(obj, "policyAssignmentId").is_some() {
        EntryKind::Exemption
    } else {
        EntryKind::Unknown
    }
}

fn report_unsupported_kind(ctx: &Ctx<'_>, entry: &Entry, plan: &mut ImportPlan) {
    let doc = ctx.doc_name(entry);
    let label = entry.label();
    let (what, remediation) = if entry.kind == EntryKind::Initiative {
        (
            "an initiative (policy set definition)",
            "Export and import the member policy definitions and their assignments individually; Poly builds its own Initiatives at compile time.",
        )
    } else {
        (
            "a policy exemption",
            "Model the exemption as a time-bound Poly waiver (`.exempt(org.scopes.<name>, { owner, reason, until })`).",
        )
    };
    plan.finding(
        doc,
        Some(&label),
        AzureFindingKind::UnsupportedAssignment,
        format!("`{doc}` entry `{label}` is {what} and is not imported"),
        Some(remediation),
    );
}

fn plan_assignment(
    ctx: &Ctx<'_>,
    index: usize,
    consumed: &mut [bool],
    plan: &mut ImportPlan,
) -> Outcome {
    let Some(entry) = ctx.entries.get(index) else {
        return Outcome::Skipped;
    };
    let doc = ctx.doc_name(entry);
    let label = entry.label();
    let Some(definition_id) = str_prop(&entry.obj, "policyDefinitionId") else {
        plan.finding(
            doc,
            Some(&label),
            AzureFindingKind::InvalidDocument,
            format!("`{doc}` assignment `{label}` has no string `policyDefinitionId`"),
            Some("Every policy assignment must reference the definition it assigns."),
        );
        return Outcome::Skipped;
    };
    let params = match assignment_params(&entry.obj) {
        Ok(params) => params,
        Err(msg) => {
            plan.finding(
                doc,
                Some(&label),
                AzureFindingKind::InvalidDocument,
                format!("`{doc}` assignment `{label}`: {msg}"),
                Some("Use the ARM shape `parameters: { <name>: { value: <value> } }`."),
            );
            return Outcome::Skipped;
        }
    };
    let scope = audit_assignment_scope(plan, doc, &label, &entry.obj);

    let (builtin_guid, definition_index) = match parse_definition_id(definition_id) {
        DefinitionRef::Initiative => {
            plan.finding(
                doc,
                Some(&label),
                AzureFindingKind::UnsupportedAssignment,
                format!(
                    "`{doc}` assignment `{label}` assigns an initiative (`{definition_id}`) and is not imported"
                ),
                Some("Import the initiative's member definitions individually; Poly builds its own Initiatives at compile time."),
            );
            return Outcome::Skipped;
        }
        DefinitionRef::Builtin(guid) => {
            let supplied = find_definition(ctx, definition_id, &guid);
            (Some(guid), supplied)
        }
        DefinitionRef::Custom(name) => match find_definition(ctx, definition_id, &name) {
            Some(found) => (None, Some(found)),
            None => {
                plan.finding(
                    doc,
                    Some(&label),
                    AzureFindingKind::UnresolvedDefinition,
                    format!(
                        "`{doc}` assignment `{label}` references custom definition `{name}`, which is not in the input batch; it was not imported"
                    ),
                    Some("Export the definition too (`az policy definition show --name <name> -o json`) and import both together."),
                );
                return Outcome::Skipped;
            }
        },
    };
    if let Some(slot) = definition_index.and_then(|i| consumed.get_mut(i)) {
        *slot = true;
    }
    if let Some(guid) = &builtin_guid {
        audit_builtin(ctx, plan, doc, &label, guid, &params);
    }

    let enforcement = str_prop(&entry.obj, "enforcementMode").unwrap_or("Default");
    if enforcement.eq_ignore_ascii_case("DoNotEnforce") {
        plan.finding(
            doc,
            Some(&label),
            AzureFindingKind::NonPreventiveEffect,
            format!(
                "`{doc}` assignment `{label}` uses `enforcementMode: DoNotEnforce`; Poly emits preventive guardrails only (ADR 0004), so it was not imported"
            ),
            Some("Switch the assignment to `enforcementMode: Default` with a `deny` effect before importing, or keep managing it outside Poly."),
        );
        return Outcome::Skipped;
    }
    if let Some(effect) = overrides_disable_enforcement(&entry.obj) {
        plan.finding(
            doc,
            Some(&label),
            AzureFindingKind::NonPreventiveEffect,
            format!(
                "`{doc}` assignment `{label}` overrides its effect to `{effect}` for every resource via `overrides`; Poly emits preventive guardrails only (ADR 0004), so it was not imported"
            ),
            Some("Remove the effect override (or scope it with `selectors`) before importing, or keep managing it outside Poly."),
        );
        return Outcome::Skipped;
    }

    let definition = definition_index.and_then(|i| ctx.entries.get(i));
    let mut id_seeds = vec![label.clone()];
    id_seeds.extend(str_prop(&entry.obj, "displayName").map(str::to_owned));
    if let Some(def) = definition {
        id_seeds.extend(str_prop(&def.obj, "name").map(str::to_owned));
        id_seeds.extend(str_prop(&def.obj, "displayName").map(str::to_owned));
    }
    let unit = Unit {
        doc,
        label: &label,
        kind: AzureSourceKind::Assignment,
        id_seeds,
        scope,
    };

    if let Some(guid) = &builtin_guid
        && let Some(default_effect) = liftable_builtin_effect(guid)
    {
        let effect = param_ci(&params, "effect")
            .and_then(Value::as_str)
            .unwrap_or(default_effect);
        if !is_preventive_effect(effect) {
            report_non_preventive(plan, &unit, effect);
            return Outcome::Skipped;
        }
        return lift_builtin(plan, &unit, guid, &params);
    }

    let Some(def) = definition else {
        let guid = builtin_guid.unwrap_or_default();
        plan.finding(
            doc,
            Some(&label),
            AzureFindingKind::UnsupportedAssignment,
            format!(
                "`{doc}` assignment `{label}` assigns built-in `{guid}`, which has no portable Poly control; it was not imported"
            ),
            Some("Include the built-in's definition (`az policy definition show --name <guid> -o json`) in the batch to preserve its rule verbatim via `escapeHatch.azurePolicy`."),
        );
        return Outcome::Skipped;
    };
    plan_rule(ctx, plan, &unit, &def.obj, &params)
}

/// A custom definition nothing in the batch assigns is never enforced in the source estate,
/// so it is audited (invalid rules, non-preventive effects, schema drift, ...) but never
/// emitted as a policy: the scaffold carries a NOTE comment instead, so compiling it can never
/// enforce an unassigned rule (e.g. "deny all VMs") at the default scope.
fn plan_standalone_definition(ctx: &Ctx<'_>, entry: &Entry, plan: &mut ImportPlan) -> Outcome {
    let doc = ctx.doc_name(entry);
    let label = entry.label();
    let mut id_seeds = vec![label.clone()];
    id_seeds.extend(str_prop(&entry.obj, "displayName").map(str::to_owned));
    let unit = Unit {
        doc,
        label: &label,
        kind: AzureSourceKind::Definition,
        id_seeds,
        scope: None,
    };
    let (policies_before, findings_before) = (plan.policies.len(), plan.findings.len());
    let outcome = plan_rule(ctx, plan, &unit, &entry.obj, &BTreeMap::new());
    for analyzed in plan.policies.drain(policies_before..) {
        plan.used_ids.remove(&analyzed.id);
    }
    if outcome == Outcome::Skipped {
        return Outcome::Skipped;
    }
    // "Preserved verbatim" no longer applies: nothing is emitted for this definition.
    let mut index = 0usize;
    plan.findings.retain(|f| {
        index += 1;
        index <= findings_before || f.kind != AzureFindingKind::UnsupportedPattern
    });
    plan.finding(
        doc,
        Some(&label),
        AzureFindingKind::UnassignedDefinition,
        format!(
            "`{doc}` definition `{label}` has no assignment in the input batch, so it is not enforced anywhere in the source estate; it was not imported (binding it to a scope implicitly could enforce it org-wide)"
        ),
        Some("Import the definition's assignments alongside it, or bind it to a scope manually in the generated policy set if it should be enforced."),
    );
    plan.unassigned.push((doc.to_owned(), label));
    Outcome::Skipped
}

/// Analyze a definition's `policyRule` (with an assignment's parameter values, if any).
fn plan_rule(
    ctx: &Ctx<'_>,
    plan: &mut ImportPlan,
    unit: &Unit<'_>,
    definition: &Map<String, Value>,
    assign_params: &BTreeMap<String, Value>,
) -> Outcome {
    let (doc, label) = (unit.doc, unit.label);
    let what = unit.kind.as_str();
    let rule = match prop(definition, "policyRule") {
        Some(Value::Object(rule))
            if rule.get("if").is_some_and(Value::is_object)
                && rule.get("then").is_some_and(Value::is_object) =>
        {
            rule
        }
        _ => {
            plan.finding(
                doc,
                Some(label),
                AzureFindingKind::InvalidDocument,
                format!(
                    "`{doc}` {what} `{label}`: definition has no `policyRule` object with `if` and `then` objects"
                ),
                Some("Export the full definition (`az policy definition show -o json`) including `policyRule`."),
            );
            return Outcome::Skipped;
        }
    };
    let def_params = match prop(definition, "parameters") {
        None => Map::new(),
        Some(Value::Object(m)) => m.clone(),
        Some(_) => {
            plan.finding(
                doc,
                Some(label),
                AzureFindingKind::InvalidDocument,
                format!("`{doc}` {what} `{label}`: definition `parameters` is not a JSON object"),
                Some("Definition parameters must be `{ <name>: { type, defaultValue?, ... } }`."),
            );
            return Outcome::Skipped;
        }
    };
    let rule_value = Value::Object(rule.clone());
    let assigned = Value::Object(assign_params.clone().into_iter().collect());
    if [&rule_value, &Value::Object(def_params.clone()), &assigned]
        .into_iter()
        .any(contains_proto_key)
    {
        report_proto_key(plan, unit);
        return Outcome::Skipped;
    }
    audit_aliases(ctx, plan, unit, &rule_value);

    let then = rule.get("then").and_then(Value::as_object);
    let raw_effect = then.and_then(|t| t.get("effect"));
    let Some(effect) = resolve_effect(raw_effect, &def_params, assign_params) else {
        let shown = raw_effect.map_or_else(|| "<missing>".to_owned(), compact);
        report_non_preventive(plan, unit, &format!("{shown} (unresolved)"));
        return Outcome::Skipped;
    };
    if !is_preventive_effect(&effect) {
        report_non_preventive(plan, unit, &effect);
        return Outcome::Skipped;
    }

    let plain_deny = effect.eq_ignore_ascii_case("deny") && then.is_some_and(|t| t.len() == 1);
    if plain_deny && let Some(intent) = rule.get("if").and_then(lift_custom) {
        push_control(plan, unit, intent);
        return Outcome::Lifted;
    }

    let mode = str_prop(definition, "mode")
        .unwrap_or(DEFAULT_DEFINITION_MODE)
        .to_owned();
    let parameters = bake_parameters(plan, unit, &def_params, assign_params);
    plan.finding(
        doc,
        Some(label),
        AzureFindingKind::UnsupportedPattern,
        format!(
            "`{doc}` {what} `{label}` is a valid `{effect}` rule with no portable control; preserved verbatim via `escapeHatch.azurePolicy`"
        ),
        None,
    );
    push_hatch(
        plan,
        unit,
        format!(
            "Preserved verbatim from Azure Policy {what} `{label}` (`{doc}`); no portable control matches."
        ),
        mode,
        rule_value,
        parameters,
    );
    Outcome::Hatch
}

/// Definition parameters with each assignment value baked in as `defaultValue`, so the
/// generated (parameterless) assignment of the preserved rule behaves like the source one.
fn bake_parameters(
    plan: &mut ImportPlan,
    unit: &Unit<'_>,
    def_params: &Map<String, Value>,
    assign_params: &BTreeMap<String, Value>,
) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    for (name, spec) in def_params {
        let mut spec = spec.clone();
        let assigned = param_ci(assign_params, name).cloned();
        if let Value::Object(map) = &mut spec {
            if let Some(value) = assigned {
                map.insert("defaultValue".to_owned(), value);
            }
            if !map.contains_key("defaultValue") {
                plan.finding(
                    unit.doc,
                    Some(unit.label),
                    AzureFindingKind::MissingParameterValue,
                    format!(
                        "`{}` {} `{}`: parameter `{name}` has no assignment value and no `defaultValue`; the preserved rule cannot be assigned without one",
                        unit.doc,
                        unit.kind.as_str(),
                        unit.label
                    ),
                    Some("Add a `defaultValue` to the definition parameter (or import the assignment that sets it)."),
                );
            }
        }
        out.insert(name.clone(), spec);
    }
    out
}

fn report_non_preventive(plan: &mut ImportPlan, unit: &Unit<'_>, effect: &str) {
    plan.finding(
        unit.doc,
        Some(unit.label),
        AzureFindingKind::NonPreventiveEffect,
        format!(
            "`{}` {} `{}` has effect `{effect}`; Poly emits preventive `deny` guardrails only (ADR 0004), so it was not imported",
            unit.doc,
            unit.kind.as_str(),
            unit.label
        ),
        Some("Change the effect to `deny` (audit / auditIfNotExists / deployIfNotExists / modify / disabled are detective or remediating) or keep managing it outside Poly."),
    );
}

fn push_control(plan: &mut ImportPlan, unit: &Unit<'_>, intent: ControlIntent) {
    let slug = intent.slug();
    let id = plan.unique_id(&slug.replace('_', "-"));
    let scope = plan.scope_for(unit.scope.as_ref());
    plan.policies.push(PlannedPolicy {
        id,
        description: format!(
            "Lifted from Azure Policy {} `{}` (`{}`) into portable `{slug}`.",
            unit.kind.as_str(),
            unit.label,
            unit.doc
        ),
        source_document: unit.doc.to_owned(),
        source_name: unit.label.to_owned(),
        source_kind: unit.kind,
        scope,
        mapping: Mapping::Control(intent),
    });
}

fn push_hatch(
    plan: &mut ImportPlan,
    unit: &Unit<'_>,
    description: String,
    mode: String,
    policy_rule: Value,
    parameters: BTreeMap<String, Value>,
) {
    let base = unit
        .id_seeds
        .iter()
        .filter(|s| !is_opaque_name(s))
        .map(|s| kebab_case(s))
        .find(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let stem = kebab_case(document_stem(unit.doc));
            let stem = if stem.is_empty() {
                "azure".to_owned()
            } else {
                stem
            };
            truncate_id(&format!("{stem}-{}", unit.kind.as_str()))
        });
    let id = plan.unique_id(&base);
    let scope = plan.scope_for(unit.scope.as_ref());
    plan.policies.push(PlannedPolicy {
        id,
        description,
        source_document: unit.doc.to_owned(),
        source_name: unit.label.to_owned(),
        source_kind: unit.kind,
        scope,
        mapping: Mapping::Hatch {
            mode,
            policy_rule,
            parameters,
        },
    });
}

// ---------------------------------------------------------------------------
// Field access helpers
// ---------------------------------------------------------------------------

/// Non-null field from the flattened `az` CLI shape, else from nested ARM `properties`.
fn prop<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    obj.get(key)
        .filter(|v| !v.is_null())
        .or_else(|| {
            obj.get("properties")
                .and_then(Value::as_object)
                .and_then(|p| p.get(key))
        })
        .filter(|v| !v.is_null())
}

fn str_prop<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    prop(obj, key).and_then(Value::as_str)
}

/// Case-insensitive parameter lookup (ARM parameter names are case-insensitive).
fn param_ci<'a>(params: &'a BTreeMap<String, Value>, name: &str) -> Option<&'a Value> {
    params
        .get(name)
        .or_else(|| {
            params
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v)
        })
        .filter(|v| !v.is_null())
}

/// Assignment parameter values, unwrapping the ARM `{ "value": ... }` envelope.
fn assignment_params(obj: &Map<String, Value>) -> Result<BTreeMap<String, Value>, String> {
    match prop(obj, "parameters") {
        None => Ok(BTreeMap::new()),
        Some(Value::Object(map)) => Ok(map
            .iter()
            .map(|(k, v)| {
                let value = match v {
                    Value::Object(inner) if inner.contains_key("value") => {
                        inner.get("value").cloned().unwrap_or(Value::Null)
                    }
                    other => other.clone(),
                };
                (k.clone(), value)
            })
            .collect()),
        Some(_) => Err("`parameters` is not a JSON object".to_owned()),
    }
}

/// `"x"` or `["x", "y"]` -> owned strings; anything else -> `None`.
fn string_list(value: &Value) -> Option<Vec<String>> {
    match value {
        Value::String(s) => Some(vec![s.clone()]),
        Value::Array(items) => items
            .iter()
            .map(|v| v.as_str().map(str::to_owned))
            .collect(),
        _ => None,
    }
}

fn compact(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn is_builtin_definition(obj: &Map<String, Value>) -> bool {
    str_prop(obj, "policyType")
        .is_some_and(|t| t.eq_ignore_ascii_case("BuiltIn") || t.eq_ignore_ascii_case("Static"))
}

enum DefinitionRef {
    /// Tenant-level `/providers/Microsoft.Authorization/policyDefinitions/<guid>`.
    Builtin(String),
    /// Custom definition (management group / subscription scoped, or a bare name).
    Custom(String),
    Initiative,
}

fn parse_definition_id(id: &str) -> DefinitionRef {
    const MARKER: &str = "/providers/microsoft.authorization/policydefinitions/";
    let lower = id.to_ascii_lowercase();
    if lower.contains("/policysetdefinitions/") {
        return DefinitionRef::Initiative;
    }
    match lower.rfind(MARKER) {
        Some(pos) => {
            let name = id.get(pos + MARKER.len()..).unwrap_or_default().to_owned();
            if pos == 0 {
                DefinitionRef::Builtin(name)
            } else {
                DefinitionRef::Custom(name)
            }
        }
        None => DefinitionRef::Custom(id.rsplit('/').next().unwrap_or(id).to_owned()),
    }
}

/// Batch definition matching `full_id` exactly, else by `name` (both case-insensitive).
fn find_definition(ctx: &Ctx<'_>, full_id: &str, name: &str) -> Option<usize> {
    let defs = || {
        ctx.entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.kind == EntryKind::Definition)
    };
    defs()
        .find(|(_, e)| str_prop(&e.obj, "id").is_some_and(|i| i.eq_ignore_ascii_case(full_id)))
        .or_else(|| {
            defs().find(|(_, e)| {
                !name.is_empty()
                    && str_prop(&e.obj, "name").is_some_and(|n| n.eq_ignore_ascii_case(name))
            })
        })
        .map(|(i, _)| i)
}

/// Parsed ARM assignment scope.
enum ScopeShape {
    ManagementGroup(String),
    Subscription(String),
    ResourceGroup { subscription: String, group: String },
    Resource { subscription: String },
    Unknown,
}

fn parse_scope(scope: &str) -> ScopeShape {
    let parts: Vec<&str> = scope.trim().trim_matches('/').split('/').collect();
    let is = |i: usize, s: &str| parts.get(i).is_some_and(|p| p.eq_ignore_ascii_case(s));
    let at = |i: usize| {
        parts
            .get(i)
            .map(|p| (*p).to_owned())
            .filter(|p| !p.is_empty())
    };
    match parts.len() {
        4 if is(0, "providers") && is(1, "Microsoft.Management") && is(2, "managementGroups") => {
            at(3).map_or(ScopeShape::Unknown, ScopeShape::ManagementGroup)
        }
        2 if is(0, "subscriptions") => at(1).map_or(ScopeShape::Unknown, ScopeShape::Subscription),
        n if n >= 4 && is(0, "subscriptions") && is(2, "resourceGroups") => match (at(1), at(3)) {
            (Some(subscription), Some(group)) if n == 4 => ScopeShape::ResourceGroup {
                subscription,
                group,
            },
            (Some(subscription), Some(_)) => ScopeShape::Resource { subscription },
            _ => ScopeShape::Unknown,
        },
        _ => ScopeShape::Unknown,
    }
}

// ---------------------------------------------------------------------------
// Audits
// ---------------------------------------------------------------------------

/// Detect the assignment's target and report narrowing / exclusions it cannot reproduce.
fn audit_assignment_scope(
    plan: &mut ImportPlan,
    doc: &str,
    label: &str,
    obj: &Map<String, Value>,
) -> Option<TargetChoice> {
    if let Some(Value::Array(not_scopes)) = prop(obj, "notScopes")
        && !not_scopes.is_empty()
    {
        let shown: Vec<String> = not_scopes.iter().map(compact).collect();
        plan.finding(
            doc,
            Some(label),
            AzureFindingKind::ScopeExclusions,
            format!(
                "`{doc}` assignment `{label}` excludes {} scope(s) via `notScopes` ({}); the generated policy enforces across the whole scope",
                shown.len(),
                shown.join(", ")
            ),
            Some("Model each excluded scope as a time-bound Poly waiver (`.exempt(org.scopes.<name>, ...)`) before applying."),
        );
    }
    audit_assignment_modifiers(plan, doc, label, obj);
    let scope = str_prop(obj, "scope")
        .map(str::to_owned)
        .or_else(|| str_prop(obj, "id").and_then(assignment_scope_from_id));
    let unrecognized = |plan: &mut ImportPlan, what: String| {
        let fallback = plan.scopes.first().map_or_else(String::new, |s| {
            format!(" `{}` ({} `{}`)", s.name, target_kind_str(s.kind), s.id)
        });
        plan.finding(
            doc,
            Some(label),
            AzureFindingKind::UnrecognizedScope,
            format!(
                "`{doc}` assignment `{label}` {what}; the generated policy is bound to the default scope{fallback}, which may be broader than the source"
            ),
            Some("Check the exported assignment's `scope`, or re-run with `--target-kind` / `--target-id` matching where it was actually assigned."),
        );
    };
    let Some(scope) = scope else {
        unrecognized(plan, "has no `scope` (or assignment `id`)".to_owned());
        return None;
    };
    let narrow = |plan: &mut ImportPlan, what: String, subscription: &str| {
        plan.finding(
            doc,
            Some(label),
            AzureFindingKind::NarrowScope,
            format!(
                "`{doc}` assignment `{label}` is scoped to {what}; Poly binds policies to Management Groups and subscriptions, so the generated policy targets all of subscription `{subscription}` (broader than the source)"
            ),
            Some("Review the broadened blast radius, re-home the guardrail at a Management Group / subscription, or keep this assignment outside Poly."),
        );
    };
    match parse_scope(&scope) {
        ScopeShape::ManagementGroup(id) => Some(TargetChoice {
            kind: AzureTargetKind::ManagementGroup,
            id,
        }),
        ScopeShape::Subscription(id) => Some(TargetChoice {
            kind: AzureTargetKind::Subscription,
            id,
        }),
        ScopeShape::ResourceGroup {
            subscription,
            group,
        } => {
            narrow(plan, format!("resource group `{group}`"), &subscription);
            Some(TargetChoice {
                kind: AzureTargetKind::Subscription,
                id: subscription,
            })
        }
        ScopeShape::Resource { subscription } => {
            narrow(plan, "a single resource".to_owned(), &subscription);
            Some(TargetChoice {
                kind: AzureTargetKind::Subscription,
                id: subscription,
            })
        }
        ScopeShape::Unknown => {
            unrecognized(
                plan,
                format!("has unrecognized scope {}", compact(&Value::String(scope))),
            );
            None
        }
    }
}

/// ARM scope prefix of a `.../providers/Microsoft.Authorization/policyAssignments/<name>` id.
fn assignment_scope_from_id(id: &str) -> Option<String> {
    let lower = id.to_ascii_lowercase();
    let at = lower.find("/providers/microsoft.authorization/policyassignments/")?;
    let scope = id.get(..at)?;
    (!scope.is_empty()).then(|| scope.to_owned())
}

/// Report `overrides` / `resourceSelectors`, which narrow or weaken an assignment in ways the
/// generated (whole-scope, base-effect) policy does not reproduce.
fn audit_assignment_modifiers(
    plan: &mut ImportPlan,
    doc: &str,
    label: &str,
    obj: &Map<String, Value>,
) {
    for (field, effect) in [
        ("overrides", "overrides the effect or properties of"),
        ("resourceSelectors", "limits enforcement to a subset of"),
    ] {
        let Some(value) = prop(obj, field) else {
            continue;
        };
        if matches!(value, Value::Array(items) if items.is_empty()) {
            continue;
        }
        plan.finding(
            doc,
            Some(label),
            AzureFindingKind::AssignmentModifiers,
            format!(
                "`{doc}` assignment `{label}` sets `{field}` ({}), which {effect} the resources it governs; the generated policy enforces the base definition across the whole scope, so the source narrowing / effect change is NOT reproduced",
                compact(value)
            ),
            Some("Review the broadened enforcement before applying: model excluded resources as time-bound Poly waivers, or keep this assignment outside Poly."),
        );
    }
}

/// True when `overrides` replaces the effect for every resource (no `selectors`) with a
/// non-preventive one, so the source assignment does not actually deny anything.
fn overrides_disable_enforcement(obj: &Map<String, Value>) -> Option<String> {
    let Some(Value::Array(overrides)) = prop(obj, "overrides") else {
        return None;
    };
    overrides.iter().find_map(|o| {
        let o = o.as_object()?;
        let kind = o.get("kind").and_then(Value::as_str)?;
        if !kind.eq_ignore_ascii_case("policyEffect") {
            return None;
        }
        let scoped = o.get("selectors").is_some_and(|s| {
            !matches!(s, Value::Null) && s.as_array().is_none_or(|a| !a.is_empty())
        });
        let value = o.get("value").and_then(Value::as_str)?;
        (!scoped && !is_preventive_effect(value)).then(|| value.to_owned())
    })
}

fn audit_builtin(
    ctx: &Ctx<'_>,
    plan: &mut ImportPlan,
    doc: &str,
    label: &str,
    guid: &str,
    params: &BTreeMap<String, Value>,
) {
    let Some(schemas) = ctx.schemas else {
        return;
    };
    let remediation = Some(
        "Verify the built-in against the live Azure catalog (it may be deprecated or mistyped); refresh the SchemaPack with `make schemas-live` if Azure added it recently.",
    );
    let Some(builtin) = schemas
        .azure
        .builtins
        .values()
        .find(|b| b.guid.eq_ignore_ascii_case(guid))
    else {
        plan.finding(
            doc,
            Some(label),
            AzureFindingKind::SchemaDrift,
            format!(
                "`{doc}` assignment `{label}` references built-in policy GUID `{guid}`, which is missing from the active SchemaPack"
            ),
            remediation,
        );
        return;
    };
    for name in params.keys() {
        if !builtin
            .parameters
            .iter()
            .any(|p| p.eq_ignore_ascii_case(name))
        {
            plan.finding(
                doc,
                Some(label),
                AzureFindingKind::SchemaDrift,
                format!(
                    "`{doc}` assignment `{label}` sets parameter `{name}`, which built-in `{}` ({guid}) does not declare in the active SchemaPack",
                    builtin.display_name
                ),
                remediation,
            );
        }
    }
}

/// Standard ARM resource fields every resource type exposes (not provider aliases).
fn is_standard_field(field: &str) -> bool {
    let lower = field.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "type" | "location" | "name" | "id" | "kind" | "fullname" | "tags"
    ) || lower.starts_with("tags[")
}

fn collect_fields(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            if let Some(Value::String(field)) = map.get("field")
                && !field.is_empty()
                && !field.starts_with('[')
            {
                out.insert(field.clone());
            }
            for v in map.values() {
                collect_fields(v, out);
            }
        }
        Value::Array(items) => {
            for v in items {
                collect_fields(v, out);
            }
        }
        _ => {}
    }
}

fn audit_aliases(ctx: &Ctx<'_>, plan: &mut ImportPlan, unit: &Unit<'_>, rule: &Value) {
    let Some(schemas) = ctx.schemas else {
        return;
    };
    let mut fields = BTreeSet::new();
    collect_fields(rule, &mut fields);
    for field in fields {
        if is_standard_field(&field) {
            continue;
        }
        if let Err(msg) = schemas.validate_azure_alias(&field) {
            plan.finding(
                unit.doc,
                Some(unit.label),
                AzureFindingKind::SchemaDrift,
                format!(
                    "`{}` {} `{}` `policyRule`: {msg}",
                    unit.doc,
                    unit.kind.as_str(),
                    unit.label
                ),
                Some("Fix the typo or replace the deprecated alias (`az provider show --namespace <ns> --expand \"resourceTypes/aliases\"`); refresh the SchemaPack with `make schemas-live` if Azure added it recently."),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Effects
// ---------------------------------------------------------------------------

fn liftable_builtin_effect(guid: &str) -> Option<&'static str> {
    LIFTABLE_BUILTINS
        .iter()
        .find(|(g, _)| g.eq_ignore_ascii_case(guid))
        .map(|(_, effect)| *effect)
}

/// `deny` and `denyAction` block requests; every other effect is detective or remediating.
fn is_preventive_effect(effect: &str) -> bool {
    effect.eq_ignore_ascii_case("deny") || effect.eq_ignore_ascii_case("denyAction")
}

/// `"[parameters('effect')]"` -> `effect`.
fn parameter_reference(expr: &str) -> Option<&str> {
    let inner = expr.trim().strip_prefix('[')?.strip_suffix(']')?.trim();
    let (head, rest) = inner.split_at_checked("parameters(".len())?;
    if !head.eq_ignore_ascii_case("parameters(") {
        return None;
    }
    let name = rest.strip_suffix(')')?.trim().strip_prefix('\'')?;
    let name = name.strip_suffix('\'')?;
    (!name.is_empty() && !name.contains('\'')).then_some(name)
}

/// Literal effect, or the assignment value / `defaultValue` of the parameter it references.
fn resolve_effect(
    raw: Option<&Value>,
    def_params: &Map<String, Value>,
    assign_params: &BTreeMap<String, Value>,
) -> Option<String> {
    let expr = raw?.as_str()?;
    let Some(name) = parameter_reference(expr) else {
        return Some(expr.to_owned());
    };
    if let Some(value) = param_ci(assign_params, name) {
        return value.as_str().map(str::to_owned);
    }
    def_params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .and_then(|(_, spec)| spec.get("defaultValue"))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

// ---------------------------------------------------------------------------
// Pattern lifting
// ---------------------------------------------------------------------------

fn lift_builtin(
    plan: &mut ImportPlan,
    unit: &Unit<'_>,
    guid: &str,
    params: &BTreeMap<String, Value>,
) -> Outcome {
    let guid_is = |g: &str| guid.eq_ignore_ascii_case(g);
    let missing = |plan: &mut ImportPlan, param: &str| {
        plan.finding(
            unit.doc,
            Some(unit.label),
            AzureFindingKind::InvalidDocument,
            format!(
                "`{}` assignment `{}` assigns built-in `{guid}` without a valid `{param}` parameter",
                unit.doc, unit.label
            ),
            Some("Export the assignment with its parameter values (`az policy assignment show -o json`)."),
        );
        Outcome::Skipped
    };
    if guid_is(GUID_ALLOWED_LOCATIONS) {
        let Some(locations) = param_ci(params, "listOfAllowedLocations").and_then(string_list)
        else {
            return missing(plan, "listOfAllowedLocations");
        };
        return lift_allowed_locations(plan, unit, &locations);
    }
    let intent = if guid_is(GUID_STORAGE_PUBLIC_NETWORK) {
        ControlIntent::BlockPublicStorage {
            storage_types: vec![StorageType::Object],
            require_org_perimeter_rcp: false,
        }
    } else if guid_is(GUID_REQUIRE_TAG) || guid_is(GUID_REQUIRE_TAG_AND_VALUE) {
        let Some(tag) = param_ci(params, "tagName")
            .and_then(Value::as_str)
            .filter(|t| !t.trim().is_empty())
        else {
            return missing(plan, "tagName");
        };
        if tag == PROTO_KEY {
            report_proto_key(plan, unit);
            return Outcome::Skipped;
        }
        let allowed_values = if guid_is(GUID_REQUIRE_TAG_AND_VALUE) {
            let Some(value) = param_ci(params, "tagValue").and_then(Value::as_str) else {
                return missing(plan, "tagValue");
            };
            Some(vec![value.to_owned()])
        } else {
            None
        };
        let mut required_tags = BTreeMap::new();
        required_tags.insert(tag.to_owned(), TagConstraint { allowed_values });
        ControlIntent::RequireTagsOnCreate {
            required_tags,
            resource_types: Vec::new(),
        }
    } else if guid_is(GUID_NIC_NO_PUBLIC_IP) {
        ControlIntent::BlockPublicNetwork {
            targets: vec![PublicNetworkTarget::ComputeVm],
        }
    } else {
        return Outcome::Skipped;
    };
    push_control(plan, unit, intent);
    Outcome::Lifted
}

/// Azure location (`"eastus"`, `"East US"`) -> canonical Poly region code.
fn canonical_region(location: &str) -> Option<&'static str> {
    let normalized: String = location
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    REGION_TABLE
        .iter()
        .find(|m| m.azure == normalized)
        .map(|m| m.canonical)
}

fn lift_allowed_locations(plan: &mut ImportPlan, unit: &Unit<'_>, locations: &[String]) -> Outcome {
    let mut regions: BTreeSet<&'static str> = BTreeSet::new();
    let mut unmapped: BTreeSet<&str> = BTreeSet::new();
    for location in locations {
        // The built-in already exempts `global`; it is not a region.
        if location.trim().eq_ignore_ascii_case("global") {
            continue;
        }
        match canonical_region(location) {
            Some(code) => {
                regions.insert(code);
            }
            None => {
                unmapped.insert(location.as_str());
            }
        }
    }
    if unmapped.is_empty() && !regions.is_empty() {
        push_control(
            plan,
            unit,
            ControlIntent::RestrictRegions {
                regions: regions.into_iter().map(str::to_owned).collect(),
                exempt_global_services: true,
            },
        );
        return Outcome::Lifted;
    }
    let shown: Vec<&str> = unmapped.into_iter().collect();
    let what = if shown.is_empty() {
        "no mappable location".to_owned()
    } else {
        format!("location(s) `{}`", shown.join("`, `"))
    };
    plan.finding(
        unit.doc,
        Some(unit.label),
        AzureFindingKind::UnmappedLocation,
        format!(
            "`{}` assignment `{}` (`Allowed locations`) lists {what} outside Poly's canonical region table; the exact location list is preserved via `escapeHatch.azurePolicy` instead of `controls.restrictRegions`",
            unit.doc, unit.label
        ),
        Some("Keep the escape hatch, or drop / replace the unmapped location(s) and re-import to get a portable `controls.restrictRegions`."),
    );
    // Same logic as built-in e56962a6 with the assignment's list and `deny` baked in.
    let rule = json!({
        "if": { "allOf": [
            { "field": "location", "notIn": locations },
            { "field": "location", "notEquals": "global" },
            { "field": "type", "notEquals": "Microsoft.AzureActiveDirectory/b2cDirectories" }
        ]},
        "then": { "effect": "deny" }
    });
    push_hatch(
        plan,
        unit,
        format!(
            "Preserved from Azure Policy assignment `{}` (`{}`) as an `Allowed locations` Deny rule; some locations are outside Poly's canonical region table.",
            unit.label, unit.doc
        ),
        DEFAULT_DEFINITION_MODE.to_owned(),
        rule,
        BTreeMap::new(),
    );
    Outcome::Hatch
}

fn value_is_bool(value: &Value, expected: bool) -> bool {
    match value {
        Value::Bool(b) => *b == expected,
        Value::String(s) => s.eq_ignore_ascii_case(if expected { "true" } else { "false" }),
        _ => false,
    }
}

fn value_is_str(value: &Value, expected: &str) -> bool {
    value
        .as_str()
        .is_some_and(|s| s.eq_ignore_ascii_case(expected))
}

/// `{ field, <op>: value }` leaf with exactly those two keys -> `(field, lowercase op, value)`.
fn leaf(cond: &Value) -> Option<(&str, String, &Value)> {
    let map = cond.as_object()?;
    if map.len() != 2 {
        return None;
    }
    let field = map.get("field")?.as_str()?;
    let (op, value) = map.iter().find(|(k, _)| k.as_str() != "field")?;
    Some((field, op.to_ascii_lowercase(), value))
}

/// Which storage-account violation one leaf condition denies.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum StorageViolation {
    PublicAccess,
    HttpOnly,
    SharedKey,
    PlatformKey,
}

fn storage_violation(cond: &Value) -> Option<StorageViolation> {
    let (field, op, value) = leaf(cond)?;
    let alias = field
        .get(STORAGE_ACCOUNT_TYPE.len()..)
        .filter(|_| {
            field
                .get(..STORAGE_ACCOUNT_TYPE.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(STORAGE_ACCOUNT_TYPE))
        })?
        .strip_prefix('/')?
        .to_ascii_lowercase();
    let denies_true = (op == "equals" && value_is_bool(value, true))
        || (op == "notequals" && value_is_bool(value, false));
    let denies_false = (op == "equals" && value_is_bool(value, false))
        || (op == "notequals" && value_is_bool(value, true));
    match alias.as_str() {
        "allowblobpublicaccess" if denies_true => Some(StorageViolation::PublicAccess),
        "publicnetworkaccess"
            if (op == "notequals" && value_is_str(value, "Disabled"))
                || (op == "equals" && value_is_str(value, "Enabled")) =>
        {
            Some(StorageViolation::PublicAccess)
        }
        "supportshttpstrafficonly" if denies_false => Some(StorageViolation::HttpOnly),
        "allowsharedkeyaccess" if denies_true => Some(StorageViolation::SharedKey),
        "encryption.keysource"
            if (op == "notequals" && value_is_str(value, "Microsoft.Keyvault"))
                || (op == "equals" && value_is_str(value, "Microsoft.Storage")) =>
        {
            Some(StorageViolation::PlatformKey)
        }
        _ => None,
    }
}

fn is_storage_type_match(cond: &Value) -> bool {
    leaf(cond).is_some_and(|(field, op, value)| {
        field.eq_ignore_ascii_case("type")
            && op == "equals"
            && value_is_str(value, STORAGE_ACCOUNT_TYPE)
    })
}

/// Lift a custom `deny` rule's `if` into a portable intent when it is exactly
/// `allOf: [type == storageAccounts, <one storage violation | anyOf public-access violations>]`.
fn lift_custom(cond: &Value) -> Option<ControlIntent> {
    let map = cond.as_object()?;
    if map.len() != 1 {
        return None;
    }
    let [a, b] = map.get("allOf")?.as_array()?.as_slice() else {
        return None;
    };
    let other = if is_storage_type_match(a) {
        b
    } else if is_storage_type_match(b) {
        a
    } else {
        return None;
    };
    let violation = storage_violation(other).or_else(|| {
        let any = other.as_object().filter(|m| m.len() == 1)?.get("anyOf")?;
        let items = any.as_array().filter(|items| !items.is_empty())?;
        items
            .iter()
            .all(|c| storage_violation(c) == Some(StorageViolation::PublicAccess))
            .then_some(StorageViolation::PublicAccess)
    })?;
    Some(match violation {
        StorageViolation::PublicAccess => ControlIntent::BlockPublicStorage {
            storage_types: vec![StorageType::Object],
            require_org_perimeter_rcp: false,
        },
        StorageViolation::HttpOnly => ControlIntent::RequireTlsInTransit {
            services: vec![TlsService::ObjectStorage],
            min_tls_version: None,
            enforce_rcp: false,
        },
        StorageViolation::SharedKey => ControlIntent::RestrictStaticCredentials {
            block_root_usage: false,
            block_long_lived_keys: false,
            block_storage_shared_keys: true,
        },
        StorageViolation::PlatformKey => ControlIntent::RequireCmkEncryption {
            scopes: vec![EncryptionScope::ObjectStorage],
            kms_key_pattern: None,
        },
    })
}

// ---------------------------------------------------------------------------
// Naming helpers
// ---------------------------------------------------------------------------

/// Object key the `@poly/dsl` pipeline cannot carry: `canonicalizeJson` and the builders copy
/// keys by plain assignment, which turns `__proto__` into a prototype change and drops it.
const PROTO_KEY: &str = "__proto__";

fn contains_proto_key(value: &Value) -> bool {
    match value {
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| k == PROTO_KEY || contains_proto_key(v)),
        Value::Array(items) => items.iter().any(contains_proto_key),
        _ => false,
    }
}

fn report_proto_key(plan: &mut ImportPlan, unit: &Unit<'_>) {
    plan.finding(
        unit.doc,
        Some(unit.label),
        AzureFindingKind::InvalidDocument,
        format!(
            "`{}` {} `{}` uses `{PROTO_KEY}` as a JSON key or tag name, which ARM rejects and `@poly/dsl` cannot represent; it was not imported",
            unit.doc,
            unit.kind.as_str(),
            unit.label
        ),
        Some("Remove the `__proto__` key (possible adversarial content) and re-export."),
    );
}

/// GUIDs and long hex / random assignment names make poor policy ids.
fn is_opaque_name(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return true;
    }
    let hexish = trimmed.chars().all(|c| c.is_ascii_hexdigit() || c == '-');
    hexish && trimmed.len() >= 16
}

fn document_stem(name: &str) -> &str {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    match base.rsplit_once('.') {
        Some((stem, _)) if !stem.is_empty() => stem,
        _ => base,
    }
}

/// `DenyStoragePublicAccess` -> `deny-storage-public-access`; non-alphanumerics become `-`.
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
    truncate_id(&collapsed.join("-"))
}

fn truncate_id(id: &str) -> String {
    let mut out: String = id.chars().take(MAX_POLICY_ID_LEN).collect();
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Lowercase ASCII alphanumerics, every other run collapsed to `_`.
fn ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('_') {
            out.push('_');
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

// ---------------------------------------------------------------------------
// Spec construction
// ---------------------------------------------------------------------------

fn sorted_scopes(plan: &ImportPlan) -> Vec<&ScopeBinding> {
    let mut scopes: Vec<&ScopeBinding> = plan.scopes.iter().collect();
    scopes.sort_by(|a, b| a.name.cmp(&b.name));
    scopes
}

fn build_spec(plan: &ImportPlan, opts: &AzureImportOptions) -> PolicySpec {
    let scopes = plan
        .scopes
        .iter()
        .map(|s| {
            (
                s.name.clone(),
                ScopeNode {
                    parent: None,
                    targets: CloudTargets {
                        aws: Vec::new(),
                        azure: vec![AzureTarget {
                            kind: s.kind,
                            id: s.id.clone(),
                        }],
                        gcp: Vec::new(),
                    },
                },
            )
        })
        .collect();
    let org = OrgGraph {
        aws_org_id: None,
        break_glass: BreakGlassConfig {
            aws_principal_arns: Vec::new(),
            azure_principal_ids: opts.break_glass_principal_ids.clone(),
            gcp_principals: Vec::new(),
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
                Mapping::Hatch {
                    mode,
                    policy_rule,
                    parameters,
                } => (
                    None,
                    [(
                        Cloud::Azure,
                        EscapeHatch::AzurePolicy {
                            mode: mode.clone(),
                            policy_rule: policy_rule.clone(),
                            parameters: parameters.clone(),
                        },
                    )]
                    .into_iter()
                    .collect(),
                ),
            };
            PolicyDefinition {
                id: p.id.clone(),
                description: p.description.clone(),
                metadata: PolicyMetadata::default(),
                scopes: vec![p.scope.clone()],
                clouds: vec![Cloud::Azure],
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

const fn target_kind_str(kind: AzureTargetKind) -> &'static str {
    match kind {
        AzureTargetKind::ManagementGroup => "management_group",
        AzureTargetKind::Subscription => "subscription",
    }
}

fn is_identifier(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'$')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
}

/// JSON-compatible TypeScript string literal. Beyond JSON escaping, every control character and
/// the U+2028 / U+2029 line terminators are `\u` escaped, so untrusted text stays on one line.
fn ts_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Object-literal key. `__proto__` is emitted as a computed key: a plain (even quoted)
/// `__proto__:` in an object literal sets the prototype instead of creating a property.
fn ts_key(key: &str) -> String {
    if key == "__proto__" {
        format!("[{}]", ts_string(key))
    } else if is_identifier(key) {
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
/// The first line carries no indentation; continuation lines are indented relative to `indent`.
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

/// `restrict_regions` -> `restrictRegions` (the `controls.*` builder name).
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

/// DSL builder options for `intent`: the canonical camelCase JSON minus `kind`, nulls, and the
/// `false` AWS-only flags whose DSL default is already `false`. Every list is kept, because the
/// DSL option types require them (e.g. `requireTagsOnCreate({ resourceTypes: [] })`).
fn control_options(intent: &ControlIntent) -> Value {
    let Ok(Value::Object(mut map)) = serde_json::to_value(intent) else {
        return Value::Object(Map::new());
    };
    map.remove("kind");
    map.retain(|key, value| match value {
        Value::Bool(false) => !matches!(key.as_str(), "enforceRcp" | "requireOrgPerimeterRcp"),
        Value::Null => false,
        _ => true,
    });
    Value::Object(map)
}

/// Make untrusted text safe inside a single-line `//` comment: control characters and the
/// Unicode line / paragraph separators (U+2028 / U+2029, which JS/TS treat as line
/// terminators) become spaces so the text can never break out onto a code line.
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

fn render_ts(inputs: &[AzureImportInput], plan: &ImportPlan, opts: &AzureImportOptions) -> String {
    let has_controls = plan
        .policies
        .iter()
        .any(|p| matches!(p.mapping, Mapping::Control(_)));
    let has_hatches = plan
        .policies
        .iter()
        .any(|p| matches!(p.mapping, Mapping::Hatch { .. }));

    let mut out = String::new();
    out.push_str("// Generated by `poly import --cloud azure` from exported Azure Policy JSON:\n");
    for input in inputs {
        let _ = writeln!(out, "//   - {}", sanitize_comment(&input.name));
    }
    out.push_str(
        "// Review before applying: lifted portable controls lower to Poly's own Deny definitions\n\
         // (which may be broader than the source), and non-preventive assignments were skipped.\n",
    );
    if !plan.unassigned.is_empty() {
        out.push_str(
            "//\n// NOTE: unassigned custom definitions were skipped (nothing in the export assigns\n\
             // them, so the source never enforced them); bind each to a scope manually if needed:\n",
        );
        for (doc, label) in &plan.unassigned {
            let _ = writeln!(
                out,
                "//   - definition {} ({})",
                sanitize_comment(label),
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
    if !opts.break_glass_principal_ids.is_empty() {
        let ids = Value::Array(
            opts.break_glass_principal_ids
                .iter()
                .map(|id| Value::String(id.clone()))
                .collect(),
        );
        let _ = writeln!(
            out,
            "  breakGlass: {{\n    azurePrincipalIds: {},\n  }},",
            ts_literal(&ids, 4)
        );
    }
    out.push_str("  scopes: {\n");
    for scope in sorted_scopes(plan) {
        let _ = writeln!(
            out,
            "    {}: {{\n      azure: [{{ kind: {}, id: {} }}],\n    }},",
            ts_key(&scope.name),
            ts_string(target_kind_str(scope.kind)),
            ts_string(&scope.id)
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
    let _ = writeln!(out, "    policy({})", ts_string(&p.id));
    let _ = writeln!(out, "      .description({})", ts_string(&p.description));
    let _ = writeln!(out, "      .in({})", scope_ref(&p.scope));
    out.push_str("      .clouds(\"azure\")\n");
    match &p.mapping {
        Mapping::Control(intent) => {
            let _ = writeln!(
                out,
                "      .prevent(controls.{}({})),",
                camel_case(intent.slug()),
                ts_literal(&control_options(intent), 6)
            );
        }
        Mapping::Hatch {
            mode,
            policy_rule,
            parameters,
        } => {
            let mut options = Map::new();
            options.insert("mode".to_owned(), Value::String(mode.clone()));
            options.insert("policyRule".to_owned(), policy_rule.clone());
            if !parameters.is_empty() {
                options.insert(
                    "parameters".to_owned(),
                    Value::Object(parameters.clone().into_iter().collect()),
                );
            }
            let _ = writeln!(
                out,
                "      .escapeHatch(\"azure\", escapeHatch.azurePolicy({})),",
                ts_literal(&Value::Object(options), 6)
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Report formatters
// ---------------------------------------------------------------------------

/// Collapse untrusted text onto one line (control characters and U+2028 / U+2029 -> space).
fn one_line(raw: &str) -> String {
    sanitize_comment(raw)
}

fn mapping_label(mapping: &ImportMappingKind) -> String {
    match mapping {
        ImportMappingKind::PortableControl { slug } => format!("portable control `{slug}`"),
        ImportMappingKind::EscapeHatch { kind } => format!("escape hatch `{kind}`"),
    }
}

fn headline(report: &AzureImportReport) -> String {
    let s = &report.summary;
    format!(
        "{} document(s), {} assignment(s), {} definition(s), {} policy(ies) ({} lifted, {} escape hatch(es)), {} error(s), {} warning(s), {} info",
        s.documents,
        s.assignments,
        s.definitions,
        s.policies,
        s.lifted_controls,
        s.escape_hatches,
        s.errors,
        s.warnings,
        s.infos
    )
}

/// Human-readable plain-text audit report.
pub fn format_azure_import_text(report: &AzureImportReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "poly import (azure): {}", headline(report));

    out.push_str("\nDocuments:\n");
    if report.documents.is_empty() {
        out.push_str("  (none)\n");
    }
    for d in &report.documents {
        let _ = writeln!(
            out,
            "  {} {} B, {} entr(ies) ({} assignment(s), {} definition(s)), {} lifted, {} escape hatch(es), {} skipped",
            one_line(&d.name),
            d.raw_bytes,
            d.entries,
            d.assignments,
            d.definitions,
            d.lifted_controls,
            d.escape_hatches,
            d.skipped
        );
    }

    out.push_str("\nScopes:\n");
    for s in &report.scopes {
        let _ = writeln!(
            out,
            "  {} -> {} `{}`",
            one_line(&s.name),
            target_kind_str(s.kind),
            one_line(&s.id)
        );
    }

    out.push_str("\nPolicies:\n");
    if report.policies.is_empty() {
        out.push_str("  (none)\n");
    }
    for p in &report.policies {
        let _ = writeln!(
            out,
            "  {} <- {} {} `{}` [{}]: {}",
            p.id,
            one_line(&p.source_document),
            p.source_kind.as_str(),
            one_line(&p.source_name),
            one_line(&p.scope),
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
            one_line(&f.document),
            f.source
                .as_deref()
                .map(|s| format!("#{}", one_line(s)))
                .unwrap_or_default(),
            one_line(&f.message)
        );
        if let Some(r) = &f.remediation {
            let _ = writeln!(out, "      remediation: {}", one_line(r));
        }
    }
    out
}

fn md_cell(s: &str) -> String {
    one_line(s).replace('|', "\\|")
}

/// GitHub-flavored Markdown audit report.
pub fn format_azure_import_markdown(report: &AzureImportReport) -> String {
    let mut out = String::new();
    out.push_str("# Poly Azure import report\n\n");
    let _ = writeln!(out, "{}.\n", headline(report));

    out.push_str("## Documents\n\n");
    if report.documents.is_empty() {
        out.push_str("_No documents._\n\n");
    } else {
        out.push_str("| Document | Raw bytes | Entries | Assignments | Definitions | Lifted | Escape hatches | Skipped |\n");
        out.push_str("|---|---:|---:|---:|---:|---:|---:|---:|\n");
        for d in &report.documents {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} | {} |",
                md_cell(&d.name),
                d.raw_bytes,
                d.entries,
                d.assignments,
                d.definitions,
                d.lifted_controls,
                d.escape_hatches,
                d.skipped
            );
        }
        out.push('\n');
    }

    out.push_str("## Scopes\n\n");
    out.push_str("| Scope | Kind | Target id |\n|---|---|---|\n");
    for s in &report.scopes {
        let _ = writeln!(
            out,
            "| {} | {} | {} |",
            md_cell(&s.name),
            target_kind_str(s.kind),
            md_cell(&s.id)
        );
    }
    out.push('\n');

    out.push_str("## Policies\n\n");
    if report.policies.is_empty() {
        out.push_str("_No policies generated._\n\n");
    } else {
        out.push_str("| Policy | Source document | Source | Kind | Scope | Mapping |\n");
        out.push_str("|---|---|---|---|---|---|\n");
        for p in &report.policies {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} | {} | {} |",
                md_cell(&p.id),
                md_cell(&p.source_document),
                md_cell(&p.source_name),
                p.source_kind.as_str(),
                md_cell(&p.scope),
                md_cell(&mapping_label(&p.mapping))
            );
        }
        out.push('\n');
    }

    out.push_str("## Findings\n\n");
    if report.findings.is_empty() {
        out.push_str("_No findings._\n");
    } else {
        out.push_str("| Severity | Kind | Document | Source | Message | Remediation |\n");
        out.push_str("|---|---|---|---|---|---|\n");
        for f in &report.findings {
            let _ = writeln!(
                out,
                "| {} | `{}` | {} | {} | {} | {} |",
                f.severity.as_str(),
                f.kind.as_str(),
                md_cell(&f.document),
                md_cell(f.source.as_deref().unwrap_or("")),
                md_cell(&f.message),
                md_cell(f.remediation.as_deref().unwrap_or(""))
            );
        }
    }
    out
}

/// Pretty-printed JSON audit report (`AzureImportReport` serialized with camelCase fields).
pub fn format_azure_import_json(report: &AzureImportReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_default()
}
