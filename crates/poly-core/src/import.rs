//! Legacy AWS SCP/RCP importer & audit scaffolder (`poly import`, ticket `v0.3-04`).
//!
//! Pure, deterministic, Sans-IO: callers hand in raw AWS Organizations policy JSON documents and
//! receive an audit report plus a directly compilable `@poly/dsl` starter file.
//!
//! The importer:
//! 1. audits each document's byte budget (raw vs. minified size against the AWS quota),
//! 2. audits anti-lockout break-glass coverage on every SCP `Deny` statement,
//! 3. audits every action and condition key against the live `SchemaPack` (SAR drift),
//! 4. lifts recognized guardrail patterns into portable `controls.*` intents and keeps every
//!    other `Deny` statement verbatim behind `escapeHatch.awsScp(...)` / `escapeHatch.awsRcp(...)`,
//! 5. renders the result as TypeScript (`generated_ts`) plus text / Markdown / JSON reports.
//!
//! Lifting is conservative: a statement is lifted only when its `Resource` is `*` and every
//! `aws:PrincipalArn` exclusion it carries is already covered by `ImportOptions::break_glass_arns`
//! (which become `org.breakGlass.awsPrincipalArns`). Anything else stays an escape hatch, so no
//! legacy exception is silently widened into an org-wide break-glass principal.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use poly_ir::{
    AuditTarget, AwsTarget, AwsTargetKind, BreakGlassConfig, Cloud, CloudTargets, ControlIntent,
    EnforcementMode, EscapeHatch, Fidelity, OrgGraph, POLICY_SPEC_VERSION, PartialPolicyBehavior,
    PolicyDefinition, PolicyMetadata, PolicySpec, PublicNetworkTarget, SchemaPack, ScopeNode,
    StorageType, TlsService, UnsupportedPolicyBehavior,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::capability::intent_fidelity;
use crate::packing::aws_scp::canonical_json;
use crate::regions::resolve_region;

/// AWS Organizations SCP/RCP document size quota when no `SchemaPack` is supplied.
pub const DEFAULT_AWS_POLICY_MAX_BYTES: usize = 5120;
/// Utilization (percent of quota) at or above which `BudgetHigh` is reported.
pub const BUDGET_HIGH_PCT: usize = 85;
/// Default org-wide break-glass principal pattern.
pub const DEFAULT_BREAK_GLASS_ARN: &str = "arn:aws:iam::*:role/OrgBreakGlass*";

const KEY_PRINCIPAL_ARN: &str = "aws:PrincipalArn";
const TS_WIDTH: usize = 80;
const MAX_POLICY_ID_LEN: usize = 64;

// ---------------------------------------------------------------------------
// Public inputs, options, and report types
// ---------------------------------------------------------------------------

/// One legacy AWS Organizations policy document to import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AwsImportInput {
    /// Display name or file stem (e.g. "legacy-regions.json").
    pub name: String,
    /// Raw JSON content of the AWS SCP or RCP document.
    pub document_json: String,
    /// True when the document is an AWS Resource Control Policy (RCP).
    pub is_rcp: bool,
}

/// Options shaping the generated `@poly/dsl` org graph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportOptions {
    /// Logical scope name the imported policies attach to (default `"root"`).
    pub target_scope: String,
    /// AWS root / OU / account ID bound to `target_scope` (default placeholder `"r-0000"`).
    pub target_id: String,
    /// Optional AWS Organizations ID (`o-...`); otherwise extracted from RCP `aws:PrincipalOrgID`.
    pub aws_org_id: Option<String>,
    /// Org-wide break-glass principal ARN patterns (`org.breakGlass.awsPrincipalArns`).
    pub break_glass_arns: Vec<String>,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            target_scope: "root".to_owned(),
            target_id: "r-0000".to_owned(),
            aws_org_id: None,
            break_glass_arns: vec![DEFAULT_BREAK_GLASS_ARN.to_owned()],
        }
    }
}

/// Severity of one import audit finding.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    Error,
    Warning,
    Info,
}

impl FindingSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info => "info",
        }
    }
}

/// Classification of one import audit finding.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    /// Malformed JSON, or a missing / invalid `Statement`, `Effect`, `Action`, or `Condition`.
    InvalidDocument,
    /// The minified document exceeds the AWS policy size quota.
    BudgetExceeded,
    /// The minified document uses at least 85% of the AWS policy size quota.
    BudgetHigh,
    /// SCP `Deny` on `*` (or `NotAction`) with no `aws:PrincipalArn` break-glass exclusion.
    LockoutRisk,
    /// SCP `Deny` on specific actions with no `aws:PrincipalArn` break-glass exclusion.
    MissingBreakGlass,
    /// Action or condition key missing from the live `SchemaPack` (typo or deprecated).
    SchemaDrift,
    /// Statement lacks an explicit `Sid`.
    MissingSid,
    /// `Effect: "Allow"` passthrough skipped (AWS-managed `FullAWSAccess` covers it).
    FullAwsAccessAllow,
    /// Restricted `Effect: "Allow"` (allow-list SCP/RCP). Poly models deny-list guardrails on top
    /// of `FullAWSAccess`, so dropping it would silently widen access; import fails closed.
    UnsupportedAllowList,
}

impl FindingKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidDocument => "invalid_document",
            Self::BudgetExceeded => "budget_exceeded",
            Self::BudgetHigh => "budget_high",
            Self::LockoutRisk => "lockout_risk",
            Self::MissingBreakGlass => "missing_break_glass",
            Self::SchemaDrift => "schema_drift",
            Self::MissingSid => "missing_sid",
            Self::FullAwsAccessAllow => "full_aws_access_allow",
            Self::UnsupportedAllowList => "unsupported_allow_list",
        }
    }

    /// Fixed severity of this finding kind.
    pub const fn severity(self) -> FindingSeverity {
        match self {
            Self::InvalidDocument
            | Self::BudgetExceeded
            | Self::LockoutRisk
            | Self::UnsupportedAllowList => FindingSeverity::Error,
            Self::BudgetHigh | Self::MissingBreakGlass | Self::SchemaDrift => {
                FindingSeverity::Warning
            }
            Self::MissingSid | Self::FullAwsAccessAllow => FindingSeverity::Info,
        }
    }
}

/// One audit finding about a legacy document or statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportFinding {
    pub document: String,
    pub sid: Option<String>,
    pub severity: FindingSeverity,
    pub kind: FindingKind,
    pub message: String,
    pub remediation: Option<String>,
}

/// Per-document byte-budget and migration summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedDocumentSummary {
    pub name: String,
    pub is_rcp: bool,
    pub raw_bytes: usize,
    pub compact_bytes: usize,
    pub max_bytes: usize,
    pub utilization_pct: u8,
    pub statement_count: usize,
    pub deny_count: usize,
    pub lifted_controls: usize,
    pub escape_hatches: usize,
}

/// How one legacy statement maps into the generated policy set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ImportMappingKind {
    /// Lifted into a portable `controls.*` intent (`slug` is the control slug).
    PortableControl { slug: String },
    /// Preserved verbatim as an escape hatch (`kind` is `"aws_scp"` or `"aws_rcp"`).
    EscapeHatch { kind: String },
}

/// One generated policy and the legacy statement it came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedPolicyEntry {
    pub id: String,
    pub source_document: String,
    pub source_sid: String,
    pub mapping: ImportMappingKind,
}

/// Full import + audit result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportReport {
    pub documents: Vec<ImportedDocumentSummary>,
    pub policies: Vec<ImportedPolicyEntry>,
    pub findings: Vec<ImportFinding>,
    pub total_raw_bytes: usize,
    pub total_compact_bytes: usize,
    pub has_warnings: bool,
    pub has_errors: bool,
    pub generated_ts: String,
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

/// Audit legacy AWS SCP/RCP documents and scaffold a compilable `@poly/dsl` policy set.
pub fn import_aws_policies(
    inputs: &[AwsImportInput],
    schemas: Option<&SchemaPack>,
    opts: &ImportOptions,
) -> ImportReport {
    let plan = plan_import(inputs, schemas, opts);
    let aws_org_id = resolve_org_id(&plan, opts);
    let generated_ts = render_ts(inputs, &plan, opts, aws_org_id.as_deref());

    let policies: Vec<ImportedPolicyEntry> = plan
        .policies
        .iter()
        .map(|p| ImportedPolicyEntry {
            id: p.id.clone(),
            source_document: p.source_document.clone(),
            source_sid: p.source_sid.clone(),
            mapping: match &p.mapping {
                Mapping::Control(intent) => ImportMappingKind::PortableControl {
                    slug: intent.slug().to_owned(),
                },
                Mapping::Hatch { rcp, .. } => ImportMappingKind::EscapeHatch {
                    kind: hatch_kind(*rcp).to_owned(),
                },
            },
        })
        .collect();

    let total_raw_bytes = plan.documents.iter().map(|d| d.raw_bytes).sum();
    let total_compact_bytes = plan.documents.iter().map(|d| d.compact_bytes).sum();
    let has_errors = plan
        .findings
        .iter()
        .any(|f| f.severity == FindingSeverity::Error);
    let has_warnings = plan
        .findings
        .iter()
        .any(|f| f.severity == FindingSeverity::Warning);

    assert!(
        policies.len() == plan.policies.len(),
        "every planned policy is reported"
    );
    ImportReport {
        documents: plan.documents,
        policies,
        findings: plan.findings,
        total_raw_bytes,
        total_compact_bytes,
        has_warnings,
        has_errors,
        generated_ts,
    }
}

/// Build the canonical `PolicySpec` that `generated_ts` evaluates to (for `poly_core::compile`).
pub fn import_aws_policy_spec(
    inputs: &[AwsImportInput],
    schemas: Option<&SchemaPack>,
    opts: &ImportOptions,
) -> PolicySpec {
    let plan = plan_import(inputs, schemas, opts);
    let aws_org_id = resolve_org_id(&plan, opts);
    let scope = opts.target_scope.clone();
    let mut scopes = std::collections::BTreeMap::new();
    scopes.insert(
        scope.clone(),
        ScopeNode {
            parent: None,
            targets: CloudTargets {
                aws: vec![AwsTarget {
                    kind: target_kind(&opts.target_id),
                    id: opts.target_id.clone(),
                }],
                azure: Vec::new(),
                gcp: Vec::new(),
            },
        },
    );
    let org = OrgGraph {
        aws_org_id,
        break_glass: BreakGlassConfig {
            aws_principal_arns: opts.break_glass_arns.clone(),
            azure_principal_ids: Vec::new(),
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
                Mapping::Control(intent) => (Some(intent.clone()), Default::default()),
                Mapping::Hatch { rcp, statement } => {
                    let statements = vec![statement.clone()];
                    let hatch = if *rcp {
                        EscapeHatch::AwsRcp { statements }
                    } else {
                        EscapeHatch::AwsScp { statements }
                    };
                    (None, [(Cloud::Aws, hatch)].into_iter().collect())
                }
            };
            PolicyDefinition {
                id: p.id.clone(),
                description: p.description.clone(),
                metadata: PolicyMetadata::default(),
                scopes: vec![scope.clone()],
                clouds: vec![Cloud::Aws],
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
// Planning
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Mapping {
    Control(ControlIntent),
    Hatch { rcp: bool, statement: Value },
}

#[derive(Clone, Debug)]
struct PlannedPolicy {
    id: String,
    description: String,
    source_document: String,
    source_sid: String,
    mapping: Mapping,
}

#[derive(Debug, Default)]
struct ImportPlan {
    documents: Vec<ImportedDocumentSummary>,
    findings: Vec<ImportFinding>,
    policies: Vec<PlannedPolicy>,
    used_ids: BTreeSet<String>,
    /// Valid AWS Organizations IDs found in RCP `aws:PrincipalOrgID` conditions.
    org_ids: BTreeSet<String>,
}

impl ImportPlan {
    fn finding(
        &mut self,
        document: &str,
        sid: Option<&str>,
        kind: FindingKind,
        message: String,
        remediation: Option<&str>,
    ) {
        self.findings.push(ImportFinding {
            document: document.to_owned(),
            sid: sid.map(str::to_owned),
            severity: kind.severity(),
            kind,
            message,
            remediation: remediation.map(str::to_owned),
        });
    }

    fn unique_id(&mut self, base: &str) -> String {
        let base = if base.is_empty() {
            "imported-policy"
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
}

/// Shared, read-only import context.
struct Ctx<'a> {
    schemas: Option<&'a SchemaPack>,
    break_glass: BTreeSet<String>,
}

fn plan_import(
    inputs: &[AwsImportInput],
    schemas: Option<&SchemaPack>,
    opts: &ImportOptions,
) -> ImportPlan {
    let ctx = Ctx {
        schemas,
        break_glass: opts.break_glass_arns.iter().cloned().collect(),
    };
    let mut plan = ImportPlan::default();
    for input in inputs {
        let summary = plan_document(&ctx, input, &mut plan);
        plan.documents.push(summary);
    }
    assert!(
        plan.documents.len() == inputs.len(),
        "every input document is summarized"
    );
    plan
}

fn resolve_org_id(plan: &ImportPlan, opts: &ImportOptions) -> Option<String> {
    opts.aws_org_id
        .clone()
        .or_else(|| plan.org_ids.iter().next().cloned())
}

const fn hatch_kind(rcp: bool) -> &'static str {
    if rcp { "aws_rcp" } else { "aws_scp" }
}

const fn policy_kind(rcp: bool) -> &'static str {
    if rcp { "RCP" } else { "SCP" }
}

fn plan_document(
    ctx: &Ctx<'_>,
    input: &AwsImportInput,
    plan: &mut ImportPlan,
) -> ImportedDocumentSummary {
    let name = input.name.as_str();
    let max_bytes = ctx.schemas.map_or(DEFAULT_AWS_POLICY_MAX_BYTES, |s| {
        if input.is_rcp {
            s.aws.quotas.rcp_max_bytes
        } else {
            s.aws.quotas.scp_max_bytes
        }
    });
    let mut summary = ImportedDocumentSummary {
        name: input.name.clone(),
        is_rcp: input.is_rcp,
        raw_bytes: input.document_json.len(),
        compact_bytes: 0,
        max_bytes,
        utilization_pct: 0,
        statement_count: 0,
        deny_count: 0,
        lifted_controls: 0,
        escape_hatches: 0,
    };

    let parsed: Value = match serde_json::from_str(&input.document_json) {
        Ok(v) => v,
        Err(e) => {
            plan.finding(
                name,
                None,
                FindingKind::InvalidDocument,
                format!("`{name}` is not valid JSON: {e}"),
                Some("Export the policy content with `aws organizations describe-policy` and fix the JSON syntax."),
            );
            return summary;
        }
    };

    summary.compact_bytes = canonical_json(&parsed).len();
    summary.utilization_pct = utilization_pct(summary.compact_bytes, max_bytes);
    audit_budget(plan, name, input.is_rcp, summary.compact_bytes, max_bytes);

    let statements: Vec<Value> = match parsed.get("Statement") {
        Some(Value::Array(items)) if !items.is_empty() => items.clone(),
        Some(obj @ Value::Object(_)) => vec![obj.clone()],
        _ => {
            plan.finding(
                name,
                None,
                FindingKind::InvalidDocument,
                format!("`{name}` has no non-empty `Statement` array or object"),
                Some("AWS policy documents must contain a `Statement` element with at least one statement."),
            );
            return summary;
        }
    };
    summary.statement_count = statements.len();

    for (index, raw) in statements.iter().enumerate() {
        match plan_statement(ctx, input, index, raw, plan) {
            StatementOutcome::Lifted => {
                summary.deny_count += 1;
                summary.lifted_controls += 1;
            }
            StatementOutcome::Hatch => {
                summary.deny_count += 1;
                summary.escape_hatches += 1;
            }
            StatementOutcome::SkippedDeny => summary.deny_count += 1,
            StatementOutcome::Skipped => {}
        }
    }
    assert!(
        summary.lifted_controls + summary.escape_hatches <= summary.deny_count
            && summary.deny_count <= summary.statement_count,
        "every generated policy comes from one legacy Deny statement"
    );
    summary
}

fn utilization_pct(compact: usize, max_bytes: usize) -> u8 {
    if max_bytes == 0 {
        return u8::MAX;
    }
    u8::try_from(compact.saturating_mul(100) / max_bytes).unwrap_or(u8::MAX)
}

fn audit_budget(plan: &mut ImportPlan, name: &str, rcp: bool, compact: usize, max_bytes: usize) {
    let kind = policy_kind(rcp);
    if compact > max_bytes {
        plan.finding(
            name,
            None,
            FindingKind::BudgetExceeded,
            format!(
                "`{name}` is {compact} bytes minified, exceeding the {max_bytes}-byte AWS {kind} quota"
            ),
            Some("Split the document; `poly compile` bin-packs the imported statements across policy slots automatically."),
        );
    } else if compact.saturating_mul(100) >= BUDGET_HIGH_PCT.saturating_mul(max_bytes) {
        plan.finding(
            name,
            None,
            FindingKind::BudgetHigh,
            format!(
                "`{name}` is {compact} bytes minified ({}% of the {max_bytes}-byte AWS {kind} quota)",
                utilization_pct(compact, max_bytes)
            ),
            Some("Leave headroom for future statements; `poly compile` coalesces and bin-packs statements across slots."),
        );
    }
}

enum StatementOutcome {
    Lifted,
    Hatch,
    /// A `Deny` statement that could not be imported (invalid shape).
    SkippedDeny,
    /// `Allow` or invalid non-`Deny` statement.
    Skipped,
}

/// One flattened `Condition.<operator>.<key>` entry.
#[derive(Clone, Debug)]
struct CondEntry {
    op: String,
    key: String,
    value: Value,
}

/// Parsed view of one `Deny` statement.
struct Stmt<'a> {
    obj: &'a Map<String, Value>,
    rcp: bool,
    /// Lowercased `Action` entries (`None` when the statement uses `NotAction`).
    actions: Option<Vec<String>>,
    /// Lowercased `NotAction` entries.
    not_actions: Option<Vec<String>>,
    conditions: Vec<CondEntry>,
}

fn plan_statement(
    ctx: &Ctx<'_>,
    input: &AwsImportInput,
    index: usize,
    raw: &Value,
    plan: &mut ImportPlan,
) -> StatementOutcome {
    let name = input.name.as_str();
    let ordinal = index + 1;
    let Some(obj) = raw.as_object() else {
        plan.finding(
            name,
            None,
            FindingKind::InvalidDocument,
            format!("`{name}` statement #{ordinal} is not a JSON object"),
            Some("Every entry of `Statement` must be an IAM statement object."),
        );
        return StatementOutcome::Skipped;
    };
    let sid = obj.get("Sid").and_then(Value::as_str).map(str::to_owned);
    let label = sid.clone().unwrap_or_else(|| format!("#{ordinal}"));

    match obj.get("Effect").and_then(Value::as_str) {
        Some("Allow") => {
            let kind = policy_kind(input.is_rcp);
            if !is_full_access_allow(obj, input.is_rcp) {
                plan.finding(
                    name,
                    sid.as_deref(),
                    FindingKind::UnsupportedAllowList,
                    format!(
                        "`{name}` statement `{label}` is a restricted `Allow` (allow-list {kind}); Poly models preventive `Deny` guardrails on top of the AWS-managed `{}` and cannot migrate an allow-list without widening access",
                        if input.is_rcp { "RCPFullAWSAccess" } else { "FullAWSAccess" }
                    ),
                    Some("Rewrite the allow-list as explicit `Deny` statements (e.g. `restrictServices` / a `Deny` with `NotAction`) before importing, or keep managing this document outside Poly."),
                );
                return StatementOutcome::Skipped;
            }
            plan.finding(
                name,
                sid.as_deref(),
                FindingKind::FullAwsAccessAllow,
                format!(
                    "`{name}` statement `{label}` is an `Allow` passthrough; skipped because the AWS-managed `{}` {kind} already grants it and Poly emits only preventive `Deny` guardrails",
                    if input.is_rcp { "RCPFullAWSAccess" } else { "FullAWSAccess" }
                ),
                None,
            );
            return StatementOutcome::Skipped;
        }
        Some("Deny") => {}
        _ => {
            plan.finding(
                name,
                sid.as_deref(),
                FindingKind::InvalidDocument,
                format!(
                    "`{name}` statement `{label}` must declare `Effect` as \"Allow\" or \"Deny\""
                ),
                Some("Set `Effect` on every statement."),
            );
            return StatementOutcome::Skipped;
        }
    }

    if sid.is_none() {
        plan.finding(
            name,
            None,
            FindingKind::MissingSid,
            format!("`{name}` statement #{ordinal} has no `Sid`; the importer derives a policy ID from the document name"),
            Some("Add a descriptive alphanumeric `Sid` so generated policy IDs and audit trails stay readable."),
        );
    }

    let actions = obj.get("Action").map(string_list);
    let not_actions = obj.get("NotAction").map(string_list);
    let (actions, not_actions) = match (actions, not_actions) {
        (Some(Some(a)), None) if !a.is_empty() => (Some(lowercase(&a)), None),
        (None, Some(Some(n))) if !n.is_empty() => (None, Some(lowercase(&n))),
        _ => {
            plan.finding(
                name,
                sid.as_deref(),
                FindingKind::InvalidDocument,
                format!(
                    "`{name}` statement `{label}` must declare exactly one non-empty `Action` or `NotAction` string list"
                ),
                Some("Use either `Action` or `NotAction` with string entries."),
            );
            return StatementOutcome::SkippedDeny;
        }
    };
    let conditions = match parse_conditions(obj) {
        Ok(c) => c,
        Err(msg) => {
            plan.finding(
                name,
                sid.as_deref(),
                FindingKind::InvalidDocument,
                format!("`{name}` statement `{label}`: {msg}"),
                Some(
                    "Use the IAM shape `Condition: { <Operator>: { <key>: <value | [values]> } }`.",
                ),
            );
            return StatementOutcome::SkippedDeny;
        }
    };
    let stmt = Stmt {
        obj,
        rcp: input.is_rcp,
        actions,
        not_actions,
        conditions,
    };

    audit_schema(ctx, plan, name, sid.as_deref(), &label, &stmt);
    if !stmt.rcp {
        audit_break_glass(plan, name, sid.as_deref(), &label, &stmt);
    }
    if stmt.rcp {
        for c in &stmt.conditions {
            if c.key.eq_ignore_ascii_case("aws:PrincipalOrgID") {
                for id in string_list(&c.value).unwrap_or_default() {
                    if is_valid_aws_org_id(&id) {
                        plan.org_ids.insert(id);
                    }
                }
            }
        }
    }

    let source_sid = label.clone();
    let rcp_word = policy_kind(stmt.rcp);
    if let Some(intent) = lift(ctx, &stmt) {
        let slug = intent.slug();
        let id = plan.unique_id(&slug.replace('_', "-"));
        plan.policies.push(PlannedPolicy {
            id,
            description: format!(
                "Lifted from legacy {rcp_word} `{name}` statement `{label}` into portable `{slug}`."
            ),
            source_document: input.name.clone(),
            source_sid,
            mapping: Mapping::Control(intent),
        });
        return StatementOutcome::Lifted;
    }

    let base = sid
        .as_deref()
        .map(kebab_case)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            let stem = kebab_case(document_stem(name));
            let stem = if stem.is_empty() {
                "imported".to_owned()
            } else {
                stem
            };
            truncate_id(&format!("{stem}-statement-{ordinal}"))
        });
    let id = plan.unique_id(&base);
    plan.policies.push(PlannedPolicy {
        id,
        description: format!(
            "Preserved verbatim from legacy {rcp_word} `{name}` statement `{label}` (no portable control matches)."
        ),
        source_document: input.name.clone(),
        source_sid,
        mapping: Mapping::Hatch {
            rcp: stmt.rcp,
            statement: raw.clone(),
        },
    });
    StatementOutcome::Hatch
}

// ---------------------------------------------------------------------------
// Statement parsing helpers
// ---------------------------------------------------------------------------

/// `true` only for the exact `FullAWSAccess` / `RCPFullAWSAccess` shape: `Action: "*"`,
/// `Resource: "*"`, no `NotAction` / `NotResource`, and no (or an empty) `Condition`. RCPs may
/// also carry `Principal: "*"`. Any other `Allow` is a restricted allow-list.
fn is_full_access_allow(obj: &Map<String, Value>, rcp: bool) -> bool {
    let is_star = |key: &str| {
        obj.get(key)
            .and_then(string_list)
            .is_some_and(|v| v == ["*"])
    };
    let condition_empty = match obj.get("Condition") {
        None => true,
        Some(Value::Object(m)) => m.is_empty(),
        Some(_) => false,
    };
    let principal_ok = match obj.get("Principal") {
        None => true,
        Some(Value::String(s)) => rcp && s == "*",
        Some(Value::Object(m)) => {
            rcp && m.len() == 1 && m.get("AWS").and_then(Value::as_str) == Some("*")
        }
        Some(_) => false,
    };
    let known_keys = obj.keys().all(|k| {
        matches!(
            k.as_str(),
            "Sid" | "Effect" | "Action" | "Resource" | "Condition" | "Principal"
        )
    });
    is_star("Action") && is_star("Resource") && condition_empty && principal_ok && known_keys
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

fn lowercase(items: &[String]) -> Vec<String> {
    items.iter().map(|s| s.to_ascii_lowercase()).collect()
}

fn parse_conditions(obj: &Map<String, Value>) -> Result<Vec<CondEntry>, String> {
    let Some(cond) = obj.get("Condition") else {
        return Ok(Vec::new());
    };
    let Value::Object(ops) = cond else {
        return Err("`Condition` is not a JSON object".to_owned());
    };
    let mut out = Vec::new();
    for (op, keys) in ops {
        let Value::Object(keys) = keys else {
            return Err(format!("`Condition.{op}` is not a JSON object"));
        };
        for (key, value) in keys {
            // Compile-time break-glass injection unions into this exact slot (lowering/aws.rs).
            if op == "ArnNotLike" && key == KEY_PRINCIPAL_ARN && string_list(value).is_none() {
                return Err(format!(
                    "`Condition.ArnNotLike.{KEY_PRINCIPAL_ARN}` must be a string or string array"
                ));
            }
            out.push(CondEntry {
                op: op.clone(),
                key: key.clone(),
                value: value.clone(),
            });
        }
    }
    Ok(out)
}

fn base_operator(op: &str) -> &str {
    op.strip_suffix("IfExists").unwrap_or(op)
}

/// Negated principal operator on `aws:PrincipalArn` (a break-glass style exclusion).
fn is_principal_exclusion(c: &CondEntry) -> bool {
    c.key.eq_ignore_ascii_case(KEY_PRINCIPAL_ARN)
        && matches!(
            base_operator(&c.op),
            "ArnNotLike" | "ArnNotEquals" | "StringNotLike" | "StringNotEquals"
        )
}

/// Positive principal operator on `aws:PrincipalArn` (statement targets specific principals).
fn is_principal_inclusion(c: &CondEntry) -> bool {
    c.key.eq_ignore_ascii_case(KEY_PRINCIPAL_ARN)
        && matches!(
            base_operator(&c.op),
            "ArnLike" | "ArnEquals" | "StringLike" | "StringEquals"
        )
}

fn is_false(value: &Value) -> bool {
    match value {
        Value::Bool(b) => !*b,
        Value::String(s) => s.eq_ignore_ascii_case("false"),
        Value::Array(items) if items.len() == 1 => items.first().is_some_and(is_false),
        _ => false,
    }
}

fn is_valid_aws_org_id(id: &str) -> bool {
    id.strip_prefix("o-").is_some_and(|rest| {
        (10..=32).contains(&rest.len())
            && rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    })
}

/// `["s3:*", "rds:*"]` -> `{s3, rds}`; `None` unless every entry is a service wildcard.
fn service_wildcards(actions: &[String]) -> Option<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    for action in actions {
        let prefix = action.strip_suffix(":*")?;
        let valid = !prefix.is_empty()
            && prefix
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !valid {
            return None;
        }
        out.insert(prefix.to_owned());
    }
    (!out.is_empty()).then_some(out)
}

fn document_stem(name: &str) -> &str {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    match base.rsplit_once('.') {
        Some((stem, _)) if !stem.is_empty() => stem,
        _ => base,
    }
}

/// `DenyS3PublicACL` -> `deny-s3-public-acl`; non-alphanumerics become `-`.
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

// ---------------------------------------------------------------------------
// Audits
// ---------------------------------------------------------------------------

fn audit_schema(
    ctx: &Ctx<'_>,
    plan: &mut ImportPlan,
    name: &str,
    sid: Option<&str>,
    label: &str,
    stmt: &Stmt<'_>,
) {
    let Some(schemas) = ctx.schemas else {
        return;
    };
    let mut messages: BTreeSet<String> = BTreeSet::new();
    for field in ["Action", "NotAction"] {
        let entries = stmt
            .obj
            .get(field)
            .and_then(string_list)
            .unwrap_or_default();
        for action in entries {
            if let Err(msg) = schemas.validate_aws_action(&action, stmt.rcp) {
                messages.insert(format!("`{field}` `{action}`: {msg}"));
            }
        }
    }
    let keys: BTreeSet<&str> = stmt.conditions.iter().map(|c| c.key.as_str()).collect();
    for key in keys {
        if let Err(msg) = schemas.validate_aws_condition_key(key, stmt.rcp) {
            messages.insert(format!("condition key `{key}`: {msg}"));
        }
    }
    for msg in messages {
        plan.finding(
            name,
            sid,
            FindingKind::SchemaDrift,
            format!("`{name}` statement `{label}` {msg}"),
            Some("Fix the typo or drop the deprecated action/key (verify against the live AWS Service Authorization Reference); refresh the SchemaPack with `make schemas-live` if AWS added it recently."),
        );
    }
}

fn audit_break_glass(
    plan: &mut ImportPlan,
    name: &str,
    sid: Option<&str>,
    label: &str,
    stmt: &Stmt<'_>,
) {
    let excluded = stmt.conditions.iter().any(is_principal_exclusion);
    let scoped = stmt.conditions.iter().any(is_principal_inclusion);
    if excluded || scoped {
        return;
    }
    let wildcard = stmt.not_actions.is_some()
        || stmt
            .actions
            .as_ref()
            .is_some_and(|a| a.iter().any(|x| x == "*"));
    let remediation = Some(
        "Exclude a break-glass role via `Condition.ArnNotLike.aws:PrincipalArn`; Poly injects `org.breakGlass.awsPrincipalArns` into every compiled SCP `Deny` automatically.",
    );
    if wildcard {
        let shape = if stmt.not_actions.is_some() {
            "uses `NotAction`"
        } else {
            "denies `Action: \"*\"`"
        };
        plan.finding(
            name,
            sid,
            FindingKind::LockoutRisk,
            format!(
                "`{name}` statement `{label}` {shape} with no `aws:PrincipalArn` break-glass exclusion; a mistake can lock every principal, including administrators, out of the affected accounts"
            ),
            remediation,
        );
    } else {
        plan.finding(
            name,
            sid,
            FindingKind::MissingBreakGlass,
            format!("`{name}` statement `{label}` has no `aws:PrincipalArn` break-glass exclusion"),
            remediation,
        );
    }
}

// ---------------------------------------------------------------------------
// Pattern lifting
// ---------------------------------------------------------------------------

/// Lift a `Deny` statement into a portable `ControlIntent` when it matches a known guardrail.
fn lift(ctx: &Ctx<'_>, stmt: &Stmt<'_>) -> Option<ControlIntent> {
    let rest = liftable_conditions(ctx, stmt)?;
    if stmt.rcp {
        return lift_enforce_data_perimeter(ctx, stmt, &rest)
            .or_else(|| lift_require_tls_secure_transport(stmt, &rest));
    }
    lift_restrict_regions(ctx, stmt, &rest)
        .or_else(|| lift_root_usage(stmt, &rest))
        .or_else(|| lift_require_tls_secure_transport(stmt, &rest))
        .or_else(|| lift_require_tls_min_version(stmt, &rest))
        .or_else(|| lift_block_public_storage(stmt, &rest))
        .or_else(|| lift_protect_audit_logging(stmt, &rest))
        .or_else(|| lift_block_public_network(stmt, &rest))
        .or_else(|| lift_long_lived_keys(stmt, &rest))
        .or_else(|| lift_restrict_services(ctx, stmt, &rest))
}

/// Conditions other than break-glass exclusions, or `None` when the statement cannot be lifted
/// without widening it (non-`*` resource, unusual principal, or a non-break-glass exclusion).
fn liftable_conditions<'a>(ctx: &Ctx<'_>, stmt: &'a Stmt<'_>) -> Option<Vec<&'a CondEntry>> {
    let obj = stmt.obj;
    if obj.contains_key("NotResource") || obj.contains_key("NotPrincipal") {
        return None;
    }
    if let Some(resource) = obj.get("Resource")
        && string_list(resource)? != ["*"]
    {
        return None;
    }
    match obj.get("Principal") {
        None => {}
        Some(Value::String(s)) if stmt.rcp && s == "*" => {}
        Some(Value::Object(m))
            if stmt.rcp && m.len() == 1 && m.get("AWS").and_then(Value::as_str) == Some("*") => {}
        Some(_) => return None,
    }
    let mut rest = Vec::new();
    for c in &stmt.conditions {
        if is_principal_exclusion(c) {
            if stmt.rcp {
                return None;
            }
            let arns = string_list(&c.value)?;
            if !arns.iter().all(|a| ctx.break_glass.contains(a)) {
                return None;
            }
        } else {
            rest.push(c);
        }
    }
    Some(rest)
}

fn single<'a>(rest: &[&'a CondEntry], ops: &[&str], key: &str) -> Option<&'a CondEntry> {
    match rest {
        [only] if ops.contains(&only.op.as_str()) && only.key.eq_ignore_ascii_case(key) => {
            Some(only)
        }
        _ => None,
    }
}

fn all_in(actions: &[String], allowed: &[&str]) -> bool {
    !actions.is_empty() && actions.iter().all(|a| allowed.contains(&a.as_str()))
}

fn lift_restrict_regions(
    ctx: &Ctx<'_>,
    stmt: &Stmt<'_>,
    rest: &[&CondEntry],
) -> Option<ControlIntent> {
    let c = single(rest, &["StringNotEquals"], "aws:RequestedRegion")?;
    let regions: BTreeSet<String> = string_list(&c.value)?.into_iter().collect();
    if regions.is_empty() || regions.iter().any(|r| resolve_region(r).is_err()) {
        return None;
    }
    let exempt_global_services = match (&stmt.actions, &stmt.not_actions) {
        (Some(a), None) if all_in(a, &["*"]) => false,
        (None, Some(n)) if not_action_matches_global_services(ctx, n) => true,
        _ => return None,
    };
    Some(ControlIntent::RestrictRegions {
        regions: regions.into_iter().collect(),
        exempt_global_services,
    })
}

/// `true` only when `NotAction` is exactly `<prefix>:*` for every global-service prefix in the
/// active SchemaPack (what `exemptGlobalServices: true` lowers to). Any narrower or different
/// exemption, or no SchemaPack to compare against, stays a verbatim escape hatch so import never
/// silently widens the global-service carve-out.
fn not_action_matches_global_services(ctx: &Ctx<'_>, not_actions: &[String]) -> bool {
    let Some(schemas) = ctx.schemas else {
        return false;
    };
    let globals: BTreeSet<String> = schemas
        .aws
        .global_service_prefixes
        .iter()
        .map(|p| p.to_ascii_lowercase())
        .collect();
    if globals.is_empty() {
        return false;
    }
    let mut prefixes = BTreeSet::new();
    for action in not_actions {
        let Some(prefix) = action.strip_suffix(":*") else {
            return false;
        };
        if prefix.is_empty() || prefix.contains(['*', '?', ':']) {
            return false;
        }
        prefixes.insert(prefix.to_ascii_lowercase());
    }
    prefixes == globals
}

fn lift_root_usage(stmt: &Stmt<'_>, rest: &[&CondEntry]) -> Option<ControlIntent> {
    if !all_in(stmt.actions.as_ref()?, &["*"]) {
        return None;
    }
    let c = single(rest, &["ArnLike", "StringLike"], KEY_PRINCIPAL_ARN)?;
    if string_list(&c.value)? != ["arn:aws:iam::*:root"] {
        return None;
    }
    Some(ControlIntent::RestrictStaticCredentials {
        block_root_usage: true,
        block_long_lived_keys: false,
        block_storage_shared_keys: false,
    })
}

fn lift_long_lived_keys(stmt: &Stmt<'_>, rest: &[&CondEntry]) -> Option<ControlIntent> {
    if !rest.is_empty() || !all_in(stmt.actions.as_ref()?, &["iam:createaccesskey"]) {
        return None;
    }
    Some(ControlIntent::RestrictStaticCredentials {
        block_root_usage: false,
        block_long_lived_keys: true,
        block_storage_shared_keys: false,
    })
}

fn lift_require_tls_secure_transport(
    stmt: &Stmt<'_>,
    rest: &[&CondEntry],
) -> Option<ControlIntent> {
    let c = single(rest, &["Bool", "BoolIfExists"], "aws:SecureTransport")?;
    if !is_false(&c.value) {
        return None;
    }
    let mut services: BTreeSet<TlsService> = BTreeSet::new();
    for action in stmt.actions.as_ref()? {
        let service = match action.as_str() {
            "s3:*" => TlsService::ObjectStorage,
            "rds:*" if !stmt.rcp => TlsService::Database,
            "*" if !stmt.rcp => TlsService::Api,
            _ => return None,
        };
        services.insert(service);
    }
    Some(ControlIntent::RequireTlsInTransit {
        services: services.into_iter().collect(),
        min_tls_version: None,
        enforce_rcp: stmt.rcp,
    })
}

fn lift_require_tls_min_version(stmt: &Stmt<'_>, rest: &[&CondEntry]) -> Option<ControlIntent> {
    if !all_in(stmt.actions.as_ref()?, &["s3:*"]) {
        return None;
    }
    let c = single(rest, &["NumericLessThan"], "s3:TlsVersion")?;
    let version = match &c.value {
        Value::String(s) => s.trim().to_owned(),
        Value::Number(n) => n.to_string(),
        Value::Array(items) if items.len() == 1 => match items.first() {
            Some(Value::String(s)) => s.trim().to_owned(),
            Some(Value::Number(n)) => n.to_string(),
            _ => return None,
        },
        _ => return None,
    };
    if !matches!(version.as_str(), "1.2" | "1.3") {
        return None;
    }
    Some(ControlIntent::RequireTlsInTransit {
        services: vec![TlsService::ObjectStorage],
        min_tls_version: Some(version),
        enforce_rcp: false,
    })
}

fn lift_block_public_storage(stmt: &Stmt<'_>, rest: &[&CondEntry]) -> Option<ControlIntent> {
    const PAB: &[&str] = &[
        "s3:putbucketpublicaccessblock",
        "s3:putaccountpublicaccessblock",
        "s3:putaccesspointpublicaccessblock",
        "s3:deletepublicaccessblock",
    ];
    const ACL: &[&str] = &["s3:putbucketacl", "s3:putobjectacl"];
    let actions = stmt.actions.as_ref()?;
    let pab_only = all_in(actions, PAB) && rest.is_empty();
    let acl_only = all_in(actions, ACL)
        && single(
            rest,
            &["StringEquals", "StringLike", "StringEqualsIfExists"],
            "s3:x-amz-acl",
        )
        .is_some();
    (pab_only || acl_only).then(|| ControlIntent::BlockPublicStorage {
        storage_types: vec![StorageType::Object],
        require_org_perimeter_rcp: false,
    })
}

fn lift_protect_audit_logging(stmt: &Stmt<'_>, rest: &[&CondEntry]) -> Option<ControlIntent> {
    const TRAIL: &[&str] = &[
        "cloudtrail:stoplogging",
        "cloudtrail:deletetrail",
        "cloudtrail:updatetrail",
        "cloudtrail:puteventselectors",
    ];
    const SINK: &[&str] = &["logs:deleteloggroup", "logs:deleteretentionpolicy"];
    const ORG: &[&str] = &["organizations:leaveorganization"];
    let actions = stmt.actions.as_ref()?;
    let known: Vec<&str> = TRAIL.iter().chain(SINK).chain(ORG).copied().collect();
    if !rest.is_empty() || !all_in(actions, &known) {
        return None;
    }
    let has = |set: &[&str]| actions.iter().any(|a| set.contains(&a.as_str()));
    let mut targets = Vec::new();
    if has(TRAIL) {
        targets.push(AuditTarget::CloudTrail);
    }
    if has(SINK) {
        targets.push(AuditTarget::AuditLogSink);
    }
    if has(ORG) {
        targets.push(AuditTarget::OrgMembership);
    }
    Some(ControlIntent::ProtectAuditLogging { targets })
}

fn lift_block_public_network(stmt: &Stmt<'_>, rest: &[&CondEntry]) -> Option<ControlIntent> {
    const IGW: &[&str] = &["ec2:createinternetgateway", "ec2:attachinternetgateway"];
    const EIP: &[&str] = &["ec2:allocateaddress", "ec2:associateaddress"];
    let actions = stmt.actions.as_ref()?;
    let known: Vec<&str> = IGW.iter().chain(EIP).copied().collect();
    if !rest.is_empty() || !all_in(actions, &known) {
        return None;
    }
    let has = |set: &[&str]| actions.iter().any(|a| set.contains(&a.as_str()));
    let mut targets = Vec::new();
    if has(EIP) {
        targets.push(PublicNetworkTarget::ComputeVm);
    }
    if has(IGW) {
        targets.push(PublicNetworkTarget::InternetGateway);
    }
    Some(ControlIntent::BlockPublicNetwork { targets })
}

fn lift_restrict_services(
    ctx: &Ctx<'_>,
    stmt: &Stmt<'_>,
    rest: &[&CondEntry],
) -> Option<ControlIntent> {
    if !rest.is_empty() {
        return None;
    }
    let (list, allow_list) = match (&stmt.actions, &stmt.not_actions) {
        (Some(a), None) => (a, false),
        (None, Some(n)) => (n, true),
        _ => return None,
    };
    let prefixes = service_wildcards(list)?;
    if let Some(schemas) = ctx.schemas
        && !prefixes
            .iter()
            .all(|p| schemas.aws.services.contains_key(p))
    {
        return None;
    }
    let services: Vec<String> = prefixes.into_iter().collect();
    Some(if allow_list {
        ControlIntent::RestrictServices {
            denied_services: Vec::new(),
            allowed_services: services,
        }
    } else {
        ControlIntent::RestrictServices {
            denied_services: services,
            allowed_services: Vec::new(),
        }
    })
}

fn lift_enforce_data_perimeter(
    ctx: &Ctx<'_>,
    stmt: &Stmt<'_>,
    rest: &[&CondEntry],
) -> Option<ControlIntent> {
    let mut org_ids: Option<BTreeSet<String>> = None;
    for c in rest {
        if c.op == "StringNotEqualsIfExists" && c.key.eq_ignore_ascii_case("aws:PrincipalOrgID") {
            let ids: BTreeSet<String> = string_list(&c.value)?.into_iter().collect();
            if ids.is_empty() || !ids.iter().all(|id| is_valid_aws_org_id(id)) {
                return None;
            }
            org_ids = Some(ids);
        } else if !(c.op == "BoolIfExists"
            && c.key.eq_ignore_ascii_case("aws:PrincipalIsAWSService")
            && is_false(&c.value))
        {
            return None;
        }
    }
    let org_ids = org_ids?;
    let prefixes = service_wildcards(stmt.actions.as_ref()?)?;
    if let Some(schemas) = ctx.schemas
        && !prefixes
            .iter()
            .all(|p| schemas.aws.rcp_supported_services.contains_key(p))
    {
        return None;
    }
    Some(ControlIntent::EnforceDataPerimeter {
        allowed_org_ids: org_ids.into_iter().collect(),
        allowed_domains: Vec::new(),
        services: prefixes.into_iter().collect(),
        require_secure_transport: false,
    })
}

// ---------------------------------------------------------------------------
// TypeScript rendering
// ---------------------------------------------------------------------------

fn target_kind(target_id: &str) -> AwsTargetKind {
    if target_id.starts_with("ou-") {
        AwsTargetKind::Ou
    } else if target_id.starts_with("r-") {
        AwsTargetKind::Root
    } else {
        AwsTargetKind::Account
    }
}

const fn target_kind_str(kind: AwsTargetKind) -> &'static str {
    match kind {
        AwsTargetKind::Root => "root",
        AwsTargetKind::Ou => "ou",
        AwsTargetKind::Account => "account",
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

fn ts_key(key: &str) -> String {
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

/// DSL builder options for `intent`: the canonical camelCase JSON minus `kind`, empty lists,
/// and `false` flags whose DSL default is already `false`.
fn control_options(intent: &ControlIntent) -> Value {
    let Ok(Value::Object(mut map)) = serde_json::to_value(intent) else {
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

fn render_ts(
    inputs: &[AwsImportInput],
    plan: &ImportPlan,
    opts: &ImportOptions,
    aws_org_id: Option<&str>,
) -> String {
    let has_controls = plan
        .policies
        .iter()
        .any(|p| matches!(p.mapping, Mapping::Control(_)));
    let has_hatches = plan
        .policies
        .iter()
        .any(|p| matches!(p.mapping, Mapping::Hatch { .. }));

    let mut out = String::new();
    out.push_str("// Generated by `poly import` from legacy AWS Organizations policies:\n");
    for input in inputs {
        let clean = sanitize_comment(&input.name);
        let _ = writeln!(out, "//   - {clean} ({})", policy_kind(input.is_rcp));
    }
    out.push_str(
        "// Review before applying: lifted portable controls may lower to broader IAM statements than\n\
         // the source, and `poly compile` injects `org.breakGlass` exclusions into every SCP `Deny`.\n",
    );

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

    // Org graph.
    out.push_str("export const org = defineOrg({\n");
    if let Some(id) = aws_org_id {
        let _ = writeln!(out, "  awsOrgId: {},", ts_string(id));
    }
    let arns = Value::Array(
        opts.break_glass_arns
            .iter()
            .map(|a| Value::String(a.clone()))
            .collect(),
    );
    let _ = writeln!(
        out,
        "  breakGlass: {{\n    awsPrincipalArns: {},\n  }},",
        ts_literal(&arns, 4)
    );
    let _ = writeln!(
        out,
        "  scopes: {{\n    {}: {{\n      aws: [{{ kind: {}, id: {} }}],\n    }},\n  }},",
        ts_key(&opts.target_scope),
        ts_string(target_kind_str(target_kind(&opts.target_id))),
        ts_string(&opts.target_id)
    );
    out.push_str("});\n\n");

    let scope_ref = if is_identifier(&opts.target_scope) {
        format!("org.scopes.{}", opts.target_scope)
    } else {
        format!("org.scopes[{}]", ts_string(&opts.target_scope))
    };

    out.push_str("export default definePolicySet({\n  org,\n");
    if plan.policies.is_empty() {
        out.push_str("  policies: [],\n");
    } else {
        out.push_str("  policies: [\n");
        for p in &plan.policies {
            render_policy(&mut out, p, &scope_ref);
        }
        out.push_str("  ],\n");
    }
    out.push_str("});\n");
    out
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

fn render_policy(out: &mut String, p: &PlannedPolicy, scope_ref: &str) {
    let _ = writeln!(out, "    policy({})", ts_string(&p.id));
    let _ = writeln!(out, "      .description({})", ts_string(&p.description));
    let _ = writeln!(out, "      .in({scope_ref})");
    out.push_str("      .clouds(\"aws\")\n");
    match &p.mapping {
        Mapping::Control(intent) => {
            if intent_fidelity(intent, Cloud::Aws).0 == Fidelity::PreventivePartial {
                out.push_str("      .onPartial(\"allow_with_warning\")\n");
            }
            let _ = writeln!(
                out,
                "      .prevent(controls.{}({})),",
                camel_case(intent.slug()),
                ts_literal(&control_options(intent), 6)
            );
        }
        Mapping::Hatch { rcp, statement } => {
            let mut options = Map::new();
            options.insert(
                "statements".to_owned(),
                Value::Array(vec![statement.clone()]),
            );
            let builder = if *rcp { "awsRcp" } else { "awsScp" };
            let _ = writeln!(
                out,
                "      .escapeHatch(\"aws\", escapeHatch.{builder}({})),",
                ts_literal(&Value::Object(options), 6)
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Report formatters
// ---------------------------------------------------------------------------

fn severity_counts(report: &ImportReport) -> (usize, usize, usize) {
    let count = |s: FindingSeverity| report.findings.iter().filter(|f| f.severity == s).count();
    (
        count(FindingSeverity::Error),
        count(FindingSeverity::Warning),
        count(FindingSeverity::Info),
    )
}

fn mapping_label(mapping: &ImportMappingKind) -> String {
    match mapping {
        ImportMappingKind::PortableControl { slug } => format!("portable control `{slug}`"),
        ImportMappingKind::EscapeHatch { kind } => format!("escape hatch `{kind}`"),
    }
}

fn headline(report: &ImportReport) -> String {
    let (errors, warnings, infos) = severity_counts(report);
    let lifted = report
        .policies
        .iter()
        .filter(|p| matches!(p.mapping, ImportMappingKind::PortableControl { .. }))
        .count();
    let hatches = report.policies.len() - lifted;
    format!(
        "{} document(s), {} policy(ies) ({lifted} lifted, {hatches} escape hatch(es)), {errors} error(s), {warnings} warning(s), {infos} info",
        report.documents.len(),
        report.policies.len()
    )
}

/// Human-readable plain-text audit report.
pub fn format_import_text(report: &ImportReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "poly import: {}", headline(report));
    let _ = writeln!(
        out,
        "bytes: {} raw -> {} minified",
        report.total_raw_bytes, report.total_compact_bytes
    );

    out.push_str("\nDocuments:\n");
    if report.documents.is_empty() {
        out.push_str("  (none)\n");
    }
    for d in &report.documents {
        let _ = writeln!(
            out,
            "  {} [{}] {} B raw -> {} B minified / {} B quota ({}%), {} statement(s), {} deny, {} lifted, {} escape hatch(es)",
            d.name,
            policy_kind(d.is_rcp),
            d.raw_bytes,
            d.compact_bytes,
            d.max_bytes,
            d.utilization_pct,
            d.statement_count,
            d.deny_count,
            d.lifted_controls,
            d.escape_hatches
        );
    }

    out.push_str("\nPolicies:\n");
    if report.policies.is_empty() {
        out.push_str("  (none)\n");
    }
    for p in &report.policies {
        let _ = writeln!(
            out,
            "  {} <- {} `{}`: {}",
            p.id,
            p.source_document,
            p.source_sid,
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
            f.document,
            f.sid
                .as_deref()
                .map(|s| format!("#{s}"))
                .unwrap_or_default(),
            f.message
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
pub fn format_import_markdown(report: &ImportReport) -> String {
    let mut out = String::new();
    out.push_str("# Poly AWS import report\n\n");
    let _ = writeln!(out, "{}.\n", headline(report));
    let _ = writeln!(
        out,
        "Total: {} bytes raw, {} bytes minified.\n",
        report.total_raw_bytes, report.total_compact_bytes
    );

    out.push_str("## Documents\n\n");
    if report.documents.is_empty() {
        out.push_str("_No documents._\n\n");
    } else {
        out.push_str("| Document | Type | Raw bytes | Minified bytes | Quota | Utilization | Statements | Deny | Lifted | Escape hatches |\n");
        out.push_str("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|\n");
        for d in &report.documents {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {}% | {} | {} | {} | {} |",
                md_cell(&d.name),
                policy_kind(d.is_rcp),
                d.raw_bytes,
                d.compact_bytes,
                d.max_bytes,
                d.utilization_pct,
                d.statement_count,
                d.deny_count,
                d.lifted_controls,
                d.escape_hatches
            );
        }
        out.push('\n');
    }

    out.push_str("## Policies\n\n");
    if report.policies.is_empty() {
        out.push_str("_No policies generated._\n\n");
    } else {
        out.push_str("| Policy | Source document | Source Sid | Mapping |\n");
        out.push_str("|---|---|---|---|\n");
        for p in &report.policies {
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} |",
                md_cell(&p.id),
                md_cell(&p.source_document),
                md_cell(&p.source_sid),
                md_cell(&mapping_label(&p.mapping))
            );
        }
        out.push('\n');
    }

    out.push_str("## Findings\n\n");
    if report.findings.is_empty() {
        out.push_str("_No findings._\n");
    } else {
        out.push_str("| Severity | Kind | Document | Sid | Message | Remediation |\n");
        out.push_str("|---|---|---|---|---|---|\n");
        for f in &report.findings {
            let _ = writeln!(
                out,
                "| {} | `{}` | {} | {} | {} | {} |",
                f.severity.as_str(),
                f.kind.as_str(),
                md_cell(&f.document),
                md_cell(f.sid.as_deref().unwrap_or("")),
                md_cell(&f.message),
                md_cell(f.remediation.as_deref().unwrap_or(""))
            );
        }
    }
    out
}

/// Pretty-printed JSON audit report (`ImportReport` serialized with camelCase fields).
pub fn format_import_json(report: &ImportReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_default()
}
