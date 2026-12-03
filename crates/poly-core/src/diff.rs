//! Semantic `PolicyBundle` diffing (`poly diff`, ticket `v0.3-01`).
//!
//! Pure, deterministic, Sans-IO comparison of two compiled `PolicyBundle`s:
//! `diff_bundles(old, new) -> BundleDiff`, plus text and Markdown renderers for
//! terminals and PR comments.
//!
//! Every collection is keyed by `logical_id` (coverage by `policy_id/cloud/scope`)
//! and emitted in sorted key order, so identical inputs always yield byte-identical
//! `BundleDiff`, text, Markdown, and JSON output.
//!
//! Behavioral flips are not computed here (`poly-core` does not depend on
//! `poly-sim`); callers that simulate conformance suites against both bundles
//! attach them with [`BundleDiff::with_behavior_flips`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use poly_ir::{
    AwsPolicyAttachment, AwsPolicyDoc, AwsPolicyType, AzureAssignment, AzureCustomDefinition,
    AzureEnforcementMode, AzureExemption, AzureInitiative, AzureInitiativeMember, AzurePolicyRef,
    Cloud, CoverageEntry, ExpectedDecision, GcpActionType, GcpCustomConstraint, GcpOrgPolicy,
    GcpOrgPolicyRule, PolicyBundle,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// AWS Organizations maximum SCP/RCP document size in bytes.
pub const AWS_POLICY_BYTE_BUDGET: usize = 5120;

/// Text emitted by [`format_diff_text`] when nothing changed.
pub const NO_CHANGES_TEXT: &str = "No policy changes.";

// ---------------------------------------------------------------------------
// Diff model
// ---------------------------------------------------------------------------

/// How one keyed artifact changed between the old and new bundle.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Added,
    Removed,
    Modified,
}

impl ChangeKind {
    /// Single-character marker used by the text and Markdown renderers.
    pub const fn marker(self) -> char {
        match self {
            Self::Added => '+',
            Self::Removed => '-',
            Self::Modified => '~',
        }
    }

    /// Lowercase label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }
}

/// Complete semantic diff between two compiled `PolicyBundle`s.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BundleDiff {
    /// True if any artifact, attachment, policy, or coverage entry changed.
    pub has_changes: bool,
    pub summary: DiffSummary,
    pub aws: AwsDiff,
    pub azure: AzureDiff,
    pub gcp: GcpDiff,
    /// Coverage entries keyed by `policy_id/cloud/scope` (ignores `generatedAtUtc`).
    pub coverage: Vec<ChangeEntry>,
    /// Simulation outcome flips attached by the caller (empty from [`diff_bundles`]).
    pub behavior_flips: Vec<BehaviorFlip>,
}

/// Aggregate counts across every cloud artifact collection.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiffSummary {
    pub added: usize,
    pub removed: usize,
    pub modified: usize,
    /// Number of coverage entries that were added, removed, or modified.
    pub coverage_changed: usize,
    /// Net change in AWS SCP + RCP document bytes.
    pub aws_byte_delta: isize,
}

/// Generic keyed change record with one-line old/new summaries and field-level notes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeEntry {
    pub logical_id: String,
    pub kind: ChangeKind,
    pub old_summary: Option<String>,
    pub new_summary: Option<String>,
    /// Human-readable field-level changes (only populated for `Modified`).
    pub changes: Vec<String>,
}

/// AWS SCP/RCP/attachment changes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AwsDiff {
    pub scps: Vec<AwsPolicyDiff>,
    pub rcps: Vec<AwsPolicyDiff>,
    pub attachments: Vec<ChangeEntry>,
}

/// Statement-level diff of one AWS SCP or RCP document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AwsPolicyDiff {
    pub logical_id: String,
    pub name: String,
    pub kind: ChangeKind,
    pub old_bytes: Option<usize>,
    pub new_bytes: Option<usize>,
    pub byte_delta: isize,
    pub added_sids: Vec<String>,
    pub removed_sids: Vec<String>,
    pub modified_sids: Vec<String>,
    /// Non-statement metadata changes (name, description, sources, malformed JSON, ...).
    pub changes: Vec<String>,
}

/// Azure definition/initiative/assignment/exemption changes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AzureDiff {
    pub custom_definitions: Vec<ChangeEntry>,
    pub initiatives: Vec<AzureInitiativeDiff>,
    pub assignments: Vec<ChangeEntry>,
    pub exemptions: Vec<ChangeEntry>,
}

/// Member-level diff of one Azure Policy Initiative, keyed by `referenceId`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AzureInitiativeDiff {
    pub logical_id: String,
    pub name: String,
    pub kind: ChangeKind,
    pub added_members: Vec<String>,
    pub removed_members: Vec<String>,
    pub modified_members: Vec<String>,
    pub changes: Vec<String>,
}

/// GCP custom constraint and Org Policy changes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcpDiff {
    pub custom_constraints: Vec<ChangeEntry>,
    pub org_policies: Vec<GcpOrgPolicyDiff>,
}

/// Rule-level diff of one GCP Org Policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GcpOrgPolicyDiff {
    pub logical_id: String,
    pub parent_target: String,
    pub constraint_name: String,
    pub kind: ChangeKind,
    pub old_summary: Option<String>,
    pub new_summary: Option<String>,
    pub changes: Vec<String>,
}

/// One conformance vector whose simulated decision differs between old and new bundles.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BehaviorFlip {
    pub suite: String,
    pub vector_id: String,
    pub cloud: Cloud,
    pub old_decision: ExpectedDecision,
    pub new_decision: ExpectedDecision,
    pub expected: ExpectedDecision,
    /// True when the old bundle met `expected` and the new one does not
    /// (including `deny -> allow` on a deny vector).
    pub regression: bool,
}

impl BehaviorFlip {
    /// Build a flip record, deriving `regression` via [`is_regression`].
    pub fn new(
        suite: impl Into<String>,
        vector_id: impl Into<String>,
        cloud: Cloud,
        expected: ExpectedDecision,
        old_decision: ExpectedDecision,
        new_decision: ExpectedDecision,
    ) -> Self {
        Self {
            suite: suite.into(),
            vector_id: vector_id.into(),
            cloud,
            old_decision,
            new_decision,
            expected,
            regression: is_regression(expected, old_decision, new_decision),
        }
    }
}

/// True when a decision change breaks a previously passing vector or opens a deny vector.
pub fn is_regression(
    expected: ExpectedDecision,
    old_decision: ExpectedDecision,
    new_decision: ExpectedDecision,
) -> bool {
    let broke_passing = old_decision == expected && new_decision != expected;
    let opened_deny = expected == ExpectedDecision::Deny
        && old_decision == ExpectedDecision::Deny
        && new_decision == ExpectedDecision::Allow;
    broke_passing || opened_deny
}

impl BundleDiff {
    /// Attach simulated behavior flips, sorted by `(suite, vectorId, cloud)` for determinism.
    #[must_use]
    pub fn with_behavior_flips(mut self, mut flips: Vec<BehaviorFlip>) -> Self {
        flips.sort_by(|a, b| {
            (&a.suite, &a.vector_id, a.cloud).cmp(&(&b.suite, &b.vector_id, b.cloud))
        });
        self.behavior_flips = flips;
        self
    }

    /// Number of attached flips flagged as regressions.
    pub fn regression_count(&self) -> usize {
        self.behavior_flips.iter().filter(|f| f.regression).count()
    }
}

// ---------------------------------------------------------------------------
// Diff engine
// ---------------------------------------------------------------------------

/// Semantically diff two compiled bundles. Pure and deterministic.
pub fn diff_bundles(old: &PolicyBundle, new: &PolicyBundle) -> BundleDiff {
    let aws = AwsDiff {
        scps: diff_keyed(
            &old.aws.scps,
            &new.aws.scps,
            |p| &p.logical_id,
            aws_policy_diff,
        ),
        rcps: diff_keyed(
            &old.aws.rcps,
            &new.aws.rcps,
            |p| &p.logical_id,
            aws_policy_diff,
        ),
        attachments: diff_entries(
            &old.aws.attachments,
            &new.aws.attachments,
            |a| &a.logical_id,
            summarize_attachment,
            attachment_changes,
        ),
    };
    let azure = AzureDiff {
        custom_definitions: diff_entries(
            &old.azure.custom_definitions,
            &new.azure.custom_definitions,
            |d| &d.logical_id,
            summarize_definition,
            definition_changes,
        ),
        initiatives: diff_keyed(
            &old.azure.initiatives,
            &new.azure.initiatives,
            |i| &i.logical_id,
            initiative_diff,
        ),
        assignments: diff_entries(
            &old.azure.assignments,
            &new.azure.assignments,
            |a| &a.logical_id,
            summarize_assignment,
            assignment_changes,
        ),
        exemptions: diff_entries(
            &old.azure.exemptions,
            &new.azure.exemptions,
            |e| &e.logical_id,
            summarize_exemption,
            exemption_changes,
        ),
    };
    let gcp = GcpDiff {
        custom_constraints: diff_entries(
            &old.gcp.custom_constraints,
            &new.gcp.custom_constraints,
            |c| &c.logical_id,
            summarize_constraint,
            constraint_changes,
        ),
        org_policies: diff_keyed(
            &old.gcp.org_policies,
            &new.gcp.org_policies,
            |p| &p.logical_id,
            org_policy_diff,
        ),
    };
    let old_cov = coverage_map(&old.coverage.entries);
    let new_cov = coverage_map(&new.coverage.entries);
    let coverage = diff_maps(
        &borrow_keys(&old_cov),
        &borrow_keys(&new_cov),
        |key, o, n| entry_diff(key, o, n, summarize_coverage, coverage_changes),
    );

    let mut kinds: Vec<ChangeKind> = Vec::new();
    kinds.extend(aws.scps.iter().map(|d| d.kind));
    kinds.extend(aws.rcps.iter().map(|d| d.kind));
    kinds.extend(aws.attachments.iter().map(|d| d.kind));
    kinds.extend(azure.custom_definitions.iter().map(|d| d.kind));
    kinds.extend(azure.initiatives.iter().map(|d| d.kind));
    kinds.extend(azure.assignments.iter().map(|d| d.kind));
    kinds.extend(azure.exemptions.iter().map(|d| d.kind));
    kinds.extend(gcp.custom_constraints.iter().map(|d| d.kind));
    kinds.extend(gcp.org_policies.iter().map(|d| d.kind));

    let aws_byte_delta = aws
        .scps
        .iter()
        .chain(aws.rcps.iter())
        .fold(0_isize, |acc, d| acc.saturating_add(d.byte_delta));
    let summary = DiffSummary {
        added: kinds.iter().filter(|k| **k == ChangeKind::Added).count(),
        removed: kinds.iter().filter(|k| **k == ChangeKind::Removed).count(),
        modified: kinds.iter().filter(|k| **k == ChangeKind::Modified).count(),
        coverage_changed: coverage.len(),
        aws_byte_delta,
    };
    let has_changes = !kinds.is_empty() || !coverage.is_empty();

    BundleDiff {
        has_changes,
        summary,
        aws,
        azure,
        gcp,
        coverage,
        behavior_flips: Vec::new(),
    }
}

/// Index items by key; on duplicate keys the first occurrence wins (deterministic).
fn index_by<T>(items: &[T], key: impl Fn(&T) -> &String) -> BTreeMap<&str, &T> {
    let mut map = BTreeMap::new();
    for item in items {
        map.entry(key(item).as_str()).or_insert(item);
    }
    map
}

/// Walk the sorted union of keys and produce one diff per added/removed/changed item.
fn diff_maps<T: PartialEq, D>(
    old: &BTreeMap<&str, &T>,
    new: &BTreeMap<&str, &T>,
    mut make: impl FnMut(&str, Option<&T>, Option<&T>) -> D,
) -> Vec<D> {
    let keys: BTreeSet<&str> = old.keys().chain(new.keys()).copied().collect();
    let mut out = Vec::new();
    for key in keys {
        let o = old.get(key).copied();
        let n = new.get(key).copied();
        let changed = match (o, n) {
            (Some(a), Some(b)) => a != b,
            _ => true,
        };
        if changed {
            out.push(make(key, o, n));
        }
    }
    out
}

fn diff_keyed<T: PartialEq, D>(
    old: &[T],
    new: &[T],
    key: impl Fn(&T) -> &String,
    make: impl Fn(&str, Option<&T>, Option<&T>) -> D,
) -> Vec<D> {
    diff_maps(&index_by(old, &key), &index_by(new, &key), make)
}

fn diff_entries<T: PartialEq>(
    old: &[T],
    new: &[T],
    key: impl Fn(&T) -> &String,
    summarize: fn(&T) -> String,
    changes: fn(&T, &T) -> Vec<String>,
) -> Vec<ChangeEntry> {
    diff_keyed(old, new, key, |k, o, n| {
        entry_diff(k, o, n, summarize, changes)
    })
}

fn kind_of<T>(old: Option<&T>, new: Option<&T>) -> ChangeKind {
    match (old, new) {
        (None, _) => ChangeKind::Added,
        (_, None) => ChangeKind::Removed,
        _ => ChangeKind::Modified,
    }
}

fn entry_diff<T>(
    key: &str,
    old: Option<&T>,
    new: Option<&T>,
    summarize: fn(&T) -> String,
    changes: fn(&T, &T) -> Vec<String>,
) -> ChangeEntry {
    ChangeEntry {
        logical_id: key.to_owned(),
        kind: kind_of(old, new),
        old_summary: old.map(summarize),
        new_summary: new.map(summarize),
        changes: match (old, new) {
            (Some(o), Some(n)) => changes(o, n),
            _ => Vec::new(),
        },
    }
}

/// Push a `field: old -> new` note when two displayable values differ.
fn note<V: PartialEq + ?Sized>(
    out: &mut Vec<String>,
    field: &str,
    old: &V,
    new: &V,
    show: impl Fn(&V) -> String,
) {
    if old != new {
        out.push(format!("{field}: {} -> {}", show(old), show(new)));
    }
}

/// Push a `field changed` note for values too large to inline.
fn note_opaque<V: PartialEq + ?Sized>(out: &mut Vec<String>, field: &str, old: &V, new: &V) {
    if old != new {
        out.push(format!("{field} changed"));
    }
}

fn quoted(s: &String) -> String {
    format!("{s:?}")
}

fn list(values: &[String]) -> String {
    format!("[{}]", values.join(", "))
}

fn signed_delta(old: usize, new: usize) -> isize {
    let o = isize::try_from(old).unwrap_or(isize::MAX);
    let n = isize::try_from(new).unwrap_or(isize::MAX);
    n.saturating_sub(o)
}

// --- AWS -------------------------------------------------------------------

fn aws_policy_type_str(t: AwsPolicyType) -> &'static str {
    match t {
        AwsPolicyType::ServiceControlPolicy => "SCP",
        AwsPolicyType::ResourceControlPolicy => "RCP",
    }
}

/// Parse an IAM policy document into `Sid -> statement`, tolerating malformed JSON.
///
/// Statements without a string `Sid` are keyed `#<index>`; duplicate Sids are
/// disambiguated as `<Sid>#<index>`. Returns `None` if the document is not a JSON
/// object with a `Statement` array/object.
fn statements_by_sid(document_json: &str) -> Option<BTreeMap<String, Value>> {
    let doc: Value = serde_json::from_str(document_json).ok()?;
    let statements: Vec<Value> = match doc.get("Statement")? {
        Value::Array(items) => items.clone(),
        single @ Value::Object(_) => vec![single.clone()],
        _ => return None,
    };
    let mut map = BTreeMap::new();
    for (index, stmt) in statements.into_iter().enumerate() {
        let key = match stmt.get("Sid").and_then(Value::as_str) {
            Some(sid) if !map.contains_key(sid) => sid.to_owned(),
            Some(sid) => format!("{sid}#{index}"),
            None => format!("#{index}"),
        };
        map.insert(key, stmt);
    }
    Some(map)
}

fn aws_policy_diff(
    key: &str,
    old: Option<&AwsPolicyDoc>,
    new: Option<&AwsPolicyDoc>,
) -> AwsPolicyDiff {
    let mut changes = Vec::new();
    let parse = |doc: Option<&AwsPolicyDoc>, changes: &mut Vec<String>, side: &str| match doc {
        None => BTreeMap::new(),
        Some(d) => statements_by_sid(&d.document_json).unwrap_or_else(|| {
            changes.push(format!("{side} documentJson is not a parseable IAM policy"));
            BTreeMap::new()
        }),
    };
    let old_stmts = parse(old, &mut changes, "old");
    let new_stmts = parse(new, &mut changes, "new");

    let mut added_sids = Vec::new();
    let mut removed_sids = Vec::new();
    let mut modified_sids = Vec::new();
    let sids: BTreeSet<&String> = old_stmts.keys().chain(new_stmts.keys()).collect();
    for sid in sids {
        match (old_stmts.get(sid), new_stmts.get(sid)) {
            (None, Some(_)) => added_sids.push(sid.clone()),
            (Some(_), None) => removed_sids.push(sid.clone()),
            (Some(a), Some(b)) if a != b => modified_sids.push(sid.clone()),
            _ => {}
        }
    }

    if let (Some(o), Some(n)) = (old, new) {
        note(&mut changes, "name", &o.name, &n.name, quoted);
        note(
            &mut changes,
            "description",
            &o.description,
            &n.description,
            quoted,
        );
        note(
            &mut changes,
            "policyType",
            &o.policy_type,
            &n.policy_type,
            |t| aws_policy_type_str(*t).to_owned(),
        );
        note(
            &mut changes,
            "sourcePolicyIds",
            &o.source_policy_ids,
            &n.source_policy_ids,
            |v| list(v),
        );
        let stmt_level_unchanged =
            added_sids.is_empty() && removed_sids.is_empty() && modified_sids.is_empty();
        if stmt_level_unchanged && o.document_json != n.document_json {
            changes.push("documentJson changed (no statement-level difference)".to_owned());
        }
    }

    let old_bytes = old.map(|d| d.byte_len);
    let new_bytes = new.map(|d| d.byte_len);
    AwsPolicyDiff {
        logical_id: key.to_owned(),
        name: new.or(old).map(|d| d.name.clone()).unwrap_or_default(),
        kind: kind_of(old, new),
        old_bytes,
        new_bytes,
        byte_delta: signed_delta(old_bytes.unwrap_or(0), new_bytes.unwrap_or(0)),
        added_sids,
        removed_sids,
        modified_sids,
        changes,
    }
}

fn summarize_attachment(a: &AwsPolicyAttachment) -> String {
    format!(
        "{} -> {} ({})",
        a.policy_logical_id,
        a.target_id,
        aws_policy_type_str(a.policy_type)
    )
}

fn attachment_changes(o: &AwsPolicyAttachment, n: &AwsPolicyAttachment) -> Vec<String> {
    let mut out = Vec::new();
    note(
        &mut out,
        "policyLogicalId",
        &o.policy_logical_id,
        &n.policy_logical_id,
        quoted,
    );
    note(&mut out, "targetId", &o.target_id, &n.target_id, quoted);
    note(
        &mut out,
        "policyType",
        &o.policy_type,
        &n.policy_type,
        |t| aws_policy_type_str(*t).to_owned(),
    );
    out
}

// --- Azure -----------------------------------------------------------------

fn policy_ref_str(r: &AzurePolicyRef) -> String {
    match r {
        AzurePolicyRef::Builtin { guid, .. } => format!("builtin:{guid}"),
        AzurePolicyRef::Custom { logical_id } => format!("custom:{logical_id}"),
        AzurePolicyRef::Initiative { logical_id } => format!("initiative:{logical_id}"),
    }
}

fn enforcement_str(m: AzureEnforcementMode) -> &'static str {
    match m {
        AzureEnforcementMode::Default => "Default",
        AzureEnforcementMode::DoNotEnforce => "DoNotEnforce",
    }
}

fn summarize_definition(d: &AzureCustomDefinition) -> String {
    format!(
        "{} [mode {}] @ {}",
        d.display_name, d.mode, d.management_group_id
    )
}

fn definition_changes(o: &AzureCustomDefinition, n: &AzureCustomDefinition) -> Vec<String> {
    let mut out = Vec::new();
    note(&mut out, "name", &o.name, &n.name, quoted);
    note(
        &mut out,
        "displayName",
        &o.display_name,
        &n.display_name,
        quoted,
    );
    note(
        &mut out,
        "description",
        &o.description,
        &n.description,
        quoted,
    );
    note(&mut out, "mode", &o.mode, &n.mode, quoted);
    note(
        &mut out,
        "managementGroupId",
        &o.management_group_id,
        &n.management_group_id,
        quoted,
    );
    note_opaque(&mut out, "policyRule", &o.policy_rule, &n.policy_rule);
    note_opaque(&mut out, "parameters", &o.parameters, &n.parameters);
    note(
        &mut out,
        "sourcePolicyId",
        &o.source_policy_id,
        &n.source_policy_id,
        quoted,
    );
    out
}

fn member_key(m: &AzureInitiativeMember) -> &String {
    &m.reference_id
}

fn initiative_diff(
    key: &str,
    old: Option<&AzureInitiative>,
    new: Option<&AzureInitiative>,
) -> AzureInitiativeDiff {
    let empty: &[AzureInitiativeMember] = &[];
    let old_members = index_by(old.map_or(empty, |i| i.members.as_slice()), member_key);
    let new_members = index_by(new.map_or(empty, |i| i.members.as_slice()), member_key);
    let mut added_members = Vec::new();
    let mut removed_members = Vec::new();
    let mut modified_members = Vec::new();
    for member in diff_maps(&old_members, &new_members, |k, o, n| {
        (k.to_owned(), kind_of(o, n))
    }) {
        match member.1 {
            ChangeKind::Added => added_members.push(member.0),
            ChangeKind::Removed => removed_members.push(member.0),
            ChangeKind::Modified => modified_members.push(member.0),
        }
    }

    let mut changes = Vec::new();
    if let (Some(o), Some(n)) = (old, new) {
        note(&mut changes, "name", &o.name, &n.name, quoted);
        note(
            &mut changes,
            "displayName",
            &o.display_name,
            &n.display_name,
            quoted,
        );
        note(
            &mut changes,
            "description",
            &o.description,
            &n.description,
            quoted,
        );
        note(
            &mut changes,
            "managementGroupId",
            &o.management_group_id,
            &n.management_group_id,
            quoted,
        );
        note(
            &mut changes,
            "sourcePolicyIds",
            &o.source_policy_ids,
            &n.source_policy_ids,
            |v| list(v),
        );
        let member_ids = |i: &AzureInitiative| -> Vec<String> {
            i.members.iter().map(|m| m.reference_id.clone()).collect()
        };
        let set_unchanged =
            added_members.is_empty() && removed_members.is_empty() && modified_members.is_empty();
        if set_unchanged && o.members != n.members {
            note(
                &mut changes,
                "memberOrder",
                &member_ids(o),
                &member_ids(n),
                |v| list(v),
            );
        }
    }

    AzureInitiativeDiff {
        logical_id: key.to_owned(),
        name: new.or(old).map(|i| i.name.clone()).unwrap_or_default(),
        kind: kind_of(old, new),
        added_members,
        removed_members,
        modified_members,
        changes,
    }
}

fn summarize_assignment(a: &AzureAssignment) -> String {
    format!(
        "{} @ {} [{}]",
        policy_ref_str(&a.policy_ref),
        a.scope_id,
        enforcement_str(a.enforcement_mode)
    )
}

fn assignment_changes(o: &AzureAssignment, n: &AzureAssignment) -> Vec<String> {
    let mut out = Vec::new();
    note(&mut out, "name", &o.name, &n.name, quoted);
    note(
        &mut out,
        "displayName",
        &o.display_name,
        &n.display_name,
        quoted,
    );
    note(&mut out, "scopeId", &o.scope_id, &n.scope_id, quoted);
    note(
        &mut out,
        "policyRef",
        &o.policy_ref,
        &n.policy_ref,
        policy_ref_str,
    );
    note(
        &mut out,
        "enforcementMode",
        &o.enforcement_mode,
        &n.enforcement_mode,
        |m| enforcement_str(*m).to_owned(),
    );
    note_opaque(
        &mut out,
        "parameterValues",
        &o.parameter_values,
        &n.parameter_values,
    );
    note(
        &mut out,
        "sourcePolicyIds",
        &o.source_policy_ids,
        &n.source_policy_ids,
        |v| list(v),
    );
    out
}

fn exemption_members(ids: &[String]) -> String {
    if ids.is_empty() {
        "all members".to_owned()
    } else {
        format!("members {}", list(ids))
    }
}

fn summarize_exemption(e: &AzureExemption) -> String {
    format!(
        "{} @ {} until {} ({}, {})",
        e.assignment_logical_id,
        e.scope_id,
        e.expires_on,
        e.category,
        exemption_members(&e.policy_definition_reference_ids)
    )
}

fn exemption_changes(o: &AzureExemption, n: &AzureExemption) -> Vec<String> {
    let mut out = Vec::new();
    note(&mut out, "name", &o.name, &n.name, quoted);
    note(&mut out, "scopeId", &o.scope_id, &n.scope_id, quoted);
    note(
        &mut out,
        "assignmentLogicalId",
        &o.assignment_logical_id,
        &n.assignment_logical_id,
        quoted,
    );
    note(&mut out, "category", &o.category, &n.category, quoted);
    note(&mut out, "expiresOn", &o.expires_on, &n.expires_on, quoted);
    note(
        &mut out,
        "description",
        &o.description,
        &n.description,
        quoted,
    );
    note(&mut out, "waiverId", &o.waiver_id, &n.waiver_id, quoted);
    note(
        &mut out,
        "policyDefinitionReferenceIds",
        &o.policy_definition_reference_ids,
        &n.policy_definition_reference_ids,
        |v| exemption_members(v),
    );
    out
}

// --- GCP -------------------------------------------------------------------

fn action_str(a: GcpActionType) -> &'static str {
    match a {
        GcpActionType::Allow => "ALLOW",
        GcpActionType::Deny => "DENY",
    }
}

fn summarize_constraint(c: &GcpCustomConstraint) -> String {
    format!(
        "{} {} on {}: {}",
        action_str(c.action_type),
        list(&c.resource_types),
        list(&c.method_types),
        c.condition_cel
    )
}

fn constraint_changes(o: &GcpCustomConstraint, n: &GcpCustomConstraint) -> Vec<String> {
    let mut out = Vec::new();
    note(&mut out, "name", &o.name, &n.name, quoted);
    note(&mut out, "parentOrg", &o.parent_org, &n.parent_org, quoted);
    note(
        &mut out,
        "displayName",
        &o.display_name,
        &n.display_name,
        quoted,
    );
    note(
        &mut out,
        "description",
        &o.description,
        &n.description,
        quoted,
    );
    note(
        &mut out,
        "resourceTypes",
        &o.resource_types,
        &n.resource_types,
        |v| list(v),
    );
    note(
        &mut out,
        "methodTypes",
        &o.method_types,
        &n.method_types,
        |v| list(v),
    );
    note(
        &mut out,
        "actionType",
        &o.action_type,
        &n.action_type,
        |a| action_str(*a).to_owned(),
    );
    note(
        &mut out,
        "conditionCel",
        &o.condition_cel,
        &n.condition_cel,
        quoted,
    );
    note(
        &mut out,
        "sourcePolicyId",
        &o.source_policy_id,
        &n.source_policy_id,
        quoted,
    );
    out
}

/// One-line rendering of a GCP Org Policy rule (e.g. `enforce`, `allowed=[in:us-locations]`).
pub fn summarize_gcp_rule(rule: &GcpOrgPolicyRule) -> String {
    let mut parts = Vec::new();
    match rule.enforce {
        Some(true) => parts.push("enforce".to_owned()),
        Some(false) => parts.push("enforce=false".to_owned()),
        None => {}
    }
    if rule.deny_all == Some(true) {
        parts.push("deny_all".to_owned());
    } else if rule.deny_all == Some(false) {
        parts.push("deny_all=false".to_owned());
    }
    if rule.allow_all == Some(true) {
        parts.push("allow_all".to_owned());
    } else if rule.allow_all == Some(false) {
        parts.push("allow_all=false".to_owned());
    }
    if !rule.allowed_values.is_empty() {
        parts.push(format!("allowed={}", list(&rule.allowed_values)));
    }
    if !rule.denied_values.is_empty() {
        parts.push(format!("denied={}", list(&rule.denied_values)));
    }
    if parts.is_empty() {
        parts.push("(empty rule)".to_owned());
    }
    let mut out = parts.join(" ");
    if let Some(cel) = &rule.condition_cel {
        let _ = write!(out, " when {cel}");
    }
    out
}

fn summarize_org_policy(p: &GcpOrgPolicy) -> String {
    let mut out = if p.rules.is_empty() {
        "(no rules)".to_owned()
    } else {
        p.rules
            .iter()
            .map(summarize_gcp_rule)
            .collect::<Vec<_>>()
            .join("; ")
    };
    if p.inherit_from_parent {
        out.push_str(" +inherit");
    }
    if p.reset {
        out.push_str(" +reset");
    }
    out
}

fn org_policy_diff(
    key: &str,
    old: Option<&GcpOrgPolicy>,
    new: Option<&GcpOrgPolicy>,
) -> GcpOrgPolicyDiff {
    let mut changes = Vec::new();
    if let (Some(o), Some(n)) = (old, new) {
        note(
            &mut changes,
            "parentTarget",
            &o.parent_target,
            &n.parent_target,
            quoted,
        );
        note(
            &mut changes,
            "constraintName",
            &o.constraint_name,
            &n.constraint_name,
            quoted,
        );
        note(
            &mut changes,
            "inheritFromParent",
            &o.inherit_from_parent,
            &n.inherit_from_parent,
            |b| b.to_string(),
        );
        note(&mut changes, "reset", &o.reset, &n.reset, |b| b.to_string());
        if o.rules != n.rules {
            changes.push("rules changed".to_owned());
        }
        note(
            &mut changes,
            "sourcePolicyIds",
            &o.source_policy_ids,
            &n.source_policy_ids,
            |v| list(v),
        );
    }
    let current = new.or(old);
    GcpOrgPolicyDiff {
        logical_id: key.to_owned(),
        parent_target: current.map(|p| p.parent_target.clone()).unwrap_or_default(),
        constraint_name: current
            .map(|p| p.constraint_name.clone())
            .unwrap_or_default(),
        kind: kind_of(old, new),
        old_summary: old.map(summarize_org_policy),
        new_summary: new.map(summarize_org_policy),
        changes,
    }
}

// --- Coverage --------------------------------------------------------------

fn coverage_map(entries: &[CoverageEntry]) -> BTreeMap<String, &CoverageEntry> {
    let mut map = BTreeMap::new();
    for e in entries {
        map.entry(format!("{}/{}/{}", e.policy_id, e.cloud.as_str(), e.scope))
            .or_insert(e);
    }
    map
}

fn borrow_keys<'a>(
    m: &'a BTreeMap<String, &'a CoverageEntry>,
) -> BTreeMap<&'a str, &'a CoverageEntry> {
    m.iter().map(|(k, v)| (k.as_str(), *v)).collect()
}

fn json_str<T: Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        Ok(other) => other.to_string(),
        Err(_) => "?".to_owned(),
    }
}

fn summarize_coverage(e: &CoverageEntry) -> String {
    format!(
        "{} / {} -> {}",
        json_str(&e.status),
        json_str(&e.fidelity),
        list(&e.artifact_logical_ids)
    )
}

fn coverage_changes(o: &CoverageEntry, n: &CoverageEntry) -> Vec<String> {
    let mut out = Vec::new();
    note(&mut out, "status", &o.status, &n.status, json_str);
    note(&mut out, "fidelity", &o.fidelity, &n.fidelity, json_str);
    note(&mut out, "rationale", &o.rationale, &n.rationale, |r| {
        r.as_deref().unwrap_or("none").to_owned()
    });
    note(
        &mut out,
        "artifactLogicalIds",
        &o.artifact_logical_ids,
        &n.artifact_logical_ids,
        |v| list(v),
    );
    out
}

// ---------------------------------------------------------------------------
// Formatting helpers
// ---------------------------------------------------------------------------

/// `1240 -> "1,240"`.
fn thousands(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// `340 -> "+340B"`, `-12 -> "-12B"`, `0 -> "±0B"`.
fn signed_bytes(delta: isize) -> String {
    let magnitude = thousands(delta.unsigned_abs());
    match delta.signum() {
        1 => format!("+{magnitude}B"),
        -1 => format!("-{magnitude}B"),
        _ => "±0B".to_owned(),
    }
}

/// `1,240B -> 1,580B (+340B / 5,120B)`.
fn byte_change(d: &AwsPolicyDiff) -> String {
    let budget = thousands(AWS_POLICY_BYTE_BUDGET);
    let delta = signed_bytes(d.byte_delta);
    match (d.old_bytes, d.new_bytes) {
        (Some(o), Some(n)) => format!(
            "{}B -> {}B ({delta} / {budget}B)",
            thousands(o),
            thousands(n)
        ),
        (None, Some(n)) => format!("{}B ({delta} / {budget}B)", thousands(n)),
        (Some(o), None) => format!("{}B -> 0B ({delta})", thousands(o)),
        (None, None) => String::new(),
    }
}

fn decision_str(d: ExpectedDecision) -> &'static str {
    match d {
        ExpectedDecision::Allow => "allow",
        ExpectedDecision::Deny => "deny",
    }
}

fn summary_line(diff: &BundleDiff) -> String {
    let s = &diff.summary;
    format!(
        "{} added, {} removed, {} modified, {} coverage entries changed; AWS policy bytes {}",
        s.added,
        s.removed,
        s.modified,
        s.coverage_changed,
        signed_bytes(s.aws_byte_delta)
    )
}

// ---------------------------------------------------------------------------
// Text renderer
// ---------------------------------------------------------------------------

/// Clean human-readable terminal rendering of a `BundleDiff`.
pub fn format_diff_text(diff: &BundleDiff) -> String {
    let mut out = String::new();
    if diff.has_changes {
        let _ = writeln!(out, "Policy diff: {}", summary_line(diff));
        text_aws(&mut out, &diff.aws);
        text_azure(&mut out, &diff.azure);
        text_gcp(&mut out, &diff.gcp);
        if !diff.coverage.is_empty() {
            out.push_str("\nCoverage\n");
            text_entries(&mut out, &diff.coverage);
        }
    } else {
        out.push_str(NO_CHANGES_TEXT);
        out.push('\n');
    }
    text_flips(&mut out, diff);
    out
}

fn text_subsection(out: &mut String, title: &str, count: usize) {
    let _ = writeln!(out, "  {title} ({count})");
}

fn text_entries(out: &mut String, entries: &[ChangeEntry]) {
    for e in entries {
        let summary = match e.kind {
            ChangeKind::Removed => e.old_summary.as_deref(),
            _ => e.new_summary.as_deref(),
        }
        .unwrap_or_default();
        let _ = writeln!(out, "    {} {}  {summary}", e.kind.marker(), e.logical_id);
        for c in &e.changes {
            let _ = writeln!(out, "        {c}");
        }
    }
}

fn text_list(out: &mut String, marker: char, label: &str, items: &[String]) {
    for item in items {
        let _ = writeln!(out, "        {marker} {label} {item}");
    }
}

fn text_aws(out: &mut String, aws: &AwsDiff) {
    if aws.scps.is_empty() && aws.rcps.is_empty() && aws.attachments.is_empty() {
        return;
    }
    out.push_str("\nAWS\n");
    for (title, policies) in [("SCPs", &aws.scps), ("RCPs", &aws.rcps)] {
        if policies.is_empty() {
            continue;
        }
        text_subsection(out, title, policies.len());
        for p in policies {
            let _ = writeln!(
                out,
                "    {} {} ({})  {}",
                p.kind.marker(),
                p.logical_id,
                p.name,
                byte_change(p)
            );
            text_list(out, '+', "sid", &p.added_sids);
            text_list(out, '-', "sid", &p.removed_sids);
            text_list(out, '~', "sid", &p.modified_sids);
            for c in &p.changes {
                let _ = writeln!(out, "        {c}");
            }
        }
    }
    if !aws.attachments.is_empty() {
        text_subsection(out, "Attachments", aws.attachments.len());
        text_entries(out, &aws.attachments);
    }
}

fn text_azure(out: &mut String, azure: &AzureDiff) {
    if azure.custom_definitions.is_empty()
        && azure.initiatives.is_empty()
        && azure.assignments.is_empty()
        && azure.exemptions.is_empty()
    {
        return;
    }
    out.push_str("\nAzure\n");
    if !azure.custom_definitions.is_empty() {
        text_subsection(out, "Custom definitions", azure.custom_definitions.len());
        text_entries(out, &azure.custom_definitions);
    }
    if !azure.initiatives.is_empty() {
        text_subsection(out, "Initiatives", azure.initiatives.len());
        for i in &azure.initiatives {
            let _ = writeln!(out, "    {} {} ({})", i.kind.marker(), i.logical_id, i.name);
            text_list(out, '+', "member", &i.added_members);
            text_list(out, '-', "member", &i.removed_members);
            text_list(out, '~', "member", &i.modified_members);
            for c in &i.changes {
                let _ = writeln!(out, "        {c}");
            }
        }
    }
    if !azure.assignments.is_empty() {
        text_subsection(out, "Assignments", azure.assignments.len());
        text_entries(out, &azure.assignments);
    }
    if !azure.exemptions.is_empty() {
        text_subsection(out, "Exemptions", azure.exemptions.len());
        text_entries(out, &azure.exemptions);
    }
}

fn text_gcp(out: &mut String, gcp: &GcpDiff) {
    if gcp.custom_constraints.is_empty() && gcp.org_policies.is_empty() {
        return;
    }
    out.push_str("\nGCP\n");
    if !gcp.custom_constraints.is_empty() {
        text_subsection(out, "Custom constraints", gcp.custom_constraints.len());
        text_entries(out, &gcp.custom_constraints);
    }
    if !gcp.org_policies.is_empty() {
        text_subsection(out, "Org policies", gcp.org_policies.len());
        for p in &gcp.org_policies {
            let _ = writeln!(
                out,
                "    {} {}  {} @ {}",
                p.kind.marker(),
                p.logical_id,
                p.constraint_name,
                p.parent_target
            );
            if let (Some(s), ChangeKind::Modified) = (&p.old_summary, p.kind) {
                let _ = writeln!(out, "        old: {s}");
            }
            if let Some(s) = p.new_summary.as_ref().or(p.old_summary.as_ref()) {
                let label = if p.kind == ChangeKind::Modified {
                    "new"
                } else {
                    "rules"
                };
                let _ = writeln!(out, "        {label}: {s}");
            }
            for c in &p.changes {
                let _ = writeln!(out, "        {c}");
            }
        }
    }
}

fn text_flips(out: &mut String, diff: &BundleDiff) {
    if diff.behavior_flips.is_empty() {
        return;
    }
    let _ = writeln!(
        out,
        "\nBehavior flips ({}, {} regression{})",
        diff.behavior_flips.len(),
        diff.regression_count(),
        if diff.regression_count() == 1 {
            ""
        } else {
            "s"
        }
    );
    for f in &diff.behavior_flips {
        let tag = if f.regression {
            "! REGRESSION"
        } else {
            "  flip"
        };
        let _ = writeln!(
            out,
            "  {tag} {}/{} [{}] {} -> {} (expected {})",
            f.suite,
            f.vector_id,
            f.cloud.as_str(),
            decision_str(f.old_decision),
            decision_str(f.new_decision),
            decision_str(f.expected)
        );
    }
}

// ---------------------------------------------------------------------------
// Markdown renderer
// ---------------------------------------------------------------------------

/// Escape a value for a Markdown table cell.
fn cell(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace(['\r', '\n'], " ")
}

/// Inline-code cell content (backticks inside the value are replaced to keep the span intact).
fn code(s: &str) -> String {
    if s.is_empty() {
        String::new()
    } else {
        format!("`{}`", cell(&s.replace('`', "'")))
    }
}

fn md_items(marker: char, items: &[String]) -> Vec<String> {
    items
        .iter()
        .map(|i| format!("{marker}{}", code(i)))
        .collect()
}

fn md_details_open(out: &mut String, title: &str, count: usize) {
    let _ = writeln!(
        out,
        "<details open>\n<summary><b>{title}</b> ({count})</summary>\n"
    );
}

fn md_details_close(out: &mut String) {
    out.push_str("\n</details>\n\n");
}

/// PR-comment-ready Markdown rendering of a `BundleDiff`.
pub fn format_diff_markdown(diff: &BundleDiff) -> String {
    let mut out = String::from("## Poly policy diff\n\n");
    let s = &diff.summary;
    if diff.has_changes {
        out.push_str("| Added | Removed | Modified | Coverage changes | AWS bytes Δ |\n");
        out.push_str("|---:|---:|---:|---:|---:|\n");
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |\n",
            s.added,
            s.removed,
            s.modified,
            s.coverage_changed,
            signed_bytes(s.aws_byte_delta)
        );
    } else {
        let _ = writeln!(out, "{NO_CHANGES_TEXT}\n");
    }
    md_flips(&mut out, diff);
    if diff.has_changes {
        md_aws(&mut out, &diff.aws);
        md_azure(&mut out, &diff.azure);
        md_gcp(&mut out, &diff.gcp);
        if !diff.coverage.is_empty() {
            out.push_str("### Coverage\n\n");
            md_entry_table(&mut out, "Coverage entries", &diff.coverage);
        }
    }
    while out.ends_with("\n\n") {
        out.pop();
    }
    out
}

fn md_flips(out: &mut String, diff: &BundleDiff) {
    if diff.behavior_flips.is_empty() {
        return;
    }
    let regressions = diff.regression_count();
    let (alert, headline) = if regressions > 0 {
        (
            "WARNING",
            format!("**{regressions} behavioral regression(s)** detected"),
        )
    } else {
        (
            "NOTE",
            "Behavioral decisions changed (no regressions)".to_owned(),
        )
    };
    let _ = writeln!(
        out,
        "> [!{alert}]\n> {headline} across {} flipped conformance vector(s).\n",
        diff.behavior_flips.len()
    );
    out.push_str("| | Suite | Vector | Cloud | Old | New | Expected |\n");
    out.push_str("|---|---|---|---|---|---|---|\n");
    for f in &diff.behavior_flips {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {} |",
            if f.regression {
                "🚨 regression"
            } else {
                "flip"
            },
            code(&f.suite),
            code(&f.vector_id),
            f.cloud.as_str(),
            decision_str(f.old_decision),
            decision_str(f.new_decision),
            decision_str(f.expected)
        );
    }
    out.push('\n');
}

fn md_entry_table(out: &mut String, title: &str, entries: &[ChangeEntry]) {
    if entries.is_empty() {
        return;
    }
    md_details_open(out, title, entries.len());
    out.push_str("| | Logical ID | Old | New | Changes |\n|---|---|---|---|---|\n");
    for e in entries {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            e.kind.marker(),
            code(&e.logical_id),
            cell(e.old_summary.as_deref().unwrap_or_default()),
            cell(e.new_summary.as_deref().unwrap_or_default()),
            cell(&e.changes.join("; "))
        );
    }
    md_details_close(out);
}

fn md_aws(out: &mut String, aws: &AwsDiff) {
    if aws.scps.is_empty() && aws.rcps.is_empty() && aws.attachments.is_empty() {
        return;
    }
    out.push_str("### AWS\n\n");
    for (title, policies) in [
        ("Service Control Policies", &aws.scps),
        ("Resource Control Policies", &aws.rcps),
    ] {
        if policies.is_empty() {
            continue;
        }
        md_details_open(out, title, policies.len());
        let _ = writeln!(
            out,
            "| | Logical ID | Name | Bytes (budget {}B) | Δ | Statements | Notes |",
            thousands(AWS_POLICY_BYTE_BUDGET)
        );
        out.push_str("|---|---|---|---|---:|---|---|\n");
        for p in policies {
            let bytes = match (p.old_bytes, p.new_bytes) {
                (Some(o), Some(n)) => format!("{}B → {}B", thousands(o), thousands(n)),
                (None, Some(n)) => format!("{}B", thousands(n)),
                (Some(o), None) => format!("{}B → 0B", thousands(o)),
                (None, None) => String::new(),
            };
            let mut stmts = md_items('+', &p.added_sids);
            stmts.extend(md_items('-', &p.removed_sids));
            stmts.extend(md_items('~', &p.modified_sids));
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} |",
                p.kind.marker(),
                code(&p.logical_id),
                cell(&p.name),
                bytes,
                signed_bytes(p.byte_delta),
                stmts.join(" "),
                cell(&p.changes.join("; "))
            );
        }
        md_details_close(out);
    }
    md_entry_table(out, "Attachments", &aws.attachments);
}

fn md_azure(out: &mut String, azure: &AzureDiff) {
    if azure.custom_definitions.is_empty()
        && azure.initiatives.is_empty()
        && azure.assignments.is_empty()
        && azure.exemptions.is_empty()
    {
        return;
    }
    out.push_str("### Azure\n\n");
    md_entry_table(out, "Custom definitions", &azure.custom_definitions);
    if !azure.initiatives.is_empty() {
        md_details_open(out, "Initiatives", azure.initiatives.len());
        out.push_str("| | Logical ID | Name | Members | Notes |\n|---|---|---|---|---|\n");
        for i in &azure.initiatives {
            let mut members = md_items('+', &i.added_members);
            members.extend(md_items('-', &i.removed_members));
            members.extend(md_items('~', &i.modified_members));
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} |",
                i.kind.marker(),
                code(&i.logical_id),
                cell(&i.name),
                members.join(" "),
                cell(&i.changes.join("; "))
            );
        }
        md_details_close(out);
    }
    md_entry_table(out, "Assignments", &azure.assignments);
    md_entry_table(out, "Exemptions", &azure.exemptions);
}

fn md_gcp(out: &mut String, gcp: &GcpDiff) {
    if gcp.custom_constraints.is_empty() && gcp.org_policies.is_empty() {
        return;
    }
    out.push_str("### GCP\n\n");
    md_entry_table(out, "Custom constraints", &gcp.custom_constraints);
    if !gcp.org_policies.is_empty() {
        md_details_open(out, "Org policies", gcp.org_policies.len());
        out.push_str(
            "| | Logical ID | Constraint | Parent | Old rules | New rules | Notes |\n\
             |---|---|---|---|---|---|---|\n",
        );
        for p in &gcp.org_policies {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} |",
                p.kind.marker(),
                code(&p.logical_id),
                code(&p.constraint_name),
                code(&p.parent_target),
                cell(p.old_summary.as_deref().unwrap_or_default()),
                cell(p.new_summary.as_deref().unwrap_or_default()),
                cell(&p.changes.join("; "))
            );
        }
        md_details_close(out);
    }
}
