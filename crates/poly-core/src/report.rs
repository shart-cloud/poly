//! Compliance evidence matrix, SARIF 2.1.0, and OSCAL reporter (`poly report`, ticket `v0.10-01`).
//!
//! Pure and deterministic (ADR 0001): every function here is a function of its arguments only.
//! No filesystem, network, environment, or wall-clock access. Every output is byte-stable for
//! identical inputs: collections are sorted, JSON keys come from sorted maps, and every UUID is a
//! name-based RFC 4122 v5 UUID derived from report content (never random).
//!
//! `poly-core` does not depend on `poly-sim`, so conformance results arrive as [`SuiteOutcome`]
//! values (a field-for-field mirror of `poly_sim::SuiteReport` without the per-vector traces).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use poly_ir::{
    AwsPolicyType, Cloud, CompileOutput, CoverageEntry, CoverageStatus, Diagnostic, DiagnosticCode,
    DiagnosticSeverity, Fidelity, PolicyBundle, PolicyDefinition, PolicySpec, SourceSpan,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::check::CheckReport;
use crate::drift::{DriftFinding, DriftKind, DriftReport, DriftSeverity};
use crate::time::UtcTimestamp;

/// Schema version for [`ComplianceEvidenceReport`].
pub const EVIDENCE_REPORT_VERSION: &str = "evidence-report.v1";

/// Framework bucket for policies whose `metadata.frameworks` is empty, so nothing is omitted.
pub const UNMAPPED_FRAMEWORK_ID: &str = "(unmapped)";

/// NIST OSCAL schema version emitted by [`format_evidence_oscal_json`].
pub const OSCAL_VERSION: &str = "1.1.2";

/// SARIF schema version emitted by [`format_sarif_json`].
pub const SARIF_VERSION: &str = "2.1.0";

/// SARIF 2.1.0 JSON schema URI.
pub const SARIF_SCHEMA_URI: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// Project home page used as the SARIF `informationUri` and the OSCAL/UUID namespace seed.
pub const POLY_INFORMATION_URI: &str = "https://github.com/shart-cloud/poly";

/// OSCAL `props[].ns` namespace for Poly-specific properties.
const OSCAL_PROP_NS: &str = "https://github.com/shart-cloud/poly/ns/oscal";

/// RFC 4122 `NameSpace_DNS` UUID bytes (`6ba7b810-9dad-11d1-80b4-00c04fd430c8`).
pub const UUID_NAMESPACE_DNS: [u8; 16] = [
    0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
];

/// RFC 4122 `NameSpace_URL` UUID bytes (`6ba7b811-9dad-11d1-80b4-00c04fd430c8`).
pub const UUID_NAMESPACE_URL: [u8; 16] = [
    0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
];

// ---------------------------------------------------------------------------
// Evidence model
// ---------------------------------------------------------------------------

/// Aggregate outcome of one simulated `ConformanceSuite` (mirror of `poly_sim::SuiteReport`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SuiteOutcome {
    /// Control slug the suite exercises (e.g. `"restrict_regions"`).
    pub control: String,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    /// Suite-level problems (e.g. unexpected `schemaVersion`); any entry fails the proof.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

/// Auditor-facing compliance evidence matrix built from a spec, its compile output, and
/// conformance simulation results.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComplianceEvidenceReport {
    /// Always [`EVIDENCE_REPORT_VERSION`].
    pub schema_version: String,
    /// Injected compiler clock (`compile.coverage.generatedAtUtc`).
    pub generated_at_utc: String,
    /// Digest of the live `SchemaPack` pinned into the bundle (absent when compilation failed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_pack_digest: Option<String>,
    pub summary: EvidenceSummary,
    /// Sorted by `frameworkId`; the [`UNMAPPED_FRAMEWORK_ID`] bucket (if any) comes last.
    pub frameworks: Vec<FrameworkEvidence>,
    /// Sorted IDs of policies with no `metadata.frameworks` entry.
    pub unmapped_policies: Vec<String>,
}

/// Executive summary counts.
///
/// Coverage counts are disjoint and sum to `coverageEntries`: `enforcedEntries` are enforced with
/// full preventive fidelity and `partialEntries` are enforced with known semantic gaps.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceSummary {
    /// Distinct framework control IDs (excluding the unmapped bucket).
    pub frameworks_count: usize,
    pub policies_count: usize,
    pub coverage_entries: usize,
    pub enforced_entries: usize,
    pub partial_entries: usize,
    pub skipped_entries: usize,
    pub failed_entries: usize,
    pub active_waivers_count: usize,
    pub expired_waivers_count: usize,
    /// Sums over every supplied conformance suite.
    pub conformance_total: usize,
    pub conformance_passed: usize,
    pub conformance_failed: usize,
}

/// All policies mapped to one framework control ID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrameworkEvidence {
    pub framework_id: String,
    /// Sorted by `policyId`.
    pub policies: Vec<PolicyEvidence>,
}

/// Evidence for one policy under one framework.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyEvidence {
    pub policy_id: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Portable control slug (absent for escape-hatch-only policies).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_slug: Option<String>,
    pub scopes: Vec<String>,
    /// One per coverage entry, sorted by `(cloud, scope)`.
    pub clouds: Vec<CloudEvidence>,
    /// Declared waivers in spec order, each classified against `generatedAtUtc`.
    pub waivers: Vec<WaiverEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conformance: Option<ConformanceProof>,
}

/// Overall assessment of a policy's evidence.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAssessment {
    /// Every tuple enforced with full fidelity and the conformance proof (if any) is clean.
    Satisfied,
    /// Every tuple enforced, but at least one only with partial fidelity.
    PartiallySatisfied,
    /// A tuple was skipped/failed, no tuple exists, or the conformance proof failed.
    NotSatisfied,
}

impl PolicyAssessment {
    /// Snake-case label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Satisfied => "satisfied",
            Self::PartiallySatisfied => "partially_satisfied",
            Self::NotSatisfied => "not_satisfied",
        }
    }
}

impl PolicyEvidence {
    /// Fail-closed assessment of this policy's coverage and conformance evidence.
    pub fn assessment(&self) -> PolicyAssessment {
        let all_enforced = !self.clouds.is_empty()
            && self
                .clouds
                .iter()
                .all(|c| c.status == CoverageStatus::Enforced);
        let proof_ok = self
            .conformance
            .as_ref()
            .is_none_or(ConformanceProof::is_clean);
        if !all_enforced || !proof_ok {
            return PolicyAssessment::NotSatisfied;
        }
        if self
            .clouds
            .iter()
            .all(|c| c.fidelity == Fidelity::PreventiveFull)
        {
            PolicyAssessment::Satisfied
        } else {
            PolicyAssessment::PartiallySatisfied
        }
    }
}

/// Coverage evidence for one `(policy, cloud, scope)` tuple.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudEvidence {
    pub cloud: Cloud,
    pub scope: String,
    pub status: CoverageStatus,
    pub fidelity: Fidelity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rationale: Option<String>,
    pub artifact_logical_ids: Vec<String>,
    /// Cloud-side identities of the deployed artifacts, sorted and de-duplicated
    /// (`SCP <name>`, `assignment <name> @ <scope>`, `<constraint> @ <parentTarget>`, ...).
    pub cloud_resource_names: Vec<String>,
}

/// Waiver state relative to the report clock.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaiverState {
    /// `expiresAt > generatedAtUtc`.
    Active,
    /// `expiresAt <= generatedAtUtc`.
    Expired,
    /// The waiver or report timestamp is not valid RFC 3339 UTC.
    Unevaluated,
}

impl WaiverState {
    /// Snake-case label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Expired => "expired",
            Self::Unevaluated => "unevaluated",
        }
    }
}

/// One declared policy waiver.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WaiverEvidence {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    pub owner: String,
    pub reason: String,
    pub expires_at: String,
    pub state: WaiverState,
}

/// Behavioral conformance proof for a policy's control slug.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConformanceProof {
    pub suite_control: String,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

impl ConformanceProof {
    /// At least one vector ran, none failed, and the suite itself is well-formed.
    pub fn is_clean(&self) -> bool {
        self.total > 0 && self.failed == 0 && self.errors.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Builder
// ---------------------------------------------------------------------------

/// Build the compliance evidence matrix for `spec` from its `compile` output and the conformance
/// `suites` simulated against the compiled bundle.
pub fn build_evidence_report(
    spec: &PolicySpec,
    compile: &CompileOutput,
    suites: &[SuiteOutcome],
) -> ComplianceEvidenceReport {
    let generated_at_utc = compile.coverage.generated_at_utc.clone();
    let now = UtcTimestamp::parse_rfc3339_utc(&generated_at_utc).ok();
    let names = compile
        .bundle
        .as_ref()
        .map(resource_names)
        .unwrap_or_default();

    let mut by_framework: BTreeMap<String, Vec<PolicyEvidence>> = BTreeMap::new();
    let mut unmapped_policies = Vec::new();
    for pol in &spec.policies {
        let evidence = policy_evidence(pol, &compile.coverage.entries, &names, suites, now);
        let frameworks: BTreeSet<&str> = pol
            .metadata
            .frameworks
            .iter()
            .map(String::as_str)
            .filter(|f| !f.trim().is_empty())
            .collect();
        if frameworks.is_empty() {
            unmapped_policies.push(pol.id.clone());
            by_framework
                .entry(UNMAPPED_FRAMEWORK_ID.to_owned())
                .or_default()
                .push(evidence);
            continue;
        }
        for fw in frameworks {
            by_framework
                .entry(fw.to_owned())
                .or_default()
                .push(evidence.clone());
        }
    }

    let mut frameworks: Vec<FrameworkEvidence> = by_framework
        .into_iter()
        .map(|(framework_id, mut policies)| {
            policies.sort_by(|a, b| a.policy_id.cmp(&b.policy_id));
            FrameworkEvidence {
                framework_id,
                policies,
            }
        })
        .collect();
    // Stable partition: real frameworks in sorted order, then the unmapped bucket.
    frameworks.sort_by_key(|f| f.framework_id == UNMAPPED_FRAMEWORK_ID);
    unmapped_policies.sort();
    unmapped_policies.dedup();

    let summary = summarize(spec, compile, suites, &frameworks, now);
    ComplianceEvidenceReport {
        schema_version: EVIDENCE_REPORT_VERSION.to_owned(),
        generated_at_utc,
        schema_pack_digest: compile
            .bundle
            .as_ref()
            .map(|b| b.schema_lock.digest_sha256.clone()),
        summary,
        frameworks,
        unmapped_policies,
    }
}

fn policy_evidence(
    pol: &PolicyDefinition,
    entries: &[CoverageEntry],
    names: &BTreeMap<String, String>,
    suites: &[SuiteOutcome],
    now: Option<UtcTimestamp>,
) -> PolicyEvidence {
    let mut clouds: Vec<CloudEvidence> = entries
        .iter()
        .filter(|e| e.policy_id == pol.id)
        .map(|e| cloud_evidence(e, names))
        .collect();
    clouds.sort_by(|a, b| (a.cloud, &a.scope).cmp(&(b.cloud, &b.scope)));

    let waivers = pol
        .waivers
        .iter()
        .map(|w| WaiverEvidence {
            id: w.id.clone(),
            scope: w.scope.clone(),
            principal: w.principal.clone(),
            owner: w.owner.clone(),
            reason: w.reason.clone(),
            expires_at: w.expires_at.clone(),
            state: waiver_state(&w.expires_at, now),
        })
        .collect();

    let control_slug = pol.intent.as_ref().map(|i| i.slug().to_owned());
    let conformance = control_slug
        .as_deref()
        .and_then(|slug| conformance_proof(slug, suites));

    PolicyEvidence {
        policy_id: pol.id.clone(),
        description: pol.description.clone(),
        owner: pol.metadata.owner.clone(),
        control_slug,
        scopes: pol.scopes.clone(),
        clouds,
        waivers,
        conformance,
    }
}

fn cloud_evidence(entry: &CoverageEntry, names: &BTreeMap<String, String>) -> CloudEvidence {
    let cloud_resource_names: BTreeSet<String> = entry
        .artifact_logical_ids
        .iter()
        .filter_map(|id| names.get(id).cloned())
        .collect();
    CloudEvidence {
        cloud: entry.cloud,
        scope: entry.scope.clone(),
        status: entry.status,
        fidelity: entry.fidelity,
        rationale: entry.rationale.clone(),
        artifact_logical_ids: entry.artifact_logical_ids.clone(),
        cloud_resource_names: cloud_resource_names.into_iter().collect(),
    }
}

fn waiver_state(expires_at: &str, now: Option<UtcTimestamp>) -> WaiverState {
    let expires = UtcTimestamp::parse_rfc3339_utc(expires_at).ok();
    match (expires, now) {
        (Some(expires), Some(now)) if expires > now => WaiverState::Active,
        (Some(_), Some(_)) => WaiverState::Expired,
        _ => WaiverState::Unevaluated,
    }
}

/// Aggregate every suite whose `control` matches `slug` (normally exactly one).
fn conformance_proof(slug: &str, suites: &[SuiteOutcome]) -> Option<ConformanceProof> {
    let matching: Vec<&SuiteOutcome> = suites.iter().filter(|s| s.control == slug).collect();
    if matching.is_empty() {
        return None;
    }
    Some(ConformanceProof {
        suite_control: slug.to_owned(),
        total: matching.iter().map(|s| s.total).sum(),
        passed: matching.iter().map(|s| s.passed).sum(),
        failed: matching.iter().map(|s| s.failed).sum(),
        errors: matching.iter().flat_map(|s| s.errors.clone()).collect(),
    })
}

fn summarize(
    spec: &PolicySpec,
    compile: &CompileOutput,
    suites: &[SuiteOutcome],
    frameworks: &[FrameworkEvidence],
    now: Option<UtcTimestamp>,
) -> EvidenceSummary {
    let entries = &compile.coverage.entries;
    let count = |pred: &dyn Fn(&CoverageEntry) -> bool| entries.iter().filter(|e| pred(e)).count();
    let waiver_states: Vec<WaiverState> = spec
        .policies
        .iter()
        .flat_map(|p| p.waivers.iter())
        .map(|w| waiver_state(&w.expires_at, now))
        .collect();
    let summary = EvidenceSummary {
        frameworks_count: frameworks
            .iter()
            .filter(|f| f.framework_id != UNMAPPED_FRAMEWORK_ID)
            .count(),
        policies_count: spec.policies.len(),
        coverage_entries: entries.len(),
        enforced_entries: count(&|e| {
            e.status == CoverageStatus::Enforced && e.fidelity != Fidelity::PreventivePartial
        }),
        partial_entries: count(&|e| {
            e.status == CoverageStatus::Enforced && e.fidelity == Fidelity::PreventivePartial
        }),
        skipped_entries: count(&|e| e.status == CoverageStatus::Skipped),
        failed_entries: count(&|e| e.status == CoverageStatus::Failed),
        active_waivers_count: waiver_states
            .iter()
            .filter(|s| **s == WaiverState::Active)
            .count(),
        expired_waivers_count: waiver_states
            .iter()
            .filter(|s| **s == WaiverState::Expired)
            .count(),
        conformance_total: suites.iter().map(|s| s.total).sum(),
        conformance_passed: suites.iter().map(|s| s.passed).sum(),
        conformance_failed: suites.iter().map(|s| s.failed).sum(),
    };
    assert!(
        summary.enforced_entries
            + summary.partial_entries
            + summary.skipped_entries
            + summary.failed_entries
            == summary.coverage_entries,
        "coverage status counts are disjoint and exhaustive"
    );
    summary
}

/// `logicalId -> cloud-side identity` for every artifact in the bundle.
fn resource_names(bundle: &PolicyBundle) -> BTreeMap<String, String> {
    let mut names = BTreeMap::new();
    let aws_docs = bundle.aws.scps.iter().chain(bundle.aws.rcps.iter());
    let mut aws_doc_names: BTreeMap<&str, String> = BTreeMap::new();
    for doc in aws_docs {
        let label = format!("{} {}", aws_type_label(doc.policy_type), doc.name);
        aws_doc_names.insert(doc.logical_id.as_str(), label.clone());
        names.insert(doc.logical_id.clone(), label);
    }
    for att in &bundle.aws.attachments {
        let policy = aws_doc_names
            .get(att.policy_logical_id.as_str())
            .cloned()
            .unwrap_or_else(|| att.policy_logical_id.clone());
        names.insert(
            att.logical_id.clone(),
            format!("{policy} -> {}", att.target_id),
        );
    }
    for def in &bundle.azure.custom_definitions {
        names.insert(
            def.logical_id.clone(),
            format!("definition {} @ {}", def.name, def.management_group_id),
        );
    }
    for ini in &bundle.azure.initiatives {
        names.insert(
            ini.logical_id.clone(),
            format!("initiative {} @ {}", ini.name, ini.management_group_id),
        );
    }
    for asg in &bundle.azure.assignments {
        names.insert(
            asg.logical_id.clone(),
            format!("assignment {} @ {}", asg.name, asg.scope_id),
        );
    }
    for exm in &bundle.azure.exemptions {
        names.insert(
            exm.logical_id.clone(),
            format!("exemption {} @ {}", exm.name, exm.scope_id),
        );
    }
    for cc in &bundle.gcp.custom_constraints {
        names.insert(cc.logical_id.clone(), cc.name.clone());
    }
    for op in &bundle.gcp.org_policies {
        names.insert(
            op.logical_id.clone(),
            format!("{} @ {}", op.constraint_name, op.parent_target),
        );
    }
    names
}

const fn aws_type_label(t: AwsPolicyType) -> &'static str {
    match t {
        AwsPolicyType::ServiceControlPolicy => "SCP",
        AwsPolicyType::ResourceControlPolicy => "RCP",
    }
}

/// Snake-case label for a coverage status.
pub const fn coverage_status_str(s: CoverageStatus) -> &'static str {
    match s {
        CoverageStatus::Enforced => "enforced",
        CoverageStatus::Skipped => "skipped",
        CoverageStatus::Failed => "failed",
    }
}

/// Snake-case label for a fidelity classification.
pub const fn fidelity_str(f: Fidelity) -> &'static str {
    match f {
        Fidelity::PreventiveFull => "preventive_full",
        Fidelity::PreventivePartial => "preventive_partial",
        Fidelity::Unsupported => "unsupported",
    }
}

// ---------------------------------------------------------------------------
// Markdown
// ---------------------------------------------------------------------------

/// Render the evidence report as GitHub-flavored Markdown: an executive summary table plus one
/// traceability matrix per framework control ID. Every untrusted cell is escaped.
pub fn format_evidence_markdown(report: &ComplianceEvidenceReport) -> String {
    let s = &report.summary;
    let mut out = String::new();
    out.push_str("# Compliance Evidence Report\n\n");
    let _ = writeln!(out, "- Report schema: {}", md(&report.schema_version));
    let _ = writeln!(
        out,
        "- Generated at (UTC): {}",
        md(&report.generated_at_utc)
    );
    let digest = report
        .schema_pack_digest
        .as_deref()
        .map_or_else(|| "(none: compilation failed)".to_owned(), md);
    let _ = writeln!(out, "- Schema pack digest: {digest}");
    out.push_str("\n## Executive Summary\n\n| Metric | Value |\n| --- | ---: |\n");
    let rows: [(&str, usize); 12] = [
        ("Framework controls", s.frameworks_count),
        ("Policies", s.policies_count),
        ("Coverage entries", s.coverage_entries),
        ("Enforced (full fidelity)", s.enforced_entries),
        ("Enforced (partial fidelity)", s.partial_entries),
        ("Skipped", s.skipped_entries),
        ("Failed", s.failed_entries),
        ("Active waivers", s.active_waivers_count),
        ("Expired waivers", s.expired_waivers_count),
        ("Conformance vectors", s.conformance_total),
        ("Conformance passed", s.conformance_passed),
        ("Conformance failed", s.conformance_failed),
    ];
    for (label, value) in rows {
        let _ = writeln!(out, "| {label} | {value} |");
    }

    out.push_str("\n## Traceability Matrix\n");
    if report.frameworks.is_empty() {
        out.push_str("\n_No policies declared._\n");
    }
    for fw in &report.frameworks {
        let _ = write!(out, "\n### {}\n\n", md(&fw.framework_id));
        out.push_str(
            "| Framework ID | Policy | Cloud | Scope | Status / Fidelity | Deployed Artifacts \
             | Waivers | Conformance Proof |\n",
        );
        out.push_str("| --- | --- | --- | --- | --- | --- | --- | --- |\n");
        for pol in &fw.policies {
            for row in markdown_rows(&fw.framework_id, pol) {
                out.push_str(&row);
            }
        }
    }

    if !report.unmapped_policies.is_empty() {
        out.push_str("\n## Unmapped Policies\n\n");
        out.push_str("Policies without any `metadata.frameworks` control ID:\n\n");
        for id in &report.unmapped_policies {
            let _ = writeln!(out, "- {}", md(id));
        }
    }
    out
}

fn markdown_rows(framework_id: &str, pol: &PolicyEvidence) -> Vec<String> {
    let waivers = if pol.waivers.is_empty() {
        "—".to_owned()
    } else {
        pol.waivers
            .iter()
            .map(|w| {
                md(&format!(
                    "{} ({}, scope {}, owner {}, expires {})",
                    w.id,
                    w.state.as_str(),
                    w.scope.as_deref().unwrap_or("*"),
                    w.owner,
                    w.expires_at
                ))
            })
            .collect::<Vec<_>>()
            .join("<br>")
    };
    let proof = pol.conformance.as_ref().map_or_else(
        || "—".to_owned(),
        |c| {
            let verdict = if c.is_clean() { "PASS" } else { "FAIL" };
            md(&format!(
                "{verdict} {}: {}/{} passed, {} failed",
                c.suite_control, c.passed, c.total, c.failed
            ))
        },
    );
    let policy_cell = match &pol.owner {
        Some(owner) => format!("{}<br>owner: {}", md(&pol.policy_id), md(owner)),
        None => md(&pol.policy_id),
    };
    if pol.clouds.is_empty() {
        return vec![format!(
            "| {} | {policy_cell} | — | — | not compiled | — | {waivers} | {proof} |\n",
            md(framework_id)
        )];
    }
    pol.clouds
        .iter()
        .map(|c| {
            let mut status = format!(
                "{} / {}",
                coverage_status_str(c.status),
                fidelity_str(c.fidelity)
            );
            if let Some(rationale) = &c.rationale {
                status = format!("{}<br>{}", md(&status), md(rationale));
            } else {
                status = md(&status);
            }
            let artifacts = artifacts_cell(c);
            format!(
                "| {} | {policy_cell} | {} | {} | {status} | {artifacts} | {waivers} | {proof} |\n",
                md(framework_id),
                c.cloud.as_str(),
                md(&c.scope)
            )
        })
        .collect()
}

fn artifacts_cell(c: &CloudEvidence) -> String {
    if c.artifact_logical_ids.is_empty() {
        return "—".to_owned();
    }
    let mut parts: Vec<String> = c.cloud_resource_names.iter().map(|n| md(n)).collect();
    parts.push(md(&format!(
        "logical IDs: {}",
        c.artifact_logical_ids.join(", ")
    )));
    parts.join("<br>")
}

/// Escape a string for safe use inside a GFM table cell (no structure, links, or raw HTML).
fn md(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' | '|' | '`' | '*' | '_' | '[' | ']' | '#' | '~' => {
                out.push('\\');
                out.push(ch);
            }
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push_str("<br>");
            }
            '\n' => out.push_str("<br>"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// CSV
// ---------------------------------------------------------------------------

/// CSV header row emitted by [`format_evidence_csv`].
pub const EVIDENCE_CSV_HEADER: &str = "framework_id,policy_id,control,owner,cloud,scope,status,\
fidelity,artifacts,waivers,conformance_passed,conformance_total";

/// Render the evidence report as RFC 4180 CSV (CRLF line endings, one row per framework x
/// policy x coverage tuple). Text cells that a spreadsheet would evaluate as a formula are
/// neutralized with a leading `'`.
pub fn format_evidence_csv(report: &ComplianceEvidenceReport) -> String {
    let mut out = String::new();
    out.push_str(EVIDENCE_CSV_HEADER);
    out.push_str("\r\n");
    for fw in &report.frameworks {
        for pol in &fw.policies {
            let waivers = pol
                .waivers
                .iter()
                .map(|w| format!("{} ({})", w.id, w.state.as_str()))
                .collect::<Vec<_>>()
                .join("; ");
            let (passed, total) = pol
                .conformance
                .as_ref()
                .map_or((String::new(), String::new()), |c| {
                    (c.passed.to_string(), c.total.to_string())
                });
            let base = [
                fw.framework_id.as_str(),
                pol.policy_id.as_str(),
                pol.control_slug.as_deref().unwrap_or(""),
                pol.owner.as_deref().unwrap_or(""),
            ];
            let mut push_row =
                |cloud: &str, scope: &str, status: &str, fidelity: &str, arts: &str| {
                    let text = [
                        base[0], base[1], base[2], base[3], cloud, scope, status, fidelity, arts,
                        &waivers,
                    ];
                    let mut cells: Vec<String> = text.iter().map(|t| csv_text(t)).collect();
                    cells.push(passed.clone());
                    cells.push(total.clone());
                    out.push_str(&cells.join(","));
                    out.push_str("\r\n");
                };
            if pol.clouds.is_empty() {
                push_row("", "", "", "", "");
            }
            for c in &pol.clouds {
                let arts = if c.cloud_resource_names.is_empty() {
                    c.artifact_logical_ids.join("; ")
                } else {
                    c.cloud_resource_names.join("; ")
                };
                push_row(
                    c.cloud.as_str(),
                    &c.scope,
                    coverage_status_str(c.status),
                    fidelity_str(c.fidelity),
                    &arts,
                );
            }
        }
    }
    out
}

/// Neutralize spreadsheet formula injection, then apply RFC 4180 quoting.
fn csv_text(s: &str) -> String {
    let neutral = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_owned()
    };
    if neutral.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", neutral.replace('"', "\"\""))
    } else {
        neutral
    }
}

// ---------------------------------------------------------------------------
// OSCAL 1.1.2 assessment-results
// ---------------------------------------------------------------------------

/// Render the evidence report as a NIST OSCAL 1.1.2 `assessment-results` JSON document.
///
/// UUIDs are RFC 4122 v5 values derived from a SHA-1 digest of the report content, so identical
/// reports produce byte-identical documents and any content change yields fresh UUIDs.
pub fn format_evidence_oscal_json(report: &ComplianceEvidenceReport) -> String {
    let seed = hex(&sha1(
        serde_json::to_string(report).unwrap_or_default().as_bytes(),
    ));
    let uuid = |kind: &str, key: &str| poly_uuid(&format!("{seed}|{kind}|{key}"));

    let mut observations: BTreeMap<String, (String, Value)> = BTreeMap::new();
    let mut findings = Vec::new();
    let mut controls: BTreeSet<String> = BTreeSet::new();
    for fw in &report.frameworks {
        let mapped = fw.framework_id != UNMAPPED_FRAMEWORK_ID;
        let control_id = oscal_token(&fw.framework_id);
        for pol in &fw.policies {
            let obs_uuids = policy_observations(report, pol, &uuid, &mut observations);
            if !mapped {
                continue;
            }
            controls.insert(control_id.clone());
            findings.push(oscal_finding(
                &fw.framework_id,
                &control_id,
                pol,
                &uuid,
                obs_uuids,
            ));
        }
    }

    let control_selection = if controls.is_empty() {
        json!({ "include-all": {} })
    } else {
        json!({
            "include-controls": controls
                .iter()
                .map(|c| json!({ "control-id": c }))
                .collect::<Vec<_>>()
        })
    };
    let s = &report.summary;
    let mut meta_props = vec![
        prop("report-schema", &report.schema_version),
        prop("coverage-entries", &s.coverage_entries.to_string()),
        prop("conformance-total", &s.conformance_total.to_string()),
        prop("conformance-passed", &s.conformance_passed.to_string()),
        prop("conformance-failed", &s.conformance_failed.to_string()),
    ];
    if let Some(digest) = &report.schema_pack_digest {
        meta_props.push(prop("schema-pack-digest", digest));
    }

    let mut result = Map::new();
    result.insert("uuid".to_owned(), json!(uuid("result", "")));
    result.insert(
        "title".to_owned(),
        json!("Poly preventive guardrail compliance evidence"),
    );
    result.insert(
        "description".to_owned(),
        json!(
            "Compile-time coverage, deployed cloud artifacts, waivers, and offline behavioral \
             conformance proofs for every framework control mapped in the PolicySpec."
        ),
    );
    result.insert("start".to_owned(), json!(report.generated_at_utc));
    result.insert(
        "reviewed-controls".to_owned(),
        json!({ "control-selections": [control_selection] }),
    );
    if !observations.is_empty() {
        result.insert(
            "observations".to_owned(),
            Value::Array(observations.into_values().map(|(_, v)| v).collect()),
        );
    }
    if !findings.is_empty() {
        result.insert("findings".to_owned(), Value::Array(findings));
    }

    let doc = json!({
        "assessment-results": {
            "uuid": uuid("assessment-results", ""),
            "metadata": {
                "title": "Poly Compliance Evidence — Assessment Results",
                "last-modified": report.generated_at_utc,
                "version": report.schema_version,
                "oscal-version": OSCAL_VERSION,
                "props": meta_props,
            },
            "import-ap": { "href": "#poly-policy-spec" },
            "results": [Value::Object(result)],
        }
    });
    pretty(&doc)
}

/// Insert one observation per coverage tuple (plus one conformance observation) for `pol`,
/// de-duplicated across frameworks; returns the UUIDs relevant to `pol`.
fn policy_observations(
    report: &ComplianceEvidenceReport,
    pol: &PolicyEvidence,
    uuid: &dyn Fn(&str, &str) -> String,
    observations: &mut BTreeMap<String, (String, Value)>,
) -> Vec<String> {
    let mut uuids = Vec::new();
    for c in &pol.clouds {
        let key = format!(
            "coverage|{}|{}|{}",
            pol.policy_id,
            c.cloud.as_str(),
            c.scope
        );
        let entry = observations.entry(key.clone()).or_insert_with(|| {
            let id = uuid("observation", &key);
            let mut description = format!(
                "Policy `{}` on {} scope `{}`: {} with {} fidelity.",
                pol.policy_id,
                c.cloud.as_str(),
                c.scope,
                coverage_status_str(c.status),
                fidelity_str(c.fidelity)
            );
            if let Some(r) = &c.rationale {
                let _ = write!(description, " Rationale: {r}");
            }
            let mut obs = Map::new();
            obs.insert("uuid".to_owned(), json!(id));
            obs.insert(
                "title".to_owned(),
                json!(format!(
                    "{} / {} / {}",
                    pol.policy_id,
                    c.cloud.as_str(),
                    c.scope
                )),
            );
            obs.insert("description".to_owned(), json!(description));
            obs.insert("methods".to_owned(), json!(["EXAMINE"]));
            obs.insert("collected".to_owned(), json!(report.generated_at_utc));
            obs.insert(
                "props".to_owned(),
                json!([
                    prop("policy-id", &pol.policy_id),
                    prop("cloud", c.cloud.as_str()),
                    prop("scope", &c.scope),
                    prop("coverage-status", coverage_status_str(c.status)),
                    prop("fidelity", fidelity_str(c.fidelity)),
                ]),
            );
            let evidence: Vec<Value> = c
                .artifact_logical_ids
                .iter()
                .map(|lid| json!({ "description": format!("Deployed artifact logicalId `{lid}`") }))
                .chain(
                    c.cloud_resource_names
                        .iter()
                        .map(|n| json!({ "description": format!("Cloud resource `{n}`") })),
                )
                .collect();
            if !evidence.is_empty() {
                obs.insert("relevant-evidence".to_owned(), Value::Array(evidence));
            }
            (id, Value::Object(obs))
        });
        uuids.push(entry.0.clone());
    }
    if let Some(proof) = &pol.conformance {
        let key = format!("conformance|{}", proof.suite_control);
        let entry = observations.entry(key.clone()).or_insert_with(|| {
            let id = uuid("observation", &key);
            let mut description = format!(
                "Offline conformance suite `{}`: {}/{} vectors passed, {} failed.",
                proof.suite_control, proof.passed, proof.total, proof.failed
            );
            for e in &proof.errors {
                let _ = write!(description, " Suite error: {e}");
            }
            let obs = json!({
                "uuid": id,
                "title": format!("Conformance proof: {}", proof.suite_control),
                "description": description,
                "methods": ["TEST"],
                "collected": report.generated_at_utc,
                "props": [
                    prop("control-slug", &proof.suite_control),
                    prop("vectors-total", &proof.total.to_string()),
                    prop("vectors-passed", &proof.passed.to_string()),
                    prop("vectors-failed", &proof.failed.to_string()),
                ],
            });
            (id, obs)
        });
        uuids.push(entry.0.clone());
    }
    uuids
}

fn oscal_finding(
    framework_id: &str,
    control_id: &str,
    pol: &PolicyEvidence,
    uuid: &dyn Fn(&str, &str) -> String,
    obs_uuids: Vec<String>,
) -> Value {
    let assessment = pol.assessment();
    let (state, reason) = match assessment {
        PolicyAssessment::Satisfied => ("satisfied", "pass"),
        PolicyAssessment::PartiallySatisfied => ("not-satisfied", "other"),
        PolicyAssessment::NotSatisfied => ("not-satisfied", "fail"),
    };
    let description = if pol.description.trim().is_empty() {
        format!("Policy `{}` mapped to `{framework_id}`.", pol.policy_id)
    } else {
        pol.description.clone()
    };
    let mut props = vec![
        prop("framework-id", framework_id),
        prop("policy-id", &pol.policy_id),
        prop("assessment", assessment.as_str()),
    ];
    if let Some(owner) = pol.owner.as_deref().filter(|o| !o.is_empty()) {
        props.push(prop("owner", owner));
    }
    if let Some(slug) = &pol.control_slug {
        props.push(prop("control-slug", slug));
    }
    for w in &pol.waivers {
        props.push(prop(
            "waiver",
            &format!(
                "{} ({}, scope {}, owner {}, expires {}): {}",
                w.id,
                w.state.as_str(),
                w.scope.as_deref().unwrap_or("*"),
                w.owner,
                w.expires_at,
                w.reason
            ),
        ));
    }
    let mut finding = Map::new();
    finding.insert(
        "uuid".to_owned(),
        json!(uuid(
            "finding",
            &format!("{framework_id}|{}", pol.policy_id)
        )),
    );
    finding.insert(
        "title".to_owned(),
        json!(format!("{framework_id}: {}", pol.policy_id)),
    );
    finding.insert("description".to_owned(), json!(description));
    finding.insert("props".to_owned(), json!(props));
    finding.insert(
        "target".to_owned(),
        json!({
            "type": "objective-id",
            "target-id": control_id,
            "status": { "state": state, "reason": reason },
        }),
    );
    if !obs_uuids.is_empty() {
        finding.insert(
            "related-observations".to_owned(),
            Value::Array(
                obs_uuids
                    .into_iter()
                    .map(|u| json!({ "observation-uuid": u }))
                    .collect(),
            ),
        );
    }
    Value::Object(finding)
}

fn prop(name: &str, value: &str) -> Value {
    json!({ "name": name, "ns": OSCAL_PROP_NS, "value": value })
}

/// Map an arbitrary framework control ID onto an OSCAL `token`
/// (`^(\p{L}|_)(\p{L}|\p{N}|[.\-_])*$`): `HIPAA-164.312(a)(2)(iv)` -> `HIPAA-164.312.a.2.iv`.
pub fn oscal_token(id: &str) -> String {
    let mut out = String::with_capacity(id.len() + 1);
    for ch in id.chars() {
        match ch {
            '(' => out.push('.'),
            ')' => {}
            c if c.is_alphanumeric() || matches!(c, '.' | '-' | '_') => out.push(c),
            _ => out.push('_'),
        }
    }
    if !out.starts_with(|c: char| c.is_alphabetic() || c == '_') {
        out.insert(0, '_');
    }
    out
}

// ---------------------------------------------------------------------------
// SARIF 2.1.0
// ---------------------------------------------------------------------------

/// Render compile diagnostics, optional `poly check` diagnostics, and optional drift findings as
/// a SARIF 2.1.0 log suitable for GitHub Code Scanning.
///
/// Check diagnostics identical to a compile diagnostic are emitted once. Results without their
/// own `sourceSpan` inherit the source span of their policy (drift findings resolve their policy
/// through the bundle's `sourcePolicyIds`).
pub fn format_sarif_json(
    spec: &PolicySpec,
    compile: &CompileOutput,
    check: Option<&CheckReport>,
    drift: Option<&DriftReport>,
) -> String {
    let spans: BTreeMap<&str, &SourceSpan> = spec
        .policies
        .iter()
        .filter_map(|p| p.source_span.as_ref().map(|s| (p.id.as_str(), s)))
        .collect();
    let owners = compile
        .bundle
        .as_ref()
        .map(|b| artifact_policies(b, &compile.coverage.entries))
        .unwrap_or_default();

    let mut rules: BTreeMap<String, Value> = BTreeMap::new();
    let mut pending: Vec<(String, Map<String, Value>)> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    let compile_diags = compile.diagnostics.iter().map(|d| (d, "compile"));
    let check_diags = check
        .into_iter()
        .flat_map(|c| c.diagnostics.iter())
        .map(|d| (d, "check"));
    for (diag, source) in compile_diags.chain(check_diags) {
        let rule_id = diagnostic_code_str(diag.code);
        if !seen.insert(diagnostic_key(diag)) {
            continue;
        }
        rules
            .entry(rule_id.to_owned())
            .or_insert_with(|| diagnostic_rule(diag.code));
        pending.push((rule_id.to_owned(), diagnostic_result(diag, source, &spans)));
    }

    for finding in drift.into_iter().flat_map(|d| d.findings.iter()) {
        let rule_id = drift_rule_id(finding.kind);
        rules
            .entry(rule_id.clone())
            .or_insert_with(|| drift_rule(&rule_id, finding.kind));
        let policies = finding
            .logical_id
            .as_deref()
            .and_then(|id| owners.get(id))
            .cloned()
            .unwrap_or_default();
        pending.push((
            rule_id.clone(),
            drift_result(&rule_id, finding, &policies, &spans),
        ));
    }

    let rule_index: BTreeMap<&str, usize> = rules
        .keys()
        .enumerate()
        .map(|(i, k)| (k.as_str(), i))
        .collect();
    let results: Vec<Value> = pending
        .iter()
        .map(|(rule_id, result)| {
            let mut result = result.clone();
            if let Some(idx) = rule_index.get(rule_id.as_str()) {
                result.insert("ruleIndex".to_owned(), json!(idx));
            }
            Value::Object(result)
        })
        .collect();

    let doc = json!({
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "poly",
                    "informationUri": POLY_INFORMATION_URI,
                    "semanticVersion": env!("CARGO_PKG_VERSION"),
                    "rules": rules.into_values().collect::<Vec<_>>(),
                }
            },
            "columnKind": "unicodeCodePoints",
            "results": results,
        }]
    });
    pretty(&doc)
}

/// `artifact logicalId -> sorted source policy IDs` across the bundle and coverage attribution.
fn artifact_policies(
    bundle: &PolicyBundle,
    entries: &[CoverageEntry],
) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut add = |id: &str, policies: &[String]| {
        map.entry(id.to_owned())
            .or_default()
            .extend(policies.iter().cloned());
    };
    for doc in bundle.aws.scps.iter().chain(bundle.aws.rcps.iter()) {
        add(&doc.logical_id, &doc.source_policy_ids);
    }
    for def in &bundle.azure.custom_definitions {
        add(&def.logical_id, std::slice::from_ref(&def.source_policy_id));
    }
    for ini in &bundle.azure.initiatives {
        add(&ini.logical_id, &ini.source_policy_ids);
    }
    for asg in &bundle.azure.assignments {
        add(&asg.logical_id, &asg.source_policy_ids);
    }
    for cc in &bundle.gcp.custom_constraints {
        add(&cc.logical_id, std::slice::from_ref(&cc.source_policy_id));
    }
    for op in &bundle.gcp.org_policies {
        add(&op.logical_id, &op.source_policy_ids);
    }
    for e in entries {
        for id in &e.artifact_logical_ids {
            add(id, std::slice::from_ref(&e.policy_id));
        }
    }
    // Edges inherit the policies of the artifact they bind.
    let aws_edges: Vec<(String, String)> = bundle
        .aws
        .attachments
        .iter()
        .map(|a| (a.logical_id.clone(), a.policy_logical_id.clone()))
        .collect();
    let exemption_edges: Vec<(String, String)> = bundle
        .azure
        .exemptions
        .iter()
        .map(|x| (x.logical_id.clone(), x.assignment_logical_id.clone()))
        .collect();
    for (edge, target) in aws_edges.into_iter().chain(exemption_edges) {
        let inherited: Vec<String> = map
            .get(&target)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();
        map.entry(edge).or_default().extend(inherited);
    }
    map.into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect()
}

fn diagnostic_key(d: &Diagnostic) -> String {
    serde_json::to_string(d).unwrap_or_else(|_| d.message.clone())
}

fn diagnostic_result(
    d: &Diagnostic,
    source: &str,
    spans: &BTreeMap<&str, &SourceSpan>,
) -> Map<String, Value> {
    let rule_id = diagnostic_code_str(d.code);
    let mut text = d.message.clone();
    if let Some(remediation) = &d.remediation {
        let _ = write!(text, " Remediation: {remediation}");
    }
    let span = d
        .source_span
        .as_ref()
        .or_else(|| d.policy_id.as_deref().and_then(|p| spans.get(p).copied()));
    let mut props = Map::new();
    props.insert("source".to_owned(), json!(source));
    if let Some(p) = &d.policy_id {
        props.insert("policyId".to_owned(), json!(p));
    }
    if let Some(c) = d.cloud {
        props.insert("cloud".to_owned(), json!(c.as_str()));
    }
    if let Some(s) = &d.scope {
        props.insert("scope".to_owned(), json!(s));
    }
    let fingerprint = format!(
        "{rule_id}|{}|{}|{}|{}",
        d.policy_id.as_deref().unwrap_or(""),
        d.cloud.map_or("", Cloud::as_str),
        d.scope.as_deref().unwrap_or(""),
        d.message
    );
    sarif_result(
        rule_id,
        severity_level(d.severity),
        &text,
        span,
        props,
        &fingerprint,
    )
}

fn drift_result(
    rule_id: &str,
    f: &DriftFinding,
    policies: &[String],
    spans: &BTreeMap<&str, &SourceSpan>,
) -> Map<String, Value> {
    let mut text = format!("{} ({})", f.summary, f.name);
    for detail in &f.details {
        let _ = write!(text, "; {detail}");
    }
    let span = policies.iter().find_map(|p| spans.get(p.as_str()).copied());
    let mut props = Map::new();
    props.insert("source".to_owned(), json!("drift"));
    props.insert("cloud".to_owned(), json!(f.cloud.as_str()));
    props.insert("resourceName".to_owned(), json!(f.name));
    props.insert("driftKind".to_owned(), json!(f.kind.as_str()));
    props.insert("driftSeverity".to_owned(), json!(f.severity.as_str()));
    if let Some(id) = &f.logical_id {
        props.insert("logicalId".to_owned(), json!(id));
    }
    if !policies.is_empty() {
        props.insert("policyIds".to_owned(), json!(policies));
    }
    let fingerprint = format!(
        "{rule_id}|{}|{}|{}",
        f.cloud.as_str(),
        f.logical_id.as_deref().unwrap_or(""),
        f.name
    );
    sarif_result(
        rule_id,
        drift_level(f.severity),
        &text,
        span,
        props,
        &fingerprint,
    )
}

fn sarif_result(
    rule_id: &str,
    level: &str,
    text: &str,
    span: Option<&SourceSpan>,
    properties: Map<String, Value>,
    fingerprint: &str,
) -> Map<String, Value> {
    let mut result = Map::new();
    result.insert("ruleId".to_owned(), json!(rule_id));
    result.insert("level".to_owned(), json!(level));
    result.insert("message".to_owned(), json!({ "text": text }));
    if let Some(span) = span {
        result.insert(
            "locations".to_owned(),
            json!([{
                "physicalLocation": {
                    "artifactLocation": { "uri": span.file.replace('\\', "/") },
                    "region": {
                        "startLine": span.line.max(1),
                        "startColumn": span.col.max(1),
                    }
                }
            }]),
        );
    }
    result.insert(
        "partialFingerprints".to_owned(),
        json!({ "polyFingerprint/v1": hex(&sha1(fingerprint.as_bytes())) }),
    );
    result.insert("properties".to_owned(), Value::Object(properties));
    result
}

const fn severity_level(s: DiagnosticSeverity) -> &'static str {
    match s {
        DiagnosticSeverity::Error => "error",
        DiagnosticSeverity::Warning => "warning",
        DiagnosticSeverity::Info => "note",
    }
}

const fn drift_level(s: DriftSeverity) -> &'static str {
    match s {
        DriftSeverity::Critical => "error",
        DriftSeverity::Warning => "warning",
        DriftSeverity::Info => "note",
    }
}

/// SARIF `ruleId` for a drift finding kind (`DRIFT_CONTENT_DRIFTED`, ...).
pub fn drift_rule_id(kind: DriftKind) -> String {
    format!("DRIFT_{}", kind.as_str().to_ascii_uppercase())
}

fn drift_rule(rule_id: &str, kind: DriftKind) -> Value {
    let text = match kind {
        DriftKind::MissingInCloud => "Desired policy artifact is absent from the cloud.",
        DriftKind::ContentDrifted => "Deployed policy content differs from the compiled bundle.",
        DriftKind::AttachmentDrifted => {
            "AWS policy attachment targets differ from the compiled bundle."
        }
        DriftKind::ExemptionDrifted => {
            "Azure Policy exemption differs from, is absent from, or was added outside the bundle."
        }
        DriftKind::UnmanagedInCloud => {
            "Observed policy is not managed by the compiled bundle (shadow / click-ops)."
        }
    };
    rule_descriptor(rule_id, text, drift_level(kind.default_severity()))
}

fn diagnostic_rule(code: DiagnosticCode) -> Value {
    let (text, level) = match code {
        DiagnosticCode::E_SCHEMA_DRIFT => (
            "Emitted symbol does not match the live-fetched SchemaPack.",
            "error",
        ),
        DiagnosticCode::E_PREVENTIVE_ONLY => (
            "Audit mode requested in a preventive-only release.",
            "error",
        ),
        DiagnosticCode::E_UNSUPPORTED_CONTROL => (
            "Control cannot be enforced preventively on the target cloud.",
            "error",
        ),
        DiagnosticCode::W_PARTIAL_ENFORCEMENT => (
            "Control is only partially enforceable preventively.",
            "warning",
        ),
        DiagnosticCode::E_WAIVER_EXPIRED => {
            ("Waiver expired at or before the compiler clock.", "error")
        }
        DiagnosticCode::E_AWS_SCP_BUDGET_EXCEEDED => (
            "Packed AWS SCP/RCP statements exceed the byte or per-target budget.",
            "error",
        ),
        DiagnosticCode::E_GCP_CONSTRAINT_CONFLICT => (
            "Conflicting GCP policies target the same constraint on the same scope.",
            "error",
        ),
        DiagnosticCode::E_INVALID_SPEC => ("Structural PolicySpec validation failure.", "error"),
        DiagnosticCode::W_WAIVER_EXPIRING_SOON => (
            "Active waiver expires within the forecast window.",
            "warning",
        ),
        DiagnosticCode::W_SCP_BUDGET_HIGH => (
            "AWS SCP/RCP byte-budget utilization is above the warning threshold.",
            "warning",
        ),
        DiagnosticCode::W_WAIVER_NOT_ENFORCEABLE => (
            "Waiver cannot be enforced on this cloud or artifact type and stays fail-closed.",
            "warning",
        ),
    };
    rule_descriptor(diagnostic_code_str(code), text, level)
}

fn rule_descriptor(id: &str, text: &str, level: &str) -> Value {
    json!({
        "id": id,
        "name": id,
        "shortDescription": { "text": text },
        "defaultConfiguration": { "level": level },
        "helpUri": POLY_INFORMATION_URI,
    })
}

/// Canonical string form of a diagnostic code (identical to its serde representation).
pub const fn diagnostic_code_str(code: DiagnosticCode) -> &'static str {
    match code {
        DiagnosticCode::E_SCHEMA_DRIFT => "E_SCHEMA_DRIFT",
        DiagnosticCode::E_PREVENTIVE_ONLY => "E_PREVENTIVE_ONLY",
        DiagnosticCode::E_UNSUPPORTED_CONTROL => "E_UNSUPPORTED_CONTROL",
        DiagnosticCode::W_PARTIAL_ENFORCEMENT => "W_PARTIAL_ENFORCEMENT",
        DiagnosticCode::E_WAIVER_EXPIRED => "E_WAIVER_EXPIRED",
        DiagnosticCode::E_AWS_SCP_BUDGET_EXCEEDED => "E_AWS_SCP_BUDGET_EXCEEDED",
        DiagnosticCode::E_GCP_CONSTRAINT_CONFLICT => "E_GCP_CONSTRAINT_CONFLICT",
        DiagnosticCode::E_INVALID_SPEC => "E_INVALID_SPEC",
        DiagnosticCode::W_WAIVER_EXPIRING_SOON => "W_WAIVER_EXPIRING_SOON",
        DiagnosticCode::W_SCP_BUDGET_HIGH => "W_SCP_BUDGET_HIGH",
        DiagnosticCode::W_WAIVER_NOT_ENFORCEABLE => "W_WAIVER_NOT_ENFORCEABLE",
    }
}

// ---------------------------------------------------------------------------
// Deterministic hashing & UUIDs
// ---------------------------------------------------------------------------

fn pretty(v: &Value) -> String {
    let mut s = serde_json::to_string_pretty(v).unwrap_or_default();
    s.push('\n');
    s
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Name-based RFC 4122 version 5 (SHA-1) UUID, lowercase hyphenated.
pub fn uuid_v5(namespace: &[u8; 16], name: &str) -> String {
    format_uuid(&uuid_v5_bytes(namespace, name))
}

fn uuid_v5_bytes(namespace: &[u8; 16], name: &str) -> [u8; 16] {
    let mut input = Vec::with_capacity(16 + name.len());
    input.extend_from_slice(namespace);
    input.extend_from_slice(name.as_bytes());
    let digest = sha1(&input);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out[6] = (out[6] & 0x0f) | 0x50;
    out[8] = (out[8] & 0x3f) | 0x80;
    out
}

/// v5 UUID in Poly's namespace (`uuid_v5(NAMESPACE_URL, POLY_INFORMATION_URI)`).
fn poly_uuid(name: &str) -> String {
    let ns = uuid_v5_bytes(&UUID_NAMESPACE_URL, POLY_INFORMATION_URI);
    uuid_v5(&ns, name)
}

fn format_uuid(b: &[u8; 16]) -> String {
    let h = hex(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// SHA-1 (FIPS 180-4). Used only for name-based UUIDs and result fingerprints, never for security.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    assert!(
        msg.len().is_multiple_of(64),
        "SHA-1 padding yields whole blocks"
    );

    for block in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (slot, word) in w.iter_mut().zip(block.as_chunks::<4>().0) {
            *slot = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (hv, v) in h.iter_mut().zip([a, b, c, d, e]) {
            *hv = hv.wrapping_add(v);
        }
    }

    let mut out = [0u8; 20];
    for (chunk, v) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
        *chunk = v.to_be_bytes();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_matches_fips_vectors() {
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hex(&sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn uuid_v5_matches_rfc_reference() {
        // Python: uuid.uuid5(uuid.NAMESPACE_DNS, "python.org")
        assert_eq!(
            uuid_v5(&UUID_NAMESPACE_DNS, "python.org"),
            "886313e1-3b8a-5372-9b90-0c9aee199e5d"
        );
    }

    #[test]
    fn oscal_tokens_are_valid() {
        assert_eq!(
            oscal_token("HIPAA-164.312(a)(2)(iv)"),
            "HIPAA-164.312.a.2.iv"
        );
        assert_eq!(oscal_token("SOC2-CC6.7"), "SOC2-CC6.7");
        assert_eq!(oscal_token("800-53 AC-2"), "_800-53_AC-2");
    }

    #[test]
    fn csv_text_quotes_and_neutralizes() {
        assert_eq!(csv_text("plain"), "plain");
        assert_eq!(csv_text("a,b"), "\"a,b\"");
        assert_eq!(csv_text("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_text("=SUM(A1)"), "'=SUM(A1)");
        assert_eq!(csv_text("@x,y"), "\"'@x,y\"");
    }

    #[test]
    fn md_escapes_table_breakers() {
        assert_eq!(md("a|b"), "a\\|b");
        assert_eq!(md("x\r\ny\nz"), "x<br>y<br>z");
        assert_eq!(md("<script>"), "&lt;script&gt;");
    }
}
