//! Step-by-step evaluation explainer.
//!
//! `explain_vector` never re-implements policy semantics: it runs the exact simulator
//! (`evaluate_vector`) once and then walks the bundle's artifacts in the same order the
//! per-cloud evaluators visit them, correlating each artifact with the evaluator's
//! `matched_artifacts`, `unsimulated` reasons and trace lines. Artifact metadata from the
//! bundle (SCP/RCP name & `Sid`, Azure assignment / exemption name & expiry, GCP constraint
//! & `parentTarget`) enriches each step so a reviewer can read *why* the decision happened.
//!
//! Pure function of `(bundle, vector)`: no IO, no wall clock (ADR 0001).

use std::collections::BTreeSet;

use serde::Serialize;
use serde_json::Value;

use poly_ir::{
    AwsPolicyDoc, AwsPolicyType, AzureAssignment, AzureEnforcementMode, AzureExemption,
    AzurePolicyRef, Cloud, ConformanceVector, ExpectedDecision, GcpActionType, GcpOrgPolicy,
    PolicyBundle, SimInput,
};

use crate::{SimResult, evaluate_vector};

/// Step outcome: the artifact produced a deny.
pub const OUTCOME_DENY: &str = "deny";
/// Step outcome: the artifact exempted the request (active Azure exemption).
pub const OUTCOME_EXEMPT: &str = "exempt";
/// Step outcome: the artifact was evaluated but does not match / apply to this request.
pub const OUTCOME_NOT_MATCHED: &str = "not_matched";
/// Step outcome: the artifact applies and the request complies with it.
pub const OUTCOME_PASS: &str = "pass";
/// Step outcome: the artifact was not enforced for this request (disabled, expired,
/// overridden, reset, or short-circuited by an exemption).
pub const OUTCOME_SKIPPED: &str = "skipped";
/// Step outcome: the simulator could not evaluate the artifact faithfully (fail-closed).
pub const OUTCOME_UNSIMULATED: &str = "unsimulated";

const UNSIMULATED_PREFIX: &str = "UNSIMULATED: ";

/// One artifact visited while evaluating a vector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExplanationStep {
    /// 1-based position in evaluation order.
    pub step: usize,
    pub artifact_id: String,
    /// `aws_scp`, `aws_rcp`, `azure_assignment`, `azure_exemption`, `gcp_org_policy`,
    /// `gcp_custom_constraint`, or `simulator` (vector/bundle-level problems).
    pub artifact_kind: String,
    /// `deny`, `exempt`, `not_matched`, `pass`, `skipped`, or `unsimulated`.
    pub outcome: String,
    pub detail: String,
}

/// Structured, deterministic explanation of one simulated conformance vector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvaluationExplanation {
    pub vector_id: String,
    pub description: String,
    pub cloud: Cloud,
    pub now_utc: String,
    pub target_path: Vec<String>,
    pub decision: ExpectedDecision,
    pub expected: ExpectedDecision,
    pub passed: bool,
    pub summary: String,
    /// Deny artifacts exactly as reported by the simulator.
    pub matched_artifacts: Vec<String>,
    /// Constructs the simulator could not evaluate (any entry fails the vector).
    pub unsimulated: Vec<String>,
    pub steps: Vec<ExplanationStep>,
}

/// Explain how `bundle` decides `vector`, step by step.
pub fn explain_vector(bundle: &PolicyBundle, vector: &ConformanceVector) -> EvaluationExplanation {
    let result = evaluate_vector(bundle, vector);
    let mut steps = Steps::default();
    match (&vector.input, vector.cloud) {
        (SimInput::AwsApiCall { is_rcp_check, .. }, Cloud::Aws) => {
            explain_aws(bundle, vector, *is_rcp_check, &result, &mut steps);
        }
        (SimInput::AzureArmResource { .. }, Cloud::Azure) => {
            explain_azure(bundle, vector, &result, &mut steps);
        }
        (SimInput::GcpResourceOp { .. }, Cloud::Gcp) => {
            explain_gcp(bundle, vector, &result, &mut steps);
        }
        _ => {}
    }
    for reason in &result.unsimulated {
        if !steps.attributed(reason) {
            steps.push(
                "vector",
                "simulator",
                OUTCOME_UNSIMULATED,
                format!("not simulated: {reason}"),
            );
        }
    }
    let summary = summarize(&result, &steps.items);
    assert!(
        steps.items.iter().enumerate().all(|(i, s)| s.step == i + 1),
        "steps are numbered contiguously from 1"
    );
    EvaluationExplanation {
        vector_id: result.vector_id,
        description: vector.description.clone(),
        cloud: vector.cloud,
        now_utc: vector.now_utc.clone(),
        target_path: vector.target_path.clone(),
        decision: result.decision,
        expected: result.expected,
        passed: result.passed,
        summary,
        matched_artifacts: result.matched_artifacts,
        unsimulated: result.unsimulated,
        steps: steps.items,
    }
}

/// Plain-text rendering (stable, newline-terminated).
pub fn format_explanation_text(exp: &EvaluationExplanation) -> String {
    let mut out = String::new();
    out.push_str(&format!("Vector: {}\n", exp.vector_id));
    if !exp.description.is_empty() {
        out.push_str(&format!("Description: {}\n", exp.description));
    }
    out.push_str(&format!("Cloud: {}\n", exp.cloud.as_str()));
    out.push_str(&format!("Now (UTC): {}\n", exp.now_utc));
    out.push_str(&format!("Target path: {}\n", exp.target_path.join(" > ")));
    out.push_str(&format!(
        "Decision: {} (expected {}) => {}\n",
        decision_word(exp.decision),
        decision_word(exp.expected),
        verdict_word(exp.passed)
    ));
    out.push_str(&format!("Summary: {}\n", exp.summary));
    out.push_str("Steps:\n");
    if exp.steps.is_empty() {
        out.push_str("  (no Poly artifacts apply on this target path)\n");
    }
    for step in &exp.steps {
        out.push_str(&format!(
            "  {}. [{}] {} {}: {}\n",
            step.step, step.outcome, step.artifact_kind, step.artifact_id, step.detail
        ));
    }
    if !exp.matched_artifacts.is_empty() {
        out.push_str("Matched artifacts:\n");
        for artifact in &exp.matched_artifacts {
            out.push_str(&format!("  - {artifact}\n"));
        }
    }
    if !exp.unsimulated.is_empty() {
        out.push_str("Unsimulated:\n");
        for reason in &exp.unsimulated {
            out.push_str(&format!("  - {reason}\n"));
        }
    }
    out
}

/// GitHub-flavored Markdown rendering (stable, newline-terminated).
pub fn format_explanation_markdown(exp: &EvaluationExplanation) -> String {
    let mut out = String::new();
    out.push_str(&format!("### `{}`\n\n", md_code(&exp.vector_id)));
    if !exp.description.is_empty() {
        out.push_str(&format!("{}\n\n", md_text(&exp.description)));
    }
    out.push_str(&format!(
        "**{}** {} (expected `{}`, decision `{}`)\n\n",
        verdict_word(exp.passed),
        md_text(&exp.summary),
        decision_word(exp.expected),
        decision_word(exp.decision)
    ));
    out.push_str("| Field | Value |\n| --- | --- |\n");
    out.push_str(&format!("| Cloud | `{}` |\n", exp.cloud.as_str()));
    out.push_str(&format!("| Now (UTC) | `{}` |\n", md_code(&exp.now_utc)));
    let path = exp
        .target_path
        .iter()
        .map(|p| format!("`{}`", md_code(p)))
        .collect::<Vec<_>>()
        .join(" &gt; ");
    out.push_str(&format!("| Target path | {path} |\n\n"));
    out.push_str("| # | Outcome | Kind | Artifact | Detail |\n| --- | --- | --- | --- | --- |\n");
    if exp.steps.is_empty() {
        out.push_str("| - | - | - | - | No Poly artifacts apply on this target path |\n");
    }
    for step in &exp.steps {
        out.push_str(&format!(
            "| {} | {} | `{}` | `{}` | {} |\n",
            step.step,
            md_outcome(&step.outcome),
            step.artifact_kind,
            md_code(&step.artifact_id),
            md_text(&step.detail)
        ));
    }
    if !exp.matched_artifacts.is_empty() {
        out.push_str("\n**Matched artifacts**\n\n");
        for artifact in &exp.matched_artifacts {
            out.push_str(&format!("- `{}`\n", md_code(artifact)));
        }
    }
    if !exp.unsimulated.is_empty() {
        out.push_str("\n**Unsimulated (fail-closed)**\n\n");
        for reason in &exp.unsimulated {
            out.push_str(&format!("- {}\n", md_text(reason)));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Step accumulation & trace correlation
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct Steps {
    items: Vec<ExplanationStep>,
    /// Trace-line prefixes (evaluator `where_` labels) covered by an emitted step.
    prefixes: Vec<String>,
}

impl Steps {
    fn push(&mut self, artifact_id: &str, kind: &str, outcome: &str, detail: String) {
        self.items.push(ExplanationStep {
            step: self.items.len() + 1,
            artifact_id: artifact_id.to_owned(),
            artifact_kind: kind.to_owned(),
            outcome: outcome.to_owned(),
            detail,
        });
    }

    fn cover(&mut self, prefix: &str) {
        self.prefixes.push(prefix.to_owned());
    }

    /// True when an unsimulated reason belongs to an artifact already explained by a step.
    fn attributed(&self, reason: &str) -> bool {
        self.prefixes.iter().any(|p| reason.starts_with(p.as_str()))
    }
}

/// Trace lines (with the `UNSIMULATED: ` marker stripped) the evaluator emitted for the
/// artifact whose `where_` label is `prefix`. Returns `(remainder, unsimulated)` pairs.
fn lines_for<'a>(result: &'a SimResult, prefix: &str) -> Vec<(&'a str, bool)> {
    result
        .trace
        .iter()
        .filter_map(|line| {
            let (body, unsimulated) = match line.strip_prefix(UNSIMULATED_PREFIX) {
                Some(rest) => (rest, true),
                None => (line.as_str(), false),
            };
            body.strip_prefix(prefix).map(|rest| (rest, unsimulated))
        })
        .collect()
}

/// Strip the `": "` separator the evaluators place after a `where_` label.
fn after_colon(rest: &str) -> &str {
    rest.strip_prefix(": ").unwrap_or(rest)
}

// ---------------------------------------------------------------------------
// AWS
// ---------------------------------------------------------------------------

fn explain_aws(
    bundle: &PolicyBundle,
    vector: &ConformanceVector,
    is_rcp_check: bool,
    result: &SimResult,
    steps: &mut Steps,
) {
    let aws = &bundle.aws;
    let (policy_type, docs, label, kind) = if is_rcp_check {
        (
            AwsPolicyType::ResourceControlPolicy,
            &aws.rcps,
            "RCP",
            "aws_rcp",
        )
    } else {
        (
            AwsPolicyType::ServiceControlPolicy,
            &aws.scps,
            "SCP",
            "aws_scp",
        )
    };
    for target in &vector.target_path {
        let attachments = aws
            .attachments
            .iter()
            .filter(|a| a.target_id == *target && a.policy_type == policy_type);
        for attachment in attachments {
            let doc = docs
                .iter()
                .find(|d| d.logical_id == attachment.policy_logical_id);
            match doc {
                Some(doc) if doc.policy_type == policy_type => {
                    explain_aws_doc(doc, target, label, kind, result, steps);
                }
                _ => {
                    steps.cover(&format!("attachment `{}` ", attachment.logical_id));
                    steps.push(
                        &attachment.policy_logical_id,
                        kind,
                        OUTCOME_UNSIMULATED,
                        format!(
                            "attachment {} at {target} does not resolve to a {label} document in the bundle",
                            attachment.logical_id
                        ),
                    );
                }
            }
        }
    }
}

fn explain_aws_doc(
    doc: &AwsPolicyDoc,
    target: &str,
    label: &str,
    kind: &str,
    result: &SimResult,
    steps: &mut Steps,
) {
    let statements = statement_sids(&doc.document_json);
    let doc_prefix = format!("{label} `{}` ", doc.logical_id);
    steps.cover(&doc_prefix);
    let Some(sids) = statements else {
        steps.push(
            &doc.logical_id,
            kind,
            OUTCOME_UNSIMULATED,
            format!(
                "{label} \"{}\" attached at {target}: documentJson has no parseable Statement",
                doc.name
            ),
        );
        return;
    };
    for sid in sids {
        let prefix = format!("{label} {} @ {target} / {sid}", doc.logical_id);
        steps.cover(&prefix);
        let deny_id = format!("aws:{}#{sid}@{target}", doc.logical_id);
        let lines = lines_for(result, &prefix);
        let reason = lines.first().map_or("", |(rest, _)| after_colon(rest));
        let (outcome, verdict) = if result.matched_artifacts.contains(&deny_id) {
            (OUTCOME_DENY, "explicit Deny matched")
        } else if lines.iter().any(|(_, unsimulated)| *unsimulated) {
            (OUTCOME_UNSIMULATED, "could not be simulated")
        } else if reason.starts_with("Allow statement matched") {
            (OUTCOME_PASS, "Allow statement matched")
        } else if lines.is_empty() {
            (OUTCOME_SKIPPED, "not evaluated")
        } else {
            (OUTCOME_NOT_MATCHED, "statement did not match")
        };
        let detail = format!(
            "{label} \"{}\" statement {sid} attached at {target}: {verdict}{}",
            doc.name,
            reason_suffix(reason)
        );
        steps.push(&format!("{}:{sid}", doc.logical_id), kind, outcome, detail);
    }
}

/// Statement `Sid`s exactly as the AWS evaluator names them (`#<index>` when absent).
fn statement_sids(document_json: &str) -> Option<Vec<String>> {
    let parsed: Value = serde_json::from_str(document_json).ok()?;
    let statements: Vec<&Value> = match parsed.get("Statement") {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(single @ Value::Object(_)) => vec![single],
        _ => return None,
    };
    Some(
        statements
            .into_iter()
            .enumerate()
            .map(|(index, statement)| {
                statement
                    .get("Sid")
                    .and_then(Value::as_str)
                    .map_or_else(|| format!("#{index}"), str::to_owned)
            })
            .collect(),
    )
}

fn reason_suffix(reason: &str) -> String {
    let reason = reason
        .trim_start_matches("Deny MATCHED")
        .trim_start_matches("Allow statement matched (no effect beyond FullAWSAccess)")
        .trim_start_matches("not matched")
        .trim_start_matches(" — ")
        .trim();
    if reason.is_empty() {
        String::new()
    } else {
        format!(" ({reason})")
    }
}

// ---------------------------------------------------------------------------
// Azure
// ---------------------------------------------------------------------------

fn explain_azure(
    bundle: &PolicyBundle,
    vector: &ConformanceVector,
    result: &SimResult,
    steps: &mut Steps,
) {
    let azure = &bundle.azure;
    for assignment in &azure.assignments {
        if !vector.target_path.contains(&assignment.scope_id) {
            continue;
        }
        let where_ = format!(
            "assignment {} @ {}",
            assignment.logical_id, assignment.scope_id
        );
        steps.cover(&where_);
        let enforced = assignment.enforcement_mode != AzureEnforcementMode::DoNotEnforce;
        let exemptions: Vec<&AzureExemption> = azure
            .exemptions
            .iter()
            .filter(|e| {
                e.assignment_logical_id == assignment.logical_id
                    && vector.target_path.contains(&e.scope_id)
            })
            .collect();
        if enforced {
            for exemption in &exemptions {
                explain_exemption(exemption, result, steps);
            }
        }
        explain_assignment(assignment, &where_, enforced, result, steps);
    }
}

fn explain_exemption(exemption: &AzureExemption, result: &SimResult, steps: &mut Steps) {
    steps.cover(&format!("exemption `{}` ", exemption.logical_id));
    let active_marker = format!("active exemption {} (", exemption.logical_id);
    let expired_marker = format!(
        "exemption {} @ {} EXPIRED",
        exemption.logical_id, exemption.scope_id
    );
    let scope = if exemption.policy_definition_reference_ids.is_empty() {
        "whole assignment".to_owned()
    } else {
        format!(
            "Initiative members [{}]",
            exemption.policy_definition_reference_ids.join(", ")
        )
    };
    let head = format!(
        "exemption \"{}\" ({}) at {} for assignment {} covering {scope}, waiver {}, expiresOn {}",
        exemption.name,
        exemption.category,
        exemption.scope_id,
        exemption.assignment_logical_id,
        exemption.waiver_id,
        exemption.expires_on
    );
    let (outcome, tail) = if result.trace.iter().any(|l| l.contains(&active_marker)) {
        (
            OUTCOME_EXEMPT,
            format!("active at {}; request exempted", result_now(result)),
        )
    } else if result.trace.iter().any(|l| l.starts_with(&expired_marker)) {
        (
            OUTCOME_SKIPPED,
            format!("EXPIRED at {}; grants nothing", result_now(result)),
        )
    } else if result
        .unsimulated
        .iter()
        .any(|u| u.contains(&format!("exemption `{}`", exemption.logical_id)))
    {
        (OUTCOME_UNSIMULATED, "could not be simulated".to_owned())
    } else {
        (
            OUTCOME_SKIPPED,
            "not consulted (assignment already exempted or evaluation stopped earlier)".to_owned(),
        )
    };
    steps.push(
        &exemption.logical_id,
        "azure_exemption",
        outcome,
        format!("{head}: {tail}"),
    );
}

/// `now=` value from the evaluator's opening trace line (the vector's parsed `nowUtc`).
fn result_now(result: &SimResult) -> &str {
    result
        .trace
        .iter()
        .find_map(|l| l.split(" now=").nth(1))
        .unwrap_or("nowUtc")
}

fn explain_assignment(
    assignment: &AzureAssignment,
    where_: &str,
    enforced: bool,
    result: &SimResult,
    steps: &mut Steps,
) {
    let head = format!(
        "assignment \"{}\" ({}) of {} at {}",
        assignment.display_name,
        assignment.name,
        describe_policy_ref(&assignment.policy_ref),
        assignment.scope_id
    );
    let deny_prefix = format!("azure:{}#", assignment.logical_id);
    let lines = lines_for(result, where_);
    let member_lines: Vec<String> = lines
        .iter()
        .filter_map(|(rest, _)| rest.strip_prefix(" / "))
        .map(str::to_owned)
        .collect();
    let (outcome, tail) = if !enforced {
        (
            OUTCOME_SKIPPED,
            "enforcementMode DoNotEnforce; not evaluated".to_owned(),
        )
    } else if result
        .matched_artifacts
        .iter()
        .any(|a| a.starts_with(&deny_prefix))
    {
        (OUTCOME_DENY, member_lines.join("; "))
    } else if lines
        .iter()
        .any(|(rest, _)| rest.starts_with(": exempted by active exemption"))
    {
        (
            OUTCOME_EXEMPT,
            "whole assignment exempted by an active exemption".to_owned(),
        )
    } else if lines.iter().any(|(_, unsimulated)| *unsimulated) {
        let reasons: Vec<&str> = lines
            .iter()
            .filter(|(_, u)| *u)
            .map(|(rest, _)| after_colon(rest))
            .collect();
        (OUTCOME_UNSIMULATED, reasons.join("; "))
    } else if member_lines.is_empty() {
        (OUTCOME_SKIPPED, "not evaluated".to_owned())
    } else {
        (OUTCOME_PASS, member_lines.join("; "))
    };
    steps.push(
        &assignment.logical_id,
        "azure_assignment",
        outcome,
        format!("{head}: {tail}"),
    );
}

fn describe_policy_ref(policy_ref: &AzurePolicyRef) -> String {
    match policy_ref {
        AzurePolicyRef::Builtin { guid, .. } => format!("built-in policy {guid}"),
        AzurePolicyRef::Custom { logical_id } => format!("custom definition {logical_id}"),
        AzurePolicyRef::Initiative { logical_id } => format!("Initiative {logical_id}"),
    }
}

// ---------------------------------------------------------------------------
// GCP
// ---------------------------------------------------------------------------

fn explain_gcp(
    bundle: &PolicyBundle,
    vector: &ConformanceVector,
    result: &SimResult,
    steps: &mut Steps,
) {
    let gcp = &bundle.gcp;
    let constraints: BTreeSet<&str> = gcp
        .org_policies
        .iter()
        .filter(|p| vector.target_path.contains(&p.parent_target))
        .map(|p| p.constraint_name.as_str())
        .collect();
    for constraint in constraints {
        let header = format!("{constraint} via ");
        steps.cover(&header);
        let reset = result
            .trace
            .iter()
            .any(|l| *l == format!("{constraint}: reset to default (not enforced)"));
        // Leaf-first, mirroring the evaluator's effective-policy resolution.
        for target in vector.target_path.iter().rev() {
            let policies = gcp
                .org_policies
                .iter()
                .filter(|p| p.parent_target == *target && p.constraint_name == constraint);
            for policy in policies {
                explain_org_policy(bundle, policy, &header, reset, result, steps);
            }
        }
    }
}

fn explain_org_policy(
    bundle: &PolicyBundle,
    policy: &GcpOrgPolicy,
    header: &str,
    reset: bool,
    result: &SimResult,
    steps: &mut Steps,
) {
    let constraint = policy.constraint_name.as_str();
    let custom = constraint.starts_with("custom.");
    let kind = if custom {
        "gcp_custom_constraint"
    } else {
        "gcp_org_policy"
    };
    let member = format!("{} @ {}", policy.logical_id, policy.parent_target);
    let lines: Vec<(&str, bool)> = lines_for(result, header)
        .into_iter()
        .filter_map(|(rest, unsimulated)| {
            let (source, verdict) = rest.split_once(": ")?;
            source
                .split(" + ")
                .any(|s| s == member)
                .then_some((verdict, unsimulated))
        })
        .collect();
    let mut head = format!("org policy on {constraint} at {}", policy.parent_target);
    if policy.inherit_from_parent {
        head.push_str(" (inheritFromParent)");
    }
    if custom {
        head.push_str(&describe_custom(bundle, constraint));
    }
    let deny_id = format!("gcp:{}#{constraint}", policy.logical_id);
    let verdicts: Vec<&str> = lines.iter().map(|(v, _)| *v).collect();
    let (outcome, tail) = if policy.reset {
        (
            OUTCOME_SKIPPED,
            "reset: true restores the constraint default".to_owned(),
        )
    } else if reset {
        (
            OUTCOME_SKIPPED,
            "overridden: a more specific policy resets the constraint to its default".to_owned(),
        )
    } else if result.matched_artifacts.contains(&deny_id) {
        (OUTCOME_DENY, verdicts.join("; "))
    } else if lines.iter().any(|(_, unsimulated)| *unsimulated) {
        (OUTCOME_UNSIMULATED, verdicts.join("; "))
    } else if lines.is_empty() {
        (
            OUTCOME_SKIPPED,
            "not part of the effective policy (a more specific policy does not inherit it)"
                .to_owned(),
        )
    } else {
        (gcp_outcome(&verdicts), verdicts.join("; "))
    };
    steps.push(&policy.logical_id, kind, outcome, format!("{head}: {tail}"));
}

/// Classify a non-denying GCP verdict (evaluator trace remainders for one policy).
fn gcp_outcome(verdicts: &[&str]) -> &'static str {
    let checks: Vec<&str> = verdicts
        .iter()
        .copied()
        .filter(|v| !v.starts_with("enforce="))
        .collect();
    if checks.is_empty() {
        if verdicts.iter().any(|v| v.starts_with("enforce=false")) {
            OUTCOME_SKIPPED
        } else {
            OUTCOME_PASS
        }
    } else if checks.iter().all(|v| v.contains("not applicable to")) {
        OUTCOME_NOT_MATCHED
    } else {
        OUTCOME_PASS
    }
}

fn describe_custom(bundle: &PolicyBundle, constraint: &str) -> String {
    let suffix = format!("/customConstraints/{constraint}");
    let found = bundle
        .gcp
        .custom_constraints
        .iter()
        .find(|c| c.name == constraint || c.name.ends_with(&suffix));
    match found {
        Some(c) => {
            let action = match c.action_type {
                GcpActionType::Allow => "ALLOW",
                GcpActionType::Deny => "DENY",
            };
            format!(
                " [custom constraint {} \"{}\", {action} when `{}` on {} {}]",
                c.logical_id,
                c.display_name,
                c.condition_cel,
                c.method_types.join("/"),
                c.resource_types.join(", ")
            )
        }
        None => " [custom constraint definition missing from bundle]".to_owned(),
    }
}

// ---------------------------------------------------------------------------
// Summary & formatting helpers
// ---------------------------------------------------------------------------

fn summarize(result: &SimResult, steps: &[ExplanationStep]) -> String {
    let ids = |outcome: &str, kind: Option<&str>| -> Vec<String> {
        let mut seen = Vec::new();
        let selected = steps
            .iter()
            .filter(|s| s.outcome == outcome && kind.is_none_or(|k| s.artifact_kind == k));
        for step in selected {
            if !seen.contains(&step.artifact_id) {
                seen.push(step.artifact_id.clone());
            }
        }
        seen
    };
    let base = match result.decision {
        ExpectedDecision::Deny => {
            let mut deny = ids(OUTCOME_DENY, None);
            if deny.is_empty() {
                deny.clone_from(&result.matched_artifacts);
            }
            format!("DENIED by {}", deny.join(", "))
        }
        ExpectedDecision::Allow => {
            let mut exempt = ids(OUTCOME_EXEMPT, Some("azure_exemption"));
            if exempt.is_empty() {
                exempt = ids(OUTCOME_EXEMPT, None);
            }
            if exempt.is_empty() {
                let evaluated = steps
                    .iter()
                    .filter(|s| s.artifact_kind != "simulator")
                    .count();
                format!("ALLOWED (no matching deny across {evaluated} evaluated artifact(s))")
            } else {
                format!(
                    "ALLOWED (no matching deny; exempted by {})",
                    exempt.join(", ")
                )
            }
        }
    };
    if result.unsimulated.is_empty() {
        base
    } else {
        format!(
            "{base} [UNSIMULATED: {} construct(s); vector fails closed]",
            result.unsimulated.len()
        )
    }
}

fn decision_word(decision: ExpectedDecision) -> &'static str {
    match decision {
        ExpectedDecision::Allow => "allow",
        ExpectedDecision::Deny => "deny",
    }
}

fn verdict_word(passed: bool) -> &'static str {
    if passed { "PASS" } else { "FAIL" }
}

fn md_outcome(outcome: &str) -> String {
    match outcome {
        OUTCOME_DENY | OUTCOME_UNSIMULATED => format!("**{outcome}**"),
        _ => outcome.to_owned(),
    }
}

/// Escape text for a Markdown table cell / paragraph.
fn md_text(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('\n', " ")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Content inside a backtick code span inside a table cell.
fn md_code(text: &str) -> String {
    text.replace('`', "'")
        .replace('|', "\\|")
        .replace('\n', " ")
}
