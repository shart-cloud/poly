//! Pass 3: Preventive Capability Matrix & Fail-Closed Honesty Pass (ADR 0004).

use polyscript_ir::{
    Cloud, ControlIntent, CoverageEntry, CoverageStatus, Diagnostic, DiagnosticCode,
    DiagnosticSeverity, EncryptionScope, EnforcementMode, Fidelity, PartialPolicyBehavior, PolicyDefinition,
    PolicySpec, UnsupportedPolicyBehavior,
};

/// One approved `(policy, cloud, scope)` lowering task emitted by Pass 3.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoweringItem {
    pub policy_id: String,
    pub cloud: Cloud,
    pub scope: String,
    pub fidelity: Fidelity,
    pub rationale: Option<String>,
}

/// Output of the capability & honesty pass.
#[derive(Clone, Debug, Default)]
pub struct HonestyPlan {
    pub items: Vec<LoweringItem>,
    pub coverage_entries: Vec<CoverageEntry>,
    pub diagnostics: Vec<Diagnostic>,
}

/// Authoritative per-cloud preventive fidelity table for all `ControlIntent` variants.
///
/// Exhaustive `match` guarantees adding a new `ControlIntent` is a Rust compile error
/// until its preventive fidelity across AWS, Azure, and GCP is explicitly classified.
pub fn intent_fidelity(intent: &ControlIntent, cloud: Cloud) -> (Fidelity, Option<&'static str>) {
    match (intent, cloud) {
        (ControlIntent::RestrictRegions { .. }, Cloud::Aws | Cloud::Azure | Cloud::Gcp) => {
            (Fidelity::PreventiveFull, None)
        }

        (ControlIntent::BlockPublicStorage { .. }, Cloud::Aws) => (
            Fidelity::PreventivePartial,
            Some("AWS SCP blocks disabling S3 Block Public Access and public canned ACLs (and optional RCP restricts non-org principals), but cannot remediate pre-existing public buckets."),
        ),
        (ControlIntent::BlockPublicStorage { .. }, Cloud::Azure | Cloud::Gcp) => {
            (Fidelity::PreventiveFull, None)
        }

        (ControlIntent::RequireTagsOnCreate { .. }, Cloud::Aws) => (
            Fidelity::PreventivePartial,
            Some("AWS SCP enforces `aws:RequestTag` at creation APIs only; pre-existing untagged resources are not retroactively modified."),
        ),
        (ControlIntent::RequireTagsOnCreate { .. }, Cloud::Azure) => {
            (Fidelity::PreventiveFull, None)
        }
        (ControlIntent::RequireTagsOnCreate { .. }, Cloud::Gcp) => (
            Fidelity::Unsupported,
            Some("GCP Organization Policy does not provide a generic preventive mandatory-tag/label constraint across arbitrary resource types."),
        ),

        (ControlIntent::RequireCmkEncryption { .. }, Cloud::Aws) => (
            Fidelity::PreventivePartial,
            Some("AWS SCP enforces KMS encryption parameters on creation/write APIs; pre-existing unencrypted resources are not retroactively re-encrypted."),
        ),
        (ControlIntent::RequireCmkEncryption { scopes, .. }, Cloud::Azure) => {
            let object_storage_only = !scopes.is_empty()
                && scopes.iter().all(|s| *s == EncryptionScope::ObjectStorage);
            if object_storage_only {
                (Fidelity::PreventiveFull, None)
            } else {
                (
                    Fidelity::PreventivePartial,
                    Some("Custom Deny Azure Policy enforces CMK on Microsoft.Storage/storageAccounts; block storage, database, and secrets CMK aliases are not yet covered in v0.1."),
                )
            }
        }
        (ControlIntent::RequireCmkEncryption { .. }, Cloud::Gcp) => (
            Fidelity::PreventivePartial,
            Some("GCP Custom Organization Policy CEL enforces CMK on supported resource types (e.g., GCS Bucket, GKE Cluster, Cloud SQL)."),
        ),

        (ControlIntent::ProtectAuditLogging { .. }, Cloud::Aws) => (Fidelity::PreventiveFull, None),
        (ControlIntent::ProtectAuditLogging { .. }, Cloud::Azure) => (
            Fidelity::PreventivePartial,
            Some("Azure Policy denies ARM-level deletion/disabling of diagnostic settings; pair with RBAC locks for full immutability."),
        ),
        (ControlIntent::ProtectAuditLogging { .. }, Cloud::Gcp) => (
            Fidelity::PreventivePartial,
            Some("GCP Custom Organization Policy CEL prevents LogSink tampering/deletion on supported logging resources."),
        ),
    }
}

fn evaluate_policy_cloud(pol: &PolicyDefinition, cloud: Cloud) -> (Fidelity, Option<String>) {
    // Provider-native escape hatch explicitly overrides portable intent for this cloud.
    if pol.escape_hatches.contains_key(&cloud) {
        return (Fidelity::PreventiveFull, None);
    }
    match &pol.intent {
        Some(intent) => {
            let (fidelity, rationale) = intent_fidelity(intent, cloud);
            (fidelity, rationale.map(str::to_owned))
        }
        None => (
            Fidelity::Unsupported,
            Some("No portable intent or escape hatch defined for this cloud.".to_owned()),
        ),
    }
}

/// Evaluate every `(policy, cloud, scope)` tuple against v0.1 preventive honesty rules.
pub fn evaluate_honesty(spec: &PolicySpec) -> HonestyPlan {
    let mut plan = HonestyPlan::default();

    for pol in &spec.policies {
        // v0.1 is preventive-only (ADR 0004).
        if pol.mode == EnforcementMode::Audit {
            plan.diagnostics.push(Diagnostic {
                code: DiagnosticCode::E_PREVENTIVE_ONLY,
                severity: DiagnosticSeverity::Error,
                policy_id: Some(pol.id.clone()),
                cloud: None,
                scope: None,
                source_span: pol.source_span.clone(),
                message: format!(
                    "policy `{}` requested `mode = \"audit\"`, but Polyscript v0.1 enforces preventive guardrails only",
                    pol.id
                ),
                remediation: Some(
                    "Set `mode` to `\"enforce\"` (AWS SCPs have no native audit/dry-run mode)."
                        .to_owned(),
                ),
            });
            for &cloud in &pol.clouds {
                let (fidelity, rationale) = evaluate_policy_cloud(pol, cloud);
                for scope in &pol.scopes {
                    plan.coverage_entries.push(CoverageEntry {
                        policy_id: pol.id.clone(),
                        cloud,
                        scope: scope.clone(),
                        fidelity,
                        status: CoverageStatus::Failed,
                        rationale: rationale.clone(),
                        artifact_logical_ids: Vec::new(),
                    });
                }
            }
            continue;
        }

        for &cloud in &pol.clouds {
            let (fidelity, rationale) = evaluate_policy_cloud(pol, cloud);

            match fidelity {
                Fidelity::Unsupported => {
                    let is_skip = pol.on_unsupported == UnsupportedPolicyBehavior::Skip;
                    if !is_skip {
                        plan.diagnostics.push(Diagnostic {
                            code: DiagnosticCode::E_UNSUPPORTED_CONTROL,
                            severity: DiagnosticSeverity::Error,
                            policy_id: Some(pol.id.clone()),
                            cloud: Some(cloud),
                            scope: None,
                            source_span: pol.source_span.clone(),
                            message: format!(
                                "policy `{}` cannot be enforced preventively on `{}`: {}",
                                pol.id,
                                cloud.as_str(),
                                rationale.as_deref().unwrap_or("unsupported control")
                            ),
                            remediation: Some(
                                "Provide a provider-native `.escapeHatch(...)`, remove this cloud from `.clouds(...)`, or explicitly opt in with `.onUnsupported(\"skip\")`."
                                    .to_owned(),
                            ),
                        });
                    }
                    for scope in &pol.scopes {
                        plan.coverage_entries.push(CoverageEntry {
                            policy_id: pol.id.clone(),
                            cloud,
                            scope: scope.clone(),
                            fidelity,
                            status: if is_skip {
                                CoverageStatus::Skipped
                            } else {
                                CoverageStatus::Failed
                            },
                            rationale: rationale.clone(),
                            artifact_logical_ids: Vec::new(),
                        });
                    }
                }
                Fidelity::PreventivePartial => {
                    let is_error = pol.on_partial == PartialPolicyBehavior::Error;
                    plan.diagnostics.push(Diagnostic {
                        code: DiagnosticCode::W_PARTIAL_ENFORCEMENT,
                        severity: if is_error {
                            DiagnosticSeverity::Error
                        } else {
                            DiagnosticSeverity::Warning
                        },
                        policy_id: Some(pol.id.clone()),
                        cloud: Some(cloud),
                        scope: None,
                        source_span: pol.source_span.clone(),
                        message: format!(
                            "policy `{}` has partial preventive enforcement on `{}`: {}",
                            pol.id,
                            cloud.as_str(),
                            rationale.as_deref().unwrap_or("partial coverage")
                        ),
                        remediation: if is_error {
                            Some(
                                "Set `.onPartial(\"allow_with_warning\")` to accept documented partial preventive coverage."
                                    .to_owned(),
                            )
                        } else {
                            None
                        },
                    });

                    for scope in &pol.scopes {
                        if is_error {
                            plan.coverage_entries.push(CoverageEntry {
                                policy_id: pol.id.clone(),
                                cloud,
                                scope: scope.clone(),
                                fidelity,
                                status: CoverageStatus::Failed,
                                rationale: rationale.clone(),
                                artifact_logical_ids: Vec::new(),
                            });
                        } else {
                            plan.items.push(LoweringItem {
                                policy_id: pol.id.clone(),
                                cloud,
                                scope: scope.clone(),
                                fidelity,
                                rationale: rationale.clone(),
                            });
                            plan.coverage_entries.push(CoverageEntry {
                                policy_id: pol.id.clone(),
                                cloud,
                                scope: scope.clone(),
                                fidelity,
                                status: CoverageStatus::Enforced,
                                rationale: rationale.clone(),
                                artifact_logical_ids: Vec::new(),
                            });
                        }
                    }
                }
                Fidelity::PreventiveFull => {
                    for scope in &pol.scopes {
                        plan.items.push(LoweringItem {
                            policy_id: pol.id.clone(),
                            cloud,
                            scope: scope.clone(),
                            fidelity,
                            rationale: rationale.clone(),
                        });
                        plan.coverage_entries.push(CoverageEntry {
                            policy_id: pol.id.clone(),
                            cloud,
                            scope: scope.clone(),
                            fidelity,
                            status: CoverageStatus::Enforced,
                            rationale: rationale.clone(),
                            artifact_logical_ids: Vec::new(),
                        });
                    }
                }
            }
        }
    }

    plan
}
