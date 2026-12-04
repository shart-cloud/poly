//! Pass 3: Preventive Capability Matrix & Fail-Closed Honesty Pass (ADR 0004).

use poly_ir::{
    Cloud, ControlIntent, CoverageEntry, CoverageStatus, Diagnostic, DiagnosticCode,
    DiagnosticSeverity, EncryptionScope, EnforcementMode, Fidelity, PartialPolicyBehavior,
    PolicyDefinition, PolicySpec, PublicNetworkTarget, TlsService, UnsupportedPolicyBehavior,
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

        (ControlIntent::RequireTlsInTransit { services, .. }, Cloud::Aws) => {
            if object_storage_only(services) {
                (Fidelity::PreventiveFull, None)
            } else {
                (
                    Fidelity::PreventivePartial,
                    Some(
                        "AWS `aws:SecureTransport` / `s3:TlsVersion` deny statements cover S3 (and RCP-supported services); database and generic API TLS settings are enforced only where the service exposes a TLS condition key.",
                    ),
                )
            }
        }
        (ControlIntent::RequireTlsInTransit { services, .. }, Cloud::Azure) => {
            if object_storage_only(services) {
                (Fidelity::PreventiveFull, None)
            } else if services.contains(&TlsService::ObjectStorage) {
                (
                    Fidelity::PreventivePartial,
                    Some(
                        "Azure Policy denies Storage Accounts without HTTPS-only / minimum TLS; database and generic API TLS settings are not yet covered by verified aliases.",
                    ),
                )
            } else {
                (
                    Fidelity::Unsupported,
                    Some(
                        "Azure verified TLS aliases cover `object_storage` (`Microsoft.Storage/storageAccounts`) only; database and generic API TLS settings are not yet covered.",
                    ),
                )
            }
        }
        (ControlIntent::RequireTlsInTransit { services, .. }, Cloud::Gcp) => {
            if services.contains(&TlsService::Database) {
                (
                    Fidelity::PreventivePartial,
                    Some(
                        "GCP Custom Organization Policy CEL enforces `settings.ipConfiguration.requireSsl` on Cloud SQL only; GCS and Google APIs are TLS-only by platform default and expose no preventive constraint.",
                    ),
                )
            } else {
                (
                    Fidelity::Unsupported,
                    Some(
                        "GCP exposes no preventive Organization Policy constraint for object storage or API transport TLS (TLS is platform-enforced); only Cloud SQL `requireSsl` is enforceable.",
                    ),
                )
            }
        }

        (ControlIntent::BlockPublicNetwork { targets }, Cloud::Aws) => {
            let has_aws_target = targets.iter().any(|t| {
                matches!(
                    t,
                    PublicNetworkTarget::InternetGateway | PublicNetworkTarget::ComputeVm
                )
            });
            if has_aws_target {
                (
                    Fidelity::PreventivePartial,
                    Some(
                        "AWS SCP blocks creating/attaching Internet Gateways and allocating/associating Elastic IPs, but cannot remediate pre-existing public subnets or inspect RDS PubliclyAccessible without a service condition key.",
                    ),
                )
            } else {
                (
                    Fidelity::Unsupported,
                    Some(
                        "AWS SCP has no verified IAM condition key to prevent public RDS endpoints; target `internet_gateway` or `compute_vm` or attach an AWS escape hatch.",
                    ),
                )
            }
        }
        (ControlIntent::BlockPublicNetwork { targets }, Cloud::Azure) => {
            let has_vm = targets.contains(&PublicNetworkTarget::ComputeVm);
            let only_vm = !targets.is_empty()
                && targets.iter().all(|t| *t == PublicNetworkTarget::ComputeVm);
            if only_vm {
                (Fidelity::PreventiveFull, None)
            } else if has_vm {
                (
                    Fidelity::PreventivePartial,
                    Some(
                        "Azure built-in `NetworkPublicIPNic_Deny` blocks public IPs on VM network interfaces; database public endpoints and AWS-style Internet Gateways are not covered by this built-in.",
                    ),
                )
            } else {
                (
                    Fidelity::Unsupported,
                    Some(
                        "Azure built-in `NetworkPublicIPNic_Deny` applies to `compute_vm` NIC public IPs only; database-only or internet_gateway-only targets are unsupported.",
                    ),
                )
            }
        }
        (ControlIntent::BlockPublicNetwork { targets }, Cloud::Gcp) => {
            let has_vm_or_db = targets.iter().any(|t| {
                matches!(
                    t,
                    PublicNetworkTarget::ComputeVm | PublicNetworkTarget::Database
                )
            });
            let has_igw = targets.contains(&PublicNetworkTarget::InternetGateway);
            if has_vm_or_db && !has_igw {
                (Fidelity::PreventiveFull, None)
            } else if has_vm_or_db {
                (
                    Fidelity::PreventivePartial,
                    Some(
                        "GCP managed constraints `compute.vmExternalIpAccess` and `sql.restrictPublicIp` block VM and Cloud SQL public IPs; GCP has no AWS-style Internet Gateway resource.",
                    ),
                )
            } else {
                (
                    Fidelity::Unsupported,
                    Some(
                        "GCP has no AWS-style Internet Gateway resource; target `compute_vm` and/or `database` for `compute.vmExternalIpAccess` and `sql.restrictPublicIp`.",
                    ),
                )
            }
        }

        (
            ControlIntent::RestrictStaticCredentials {
                block_root_usage,
                block_long_lived_keys,
                ..
            },
            Cloud::Aws,
        ) => {
            if *block_root_usage || *block_long_lived_keys {
                (Fidelity::PreventiveFull, None)
            } else {
                (
                    Fidelity::Unsupported,
                    Some(
                        "AWS has no Azure-style storage account shared key; enable `blockRootUsage` and/or `blockLongLivedKeys` for AWS.",
                    ),
                )
            }
        }
        (
            ControlIntent::RestrictStaticCredentials {
                block_root_usage,
                block_long_lived_keys,
                block_storage_shared_keys,
            },
            Cloud::Azure,
        ) => {
            if !*block_storage_shared_keys {
                (
                    Fidelity::Unsupported,
                    Some(
                        "Azure ARM Policy can only enforce `blockStorageSharedKeys` (`allowSharedKeyAccess`); Entra ID credentials live outside ARM Policy.",
                    ),
                )
            } else if !*block_root_usage && !*block_long_lived_keys {
                (Fidelity::PreventiveFull, None)
            } else {
                (
                    Fidelity::PreventivePartial,
                    Some(
                        "Azure Policy disables Storage Account shared key access; Entra ID application secrets/certificates live outside ARM Policy and are not covered.",
                    ),
                )
            }
        }
        (
            ControlIntent::RestrictStaticCredentials {
                block_long_lived_keys,
                ..
            },
            Cloud::Gcp,
        ) => {
            if *block_long_lived_keys {
                (Fidelity::PreventiveFull, None)
            } else {
                (
                    Fidelity::Unsupported,
                    Some(
                        "GCP has no account root user or storage shared keys; enable `blockLongLivedKeys` to enforce `constraints/iam.disableServiceAccountKeyCreation`.",
                    ),
                )
            }
        }

        (ControlIntent::RestrictServices { .. }, Cloud::Aws | Cloud::Azure | Cloud::Gcp) => {
            (Fidelity::PreventiveFull, None)
        }

        (ControlIntent::EnforceDataPerimeter { .. }, Cloud::Aws | Cloud::Gcp) => {
            (Fidelity::PreventiveFull, None)
        }
        (ControlIntent::EnforceDataPerimeter { .. }, Cloud::Azure) => (
            Fidelity::PreventivePartial,
            Some(
                "Azure Policy enforces a Storage network/public-blob perimeter; Entra ID cross-tenant access settings live outside ARM Policy and are not covered.",
            ),
        ),

        (ControlIntent::ProtectKmsKeys { .. }, Cloud::Aws | Cloud::Azure) => {
            (Fidelity::PreventiveFull, None)
        }
        (ControlIntent::ProtectKmsKeys { .. }, Cloud::Gcp) => (
            Fidelity::PreventivePartial,
            Some(
                "GCP `constraints/cloudkms.disableBeforeDestroy` enforces a disable-before-destroy two-step workflow on Cloud KMS key versions, but does not block disabling keys directly.",
            ),
        ),

        (ControlIntent::RequireImdsv2 { .. }, Cloud::Aws) => (Fidelity::PreventiveFull, None),
        (ControlIntent::RequireImdsv2 { .. }, Cloud::Azure) => (
            Fidelity::Unsupported,
            Some(
                "Azure IMDS already requires the `Metadata: true` request header natively and has no IMDSv1/v2 ARM Policy toggle.",
            ),
        ),
        (ControlIntent::RequireImdsv2 { .. }, Cloud::Gcp) => (
            Fidelity::Unsupported,
            Some(
                "GCP Compute Engine metadata server requires the `Metadata-Flavor: Google` header natively and has no IMDSv1/v2 Org Policy constraint.",
            ),
        ),

        (
            ControlIntent::HardenComputeRuntime {
                block_default_vpc,
                block_public_snapshots,
                require_shielded_vm,
            },
            Cloud::Aws,
        ) => {
            if !*block_default_vpc && !*block_public_snapshots {
                (
                    Fidelity::Unsupported,
                    Some(
                        "AWS SCP has no Shielded VM equivalent; enable `blockDefaultVpc` and/or `blockPublicSnapshots` for AWS.",
                    ),
                )
            } else if *require_shielded_vm {
                (
                    Fidelity::PreventivePartial,
                    Some(
                        "AWS SCP blocks recreating default VPCs and disabling account-level EBS encryption-by-default / snapshot block-public-access, but does not remediate pre-existing default VPCs or enable defaults that were never turned on; Shielded VM boot integrity is GCP-specific.",
                    ),
                )
            } else {
                (
                    Fidelity::PreventivePartial,
                    Some(
                        "AWS SCP blocks recreating default VPCs and disabling account-level EBS encryption-by-default / snapshot block-public-access, but does not remediate pre-existing default VPCs or enable defaults that were never turned on.",
                    ),
                )
            }
        }
        (
            ControlIntent::HardenComputeRuntime {
                block_default_vpc,
                block_public_snapshots,
                require_shielded_vm,
            },
            Cloud::Azure,
        ) => {
            if !*block_public_snapshots {
                (
                    Fidelity::Unsupported,
                    Some(
                        "Azure built-in compute runtime hardening covers managed disk public-export blocking (`blockPublicSnapshots`); default VPC and GCP Shielded VM constraints have no direct Azure ARM Policy equivalent.",
                    ),
                )
            } else if !*block_default_vpc && !*require_shielded_vm {
                (
                    Fidelity::PreventivePartial,
                    Some(
                        "Azure built-in denies public network access/export on `Microsoft.Compute/disks`, not standalone snapshots.",
                    ),
                )
            } else {
                (
                    Fidelity::PreventivePartial,
                    Some(
                        "Azure built-in denies public network access/export on `Microsoft.Compute/disks`, not standalone snapshots; default VPC blocking and GCP Shielded VM enforcement are not covered.",
                    ),
                )
            }
        }
        (
            ControlIntent::HardenComputeRuntime {
                block_default_vpc,
                block_public_snapshots,
                require_shielded_vm,
            },
            Cloud::Gcp,
        ) => {
            if !*block_default_vpc && !*require_shielded_vm {
                (
                    Fidelity::Unsupported,
                    Some(
                        "GCP Org Policy covers `blockDefaultVpc` (`compute.skipDefaultNetworkCreation`) and `requireShieldedVm` (`compute.requireShieldedVm` + `compute.disableSerialPortAccess`); snapshot export blocking has no single boolean Org Policy constraint.",
                    ),
                )
            } else if *block_public_snapshots {
                (
                    Fidelity::PreventivePartial,
                    Some(
                        "GCP Org Policy enforces `compute.skipDefaultNetworkCreation`, `compute.requireShieldedVm`, and `compute.disableSerialPortAccess`; EBS-style snapshot public-block settings do not apply directly.",
                    ),
                )
            } else {
                (Fidelity::PreventiveFull, None)
            }
        }
    }
}

/// `true` when `services` is non-empty and targets only object storage.
fn object_storage_only(services: &[TlsService]) -> bool {
    !services.is_empty() && services.iter().all(|s| *s == TlsService::ObjectStorage)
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
                    "policy `{}` requested `mode = \"audit\"`, but Poly v0.1 enforces preventive guardrails only",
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
