//! Sans-IO policy compiler core (ADR 0001).
//!
//! Pure, deterministic compilation:
//! `compile(spec, schemas, lockfile, now_utc, opts) -> CompileOutput`
//!
//! Zero filesystem IO, zero networking, zero wall-clock access. Compiles identically
//! for native CLI and `wasm32-unknown-unknown`.

pub mod capability;
pub mod check;
pub mod diff;
pub mod drift;
pub mod import;
pub mod import_azure;
pub mod import_gcp;
pub mod lowering;
pub mod packing;
pub mod regions;
pub mod report;
pub mod schema_gate;
pub mod services;
pub mod time;
pub mod validate;
pub mod waivers;

use poly_ir::{
    BundleSchemaLock, COVERAGE_REPORT_VERSION, Cloud, CompileOutput, CoverageReport,
    CoverageStatus, Lockfile, PolicyBundle, PolicySpec, SchemaPack,
};

pub use capability::{HonestyPlan, LoweringItem, intent_fidelity};
pub use poly_ir::{POLICY_BUNDLE_VERSION, POLICY_SPEC_VERSION};
pub use regions::{RegionMapping, resolve_region, resolve_regions_for_cloud};
pub use schema_gate::validate_bundle_against_schemas;
pub use services::{ServiceMapping, resolve_services_for_cloud};
pub use time::UtcTimestamp;

/// Options controlling deterministic compilation passes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompileOptions {
    /// When true, ignore existing AWS SCP slot pins in `Lockfile` and rebalance from scratch.
    pub repack: bool,
    /// When true, distribute AWS SCP statements evenly across the minimum slot count instead of
    /// filling slot 0 to the 5,120-byte ceiling first (reduces `W_SCP_BUDGET_HIGH` headroom pressure).
    pub balance_aws_scps: bool,
    /// Override maximum AWS SCPs per target (defaults to `quotas.max_scps_per_target - default_reserved_scps`).
    pub max_scps_per_target: Option<usize>,
}

/// Compile a `PolicySpec` against a live-fetched `SchemaPack`, `Lockfile`, and injected UTC clock.
pub fn compile(
    spec: &PolicySpec,
    schemas: &SchemaPack,
    lockfile: &Lockfile,
    now_utc: &str,
    opts: &CompileOptions,
) -> CompileOutput {
    let mut diagnostics = Vec::new();

    // Pass 1: Structural & OrgGraph validation.
    let parsed_now = match validate::validate_spec(spec, now_utc) {
        Ok(ts) => ts,
        Err(spec_diags) => {
            return CompileOutput {
                bundle: None,
                coverage: CoverageReport {
                    schema_version: COVERAGE_REPORT_VERSION.to_owned(),
                    generated_at_utc: now_utc.to_owned(),
                    entries: Vec::new(),
                },
                diagnostics: spec_diags,
                lockfile: lockfile.clone(),
            };
        }
    };

    // Pass 2: Deterministic waiver clock evaluation.
    let evaluated_waivers = waivers::evaluate_waivers(spec, parsed_now);
    diagnostics.extend(evaluated_waivers.diagnostics);

    // Pass 3: Preventive capability & fail-closed honesty pass (ADR 0004).
    let mut honesty = capability::evaluate_honesty(spec);
    diagnostics.extend(honesty.diagnostics);

    // Assert completeness invariant: every (policy, cloud, scope) is accounted for in coverage.
    let expected_tuples: usize = spec
        .policies
        .iter()
        .map(|p| p.clouds.len() * p.scopes.len())
        .sum();
    assert!(
        honesty.coverage_entries.len() == expected_tuples,
        "coverage report accounts for every (policy, cloud, scope) tuple"
    );

    // If Passes 2 or 3 produced any error diagnostics, fail closed before emitting a bundle.
    if diagnostics.iter().any(poly_ir::Diagnostic::is_error) {
        return CompileOutput {
            bundle: None,
            coverage: CoverageReport {
                schema_version: COVERAGE_REPORT_VERSION.to_owned(),
                generated_at_utc: now_utc.to_owned(),
                entries: honesty.coverage_entries,
            },
            diagnostics,
            lockfile: lockfile.clone(),
        };
    }

    // Pass 4 & 5: Cloud lowering & target optimization passes.
    let default_max_scps = schemas
        .aws
        .quotas
        .max_scps_per_target
        .saturating_sub(schemas.aws.quotas.default_reserved_scps);
    let max_scps_per_target = opts.max_scps_per_target.unwrap_or(default_max_scps);

    let ctx = lowering::LoweringContext {
        spec,
        schemas,
        lockfile,
        active_waivers: &evaluated_waivers.active_by_policy,
        repack: opts.repack,
        max_scps_per_target,
    };

    let aws_items = lowering::items_for_cloud(&honesty.items, Cloud::Aws);
    let azure_items = lowering::items_for_cloud(&honesty.items, Cloud::Azure);
    let gcp_items = lowering::items_for_cloud(&honesty.items, Cloud::Gcp);

    let (aws_res, updated_lockfile) =
        lowering::aws::lower_aws_with(&ctx, &aws_items, opts.balance_aws_scps);
    let azure_res = lowering::azure::lower_azure(&ctx, &azure_items);
    let gcp_res = lowering::gcp::lower_gcp(&ctx, &gcp_items);

    diagnostics.extend(aws_res.diagnostics);
    diagnostics.extend(azure_res.diagnostics);
    diagnostics.extend(gcp_res.diagnostics);

    // Attach emitted logical IDs back onto coverage entries.
    for entry in &mut honesty.coverage_entries {
        if entry.status != CoverageStatus::Enforced {
            continue;
        }
        let key = (entry.policy_id.clone(), entry.scope.clone());
        let attr = match entry.cloud {
            Cloud::Aws => &aws_res.attribution,
            Cloud::Azure => &azure_res.attribution,
            Cloud::Gcp => &gcp_res.attribution,
        };
        if let Some(ids) = attr.get(&key) {
            entry.artifact_logical_ids = ids.clone();
        }
    }

    let coverage = CoverageReport {
        schema_version: COVERAGE_REPORT_VERSION.to_owned(),
        generated_at_utc: now_utc.to_owned(),
        entries: honesty.coverage_entries,
    };

    if diagnostics.iter().any(poly_ir::Diagnostic::is_error) {
        return CompileOutput {
            bundle: None,
            coverage,
            diagnostics,
            lockfile: lockfile.clone(),
        };
    }

    let bundle = PolicyBundle {
        schema_version: POLICY_BUNDLE_VERSION.to_owned(),
        schema_lock: BundleSchemaLock {
            schema_pack_version: schemas.schema_version.clone(),
            digest_sha256: schemas.digest_sha256.clone(),
            fetched_at_utc: schemas.fetched_at_utc.clone(),
        },
        aws: aws_res.bundle,
        azure: azure_res.bundle,
        gcp: gcp_res.bundle,
        coverage: coverage.clone(),
    };

    // Pass 6: Live-Schema Conformance Gate (ADR 0003).
    let schema_diags = schema_gate::validate_bundle_against_schemas(&bundle, schemas);
    diagnostics.extend(schema_diags);

    if diagnostics.iter().any(poly_ir::Diagnostic::is_error) {
        return CompileOutput {
            bundle: None,
            coverage,
            diagnostics,
            lockfile: lockfile.clone(),
        };
    }

    CompileOutput {
        bundle: Some(bundle),
        coverage,
        diagnostics,
        lockfile: updated_lockfile,
    }
}
