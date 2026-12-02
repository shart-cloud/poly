//! Canonical versioned IR contracts for Polyscript:
//! `PolicySpec`, `SchemaPack`, `PolicyBundle`, `CoverageReport`, `Diagnostic`, and `Lockfile`.
//!
//! Owned by ticket `02-ir-contracts-and-ts-codegen`.

/// Schema version for `PolicySpec` JSON payloads.
pub const POLICY_SPEC_VERSION: &str = "policy-spec.v1";

/// Schema version for `PolicyBundle` JSON payloads.
pub const POLICY_BUNDLE_VERSION: &str = "policy-bundle.v1";

/// Schema version for normalized `SchemaPack` snapshots.
pub const SCHEMA_PACK_VERSION: &str = "schema-pack.v1";
