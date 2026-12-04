//! Canonical versioned IR contracts for Poly:
//! `PolicySpec`, `SchemaPack`, `PolicyBundle`, `CoverageReport`, `Diagnostic`,
//! `Lockfile`, and `ConformanceSuite`.
//!
//! Single source of truth for JSON Schema export and TypeScript type generation (ADR 0002).

pub mod bundle;
pub mod cel;
pub mod common;
pub mod conformance;
pub mod coverage;
pub mod diagnostic;
pub mod lockfile;
pub mod schema_pack;
pub mod spec;

pub use bundle::{
    AwsBundle, AwsPolicyAttachment, AwsPolicyDoc, AwsPolicyType, AzureAssignment, AzureBundle,
    AzureCustomDefinition, AzureEnforcementMode, AzureExemption, AzureInitiative,
    AzureInitiativeMember, AzurePolicyRef, BundleSchemaLock, CompileOutput, GcpBundle,
    GcpCustomConstraint, GcpOrgPolicy, GcpOrgPolicyRule, POLICY_BUNDLE_VERSION, PolicyBundle,
};
pub use common::{
    AuditTarget, Cloud, EncryptionScope, EnforcementMode, GcpActionType, PartialPolicyBehavior,
    PublicNetworkTarget, SourceSpan, StorageType, TlsService, UnsupportedPolicyBehavior,
};
pub use conformance::{
    CONFORMANCE_SUITE_VERSION, ConformanceSuite, ConformanceVector, ExpectedDecision, SimInput,
};
pub use coverage::{
    COVERAGE_REPORT_VERSION, CoverageEntry, CoverageReport, CoverageStatus, Fidelity,
};
pub use diagnostic::{Diagnostic, DiagnosticCode, DiagnosticSeverity};
pub use lockfile::{AwsScpSlotLock, LOCKFILE_VERSION, Lockfile};
pub use schema_pack::{
    AwsQuotas, AwsRcpServiceSchema, AwsSchemaCatalog, AwsServiceSchema, AzureBuiltinPolicy,
    AzureSchemaCatalog, GcpConstraintKind, GcpCustomResourceSchema, GcpManagedConstraintSchema,
    GcpSchemaCatalog, SCHEMA_PACK_VERSION, SchemaPack, SchemaSourceMeta, aws_condition_key_matches,
};
pub use spec::{
    AwsTarget, AwsTargetKind, AzureTarget, AzureTargetKind, BreakGlassConfig, CloudTargets,
    ControlIntent, EscapeHatch, GcpTarget, GcpTargetKind, OrgGraph, POLICY_SPEC_VERSION,
    PolicyDefinition, PolicyMetadata, PolicySpec, ScopeNode, TagConstraint, Waiver,
};
