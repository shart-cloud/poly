/**
 * Narrow TypeScript views of the JSON contracts returned by `poly_wasm`.
 *
 * `PolicyBundle` comes from the codegen'd contract (Rust IR -> JSON Schema -> TS), so it can
 * never drift from what the compiler emits. The remaining shapes (compile output envelope,
 * diagnostics, simulator report, Terraform envelope) mirror the Rust structs serialized by
 * `crates/poly-wasm/src/lib.rs` and only list the fields the playground renders.
 */

export type {
  AwsPolicyAttachment,
  AwsPolicyDoc,
  AzureAssignment,
  AzureCustomDefinition,
  AzureExemption,
  AzureInitiative,
  AzurePolicyRef,
  Cloud,
  CoverageEntry,
  CoverageReport,
  GcpCustomConstraint,
  GcpOrgPolicy,
  GcpOrgPolicyRule,
  PolicyBundle,
} from "../../alchemy/src/generated/policy-bundle.ts";

import type { Cloud, CoverageReport, PolicyBundle } from "../../alchemy/src/generated/policy-bundle.ts";

export type DiagnosticSeverity = "error" | "warning";

export interface SourceSpan {
  readonly file: string;
  readonly line: number;
  readonly col: number;
}

export interface Diagnostic {
  readonly code: string;
  readonly severity: DiagnosticSeverity;
  readonly message: string;
  readonly policyId?: string | null;
  readonly cloud?: Cloud | null;
  readonly scope?: string | null;
  readonly remediation?: string | null;
  readonly sourceSpan?: SourceSpan | null;
}

/** `CompileOutput` — `bundle` is absent whenever any error-severity diagnostic fired (fail closed). */
export interface CompileOutput {
  readonly bundle?: PolicyBundle | null;
  readonly coverage: CoverageReport;
  readonly diagnostics: readonly Diagnostic[];
  readonly lockfile?: unknown;
}

/** Structured envelope every bridge export returns for malformed input instead of panicking. */
export interface BridgeErrorEnvelope {
  readonly error: {
    readonly kind: string;
    readonly argument: string;
    readonly message: string;
  };
}

export interface TerraformOutput {
  readonly awsTfJson: string | null;
  readonly azureTfJson: string | null;
  readonly gcpTfJson: string | null;
}

export type Decision = "allow" | "deny";

export interface VectorResult {
  readonly vectorId: string;
  readonly cloud: Cloud;
  readonly expected: Decision;
  readonly decision: Decision | "error";
  readonly passed: boolean;
  readonly matchedArtifacts: readonly string[];
  readonly unsimulated: readonly string[];
  readonly trace: readonly string[];
}

export interface SuiteReport {
  readonly control: string;
  readonly total: number;
  readonly passed: number;
  readonly failed: number;
  readonly errors: readonly unknown[];
  readonly results: readonly VectorResult[];
}

export interface ConformanceVector {
  readonly id: string;
  readonly description: string;
  readonly cloud: Cloud;
  readonly targetPath: readonly string[];
  readonly nowUtc: string;
  readonly expected: Decision;
  readonly input: unknown;
}

export interface ConformanceSuite {
  readonly schemaVersion: string;
  readonly control: string;
  readonly vectors: readonly ConformanceVector[];
}

export interface WasmVersions {
  readonly poly: string;
  readonly policySpec: string;
  readonly policyBundle: string;
  readonly schemaPack: string;
  readonly coverageReport: string;
  readonly conformanceSuite: string;
  readonly lockfile: string;
}

export function isBridgeError(value: unknown): value is BridgeErrorEnvelope {
  return (
    typeof value === "object" &&
    value !== null &&
    "error" in value &&
    typeof (value as { error: unknown }).error === "object"
  );
}

// ---------------------------------------------------------------------------------------------
// v0.11 workbench exports (`diff_json`, `check_json`, `import_*_json`, `explain_json`,
// `report_json`). Mirrors `poly_core::{diff,check,import,import_azure,import_gcp,report}` and
// `poly_sim::explain`; only the fields the playground renders or tests are listed.
// ---------------------------------------------------------------------------------------------

type AwsPolicyType = "SERVICE_CONTROL_POLICY" | "RESOURCE_CONTROL_POLICY";

// ----------------------------------------------------------------------------------- check

export type WaiverHealth = "expired" | "expiring_soon" | "healthy";

export interface WaiverStatus {
  readonly waiverId: string;
  readonly policyId: string;
  readonly scope?: string | null;
  readonly owner: string;
  readonly expiresAt: string;
  /** Whole days until expiry (floored); negative once expired. */
  readonly daysRemaining: number;
  readonly status: WaiverHealth;
}

export type BudgetHealth = "exceeded" | "high" | "healthy";

export interface AwsBudgetStatus {
  readonly logicalId: string;
  readonly policyType: AwsPolicyType;
  readonly byteLen: number;
  readonly maxBytes: number;
  readonly remainingBytes: number;
  /** `floor(byteLen * 100 / maxBytes)`. */
  readonly utilizationPct: number;
  readonly status: BudgetHealth;
}

export interface CheckReport {
  readonly nowUtc: string;
  readonly warnExpiringDays: number;
  readonly warnBudgetPct: number;
  /** Soonest expiry first. */
  readonly waivers: readonly WaiverStatus[];
  /** Highest utilization first; empty when no bundle was supplied. */
  readonly awsBudgets: readonly AwsBudgetStatus[];
  readonly diagnostics: readonly Diagnostic[];
  readonly hasWarnings: boolean;
  readonly hasErrors: boolean;
}

/** `check_json` result. */
export interface CheckBridgeOutput {
  readonly report: CheckReport;
  readonly text: string;
  readonly markdown: string;
}

// ------------------------------------------------------------------------------------ diff

export type ChangeKind = "added" | "removed" | "modified";

export interface DiffSummary {
  readonly added: number;
  readonly removed: number;
  readonly modified: number;
  readonly coverageChanged: number;
  /** Net change in AWS SCP + RCP document bytes. */
  readonly awsByteDelta: number;
}

export interface ChangeEntry {
  readonly logicalId: string;
  readonly kind: ChangeKind;
  readonly oldSummary: string | null;
  readonly newSummary: string | null;
  readonly changes: readonly string[];
}

export interface AwsPolicyDiff {
  readonly logicalId: string;
  readonly name: string;
  readonly kind: ChangeKind;
  readonly oldBytes: number | null;
  readonly newBytes: number | null;
  readonly byteDelta: number;
  readonly addedSids: readonly string[];
  readonly removedSids: readonly string[];
  readonly modifiedSids: readonly string[];
  readonly changes: readonly string[];
}

export interface AzureInitiativeDiff {
  readonly logicalId: string;
  readonly name: string;
  readonly kind: ChangeKind;
  readonly addedMembers: readonly string[];
  readonly removedMembers: readonly string[];
  readonly modifiedMembers: readonly string[];
  readonly changes: readonly string[];
}

export interface GcpOrgPolicyDiff {
  readonly logicalId: string;
  readonly parentTarget: string;
  readonly constraintName: string;
  readonly kind: ChangeKind;
  readonly oldSummary: string | null;
  readonly newSummary: string | null;
  readonly changes: readonly string[];
}

/** One conformance vector whose simulated decision differs between the two bundles. */
export interface BehaviorFlip {
  readonly suite: string;
  readonly vectorId: string;
  readonly cloud: Cloud;
  readonly oldDecision: Decision;
  readonly newDecision: Decision;
  readonly expected: Decision;
  /** Old bundle met `expected` and the new one does not (incl. `deny -> allow` on a deny vector). */
  readonly regression: boolean;
}

export interface BundleDiff {
  readonly hasChanges: boolean;
  readonly summary: DiffSummary;
  readonly aws: {
    readonly scps: readonly AwsPolicyDiff[];
    readonly rcps: readonly AwsPolicyDiff[];
    readonly attachments: readonly ChangeEntry[];
  };
  readonly azure: {
    readonly customDefinitions: readonly ChangeEntry[];
    readonly initiatives: readonly AzureInitiativeDiff[];
    readonly assignments: readonly ChangeEntry[];
    readonly exemptions: readonly ChangeEntry[];
  };
  readonly gcp: {
    readonly customConstraints: readonly ChangeEntry[];
    readonly orgPolicies: readonly GcpOrgPolicyDiff[];
  };
  readonly coverage: readonly ChangeEntry[];
  readonly behaviorFlips: readonly BehaviorFlip[];
}

/** `diff_json` result. */
export interface DiffBridgeOutput {
  readonly diff: BundleDiff;
  readonly text: string;
  readonly markdown: string;
}

// ---------------------------------------------------------------------------------- import

export type ImportCloud = "aws" | "azure" | "gcp";

export type FindingSeverity = "error" | "warning" | "info";

/** How one legacy item maps into the generated policy set. */
export type ImportMapping =
  | { readonly type: "portable_control"; readonly slug: string }
  | { readonly type: "escape_hatch"; readonly kind: string };

export interface AwsImportFinding {
  readonly document: string;
  readonly sid: string | null;
  readonly severity: FindingSeverity;
  readonly kind: string;
  readonly message: string;
  readonly remediation: string | null;
}

export interface AwsImportedDocumentSummary {
  readonly name: string;
  readonly isRcp: boolean;
  readonly rawBytes: number;
  readonly compactBytes: number;
  readonly maxBytes: number;
  readonly utilizationPct: number;
  readonly statementCount: number;
  readonly denyCount: number;
  readonly liftedControls: number;
  readonly escapeHatches: number;
}

export interface AwsImportReport {
  readonly documents: readonly AwsImportedDocumentSummary[];
  readonly policies: readonly {
    readonly id: string;
    readonly sourceDocument: string;
    readonly sourceSid: string;
    readonly mapping: ImportMapping;
  }[];
  readonly findings: readonly AwsImportFinding[];
  readonly totalRawBytes: number;
  readonly totalCompactBytes: number;
  readonly hasWarnings: boolean;
  readonly hasErrors: boolean;
  readonly generatedTs: string;
}

/** Shared counts of the Azure / GCP import summaries. */
export interface ImportSummaryCounts {
  readonly documents: number;
  readonly liftedControls: number;
  readonly escapeHatches: number;
  readonly errors: number;
  readonly warnings: number;
  readonly infos: number;
  readonly hasErrors: boolean;
  readonly hasWarnings: boolean;
}

export interface AzureImportReport {
  readonly summary: ImportSummaryCounts & {
    readonly assignments: number;
    readonly definitions: number;
    readonly policies: number;
  };
  readonly policies: readonly {
    readonly id: string;
    readonly sourceDocument: string;
    readonly sourceName: string;
    readonly sourceKind: "assignment" | "definition";
    readonly scope: string;
    readonly mapping: ImportMapping;
  }[];
  readonly findings: readonly {
    readonly document: string;
    readonly source?: string | null;
    readonly severity: FindingSeverity;
    readonly kind: string;
    readonly message: string;
    readonly remediation: string | null;
  }[];
  /** Canonical `PolicySpec` that `generatedTs` evaluates to. */
  readonly spec: unknown;
  readonly generatedTs: string;
}

export interface GcpImportReport {
  readonly summary: ImportSummaryCounts & {
    readonly policiesRead: number;
    readonly customConstraintsRead: number;
    readonly scopes: number;
    readonly generatedPolicies: number;
  };
  readonly policies: readonly {
    readonly id: string;
    readonly scopes: readonly string[];
    readonly sourceDocument: string;
    readonly sourceNames: readonly string[];
    readonly constraint: string;
    readonly mapping: ImportMapping;
  }[];
  readonly findings: readonly {
    readonly document: string;
    readonly item?: string | null;
    readonly severity: FindingSeverity;
    readonly kind: string;
    readonly message: string;
    readonly remediation: string | null;
  }[];
  /** Canonical `PolicySpec` that `generatedTs` evaluates to. */
  readonly spec: unknown;
  readonly generatedTs: string;
}

/** `import_{aws,azure,gcp}_json` result, tagged with the cloud by `PolyEngine.importCloud`. */
export type ImportBridgeOutput =
  | { readonly cloud: "aws"; readonly report: AwsImportReport; readonly text: string; readonly markdown: string }
  | { readonly cloud: "azure"; readonly report: AzureImportReport; readonly text: string; readonly markdown: string }
  | { readonly cloud: "gcp"; readonly report: GcpImportReport; readonly text: string; readonly markdown: string };

// --------------------------------------------------------------------------------- explain

export interface ExplanationStep {
  readonly step: number;
  readonly artifactId: string;
  readonly artifactKind: string;
  readonly outcome: string;
  readonly detail: string;
}

export interface EvaluationExplanation {
  readonly vectorId: string;
  readonly description: string;
  readonly cloud: Cloud;
  readonly nowUtc: string;
  readonly targetPath: readonly string[];
  readonly decision: Decision;
  readonly expected: Decision;
  readonly passed: boolean;
  readonly summary: string;
  readonly matchedArtifacts: readonly string[];
  readonly unsimulated: readonly string[];
  readonly steps: readonly ExplanationStep[];
}

/** `explain_json` result. */
export interface ExplainBridgeOutput {
  readonly explanation: EvaluationExplanation;
  readonly text: string;
  readonly markdown: string;
}

// ---------------------------------------------------------------------------------- report

export interface EvidenceSummary {
  readonly frameworksCount: number;
  readonly policiesCount: number;
  readonly coverageEntries: number;
  readonly enforcedEntries: number;
  readonly partialEntries: number;
  readonly skippedEntries: number;
  readonly failedEntries: number;
  readonly activeWaiversCount: number;
  readonly expiredWaiversCount: number;
  readonly conformanceTotal: number;
  readonly conformancePassed: number;
  readonly conformanceFailed: number;
}

export interface ComplianceEvidenceReport {
  readonly schemaVersion: string;
  readonly generatedAtUtc: string;
  readonly schemaPackDigest?: string | null;
  readonly summary: EvidenceSummary;
  readonly frameworks: readonly unknown[];
  readonly unmappedPolicies: readonly string[];
}

/** `report_json` result. */
export interface ReportBridgeOutput {
  readonly evidence: ComplianceEvidenceReport;
  readonly markdown: string;
  readonly csv: string;
  readonly oscalJson: string;
  readonly sarifJson: string;
}
