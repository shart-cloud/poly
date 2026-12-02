/**
 * Narrow TypeScript views of the JSON contracts returned by `polyscript_wasm`.
 *
 * `PolicyBundle` comes from the codegen'd contract (Rust IR -> JSON Schema -> TS), so it can
 * never drift from what the compiler emits. The remaining shapes (compile output envelope,
 * diagnostics, simulator report, Terraform envelope) mirror the Rust structs serialized by
 * `crates/polyscript-wasm/src/lib.rs` and only list the fields the playground renders.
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
  readonly polyscript: string;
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
