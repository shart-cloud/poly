import { canonicalizeJson } from "./canonical.ts";
import type { Cloud, EscapeHatch, GcpActionType } from "./generated/policy-spec.ts";

export type AwsScpEscapeHatch = Extract<EscapeHatch, { kind: "aws_scp" }>;
export type AwsRcpEscapeHatch = Extract<EscapeHatch, { kind: "aws_rcp" }>;
export type AzurePolicyEscapeHatch = Extract<EscapeHatch, { kind: "azure_policy" }>;
export type GcpOrgPolicyEscapeHatch = Extract<EscapeHatch, { kind: "gcp_org_policy" }>;
export type GcpCelEscapeHatch = Extract<EscapeHatch, { kind: "gcp_cel" }>;

/**
 * Maps each {@link Cloud} to the native {@link EscapeHatch} kinds valid on that cloud.
 */
export interface CloudEscapeHatchMap {
  aws: AwsScpEscapeHatch | AwsRcpEscapeHatch;
  azure: AzurePolicyEscapeHatch;
  gcp: GcpOrgPolicyEscapeHatch | GcpCelEscapeHatch;
}

export type EscapeHatchForCloud<C extends Cloud> = CloudEscapeHatchMap[C];

export interface AwsScpOptions {
  readonly statements: readonly unknown[];
}

export interface AwsRcpOptions {
  readonly statements: readonly unknown[];
}

export interface AzurePolicyOptions {
  readonly mode: string;
  readonly policyRule: unknown;
  readonly parameters?: Readonly<Record<string, unknown>> | undefined;
}

export interface GcpOrgPolicyOptions {
  readonly constraint: string;
  readonly enforce?: boolean | null | undefined;
  readonly allowedValues?: readonly string[] | undefined;
  readonly deniedValues?: readonly string[] | undefined;
}

export interface GcpCelOptions {
  readonly resourceTypes: readonly string[];
  readonly methodTypes: readonly string[];
  readonly conditionCel: string;
  readonly actionType: GcpActionType;
}

/**
 * Strongly-typed builders for provider-native `EscapeHatch` blocks.
 */
export const escapeHatch = Object.freeze({
  awsScp(options: AwsScpOptions): AwsScpEscapeHatch {
    return canonicalizeJson({
      kind: "aws_scp",
      statements: [...options.statements],
    });
  },

  awsRcp(options: AwsRcpOptions): AwsRcpEscapeHatch {
    return canonicalizeJson({
      kind: "aws_rcp",
      statements: [...options.statements],
    });
  },

  azurePolicy(options: AzurePolicyOptions): AzurePolicyEscapeHatch {
    return canonicalizeJson({
      kind: "azure_policy",
      mode: options.mode,
      policyRule: options.policyRule,
      parameters: options.parameters ? { ...options.parameters } : {},
    });
  },

  gcpOrgPolicy(options: GcpOrgPolicyOptions): GcpOrgPolicyEscapeHatch {
    const hatch: GcpOrgPolicyEscapeHatch = {
      kind: "gcp_org_policy",
      constraint: options.constraint,
      allowedValues: options.allowedValues ? [...options.allowedValues] : [],
      deniedValues: options.deniedValues ? [...options.deniedValues] : [],
    };
    if (options.enforce != null) {
      hatch.enforce = options.enforce;
    }
    return canonicalizeJson(hatch);
  },

  gcpCel(options: GcpCelOptions): GcpCelEscapeHatch {
    return canonicalizeJson({
      kind: "gcp_cel",
      resourceTypes: [...options.resourceTypes],
      methodTypes: [...options.methodTypes],
      conditionCel: options.conditionCel,
      actionType: options.actionType,
    });
  },
});
