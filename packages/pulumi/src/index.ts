/**
 * @poly/pulumi — Thin Pulumi ComponentResource driver consuming `policy-bundle.v1.json`.
 *
 * Every cloud primitive in the bundle becomes exactly one Pulumi resource named by its
 * `StableLogicalId`. No policy lowering, packing, or compliance logic lives here (ADR 0002).
 */
import * as pulumi from "@pulumi/pulumi";

import { AwsGuardrails } from "./aws.ts";
import { AzureGuardrails } from "./azure.ts";
import { GcpGuardrails } from "./gcp.ts";
import type { PolicyBundle } from "./generated/policy-bundle.ts";
import { loadPolicyBundle } from "./load.ts";

export { AwsGuardrails } from "./aws.ts";
export {
  AzureGuardrails,
  toAzureScope,
  toManagementGroupName,
  toScopeKind,
  toSubscriptionId,
} from "./azure.ts";
export { GcpGuardrails, toConstraintShortName, toOrgPolicyName, toPolicySpecRule } from "./gcp.ts";
export { loadPolicyBundle, POLICY_BUNDLE_VERSION, PolicyBundleError } from "./load.ts";
export type * from "./generated/policy-bundle.ts";

/**
 * Composes the AWS, Azure, and GCP guardrail components for one compiled `PolicyBundle`.
 * Route each cloud to its provider with `opts.providers` (e.g. `{ aws, "azure-native", gcp }`).
 */
export class PolyGuardrails extends pulumi.ComponentResource {
  public readonly aws: AwsGuardrails;
  public readonly azure: AzureGuardrails;
  public readonly gcp: GcpGuardrails;

  constructor(name: string, bundle: PolicyBundle, opts?: pulumi.ComponentResourceOptions) {
    super("poly:index:PolyGuardrails", name, {}, opts);
    const verified = loadPolicyBundle(bundle);
    this.aws = new AwsGuardrails(`${name}-aws`, verified.aws, { parent: this });
    this.azure = new AzureGuardrails(`${name}-azure`, verified.azure, { parent: this });
    this.gcp = new GcpGuardrails(`${name}-gcp`, verified.gcp, { parent: this });
    this.registerOutputs({
      schemaVersion: verified.schemaVersion,
      schemaPackDigestSha256: verified.schemaLock.digestSha256,
    });
  }
}
