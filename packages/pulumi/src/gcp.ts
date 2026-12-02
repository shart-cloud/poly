/**
 * GCP Organization Policy driver: maps `PolicyBundle.gcp` 1:1 onto `orgpolicy.CustomConstraint`
 * and `orgpolicy.Policy`, wiring `dependsOn` from org policies to bundle custom constraints.
 */
import * as orgpolicy from "@pulumi/gcp/orgpolicy";
import type * as inputs from "@pulumi/gcp/types/input";
import * as pulumi from "@pulumi/pulumi";

import type { GcpBundle, GcpOrgPolicy, GcpOrgPolicyRule } from "./generated/policy-bundle.ts";
import { idsOf } from "./internal.ts";

const CUSTOM_CONSTRAINTS_SEGMENT = "/customConstraints/";
const MANAGED_CONSTRAINT_PREFIX = "constraints/";

/**
 * Short constraint name as used in org policy resource names and by the provider's
 * `CustomConstraint.name` (`custom.requireCmk`, `gcp.resourceLocations`).
 */
export function toConstraintShortName(constraintName: string): string {
  const custom = constraintName.lastIndexOf(CUSTOM_CONSTRAINTS_SEGMENT);
  if (custom !== -1) return constraintName.slice(custom + CUSTOM_CONSTRAINTS_SEGMENT.length);
  if (constraintName.startsWith(MANAGED_CONSTRAINT_PREFIX)) {
    return constraintName.slice(MANAGED_CONSTRAINT_PREFIX.length);
  }
  return constraintName;
}

/** Full org policy resource name: `{parent}/policies/{constraint}`. */
export function toOrgPolicyName(policy: GcpOrgPolicy): string {
  return `${policy.parentTarget}/policies/${toConstraintShortName(policy.constraintName)}`;
}

/** The provider models tri-state booleans in org policy rules as `"TRUE"` / `"FALSE"` strings. */
function flag(value: boolean | null | undefined): "TRUE" | "FALSE" | undefined {
  if (value === null || value === undefined) return undefined;
  return value ? "TRUE" : "FALSE";
}

export function toPolicySpecRule(rule: GcpOrgPolicyRule): inputs.orgpolicy.PolicySpecRule {
  const allowedValues = rule.allowedValues ?? [];
  const deniedValues = rule.deniedValues ?? [];
  const hasValues = allowedValues.length > 0 || deniedValues.length > 0;
  return {
    enforce: flag(rule.enforce),
    allowAll: flag(rule.allowAll),
    denyAll: flag(rule.denyAll),
    values: hasValues ? { allowedValues, deniedValues } : undefined,
    condition:
      rule.conditionCel === null || rule.conditionCel === undefined
        ? undefined
        : { expression: rule.conditionCel },
  };
}

export class GcpGuardrails extends pulumi.ComponentResource {
  public readonly customConstraints: Readonly<Record<string, orgpolicy.CustomConstraint>>;
  public readonly orgPolicies: Readonly<Record<string, orgpolicy.Policy>>;

  constructor(name: string, bundle: GcpBundle, opts?: pulumi.ComponentResourceOptions) {
    super("polyscript:gcp:GcpGuardrails", name, {}, opts);

    const customConstraints: Record<string, orgpolicy.CustomConstraint> = {};
    const byShortName = new Map<string, orgpolicy.CustomConstraint[]>();
    for (const cc of bundle.customConstraints ?? []) {
      const shortName = toConstraintShortName(cc.name);
      const resource = new orgpolicy.CustomConstraint(
        cc.logicalId,
        {
          name: shortName,
          parent: cc.parentOrg,
          displayName: cc.displayName,
          description: cc.description,
          resourceTypes: cc.resourceTypes,
          methodTypes: cc.methodTypes,
          condition: cc.conditionCel,
          actionType: cc.actionType,
        },
        { parent: this },
      );
      customConstraints[cc.logicalId] = resource;
      byShortName.set(shortName, [...(byShortName.get(shortName) ?? []), resource]);
    }

    const orgPolicies: Record<string, orgpolicy.Policy> = {};
    for (const policy of bundle.orgPolicies ?? []) {
      const dependsOn = byShortName.get(toConstraintShortName(policy.constraintName)) ?? [];
      orgPolicies[policy.logicalId] = new orgpolicy.Policy(
        policy.logicalId,
        {
          name: toOrgPolicyName(policy),
          parent: policy.parentTarget,
          spec: {
            inheritFromParent: policy.inheritFromParent,
            reset: policy.reset,
            rules: policy.rules.map(toPolicySpecRule),
          },
        },
        { parent: this, dependsOn },
      );
    }

    this.customConstraints = customConstraints;
    this.orgPolicies = orgPolicies;
    this.registerOutputs({
      customConstraintIds: idsOf(customConstraints),
      orgPolicyIds: idsOf(orgPolicies),
    });
  }
}
