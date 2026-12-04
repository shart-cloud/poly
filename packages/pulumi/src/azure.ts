/**
 * Azure Policy driver: maps `PolicyBundle.azure` 1:1 onto custom definitions, Initiatives
 * (policy set definitions), assignments, and time-bound exemptions.
 *
 * `scopeKind` (absent = `management_group`) picks the ARM scope:
 * - Management Group: `PolicyDefinitionAtManagementGroup` / `PolicySetDefinitionAtManagementGroup`
 *   and assignments/exemptions at `/providers/Microsoft.Management/managementGroups/<id>`.
 * - Subscription: `PolicyDefinition` / `PolicySetDefinition` (created in the provider's
 *   subscription, so each home subscription gets its own explicit `azure-native` provider pinned
 *   via `subscriptionId`) and assignments/exemptions at `/subscriptions/<id>`.
 */
import * as authorization from "@pulumi/azure-native/authorization";
import { Provider } from "@pulumi/azure-native/provider";
import type * as inputs from "@pulumi/azure-native/types/input";
import * as pulumi from "@pulumi/pulumi";

import type { AzureBundle, AzurePolicyRef, AzureTargetKind } from "./generated/policy-bundle.ts";
import { idsOf, resolveRef } from "./internal.ts";

type ParameterValues = Record<string, inputs.authorization.ParameterValuesValueArgs>;
type ParameterDefinitions = Record<
  string,
  inputs.authorization.ParameterDefinitionsValueArgs
>;

type CustomDefinition =
  | authorization.PolicyDefinitionAtManagementGroup
  | authorization.PolicyDefinition;
type Initiative =
  | authorization.PolicySetDefinitionAtManagementGroup
  | authorization.PolicySetDefinition;

const MANAGEMENT_GROUP_PREFIX = "/providers/Microsoft.Management/managementGroups/";
const SUBSCRIPTION_PREFIX = "/subscriptions/";

/**
 * Validates a bundle `scopeKind` (absent means `management_group`). `loadPolicyBundle` does not
 * check it, so an unknown kind fails loudly here instead of silently landing at a Management Group.
 */
export function toScopeKind(scopeKind: unknown, context: string): AzureTargetKind {
  if (scopeKind === undefined || scopeKind === null || scopeKind === "management_group") {
    return "management_group";
  }
  if (scopeKind === "subscription") return "subscription";
  throw new Error(`${context} has unsupported scopeKind '${String(scopeKind)}'`);
}

/**
 * Normalizes a bundle `scopeId` into an ARM scope path. Bare identifiers are Management Group
 * names (`mg-prod`) or, with `scopeKind: "subscription"`, subscription IDs; anything already
 * path-shaped (`/subscriptions/...`) passes through.
 */
export function toAzureScope(scopeId: string, scopeKind?: AzureTargetKind): string {
  if (scopeId.startsWith("/")) return scopeId;
  if (scopeId.includes("/")) return `/${scopeId}`;
  const kind = toScopeKind(scopeKind, `Azure scope '${scopeId}'`);
  return kind === "subscription"
    ? `${SUBSCRIPTION_PREFIX}${scopeId}`
    : `${MANAGEMENT_GROUP_PREFIX}${scopeId}`;
}

/** Normalizes a bundle `managementGroupId` into the bare Management Group name Pulumi expects. */
export function toManagementGroupName(managementGroupId: string): string {
  const index = managementGroupId.toLowerCase().indexOf(MANAGEMENT_GROUP_PREFIX.toLowerCase());
  if (index === -1) return managementGroupId;
  return managementGroupId.slice(index + MANAGEMENT_GROUP_PREFIX.length).replace(/\/+$/, "");
}

/** Normalizes a subscription ID or `/subscriptions/<id>` path into the bare subscription ID. */
export function toSubscriptionId(subscriptionId: string): string {
  const lower = subscriptionId.toLowerCase();
  const index = lower.indexOf(SUBSCRIPTION_PREFIX);
  const rest = index === -1 ? subscriptionId : subscriptionId.slice(index + SUBSCRIPTION_PREFIX.length);
  return rest.split("/")[0] ?? rest;
}

export class AzureGuardrails extends pulumi.ComponentResource {
  public readonly customDefinitions: Readonly<Record<string, CustomDefinition>>;
  public readonly initiatives: Readonly<Record<string, Initiative>>;
  public readonly assignments: Readonly<Record<string, authorization.PolicyAssignment>>;
  public readonly exemptions: Readonly<Record<string, authorization.PolicyExemption>>;
  /** Explicit `azure-native` providers pinned to each subscription that homes definitions. */
  public readonly subscriptionProviders: Readonly<Record<string, Provider>>;

  constructor(name: string, bundle: AzureBundle, opts?: pulumi.ComponentResourceOptions) {
    super("poly:azure:AzureGuardrails", name, {}, opts);
    const parent = { parent: this };

    const subscriptionProviders: Record<string, Provider> = {};
    // Subscription-scoped definitions are created in the provider's subscription.
    const inSubscription = (homeId: string): pulumi.CustomResourceOptions => {
      const subscriptionId = toSubscriptionId(homeId);
      let provider = subscriptionProviders[subscriptionId];
      if (provider === undefined) {
        provider = new Provider(`${name}-sub-${subscriptionId}`, { subscriptionId }, parent);
        subscriptionProviders[subscriptionId] = provider;
      }
      return { parent: this, provider };
    };

    const customDefinitions: Record<string, CustomDefinition> = {};
    for (const def of bundle.customDefinitions ?? []) {
      const context = `Azure custom definition '${def.logicalId}'`;
      const args = {
        policyDefinitionName: def.name,
        displayName: def.displayName,
        description: def.description,
        mode: def.mode,
        policyType: authorization.PolicyType.Custom,
        policyRule: def.policyRule,
        parameters: def.parameters as ParameterDefinitions | undefined,
      };
      customDefinitions[def.logicalId] =
        toScopeKind(def.scopeKind, context) === "subscription"
          ? new authorization.PolicyDefinition(
              def.logicalId,
              args,
              inSubscription(def.managementGroupId),
            )
          : new authorization.PolicyDefinitionAtManagementGroup(
              def.logicalId,
              { ...args, managementGroupId: toManagementGroupName(def.managementGroupId) },
              parent,
            );
    }

    const definitionId = (ref: AzurePolicyRef, context: string): pulumi.Input<string> => {
      switch (ref.kind) {
        case "builtin":
          return ref.definitionId;
        case "custom":
          return resolveRef(customDefinitions, ref.logicalId, context).id;
        case "initiative":
          return resolveRef(initiatives, ref.logicalId, context).id;
      }
    };

    const initiatives: Record<string, Initiative> = {};
    for (const init of bundle.initiatives ?? []) {
      const context = `Azure initiative '${init.logicalId}'`;
      const args = {
        policySetDefinitionName: init.name,
        displayName: init.displayName,
        description: init.description,
        policyType: authorization.PolicyType.Custom,
        policyDefinitions: init.members.map((member) => {
          if (member.policyRef.kind === "initiative") {
            throw new Error(`${context} member '${member.referenceId}' cannot nest an initiative`);
          }
          return {
            policyDefinitionReferenceId: member.referenceId,
            policyDefinitionId: definitionId(member.policyRef, context),
            parameters: member.parameterValues as ParameterValues | undefined,
          };
        }),
      };
      initiatives[init.logicalId] =
        toScopeKind(init.scopeKind, context) === "subscription"
          ? new authorization.PolicySetDefinition(
              init.logicalId,
              args,
              inSubscription(init.managementGroupId),
            )
          : new authorization.PolicySetDefinitionAtManagementGroup(
              init.logicalId,
              { ...args, managementGroupId: toManagementGroupName(init.managementGroupId) },
              parent,
            );
    }

    const assignments: Record<string, authorization.PolicyAssignment> = {};
    for (const assign of bundle.assignments ?? []) {
      const context = `Azure assignment '${assign.logicalId}'`;
      assignments[assign.logicalId] = new authorization.PolicyAssignment(
        assign.logicalId,
        {
          policyAssignmentName: assign.name,
          displayName: assign.displayName,
          scope: toAzureScope(assign.scopeId, toScopeKind(assign.scopeKind, context)),
          policyDefinitionId: definitionId(assign.policyRef, context),
          enforcementMode: assign.enforcementMode,
          parameters: assign.parameterValues as ParameterValues | undefined,
        },
        parent,
      );
    }

    const exemptions: Record<string, authorization.PolicyExemption> = {};
    for (const ex of bundle.exemptions ?? []) {
      const context = `Azure exemption '${ex.logicalId}'`;
      const assignment = resolveRef(assignments, ex.assignmentLogicalId, context);
      exemptions[ex.logicalId] = new authorization.PolicyExemption(
        ex.logicalId,
        {
          policyExemptionName: ex.name,
          scope: toAzureScope(ex.scopeId, toScopeKind(ex.scopeKind, context)),
          policyAssignmentId: assignment.id,
          exemptionCategory: ex.category,
          expiresOn: ex.expiresOn,
          description: ex.description,
          metadata: { polyWaiverId: ex.waiverId },
          // Member-scoped waiver: only these Initiative members are exempted.
          ...(ex.policyDefinitionReferenceIds?.length
            ? { policyDefinitionReferenceIds: ex.policyDefinitionReferenceIds }
            : {}),
        },
        parent,
      );
    }

    this.customDefinitions = customDefinitions;
    this.initiatives = initiatives;
    this.assignments = assignments;
    this.exemptions = exemptions;
    this.subscriptionProviders = subscriptionProviders;
    this.registerOutputs({
      customDefinitionIds: idsOf(customDefinitions),
      initiativeIds: idsOf(initiatives),
      assignmentIds: idsOf(assignments),
      exemptionIds: idsOf(exemptions),
    });
  }
}
