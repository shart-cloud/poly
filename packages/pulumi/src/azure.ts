/**
 * Azure Policy driver: maps `PolicyBundle.azure` 1:1 onto Management-Group-scoped custom
 * definitions, Initiatives (policy set definitions), assignments, and time-bound exemptions.
 */
import * as authorization from "@pulumi/azure-native/authorization";
import type * as inputs from "@pulumi/azure-native/types/input";
import * as pulumi from "@pulumi/pulumi";

import type { AzureBundle, AzurePolicyRef } from "./generated/policy-bundle.ts";
import { idsOf, resolveRef } from "./internal.ts";

type ParameterValues = Record<string, inputs.authorization.ParameterValuesValueArgs>;
type ParameterDefinitions = Record<
  string,
  inputs.authorization.ParameterDefinitionsValueArgs
>;

const MANAGEMENT_GROUP_PREFIX = "/providers/Microsoft.Management/managementGroups/";

/**
 * Normalizes a bundle `scopeId` into an ARM scope path. Bare identifiers (e.g. `mg-prod`) are
 * Management Group names; anything already path-shaped (`/subscriptions/...`) passes through.
 */
export function toAzureScope(scopeId: string): string {
  if (scopeId.startsWith("/")) return scopeId;
  if (scopeId.includes("/")) return `/${scopeId}`;
  return `${MANAGEMENT_GROUP_PREFIX}${scopeId}`;
}

/** Normalizes a bundle `managementGroupId` into the bare Management Group name Pulumi expects. */
export function toManagementGroupName(managementGroupId: string): string {
  const index = managementGroupId.toLowerCase().indexOf(MANAGEMENT_GROUP_PREFIX.toLowerCase());
  if (index === -1) return managementGroupId;
  return managementGroupId.slice(index + MANAGEMENT_GROUP_PREFIX.length).replace(/\/+$/, "");
}

export class AzureGuardrails extends pulumi.ComponentResource {
  public readonly customDefinitions: Readonly<
    Record<string, authorization.PolicyDefinitionAtManagementGroup>
  >;
  public readonly initiatives: Readonly<
    Record<string, authorization.PolicySetDefinitionAtManagementGroup>
  >;
  public readonly assignments: Readonly<Record<string, authorization.PolicyAssignment>>;
  public readonly exemptions: Readonly<Record<string, authorization.PolicyExemption>>;

  constructor(name: string, bundle: AzureBundle, opts?: pulumi.ComponentResourceOptions) {
    super("polyscript:azure:AzureGuardrails", name, {}, opts);
    const parent = { parent: this };

    const customDefinitions: Record<string, authorization.PolicyDefinitionAtManagementGroup> =
      {};
    for (const def of bundle.customDefinitions ?? []) {
      customDefinitions[def.logicalId] = new authorization.PolicyDefinitionAtManagementGroup(
        def.logicalId,
        {
          policyDefinitionName: def.name,
          managementGroupId: toManagementGroupName(def.managementGroupId),
          displayName: def.displayName,
          description: def.description,
          mode: def.mode,
          policyType: authorization.PolicyType.Custom,
          policyRule: def.policyRule,
          parameters: def.parameters as ParameterDefinitions | undefined,
        },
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

    const initiatives: Record<string, authorization.PolicySetDefinitionAtManagementGroup> = {};
    for (const init of bundle.initiatives ?? []) {
      const context = `Azure initiative '${init.logicalId}'`;
      initiatives[init.logicalId] = new authorization.PolicySetDefinitionAtManagementGroup(
        init.logicalId,
        {
          policySetDefinitionName: init.name,
          managementGroupId: toManagementGroupName(init.managementGroupId),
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
        },
        parent,
      );
    }

    const assignments: Record<string, authorization.PolicyAssignment> = {};
    for (const assign of bundle.assignments ?? []) {
      assignments[assign.logicalId] = new authorization.PolicyAssignment(
        assign.logicalId,
        {
          policyAssignmentName: assign.name,
          displayName: assign.displayName,
          scope: toAzureScope(assign.scopeId),
          policyDefinitionId: definitionId(
            assign.policyRef,
            `Azure assignment '${assign.logicalId}'`,
          ),
          enforcementMode: assign.enforcementMode,
          parameters: assign.parameterValues as ParameterValues | undefined,
        },
        parent,
      );
    }

    const exemptions: Record<string, authorization.PolicyExemption> = {};
    for (const ex of bundle.exemptions ?? []) {
      const assignment = resolveRef(
        assignments,
        ex.assignmentLogicalId,
        `Azure exemption '${ex.logicalId}'`,
      );
      exemptions[ex.logicalId] = new authorization.PolicyExemption(
        ex.logicalId,
        {
          policyExemptionName: ex.name,
          scope: toAzureScope(ex.scopeId),
          policyAssignmentId: assignment.id,
          exemptionCategory: ex.category,
          expiresOn: ex.expiresOn,
          description: ex.description,
          metadata: { polyscriptWaiverId: ex.waiverId },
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
    this.registerOutputs({
      customDefinitionIds: idsOf(customDefinitions),
      initiativeIds: idsOf(initiatives),
      assignmentIds: idsOf(assignments),
      exemptionIds: idsOf(exemptions),
    });
  }
}
