/**
 * Azure ARM scope helpers for `AzureGovernanceDriver` implementations.
 *
 * The guardrail planner hands each `PolicyBundle.azure` object to the driver verbatim, so the
 * driver decides where to PUT it. `scopeKind` (absent = `management_group`) selects the ARM
 * scope: Management-Group-scoped artifacts live under
 * `/providers/Microsoft.Management/managementGroups/<id>`, subscription-scoped ones under
 * `/subscriptions/<id>`. These helpers keep that mapping identical to `poly-emit-tf` and
 * `@poly/pulumi`, and fail loudly on an unknown `scopeKind` instead of defaulting to a
 * Management Group.
 */
import type {
  AzureAssignment,
  AzureCustomDefinition,
  AzureExemption,
  AzureInitiative,
  AzureTargetKind,
} from "./generated/policy-bundle.ts";

const MANAGEMENT_GROUP_PREFIX = "/providers/Microsoft.Management/managementGroups/";
const SUBSCRIPTION_PREFIX = "/subscriptions/";

/** Validates a bundle `scopeKind`; absent means `management_group`. */
export const azureScopeKind = (scopeKind: unknown, context: string): AzureTargetKind => {
  if (scopeKind === undefined || scopeKind === null || scopeKind === "management_group") {
    return "management_group";
  }
  if (scopeKind === "subscription") return "subscription";
  throw new Error(`${context} has unsupported scopeKind '${String(scopeKind)}'`);
};

/**
 * ARM scope path of a bundle scope ID: a bare Management Group name (`mg-prod`) or, with
 * `scopeKind: "subscription"`, a bare subscription ID. Path-shaped IDs pass through.
 */
export const azureScopePath = (scopeId: string, scopeKind?: AzureTargetKind): string => {
  if (scopeId.startsWith("/")) return scopeId;
  if (scopeId.includes("/")) return `/${scopeId}`;
  return azureScopeKind(scopeKind, `Azure scope '${scopeId}'`) === "subscription"
    ? `${SUBSCRIPTION_PREFIX}${scopeId}`
    : `${MANAGEMENT_GROUP_PREFIX}${scopeId}`;
};

/**
 * ARM scope a custom definition or Initiative is created at. The bundle field keeps its v0.3
 * name `managementGroupId`; it holds the subscription ID when `scopeKind` is `subscription`.
 */
export const azureDefinitionScope = (definition: AzureCustomDefinition | AzureInitiative): string =>
  azureScopePath(
    definition.managementGroupId,
    azureScopeKind(definition.scopeKind, `Azure definition '${definition.logicalId}'`),
  );

/** ARM scope an assignment or exemption is created at. */
export const azureAssignmentScope = (resource: AzureAssignment | AzureExemption): string =>
  azureScopePath(resource.scopeId, azureScopeKind(resource.scopeKind, `Azure resource '${resource.logicalId}'`));

/** Full ARM resource ID of a custom definition (`.../policyDefinitions/<name>`). */
export const azureCustomDefinitionId = (definition: AzureCustomDefinition): string =>
  `${azureDefinitionScope(definition)}/providers/Microsoft.Authorization/policyDefinitions/${definition.name}`;

/** Full ARM resource ID of an Initiative (`.../policySetDefinitions/<name>`). */
export const azureInitiativeId = (initiative: AzureInitiative): string =>
  `${azureDefinitionScope(initiative)}/providers/Microsoft.Authorization/policySetDefinitions/${initiative.name}`;
