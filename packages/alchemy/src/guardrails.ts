/**
 * Effect-native provisioning of a `PolicyBundle`.
 *
 * The bundle is consumed verbatim. This module only (1) checks referential
 * integrity between `StableLogicalId`s, (2) orders resources so every parent
 * is provisioned before its children, and (3) hands each object to the
 * matching governance driver. It contains no policy lowering or SCP packing.
 */
import * as Data from "effect/Data";
import * as Effect from "effect/Effect";
import type {
  AwsBundle,
  AwsPolicyType,
  AzureBundle,
  AzurePolicyRef,
  GcpBundle,
  PolicyBundle,
} from "./generated/policy-bundle.ts";
import {
  AwsGovernanceDriver,
  AzureGovernanceDriver,
  GcpGovernanceDriver,
  type GovernanceDriverError,
  type GovernancePayloadByKind,
  type GovernanceResourceHandle,
  type GovernanceResourceKind,
  type ResolvedDependency,
  cloudOfKind,
} from "./providers.ts";
import type { Cloud } from "./generated/policy-bundle.ts";

export const POLICY_BUNDLE_VERSION = "policy-bundle.v1" as const;

/** The bundle violates its own contract (dangling or duplicate `StableLogicalId`, wrong version, ...). */
export class PolicyBundleIntegrityError extends Data.TaggedError("PolicyBundleIntegrityError")<{
  readonly logicalId: string;
  readonly message: string;
}> {}

export type GuardrailsError = GovernanceDriverError | PolicyBundleIntegrityError;

/** One bundle object, tagged with its kind and the logical IDs of its parents. */
export type PlannedGuardrailResource = {
  readonly [K in GovernanceResourceKind]: {
    readonly cloud: Cloud;
    readonly kind: K;
    readonly logicalId: string;
    readonly dependsOn: ReadonlyArray<string>;
    readonly payload: GovernancePayloadByKind[K];
  };
}[GovernanceResourceKind];

/** Resources in topological order: every parent precedes its children. */
export type GuardrailPlan = ReadonlyArray<PlannedGuardrailResource>;

export interface ProvisionedResource {
  readonly cloud: Cloud;
  readonly kind: GovernanceResourceKind;
  readonly logicalId: string;
  readonly physicalId: string;
  readonly dependsOn: ReadonlyArray<string>;
}

export interface ProvisionedGuardrails {
  /** In provisioning order. */
  readonly resources: ReadonlyArray<ProvisionedResource>;
  readonly byLogicalId: Readonly<Record<string, ProvisionedResource>>;
}

// ---------------------------------------------------------------------------
// Planning
// ---------------------------------------------------------------------------

const planned = <K extends GovernanceResourceKind>(
  kind: K,
  logicalId: string,
  dependsOn: ReadonlyArray<string>,
  payload: GovernancePayloadByKind[K],
) => ({ cloud: cloudOfKind(kind), kind, logicalId, dependsOn, payload }) as PlannedGuardrailResource;

const integrity = (logicalId: string, message: string) => new PolicyBundleIntegrityError({ logicalId, message });

/**
 * Every logical ID is unique and every dependency points at an earlier
 * resource, so the plan order is a valid topological order.
 */
const checkPlan = (plan: GuardrailPlan): Effect.Effect<GuardrailPlan, PolicyBundleIntegrityError> =>
  Effect.gen(function* () {
    const seen = new Set<string>();
    for (const node of plan) {
      if (seen.has(node.logicalId)) {
        return yield* integrity(node.logicalId, `duplicate StableLogicalId ${node.logicalId}`);
      }
      for (const dep of node.dependsOn) {
        if (!seen.has(dep)) {
          return yield* integrity(node.logicalId, `${node.logicalId} depends on unknown StableLogicalId ${dep}`);
        }
      }
      seen.add(node.logicalId);
    }
    return plan;
  });

const policyKind = (policyType: AwsPolicyType): "aws.scp" | "aws.rcp" =>
  policyType === "SERVICE_CONTROL_POLICY" ? "aws.scp" : "aws.rcp";

/** AWS: SCPs and RCPs before the attachments that reference them. */
export const planAws = (aws: AwsBundle): Effect.Effect<GuardrailPlan, PolicyBundleIntegrityError> =>
  Effect.gen(function* () {
    const plan: Array<PlannedGuardrailResource> = [];
    const policyKinds = new Map<string, "aws.scp" | "aws.rcp">();
    for (const [section, kind, docs] of [
      ["scps", "aws.scp", aws.scps ?? []],
      ["rcps", "aws.rcp", aws.rcps ?? []],
    ] as const) {
      for (const doc of docs) {
        if (policyKind(doc.policyType) !== kind) {
          return yield* integrity(doc.logicalId, `aws.${section} entry ${doc.logicalId} has policyType ${doc.policyType}`);
        }
        policyKinds.set(doc.logicalId, kind);
        plan.push(planned(kind, doc.logicalId, [], doc));
      }
    }
    for (const attachment of aws.attachments ?? []) {
      const kind = policyKinds.get(attachment.policyLogicalId);
      if (kind !== undefined && kind !== policyKind(attachment.policyType)) {
        return yield* integrity(
          attachment.logicalId,
          `attachment ${attachment.logicalId} declares ${attachment.policyType} but ${attachment.policyLogicalId} is ${kind}`,
        );
      }
      plan.push(planned("aws.attachment", attachment.logicalId, [attachment.policyLogicalId], attachment));
    }
    return yield* checkPlan(plan);
  });

const refDependency = (ref: AzurePolicyRef): ReadonlyArray<string> => (ref.kind === "builtin" ? [] : [ref.logicalId]);

/** Azure: custom definitions → initiatives → assignments → exemptions. */
export const planAzure = (azure: AzureBundle): Effect.Effect<GuardrailPlan, PolicyBundleIntegrityError> =>
  Effect.gen(function* () {
    const plan: Array<PlannedGuardrailResource> = [];
    const kinds = new Map<string, GovernanceResourceKind>();
    const initiativeMembers = new Map<string, ReadonlySet<string>>();
    const assignmentInitiative = new Map<string, string | undefined>();
    const expect = (from: string, ref: string, want: GovernanceResourceKind) =>
      kinds.get(ref) === want
        ? Effect.void
        : Effect.fail(integrity(from, `${from} references ${ref}, which is not a ${want} in this bundle`));

    for (const def of azure.customDefinitions ?? []) {
      kinds.set(def.logicalId, "azure.customDefinition");
      plan.push(planned("azure.customDefinition", def.logicalId, [], def));
    }
    for (const initiative of azure.initiatives ?? []) {
      const deps: Array<string> = [];
      for (const member of initiative.members) {
        if (member.policyRef.kind === "initiative") {
          return yield* integrity(initiative.logicalId, `initiative ${initiative.logicalId} nests initiative ${member.policyRef.logicalId}`);
        }
        if (member.policyRef.kind === "custom") {
          yield* expect(initiative.logicalId, member.policyRef.logicalId, "azure.customDefinition");
          if (!deps.includes(member.policyRef.logicalId)) deps.push(member.policyRef.logicalId);
        }
      }
      kinds.set(initiative.logicalId, "azure.initiative");
      initiativeMembers.set(initiative.logicalId, new Set(initiative.members.map((m) => m.referenceId)));
      plan.push(planned("azure.initiative", initiative.logicalId, deps, initiative));
    }
    for (const assignment of azure.assignments ?? []) {
      const ref = assignment.policyRef;
      if (ref.kind !== "builtin") {
        yield* expect(assignment.logicalId, ref.logicalId, ref.kind === "custom" ? "azure.customDefinition" : "azure.initiative");
      }
      kinds.set(assignment.logicalId, "azure.assignment");
      assignmentInitiative.set(assignment.logicalId, ref.kind === "initiative" ? ref.logicalId : undefined);
      plan.push(planned("azure.assignment", assignment.logicalId, refDependency(ref), assignment));
    }
    for (const exemption of azure.exemptions ?? []) {
      yield* expect(exemption.logicalId, exemption.assignmentLogicalId, "azure.assignment");
      // Member-scoped exemptions (`policyDefinitionReferenceIds`) must name members of the
      // Initiative their assignment targets; ARM rejects anything else.
      const referenceIds = exemption.policyDefinitionReferenceIds ?? [];
      if (referenceIds.length > 0) {
        const initiative = assignmentInitiative.get(exemption.assignmentLogicalId);
        const members = initiative === undefined ? undefined : initiativeMembers.get(initiative);
        if (members === undefined) {
          return yield* integrity(
            exemption.logicalId,
            `${exemption.logicalId} lists policyDefinitionReferenceIds but ${exemption.assignmentLogicalId} does not assign an initiative`,
          );
        }
        const unknown = referenceIds.find((r) => !members.has(r));
        if (unknown !== undefined) {
          return yield* integrity(
            exemption.logicalId,
            `${exemption.logicalId} exempts ${unknown}, which is not a member of initiative ${initiative}`,
          );
        }
      }
      plan.push(planned("azure.exemption", exemption.logicalId, [exemption.assignmentLogicalId], exemption));
    }
    return yield* checkPlan(plan);
  });

/** Short constraint ID (`custom.foo`) of a full custom constraint resource name. */
const constraintShortId = (name: string): string => name.slice(name.lastIndexOf("/") + 1);

/** GCP: custom constraints before the org policies that enforce them. */
export const planGcp = (gcp: GcpBundle): Effect.Effect<GuardrailPlan, PolicyBundleIntegrityError> =>
  Effect.gen(function* () {
    const plan: Array<PlannedGuardrailResource> = [];
    const constraints = gcp.customConstraints ?? [];
    for (const constraint of constraints) {
      plan.push(planned("gcp.customConstraint", constraint.logicalId, [], constraint));
    }
    for (const policy of gcp.orgPolicies ?? []) {
      const matches = constraints.filter(
        (c) => c.name === policy.constraintName || constraintShortId(c.name) === policy.constraintName,
      );
      if (matches.length > 1) {
        return yield* integrity(policy.logicalId, `${policy.constraintName} matches ${matches.length} custom constraints`);
      }
      const isCustom = constraintShortId(policy.constraintName).startsWith("custom.");
      if (isCustom && matches.length === 0) {
        return yield* integrity(policy.logicalId, `custom constraint ${policy.constraintName} is not defined in this bundle`);
      }
      plan.push(planned("gcp.orgPolicy", policy.logicalId, matches.map((c) => c.logicalId), policy));
    }
    return yield* checkPlan(plan);
  });

/** Full plan for a bundle, AWS → Azure → GCP, validated as one graph. */
export const planPolyscriptGuardrails = (
  bundle: PolicyBundle,
): Effect.Effect<GuardrailPlan, PolicyBundleIntegrityError> =>
  Effect.gen(function* () {
    if (bundle.schemaVersion !== POLICY_BUNDLE_VERSION) {
      return yield* integrity("", `unsupported PolicyBundle schemaVersion ${bundle.schemaVersion}`);
    }
    const aws = yield* planAws(bundle.aws);
    const azure = yield* planAzure(bundle.azure);
    const gcp = yield* planGcp(bundle.gcp);
    return yield* checkPlan([...aws, ...azure, ...gcp]);
  });

// ---------------------------------------------------------------------------
// Provisioning
// ---------------------------------------------------------------------------

const awsDispatch = (node: PlannedGuardrailResource, dependsOn: ReadonlyArray<ResolvedDependency>) =>
  Effect.gen(function* () {
    const aws = yield* AwsGovernanceDriver;
    switch (node.kind) {
      case "aws.scp":
        return yield* aws.createOrUpdateServiceControlPolicy({ logicalId: node.logicalId, payload: node.payload, dependsOn });
      case "aws.rcp":
        return yield* aws.createOrUpdateResourceControlPolicy({ logicalId: node.logicalId, payload: node.payload, dependsOn });
      case "aws.attachment":
        return yield* aws.createOrUpdatePolicyAttachment({ logicalId: node.logicalId, payload: node.payload, dependsOn });
      default:
        return yield* integrity(node.logicalId, `${node.kind} is not an AWS resource`);
    }
  });

const azureDispatch = (node: PlannedGuardrailResource, dependsOn: ReadonlyArray<ResolvedDependency>) =>
  Effect.gen(function* () {
    const azure = yield* AzureGovernanceDriver;
    switch (node.kind) {
      case "azure.customDefinition":
        return yield* azure.createOrUpdatePolicyDefinition({ logicalId: node.logicalId, payload: node.payload, dependsOn });
      case "azure.initiative":
        return yield* azure.createOrUpdatePolicySetDefinition({ logicalId: node.logicalId, payload: node.payload, dependsOn });
      case "azure.assignment":
        return yield* azure.createOrUpdatePolicyAssignment({ logicalId: node.logicalId, payload: node.payload, dependsOn });
      case "azure.exemption":
        return yield* azure.createOrUpdatePolicyExemption({ logicalId: node.logicalId, payload: node.payload, dependsOn });
      default:
        return yield* integrity(node.logicalId, `${node.kind} is not an Azure resource`);
    }
  });

const gcpDispatch = (node: PlannedGuardrailResource, dependsOn: ReadonlyArray<ResolvedDependency>) =>
  Effect.gen(function* () {
    const gcp = yield* GcpGovernanceDriver;
    switch (node.kind) {
      case "gcp.customConstraint":
        return yield* gcp.createOrUpdateCustomConstraint({ logicalId: node.logicalId, payload: node.payload, dependsOn });
      case "gcp.orgPolicy":
        return yield* gcp.createOrUpdateOrgPolicy({ logicalId: node.logicalId, payload: node.payload, dependsOn });
      default:
        return yield* integrity(node.logicalId, `${node.kind} is not a GCP resource`);
    }
  });

type Dispatch<R> = (
  node: PlannedGuardrailResource,
  dependsOn: ReadonlyArray<ResolvedDependency>,
) => Effect.Effect<GovernanceResourceHandle, GuardrailsError, R>;

/** Provision a validated plan strictly in order, threading parent physical IDs to children. */
const provisionPlan = <R>(plan: GuardrailPlan, dispatch: Dispatch<R>): Effect.Effect<ProvisionedGuardrails, GuardrailsError, R> =>
  Effect.gen(function* () {
    const resources: Array<ProvisionedResource> = [];
    const byLogicalId: Record<string, ProvisionedResource> = {};
    for (const node of plan) {
      const dependsOn: Array<ResolvedDependency> = [];
      for (const dep of node.dependsOn) {
        const parent = byLogicalId[dep];
        if (parent === undefined) {
          return yield* integrity(node.logicalId, `${node.logicalId} depends on unprovisioned ${dep}`);
        }
        dependsOn.push({ kind: parent.kind, logicalId: parent.logicalId, physicalId: parent.physicalId });
      }
      const handle = yield* dispatch(node, dependsOn);
      const resource: ProvisionedResource = {
        cloud: node.cloud,
        kind: node.kind,
        logicalId: node.logicalId,
        physicalId: handle.physicalId,
        dependsOn: node.dependsOn,
      };
      resources.push(resource);
      byLogicalId[node.logicalId] = resource;
    }
    return { resources, byLogicalId };
  });

/** Provision `bundle.aws`: SCPs, RCPs, then attachments. */
export const AwsGuardrails = (
  aws: AwsBundle,
): Effect.Effect<ProvisionedGuardrails, GuardrailsError, AwsGovernanceDriver> =>
  Effect.flatMap(planAws(aws), (plan) => provisionPlan(plan, awsDispatch));

/** Provision `bundle.azure`: definitions, initiatives, assignments, then exemptions. */
export const AzureGuardrails = (
  azure: AzureBundle,
): Effect.Effect<ProvisionedGuardrails, GuardrailsError, AzureGovernanceDriver> =>
  Effect.flatMap(planAzure(azure), (plan) => provisionPlan(plan, azureDispatch));

/** Provision `bundle.gcp`: custom constraints, then org policies. */
export const GcpGuardrails = (
  gcp: GcpBundle,
): Effect.Effect<ProvisionedGuardrails, GuardrailsError, GcpGovernanceDriver> =>
  Effect.flatMap(planGcp(gcp), (plan) => provisionPlan(plan, gcpDispatch));

const anyDispatch: Dispatch<AwsGovernanceDriver | AzureGovernanceDriver | GcpGovernanceDriver> = (node, dependsOn) => {
  switch (node.cloud) {
    case "aws":
      return awsDispatch(node, dependsOn);
    case "azure":
      return azureDispatch(node, dependsOn);
    case "gcp":
      return gcpDispatch(node, dependsOn);
  }
};

/**
 * Provision every governance resource in a `PolicyBundle` in topological
 * order. The whole bundle is validated before the first driver call, so an
 * integrity failure never leaves a partially provisioned org.
 */
export const PolyscriptGuardrails = (
  bundle: PolicyBundle,
): Effect.Effect<
  ProvisionedGuardrails,
  GuardrailsError,
  AwsGovernanceDriver | AzureGovernanceDriver | GcpGovernanceDriver
> => Effect.flatMap(planPolyscriptGuardrails(bundle), (plan) => provisionPlan(plan, anyDispatch));
