/**
 * Alchemy.run integration: one typed custom Alchemy resource per governance
 * resource kind (see `ALCHEMY_CAPABILITY_TABLE`), Effect providers that
 * delegate to the governance driver services, and a Stack helper that
 * declares a whole `PolicyBundle` with real Alchemy dependency edges.
 */
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import type { Input } from "alchemy/Input";
import * as AlchemyProvider from "alchemy/Provider";
import { Resource } from "alchemy/Resource";
import type { AlchemyResourceTypeOf } from "./capabilities.ts";
import type { PolicyBundle } from "./generated/policy-bundle.ts";
import { type PlannedGuardrailResource, planPolyscriptGuardrails } from "./guardrails.ts";
import {
  AwsGovernanceDriver,
  AzureGovernanceDriver,
  type CreateOrUpdate,
  type DeleteGovernanceResource,
  GcpGovernanceDriver,
  type GovernancePayloadByKind,
  type GovernanceResourceKind,
  type ResolvedDependency,
} from "./providers.ts";

export interface GuardrailResourceProps<K extends GovernanceResourceKind> {
  /** The `PolicyBundle` object, verbatim. */
  payload: GovernancePayloadByKind[K];
  /** Parents; `physicalId` is wired from the parent resource's output. */
  dependsOn: Array<ResolvedDependency>;
}

export interface GuardrailResourceAttributes {
  kind: GovernanceResourceKind;
  logicalId: string;
  physicalId: string;
}

export type GuardrailResource<K extends GovernanceResourceKind> = Resource<
  AlchemyResourceTypeOf<K>,
  GuardrailResourceProps<K>,
  GuardrailResourceAttributes
>;

export type AwsServiceControlPolicy = GuardrailResource<"aws.scp">;
export const AwsServiceControlPolicy = Resource<AwsServiceControlPolicy>("Polyscript.AWS.ServiceControlPolicy");

export type AwsResourceControlPolicy = GuardrailResource<"aws.rcp">;
export const AwsResourceControlPolicy = Resource<AwsResourceControlPolicy>("Polyscript.AWS.ResourceControlPolicy");

export type AwsPolicyAttachmentResource = GuardrailResource<"aws.attachment">;
export const AwsPolicyAttachmentResource = Resource<AwsPolicyAttachmentResource>("Polyscript.AWS.PolicyAttachment");

export type AzurePolicyDefinition = GuardrailResource<"azure.customDefinition">;
export const AzurePolicyDefinition = Resource<AzurePolicyDefinition>("Polyscript.Azure.PolicyDefinition");

export type AzurePolicySetDefinition = GuardrailResource<"azure.initiative">;
export const AzurePolicySetDefinition = Resource<AzurePolicySetDefinition>("Polyscript.Azure.PolicySetDefinition");

export type AzurePolicyAssignment = GuardrailResource<"azure.assignment">;
export const AzurePolicyAssignment = Resource<AzurePolicyAssignment>("Polyscript.Azure.PolicyAssignment");

export type AzurePolicyExemption = GuardrailResource<"azure.exemption">;
export const AzurePolicyExemption = Resource<AzurePolicyExemption>("Polyscript.Azure.PolicyExemption");

export type GcpCustomConstraintResource = GuardrailResource<"gcp.customConstraint">;
export const GcpCustomConstraintResource = Resource<GcpCustomConstraintResource>("Polyscript.GCP.CustomConstraint");

export type GcpOrgPolicyResource = GuardrailResource<"gcp.orgPolicy">;
export const GcpOrgPolicyResource = Resource<GcpOrgPolicyResource>("Polyscript.GCP.OrgPolicy");

/** Resource class for each kind, keyed exactly like `ALCHEMY_CAPABILITY_TABLE`. */
export const GUARDRAIL_RESOURCE_CLASSES = {
  "aws.scp": AwsServiceControlPolicy,
  "aws.rcp": AwsResourceControlPolicy,
  "aws.attachment": AwsPolicyAttachmentResource,
  "azure.customDefinition": AzurePolicyDefinition,
  "azure.initiative": AzurePolicySetDefinition,
  "azure.assignment": AzurePolicyAssignment,
  "azure.exemption": AzurePolicyExemption,
  "gcp.customConstraint": GcpCustomConstraintResource,
  "gcp.orgPolicy": GcpOrgPolicyResource,
} as const;

export type GuardrailAlchemyResource = { [K in GovernanceResourceKind]: GuardrailResource<K> }[GovernanceResourceKind];

const lifecycle = <K extends GovernanceResourceKind>(
  kind: K,
  createOrUpdate: CreateOrUpdate<K>,
  remove: DeleteGovernanceResource,
) => ({
  reconcile: ({ id, news }: { id: string; news: GuardrailResourceProps<K> }) =>
    createOrUpdate({ logicalId: id, payload: news.payload, dependsOn: news.dependsOn }).pipe(
      Effect.map((handle): GuardrailResourceAttributes => ({ kind, logicalId: id, physicalId: handle.physicalId })),
    ),
  delete: ({ id, output }: { id: string; output: GuardrailResourceAttributes }) =>
    remove({ kind, logicalId: id, physicalId: output.physicalId }),
  read: ({ output }: { output: GuardrailResourceAttributes | undefined }) => Effect.succeed(output),
});

/**
 * Alchemy provider `Layer` for all 9 Polyscript governance resources. Requires
 * the three driver services (real SDK-backed ones, or the recording mock).
 */
export const PolyscriptGuardrailProviders = () =>
  Layer.mergeAll(
    AlchemyProvider.effect(
      AwsServiceControlPolicy,
      AwsGovernanceDriver.useSync((aws) =>
        lifecycle("aws.scp", aws.createOrUpdateServiceControlPolicy, aws.delete),
      ),
    ),
    AlchemyProvider.effect(
      AwsResourceControlPolicy,
      AwsGovernanceDriver.useSync((aws) =>
        lifecycle("aws.rcp", aws.createOrUpdateResourceControlPolicy, aws.delete),
      ),
    ),
    AlchemyProvider.effect(
      AwsPolicyAttachmentResource,
      AwsGovernanceDriver.useSync((aws) =>
        lifecycle("aws.attachment", aws.createOrUpdatePolicyAttachment, aws.delete),
      ),
    ),
    AlchemyProvider.effect(
      AzurePolicyDefinition,
      AzureGovernanceDriver.useSync((azure) =>
        lifecycle("azure.customDefinition", azure.createOrUpdatePolicyDefinition, azure.delete),
      ),
    ),
    AlchemyProvider.effect(
      AzurePolicySetDefinition,
      AzureGovernanceDriver.useSync((azure) =>
        lifecycle("azure.initiative", azure.createOrUpdatePolicySetDefinition, azure.delete),
      ),
    ),
    AlchemyProvider.effect(
      AzurePolicyAssignment,
      AzureGovernanceDriver.useSync((azure) =>
        lifecycle("azure.assignment", azure.createOrUpdatePolicyAssignment, azure.delete),
      ),
    ),
    AlchemyProvider.effect(
      AzurePolicyExemption,
      AzureGovernanceDriver.useSync((azure) =>
        lifecycle("azure.exemption", azure.createOrUpdatePolicyExemption, azure.delete),
      ),
    ),
    AlchemyProvider.effect(
      GcpCustomConstraintResource,
      GcpGovernanceDriver.useSync((gcp) =>
        lifecycle("gcp.customConstraint", gcp.createOrUpdateCustomConstraint, gcp.delete),
      ),
    ),
    AlchemyProvider.effect(
      GcpOrgPolicyResource,
      GcpGovernanceDriver.useSync((gcp) =>
        lifecycle("gcp.orgPolicy", gcp.createOrUpdateOrgPolicy, gcp.delete),
      ),
    ),
  );

/** A dependency whose `physicalId` is the parent resource's Output. */
export interface DependencyInput {
  readonly kind: GovernanceResourceKind;
  readonly logicalId: string;
  readonly physicalId: Input<string>;
}

const declare = (node: PlannedGuardrailResource, dependsOn: Array<DependencyInput>) => {
  switch (node.kind) {
    case "aws.scp":
      return AwsServiceControlPolicy(node.logicalId, { payload: node.payload, dependsOn });
    case "aws.rcp":
      return AwsResourceControlPolicy(node.logicalId, { payload: node.payload, dependsOn });
    case "aws.attachment":
      return AwsPolicyAttachmentResource(node.logicalId, { payload: node.payload, dependsOn });
    case "azure.customDefinition":
      return AzurePolicyDefinition(node.logicalId, { payload: node.payload, dependsOn });
    case "azure.initiative":
      return AzurePolicySetDefinition(node.logicalId, { payload: node.payload, dependsOn });
    case "azure.assignment":
      return AzurePolicyAssignment(node.logicalId, { payload: node.payload, dependsOn });
    case "azure.exemption":
      return AzurePolicyExemption(node.logicalId, { payload: node.payload, dependsOn });
    case "gcp.customConstraint":
      return GcpCustomConstraintResource(node.logicalId, { payload: node.payload, dependsOn });
    case "gcp.orgPolicy":
      return GcpOrgPolicyResource(node.logicalId, { payload: node.payload, dependsOn });
  }
};

/**
 * Declare every resource of a `PolicyBundle` inside an Alchemy `Stack`
 * program, keyed by `StableLogicalId`. Each child's `dependsOn[].physicalId`
 * is the parent resource's `physicalId` Output, so Alchemy's planner applies
 * parents before children with the same order as `PolyscriptGuardrails`.
 *
 * Stack programs only admit `ConfigError`, so a bundle that violates its own
 * contract (a compiler bug, not an operating error) is raised as a defect.
 */
export const AlchemyPolyscriptGuardrails = (bundle: PolicyBundle) =>
  Effect.gen(function* () {
    const plan = yield* Effect.orDie(planPolyscriptGuardrails(bundle));
    const declared = new Map<string, GuardrailAlchemyResource>();
    for (const node of plan) {
      const dependsOn: Array<DependencyInput> = [];
      for (const dep of node.dependsOn) {
        const parent = declared.get(dep);
        const parentNode = plan.find((candidate) => candidate.logicalId === dep);
        if (parent === undefined || parentNode === undefined) {
          return yield* Effect.die(new Error(`${node.logicalId} declared before its parent ${dep}`));
        }
        dependsOn.push({ kind: parentNode.kind, logicalId: dep, physicalId: parent.physicalId });
      }
      declared.set(node.logicalId, yield* declare(node, dependsOn));
    }
    return Object.fromEntries(declared) as Readonly<Record<string, GuardrailAlchemyResource>>;
  });
