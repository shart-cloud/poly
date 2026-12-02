/**
 * Adapter capability table (ADR 0006).
 *
 * For each of the 9 `PolicyBundle` governance resource kinds, records whether
 * `@polyscript/alchemy` provisions it through a native Alchemy resource or
 * through a typed Polyscript custom Effect resource handler.
 *
 * Verified against the installed `alchemy@2.0.0-beta.87`: its `lib/` ships core
 * engine modules (Resource, Provider, Stack, State, ...) plus Cloudflare-style
 * platform helpers, and no AWS Organizations, Azure Policy, or GCP Org Policy
 * resources. Every kind is therefore a custom Effect resource handler, backed by
 * the matching driver service in `providers.ts`. When a native resource lands,
 * flip its row to `"native"` and point `alchemyResourceType` at it.
 */
import type { Cloud, PolicyBundle } from "./generated/policy-bundle.ts";
import type { GovernanceResourceKind } from "./providers.ts";

export const ALCHEMY_VERSION_VERIFIED = "2.0.0-beta.87" as const;

export type AlchemyCapabilityStrategy = "native" | "custom-effect-resource";

export interface AlchemyCapability {
  readonly kind: GovernanceResourceKind;
  readonly cloud: Cloud;
  /** Where the objects live in a `PolicyBundle`. */
  readonly bundlePath: `${keyof Pick<PolicyBundle, "aws" | "azure" | "gcp">}.${string}`;
  /** Cloud control-plane object the resource manages. */
  readonly cloudObject: string;
  readonly strategy: AlchemyCapabilityStrategy;
  /** Alchemy resource `Type` string registered by this package. */
  readonly alchemyResourceType: string;
  /** Effect service that performs the cloud call. */
  readonly driverService: "AwsGovernanceDriver" | "AzureGovernanceDriver" | "GcpGovernanceDriver";
  readonly driverOperation: string;
  /** Kinds that must be provisioned before this one. */
  readonly parents: ReadonlyArray<GovernanceResourceKind>;
  readonly rationale: string;
}

const NO_NATIVE = `alchemy@${ALCHEMY_VERSION_VERIFIED} ships no native resource for this API`;

export const ALCHEMY_CAPABILITY_TABLE = [
  {
    kind: "aws.scp",
    cloud: "aws",
    bundlePath: "aws.scps",
    cloudObject: "AWS Organizations policy (SERVICE_CONTROL_POLICY)",
    strategy: "custom-effect-resource",
    alchemyResourceType: "Polyscript.AWS.ServiceControlPolicy",
    driverService: "AwsGovernanceDriver",
    driverOperation: "createOrUpdateServiceControlPolicy",
    parents: [],
    rationale: NO_NATIVE,
  },
  {
    kind: "aws.rcp",
    cloud: "aws",
    bundlePath: "aws.rcps",
    cloudObject: "AWS Organizations policy (RESOURCE_CONTROL_POLICY)",
    strategy: "custom-effect-resource",
    alchemyResourceType: "Polyscript.AWS.ResourceControlPolicy",
    driverService: "AwsGovernanceDriver",
    driverOperation: "createOrUpdateResourceControlPolicy",
    parents: [],
    rationale: NO_NATIVE,
  },
  {
    kind: "aws.attachment",
    cloud: "aws",
    bundlePath: "aws.attachments",
    cloudObject: "AWS Organizations policy attachment (Root / OU / Account target)",
    strategy: "custom-effect-resource",
    alchemyResourceType: "Polyscript.AWS.PolicyAttachment",
    driverService: "AwsGovernanceDriver",
    driverOperation: "createOrUpdatePolicyAttachment",
    parents: ["aws.scp", "aws.rcp"],
    rationale: NO_NATIVE,
  },
  {
    kind: "azure.customDefinition",
    cloud: "azure",
    bundlePath: "azure.customDefinitions",
    cloudObject: "Microsoft.Authorization/policyDefinitions (management group)",
    strategy: "custom-effect-resource",
    alchemyResourceType: "Polyscript.Azure.PolicyDefinition",
    driverService: "AzureGovernanceDriver",
    driverOperation: "createOrUpdatePolicyDefinition",
    parents: [],
    rationale: NO_NATIVE,
  },
  {
    kind: "azure.initiative",
    cloud: "azure",
    bundlePath: "azure.initiatives",
    cloudObject: "Microsoft.Authorization/policySetDefinitions (management group)",
    strategy: "custom-effect-resource",
    alchemyResourceType: "Polyscript.Azure.PolicySetDefinition",
    driverService: "AzureGovernanceDriver",
    driverOperation: "createOrUpdatePolicySetDefinition",
    parents: ["azure.customDefinition"],
    rationale: NO_NATIVE,
  },
  {
    kind: "azure.assignment",
    cloud: "azure",
    bundlePath: "azure.assignments",
    cloudObject: "Microsoft.Authorization/policyAssignments",
    strategy: "custom-effect-resource",
    alchemyResourceType: "Polyscript.Azure.PolicyAssignment",
    driverService: "AzureGovernanceDriver",
    driverOperation: "createOrUpdatePolicyAssignment",
    parents: ["azure.customDefinition", "azure.initiative"],
    rationale: NO_NATIVE,
  },
  {
    kind: "azure.exemption",
    cloud: "azure",
    bundlePath: "azure.exemptions",
    cloudObject: "Microsoft.Authorization/policyExemptions (management group)",
    strategy: "custom-effect-resource",
    alchemyResourceType: "Polyscript.Azure.PolicyExemption",
    driverService: "AzureGovernanceDriver",
    driverOperation: "createOrUpdatePolicyExemption",
    parents: ["azure.assignment"],
    rationale: NO_NATIVE,
  },
  {
    kind: "gcp.customConstraint",
    cloud: "gcp",
    bundlePath: "gcp.customConstraints",
    cloudObject: "Org Policy API v2 custom constraint (organization)",
    strategy: "custom-effect-resource",
    alchemyResourceType: "Polyscript.GCP.CustomConstraint",
    driverService: "GcpGovernanceDriver",
    driverOperation: "createOrUpdateCustomConstraint",
    parents: [],
    rationale: NO_NATIVE,
  },
  {
    kind: "gcp.orgPolicy",
    cloud: "gcp",
    bundlePath: "gcp.orgPolicies",
    cloudObject: "Org Policy API v2 policy (organization / folder / project)",
    strategy: "custom-effect-resource",
    alchemyResourceType: "Polyscript.GCP.OrgPolicy",
    driverService: "GcpGovernanceDriver",
    driverOperation: "createOrUpdateOrgPolicy",
    parents: ["gcp.customConstraint"],
    rationale: NO_NATIVE,
  },
] as const satisfies ReadonlyArray<AlchemyCapability>;

export type AlchemyResourceTypeOf<K extends GovernanceResourceKind> = Extract<
  (typeof ALCHEMY_CAPABILITY_TABLE)[number],
  { readonly kind: K }
>["alchemyResourceType"];
