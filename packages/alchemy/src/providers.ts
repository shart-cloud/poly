/**
 * Effect v4 governance driver services consumed by `@polyscript/alchemy`.
 *
 * Each driver is a thin, typed `createOrUpdate` / `delete` surface over one
 * cloud's org-governance API. Drivers receive `PolicyBundle` objects verbatim
 * (no lowering, no packing) plus the already-provisioned physical IDs of the
 * resources they depend on.
 */
import * as Context from "effect/Context";
import * as Data from "effect/Data";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import type {
  AwsPolicyAttachment,
  AwsPolicyDoc,
  AzureAssignment,
  AzureCustomDefinition,
  AzureExemption,
  AzureInitiative,
  Cloud,
  GcpCustomConstraint,
  GcpOrgPolicy,
} from "./generated/policy-bundle.ts";

/** The 9 governance resource kinds a `PolicyBundle` can contain. */
export const GOVERNANCE_RESOURCE_KINDS = [
  "aws.scp",
  "aws.rcp",
  "aws.attachment",
  "azure.customDefinition",
  "azure.initiative",
  "azure.assignment",
  "azure.exemption",
  "gcp.customConstraint",
  "gcp.orgPolicy",
] as const;

export type GovernanceResourceKind = (typeof GOVERNANCE_RESOURCE_KINDS)[number];

/** `PolicyBundle` payload type carried verbatim by each resource kind. */
export interface GovernancePayloadByKind {
  "aws.scp": AwsPolicyDoc;
  "aws.rcp": AwsPolicyDoc;
  "aws.attachment": AwsPolicyAttachment;
  "azure.customDefinition": AzureCustomDefinition;
  "azure.initiative": AzureInitiative;
  "azure.assignment": AzureAssignment;
  "azure.exemption": AzureExemption;
  "gcp.customConstraint": GcpCustomConstraint;
  "gcp.orgPolicy": GcpOrgPolicy;
}

export const cloudOfKind = (kind: GovernanceResourceKind): Cloud => {
  switch (kind) {
    case "aws.scp":
    case "aws.rcp":
    case "aws.attachment":
      return "aws";
    case "azure.customDefinition":
    case "azure.initiative":
    case "azure.assignment":
    case "azure.exemption":
      return "azure";
    case "gcp.customConstraint":
    case "gcp.orgPolicy":
      return "gcp";
  }
};

/** A parent resource that has already been provisioned. */
export interface ResolvedDependency {
  readonly kind: GovernanceResourceKind;
  readonly logicalId: string;
  readonly physicalId: string;
}

/** Input to a driver `createOrUpdate*` operation. */
export interface GovernanceOperation<Payload> {
  /** `StableLogicalId` from the `PolicyBundle`. */
  readonly logicalId: string;
  /** The `PolicyBundle` object, verbatim. */
  readonly payload: Payload;
  /** Parents of this resource, in declaration order, already provisioned. */
  readonly dependsOn: ReadonlyArray<ResolvedDependency>;
}

/** What a driver returns after a successful `createOrUpdate*`. */
export interface GovernanceResourceHandle {
  /** Cloud-side identifier (policy ID, ARM resource ID, GCP resource name, ...). */
  readonly physicalId: string;
}

/** Input to a driver `delete` operation. */
export interface GovernanceDeleteOperation {
  readonly kind: GovernanceResourceKind;
  readonly logicalId: string;
  readonly physicalId: string;
}

/** Operating error raised by a governance driver (API failure, throttling, auth, ...). */
export class GovernanceDriverError extends Data.TaggedError("GovernanceDriverError")<{
  readonly cloud: Cloud;
  readonly kind: GovernanceResourceKind;
  readonly logicalId: string;
  readonly operation: "createOrUpdate" | "delete";
  readonly message: string;
  readonly cause?: unknown;
}> {}

export type CreateOrUpdate<K extends GovernanceResourceKind> = (
  operation: GovernanceOperation<GovernancePayloadByKind[K]>,
) => Effect.Effect<GovernanceResourceHandle, GovernanceDriverError>;

export type DeleteGovernanceResource = (
  operation: GovernanceDeleteOperation,
) => Effect.Effect<void, GovernanceDriverError>;

export interface AwsGovernanceDriverShape {
  /** AWS Organizations policy of type `SERVICE_CONTROL_POLICY`. */
  readonly createOrUpdateServiceControlPolicy: CreateOrUpdate<"aws.scp">;
  /** AWS Organizations policy of type `RESOURCE_CONTROL_POLICY`. */
  readonly createOrUpdateResourceControlPolicy: CreateOrUpdate<"aws.rcp">;
  /** AWS Organizations policy attachment to a Root, OU, or Account. */
  readonly createOrUpdatePolicyAttachment: CreateOrUpdate<"aws.attachment">;
  readonly delete: DeleteGovernanceResource;
}

export interface AzureGovernanceDriverShape {
  /** `Microsoft.Authorization/policyDefinitions` at management-group scope. */
  readonly createOrUpdatePolicyDefinition: CreateOrUpdate<"azure.customDefinition">;
  /** `Microsoft.Authorization/policySetDefinitions` (Initiative). */
  readonly createOrUpdatePolicySetDefinition: CreateOrUpdate<"azure.initiative">;
  /** `Microsoft.Authorization/policyAssignments`. */
  readonly createOrUpdatePolicyAssignment: CreateOrUpdate<"azure.assignment">;
  /** `Microsoft.Authorization/policyExemptions`. */
  readonly createOrUpdatePolicyExemption: CreateOrUpdate<"azure.exemption">;
  readonly delete: DeleteGovernanceResource;
}

export interface GcpGovernanceDriverShape {
  /** Org Policy API v2 custom constraint. */
  readonly createOrUpdateCustomConstraint: CreateOrUpdate<"gcp.customConstraint">;
  /** Org Policy API v2 policy on an organization, folder, or project. */
  readonly createOrUpdateOrgPolicy: CreateOrUpdate<"gcp.orgPolicy">;
  readonly delete: DeleteGovernanceResource;
}

export class AwsGovernanceDriver extends Context.Service<AwsGovernanceDriver, AwsGovernanceDriverShape>()(
  "@polyscript/alchemy/AwsGovernanceDriver",
) {}

export class AzureGovernanceDriver extends Context.Service<
  AzureGovernanceDriver,
  AzureGovernanceDriverShape
>()("@polyscript/alchemy/AzureGovernanceDriver") {}

export class GcpGovernanceDriver extends Context.Service<GcpGovernanceDriver, GcpGovernanceDriverShape>()(
  "@polyscript/alchemy/GcpGovernanceDriver",
) {}

/** All three driver services required by `PolyscriptGuardrails`. */
export type PolyscriptGovernanceDrivers = AwsGovernanceDriver | AzureGovernanceDriver | GcpGovernanceDriver;

/** A `Layer` providing every governance driver. */
export type PolyscriptGovernanceLayer<E = never, R = never> = Layer.Layer<PolyscriptGovernanceDrivers, E, R>;

/** Combine three driver implementations into one `PolyscriptGovernanceLayer`. */
export const PolyscriptGovernanceLayer = (drivers: {
  readonly aws: AwsGovernanceDriverShape;
  readonly azure: AzureGovernanceDriverShape;
  readonly gcp: GcpGovernanceDriverShape;
}): PolyscriptGovernanceLayer =>
  Layer.mergeAll(
    Layer.succeed(AwsGovernanceDriver, drivers.aws),
    Layer.succeed(AzureGovernanceDriver, drivers.azure),
    Layer.succeed(GcpGovernanceDriver, drivers.gcp),
  );

// ---------------------------------------------------------------------------
// In-memory recording mock
// ---------------------------------------------------------------------------

/** One driver call captured by the recording layer, in call order. */
export interface RecordedOperation {
  readonly sequence: number;
  readonly operation: "createOrUpdate" | "delete";
  readonly cloud: Cloud;
  readonly kind: GovernanceResourceKind;
  readonly logicalId: string;
  readonly physicalId: string;
  /** Logical IDs of the parents passed to the driver (dependency edges). */
  readonly dependsOn: ReadonlyArray<string>;
  /** Exact payload handed to the driver (`undefined` for deletes). */
  readonly payload: unknown;
}

export interface RecordedFailureTarget {
  readonly operation: "createOrUpdate" | "delete";
  readonly cloud: Cloud;
  readonly kind: GovernanceResourceKind;
  readonly logicalId: string;
}

export interface RecordingGovernanceOptions {
  /** Return an error message to make the matching driver call fail. */
  readonly failWhen?: (target: RecordedFailureTarget) => string | undefined;
}

export interface RecordingGovernance {
  readonly layer: PolyscriptGovernanceLayer;
  /** Successful driver calls, in order. */
  readonly operations: () => ReadonlyArray<RecordedOperation>;
}

/** Deterministic mock physical ID. */
export const mockPhysicalId = (kind: GovernanceResourceKind, logicalId: string): string =>
  `mock://${kind}/${logicalId}`;

/**
 * In-memory driver layer that records every operation, its dependency edges
 * and exact payload. It behaves like a real control plane in one respect: a
 * `createOrUpdate` whose parents were never provisioned fails, so ordering
 * bugs surface as typed errors rather than silent passes.
 */
export const makeRecordingGovernanceLayer = (options: RecordingGovernanceOptions = {}): RecordingGovernance => {
  const recorded: Array<RecordedOperation> = [];
  const live = new Map<string, string>();

  const upsert =
    <K extends GovernanceResourceKind>(kind: K): CreateOrUpdate<K> =>
    (op) =>
      Effect.suspend(() => {
        const cloud = cloudOfKind(kind);
        const failure = options.failWhen?.({ operation: "createOrUpdate", cloud, kind, logicalId: op.logicalId });
        if (failure !== undefined) {
          return Effect.fail(
            new GovernanceDriverError({ cloud, kind, logicalId: op.logicalId, operation: "createOrUpdate", message: failure }),
          );
        }
        const missing = op.dependsOn.find((dep) => live.get(dep.logicalId) !== dep.physicalId);
        if (missing !== undefined) {
          return Effect.fail(
            new GovernanceDriverError({
              cloud,
              kind,
              logicalId: op.logicalId,
              operation: "createOrUpdate",
              message: `dependency ${missing.logicalId} (${missing.physicalId}) is not provisioned`,
            }),
          );
        }
        const physicalId = mockPhysicalId(kind, op.logicalId);
        live.set(op.logicalId, physicalId);
        recorded.push({
          sequence: recorded.length,
          operation: "createOrUpdate",
          cloud,
          kind,
          logicalId: op.logicalId,
          physicalId,
          dependsOn: op.dependsOn.map((dep) => dep.logicalId),
          payload: op.payload,
        });
        return Effect.succeed({ physicalId });
      });

  const remove: DeleteGovernanceResource = (op) =>
    Effect.suspend(() => {
      const cloud = cloudOfKind(op.kind);
      const failure = options.failWhen?.({ operation: "delete", cloud, kind: op.kind, logicalId: op.logicalId });
      if (failure !== undefined) {
        return Effect.fail(
          new GovernanceDriverError({ cloud, kind: op.kind, logicalId: op.logicalId, operation: "delete", message: failure }),
        );
      }
      live.delete(op.logicalId);
      recorded.push({
        sequence: recorded.length,
        operation: "delete",
        cloud,
        kind: op.kind,
        logicalId: op.logicalId,
        physicalId: op.physicalId,
        dependsOn: [],
        payload: undefined,
      });
      return Effect.void;
    });

  const layer = PolyscriptGovernanceLayer({
    aws: {
      createOrUpdateServiceControlPolicy: upsert("aws.scp"),
      createOrUpdateResourceControlPolicy: upsert("aws.rcp"),
      createOrUpdatePolicyAttachment: upsert("aws.attachment"),
      delete: remove,
    },
    azure: {
      createOrUpdatePolicyDefinition: upsert("azure.customDefinition"),
      createOrUpdatePolicySetDefinition: upsert("azure.initiative"),
      createOrUpdatePolicyAssignment: upsert("azure.assignment"),
      createOrUpdatePolicyExemption: upsert("azure.exemption"),
      delete: remove,
    },
    gcp: {
      createOrUpdateCustomConstraint: upsert("gcp.customConstraint"),
      createOrUpdateOrgPolicy: upsert("gcp.orgPolicy"),
      delete: remove,
    },
  });

  return { layer, operations: () => [...recorded] };
};
