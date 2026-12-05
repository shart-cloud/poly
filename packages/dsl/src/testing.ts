/**
 * Policy unit-test DSL: typed builders emitting canonical `conformance.v1` suites that
 * `poly-sim` executes offline against compiled `PolicyBundle` artifacts.
 *
 * Shapes mirror `crates/poly-ir/src/conformance.rs` (`ConformanceSuite`,
 * `ConformanceVector`, `SimInput`) and `schemas/generated/conformance.v1.schema.json`
 * exactly; every builder output is run through {@link canonicalizeJson}.
 *
 * @example
 * ```ts
 * export default definePolicyTests({
 *   control: "restrict_regions",
 *   vectors: [
 *     assertDenied({
 *       id: "aws-deny-disallowed-region",
 *       description: "Deny RunInstances in ap-southeast-1",
 *       cloud: "aws",
 *       targetPath: ["r-ab12", "ou-ab12-prod0001"],
 *       nowUtc: "2026-12-02T00:00:00Z",
 *       input: awsCall({
 *         principalArn: "arn:aws:iam::111122223333:role/AppDeployer",
 *         action: "ec2:RunInstances",
 *         context: { "aws:RequestedRegion": "ap-southeast-1" },
 *       }),
 *     }),
 *   ],
 * });
 * ```
 */

import { canonicalizeJson } from "./canonical.ts";
import type { Cloud } from "./generated/policy-spec.ts";

/** Schema version stamped on every {@link ConformanceSuite}. */
export const CONFORMANCE_SUITE_VERSION = "conformance.v1";

/** Default `control` for suites that do not test a built-in control intent. */
export const DEFAULT_TEST_CONTROL = "custom";

/** Any JSON value (request context values, ARM `properties`, GCP `resource`). */
export type JsonValue =
  | null
  | boolean
  | number
  | string
  | readonly JsonValue[]
  | { readonly [key: string]: JsonValue };

/** Expected (or simulated) decision for one vector. */
export type ExpectedDecision = "allow" | "deny";

/** `SimInput::AwsApiCall`: an IAM request authorized against SCPs (or RCPs). */
export interface AwsApiCallInput {
  readonly kind: "aws_api_call";
  readonly principalArn: string;
  readonly action: string;
  readonly resource: string;
  readonly context: { readonly [key: string]: JsonValue };
  readonly isRcpCheck: boolean;
}

/** `SimInput::AzureArmResource`: an ARM resource admitted against Azure Policy. */
export interface AzureArmResourceInput {
  readonly kind: "azure_arm_resource";
  readonly resourceType: string;
  readonly location: string;
  readonly properties: JsonValue;
  readonly tags: { readonly [key: string]: string };
}

/** `SimInput::GcpResourceOp`: a resource operation checked against GCP Org Policies. */
export interface GcpResourceOpInput {
  readonly kind: "gcp_resource_op";
  readonly resourceType: string;
  readonly method: string;
  readonly location?: string;
  readonly resource: JsonValue;
}

/** Cloud-specific simulated request (`SimInput`, tagged by `kind`). */
export type SimInput = AwsApiCallInput | AzureArmResourceInput | GcpResourceOpInput;

/** Maps each cloud to the only input kind its simulator accepts. */
export interface SimInputByCloud {
  readonly aws: AwsApiCallInput;
  readonly azure: AzureArmResourceInput;
  readonly gcp: GcpResourceOpInput;
}

/** One behavioral test vector (`ConformanceVector`). */
export interface ConformanceVector<C extends Cloud = Cloud> {
  readonly id: string;
  readonly description: string;
  readonly cloud: C;
  /** Ordered hierarchy path from org root down to the evaluated target ID. */
  readonly targetPath: readonly string[];
  /** Injected RFC 3339 timestamp (waiver expiry is evaluated against it). */
  readonly nowUtc: string;
  readonly expected: ExpectedDecision;
  readonly input: SimInputByCloud[C];
}

/** A `conformance.v1` suite of behavioral test vectors. */
export interface ConformanceSuite {
  readonly schemaVersion: typeof CONFORMANCE_SUITE_VERSION;
  readonly control: string;
  readonly vectors: readonly ConformanceVector[];
}

// ---------------------------------------------------------------------------
// Input builders
// ---------------------------------------------------------------------------

/** Options for {@link awsCall}. */
export interface AwsCallOptions {
  readonly principalArn: string;
  readonly action: string;
  /** Defaults to `"*"`. */
  readonly resource?: string | undefined;
  /** IAM request context keys (e.g. `aws:RequestedRegion`). Defaults to `{}`. */
  readonly context?: { readonly [key: string]: JsonValue } | undefined;
  /** Evaluate against RCPs instead of SCPs. Defaults to `false`. */
  readonly isRcpCheck?: boolean | undefined;
}

/** Builds an `aws_api_call` input. */
export function awsCall(options: AwsCallOptions): AwsApiCallInput {
  requireText(options.principalArn, "awsCall principalArn");
  requireText(options.action, "awsCall action");
  const resource = options.resource ?? "*";
  requireText(resource, "awsCall resource");
  return canonicalizeJson<AwsApiCallInput>({
    kind: "aws_api_call",
    principalArn: options.principalArn,
    action: options.action,
    resource,
    context: requireRecord(options.context ?? {}, "awsCall context"),
    isRcpCheck: options.isRcpCheck ?? false,
  });
}

/** Options for {@link azureDeploy}. */
export interface AzureDeployOptions {
  /** ARM resource type, e.g. `Microsoft.Storage/storageAccounts`. */
  readonly resourceType: string;
  /** Defaults to `"eastus"`. */
  readonly location?: string | undefined;
  /** ARM `properties` payload. Defaults to `{}`. */
  readonly properties?: JsonValue | undefined;
  /** Resource tags. Defaults to `{}`. */
  readonly tags?: { readonly [key: string]: string } | undefined;
}

/** Builds an `azure_arm_resource` input. */
export function azureDeploy(options: AzureDeployOptions): AzureArmResourceInput {
  requireText(options.resourceType, "azureDeploy resourceType");
  const location = options.location ?? "eastus";
  requireText(location, "azureDeploy location");
  const tags = requireRecord(options.tags ?? {}, "azureDeploy tags");
  for (const [key, value] of Object.entries(tags)) {
    if (typeof value !== "string") {
      throw new TypeError(`azureDeploy tags["${key}"] must be a string`);
    }
  }
  return canonicalizeJson<AzureArmResourceInput>({
    kind: "azure_arm_resource",
    resourceType: options.resourceType,
    location,
    properties: options.properties ?? {},
    tags,
  });
}

/** Options for {@link gcpOperation}. */
export interface GcpOperationOptions {
  /** Resource type, e.g. `storage.googleapis.com/Bucket`. */
  readonly resourceType: string;
  /** `CREATE`, `UPDATE`, `DELETE`, ... Defaults to `"CREATE"`. */
  readonly method?: string | undefined;
  /** Request location; omitted when absent (the simulator then reads `resource.location`). */
  readonly location?: string | undefined;
  /** Resource body visible to CEL as `resource`. Defaults to `{}`. */
  readonly resource?: JsonValue | undefined;
}

/** Builds a `gcp_resource_op` input. */
export function gcpOperation(options: GcpOperationOptions): GcpResourceOpInput {
  requireText(options.resourceType, "gcpOperation resourceType");
  const method = options.method ?? "CREATE";
  requireText(method, "gcpOperation method");
  if (options.location !== undefined) {
    requireText(options.location, "gcpOperation location");
  }
  return canonicalizeJson<GcpResourceOpInput>({
    kind: "gcp_resource_op",
    resourceType: options.resourceType,
    method,
    ...(options.location === undefined ? {} : { location: options.location }),
    resource: options.resource ?? {},
  });
}

// ---------------------------------------------------------------------------
// Assertions & suites
// ---------------------------------------------------------------------------

/** Options shared by {@link assertDenied} and {@link assertAllowed}. */
export interface AssertionOptions<C extends Cloud> {
  readonly id: string;
  readonly description: string;
  readonly cloud: C;
  readonly targetPath: readonly string[];
  readonly nowUtc: string;
  readonly input: SimInputByCloud[C];
}

/** A vector expecting the simulated cloud-native policies to deny `input`. */
export function assertDenied<C extends Cloud>(options: AssertionOptions<C>): ConformanceVector<C> {
  return buildVector(options, "deny");
}

/** A vector expecting the simulated cloud-native policies to allow `input`. */
export function assertAllowed<C extends Cloud>(options: AssertionOptions<C>): ConformanceVector<C> {
  return buildVector(options, "allow");
}

/** Options for {@link definePolicyTests}. */
export interface PolicyTestsInput {
  /** Control intent under test (e.g. `restrict_regions`). Defaults to `"custom"`. */
  readonly control?: string | undefined;
  readonly vectors: readonly ConformanceVector[];
}

/** Builds a canonical `conformance.v1` suite; vector IDs must be unique. */
export function definePolicyTests(input: PolicyTestsInput): ConformanceSuite {
  const control = input.control ?? DEFAULT_TEST_CONTROL;
  requireText(control, "definePolicyTests control");
  if (!Array.isArray(input.vectors)) {
    throw new TypeError("definePolicyTests vectors must be an array of ConformanceVector");
  }
  const seen = new Set<string>();
  for (const vector of input.vectors) {
    if (!isConformanceVector(vector)) {
      throw new TypeError(
        "definePolicyTests vectors must be built with assertDenied(...) / assertAllowed(...)",
      );
    }
    if (seen.has(vector.id)) {
      throw new Error(`definePolicyTests: duplicate vector id "${vector.id}"`);
    }
    seen.add(vector.id);
  }
  return canonicalizeJson<ConformanceSuite>({
    schemaVersion: CONFORMANCE_SUITE_VERSION,
    control,
    vectors: input.vectors,
  });
}

/** Serializes a suite to canonical JSON (2-space indent unless `pretty: false`). */
export function serializeConformanceSuite(
  suite: ConformanceSuite,
  options?: { readonly pretty?: boolean | undefined } | undefined,
): string {
  const canonical = canonicalizeJson(suite);
  return options?.pretty === false ? JSON.stringify(canonical) : JSON.stringify(canonical, null, 2);
}

/** Structural guard for a `conformance.v1` suite (schemaVersion, control, vectors). */
export function isConformanceSuite(value: unknown): value is ConformanceSuite {
  if (!isRecord(value)) {
    return false;
  }
  return (
    value.schemaVersion === CONFORMANCE_SUITE_VERSION &&
    typeof value.control === "string" &&
    Array.isArray(value.vectors) &&
    value.vectors.every(isConformanceVector)
  );
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

const INPUT_KIND_BY_CLOUD: { readonly [C in Cloud]: SimInputByCloud[C]["kind"] } = {
  aws: "aws_api_call",
  azure: "azure_arm_resource",
  gcp: "gcp_resource_op",
};

/** Same grammar `poly-sim` accepts: `YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`. */
const RFC3339 = /^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$/;

function buildVector<C extends Cloud>(
  options: AssertionOptions<C>,
  expected: ExpectedDecision,
): ConformanceVector<C> {
  const label = expected === "deny" ? "assertDenied" : "assertAllowed";
  requireText(options.id, `${label} id`);
  if (typeof options.description !== "string") {
    throw new TypeError(`${label} "${options.id}": description must be a string`);
  }
  const expectedKind = INPUT_KIND_BY_CLOUD[options.cloud];
  if (expectedKind === undefined) {
    throw new TypeError(`${label} "${options.id}": unknown cloud "${String(options.cloud)}"`);
  }
  if (!isRecord(options.input) || options.input.kind !== expectedKind) {
    const kind = isRecord(options.input) ? String(options.input.kind) : typeof options.input;
    throw new TypeError(
      `${label} "${options.id}": cloud "${options.cloud}" requires input kind "${expectedKind}", got "${kind}"`,
    );
  }
  if (
    !Array.isArray(options.targetPath) ||
    options.targetPath.length === 0 ||
    !options.targetPath.every((t) => typeof t === "string" && t.length > 0)
  ) {
    throw new TypeError(
      `${label} "${options.id}": targetPath must be a non-empty array of target IDs (root first)`,
    );
  }
  if (typeof options.nowUtc !== "string" || !isRfc3339(options.nowUtc)) {
    throw new TypeError(
      `${label} "${options.id}": nowUtc must be an RFC 3339 timestamp, got ${JSON.stringify(options.nowUtc)}`,
    );
  }
  return canonicalizeJson<ConformanceVector<C>>({
    id: options.id,
    description: options.description,
    cloud: options.cloud,
    targetPath: [...options.targetPath],
    nowUtc: options.nowUtc,
    expected,
    input: options.input,
  });
}

function isRfc3339(value: string): boolean {
  return RFC3339.test(value) && !Number.isNaN(Date.parse(value.replace(" ", "T")));
}

function isConformanceVector(value: unknown): value is ConformanceVector {
  if (!isRecord(value) || !isRecord(value.input)) {
    return false;
  }
  const cloud = value.cloud as Cloud;
  return (
    typeof value.id === "string" &&
    typeof value.description === "string" &&
    Object.hasOwn(INPUT_KIND_BY_CLOUD, cloud) &&
    INPUT_KIND_BY_CLOUD[cloud] === value.input.kind &&
    Array.isArray(value.targetPath) &&
    typeof value.nowUtc === "string" &&
    (value.expected === "allow" || value.expected === "deny")
  );
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requireText(value: unknown, what: string): void {
  if (typeof value !== "string" || value.length === 0) {
    throw new TypeError(`${what} must be a non-empty string`);
  }
}

function requireRecord<T>(value: T, what: string): T {
  if (!isRecord(value)) {
    throw new TypeError(`${what} must be a plain object`);
  }
  return value;
}
