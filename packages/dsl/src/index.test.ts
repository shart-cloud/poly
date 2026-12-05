import { describe, expect, it } from "bun:test";
import fs from "node:fs";
import path from "node:path";

import {
  POLICY_SPEC_VERSION,
  PolicyBuilder,
  canonicalizeJson,
  controls,
  defineOrg,
  definePolicySet,
  escapeHatch,
  isScopeHandle,
  parseStackLine,
  policy,
  serializePolicySet,
  waiver,
  assertAllowed,
  assertDenied,
  awsCall,
  azureDeploy,
  CONFORMANCE_SUITE_VERSION,
  definePolicyTests,
  gcpOperation,
  isConformanceSuite,
  serializeConformanceSuite,
  type ConformanceSuite,
  type ConformanceVector,
  type JsonValue,
  type PolicySpec,
} from "./index.ts";

// ---------------------------------------------------------------------------
// Minimal Draft-07 JSON Schema validator to validate emitted PolicySpec JSON
// directly against `schemas/generated/policy-spec.v1.schema.json`.
// ---------------------------------------------------------------------------

interface JsonSchema {
  $ref?: string;
  type?: string | string[];
  enum?: unknown[];
  required?: string[];
  properties?: Record<string, JsonSchema>;
  additionalProperties?: boolean | JsonSchema;
  items?: boolean | JsonSchema;
  oneOf?: JsonSchema[];
  anyOf?: JsonSchema[];
  allOf?: JsonSchema[];
  minimum?: number;
  definitions?: Record<string, JsonSchema>;
}

function resolveRef(root: JsonSchema, ref: string): JsonSchema {
  if (!ref.startsWith("#/definitions/")) {
    throw new Error(`Unsupported $ref: ${ref}`);
  }
  const name = ref.slice("#/definitions/".length);
  const def = root.definitions?.[name];
  if (!def) {
    throw new Error(`Missing schema definition: ${name}`);
  }
  return def;
}

function matchesType(value: unknown, expected: string): boolean {
  switch (expected) {
    case "null":
      return value === null;
    case "boolean":
      return typeof value === "boolean";
    case "string":
      return typeof value === "string";
    case "number":
      return typeof value === "number" && Number.isFinite(value);
    case "integer":
      return typeof value === "number" && Number.isInteger(value);
    case "array":
      return Array.isArray(value);
    case "object":
      return typeof value === "object" && value !== null && !Array.isArray(value);
    default:
      return false;
  }
}

function validateAgainstSchema(
  root: JsonSchema,
  schema: JsonSchema,
  value: unknown,
  pointer = "$",
): string[] {
  const errors: string[] = [];

  if (schema.$ref) {
    return validateAgainstSchema(root, resolveRef(root, schema.$ref), value, pointer);
  }

  if (schema.allOf) {
    for (const sub of schema.allOf) {
      errors.push(...validateAgainstSchema(root, sub, value, pointer));
    }
  }

  if (schema.anyOf) {
    const anyPassed = schema.anyOf.some(
      (sub) => validateAgainstSchema(root, sub, value, pointer).length === 0,
    );
    if (!anyPassed) {
      errors.push(`${pointer}: value did not match anyOf branches`);
    }
  }

  if (schema.oneOf) {
    const passCount = schema.oneOf.filter(
      (sub) => validateAgainstSchema(root, sub, value, pointer).length === 0,
    ).length;
    if (passCount !== 1) {
      errors.push(`${pointer}: expected exactly 1 oneOf branch to match, got ${passCount}`);
    }
  }

  if (schema.type !== undefined) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!types.some((t) => matchesType(value, t))) {
      errors.push(`${pointer}: expected type ${types.join("|")}, got ${typeof value}`);
      return errors;
    }
  }

  if (schema.enum !== undefined && !schema.enum.includes(value)) {
    errors.push(`${pointer}: value ${JSON.stringify(value)} not in enum ${JSON.stringify(schema.enum)}`);
  }

  if (typeof value === "number" && schema.minimum !== undefined && value < schema.minimum) {
    errors.push(`${pointer}: ${value} < minimum ${schema.minimum}`);
  }

  if (Array.isArray(value) && schema.items !== undefined && typeof schema.items !== "boolean") {
    for (let i = 0; i < value.length; i += 1) {
      errors.push(...validateAgainstSchema(root, schema.items, value[i], `${pointer}[${i}]`));
    }
  }

  if (typeof value === "object" && value !== null && !Array.isArray(value)) {
    const record = value as Record<string, unknown>;
    if (schema.required) {
      for (const req of schema.required) {
        if (!(req in record)) {
          errors.push(`${pointer}: missing required property "${req}"`);
        }
      }
    }
    for (const [key, propVal] of Object.entries(record)) {
      if (propVal === undefined) {
        errors.push(`${pointer}.${key}: contains forbidden undefined value`);
        continue;
      }
      const propSchema = schema.properties?.[key];
      if (propSchema) {
        errors.push(...validateAgainstSchema(root, propSchema, propVal, `${pointer}.${key}`));
      } else if (schema.additionalProperties === false) {
        errors.push(`${pointer}.${key}: unknown property rejected by additionalProperties=false`);
      } else if (
        typeof schema.additionalProperties === "object" &&
        schema.additionalProperties !== null
      ) {
        errors.push(
          ...validateAgainstSchema(
            root,
            schema.additionalProperties,
            propVal,
            `${pointer}.${key}`,
          ),
        );
      }
    }
  }

  return errors;
}

function assertNoUndefinedDeep(value: unknown, pointer = "$"): void {
  if (value === undefined) {
    throw new Error(`Found undefined at ${pointer}`);
  }
  if (value === null || typeof value !== "object") {
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) => assertNoUndefinedDeep(item, `${pointer}[${idx}]`));
    return;
  }
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    if (entry === undefined) {
      throw new Error(`Found undefined property at ${pointer}.${key}`);
    }
    assertNoUndefinedDeep(entry, `${pointer}.${key}`);
  }
}

function assertKeysSortedDeep(value: unknown, pointer = "$"): void {
  if (value === null || typeof value !== "object") {
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) => assertKeysSortedDeep(item, `${pointer}[${idx}]`));
    return;
  }
  const keys = Object.keys(value as Record<string, unknown>);
  const sorted = [...keys].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  expect(keys).toEqual(sorted);
  for (const key of keys) {
    assertKeysSortedDeep((value as Record<string, unknown>)[key], `${pointer}.${key}`);
  }
}

const SCHEMA_PATH = path.resolve(
  import.meta.dir,
  "../../../schemas/generated/policy-spec.v1.schema.json",
);
const POLICY_SPEC_SCHEMA = JSON.parse(fs.readFileSync(SCHEMA_PATH, "utf8")) as JsonSchema;
const CONFORMANCE_SCHEMA = JSON.parse(
  fs.readFileSync(
    path.resolve(import.meta.dir, "../../../schemas/generated/conformance.v1.schema.json"),
    "utf8",
  ),
) as JsonSchema;
const CONFORMANCE_DIR = path.resolve(import.meta.dir, "../../../conformance");

// ---------------------------------------------------------------------------
// Test suite
// ---------------------------------------------------------------------------

describe("@poly/dsl", () => {
  it("builds a strongly-typed OrgHandle with flat and nested target declarations", () => {
    const org = defineOrg({
      breakGlass: {
        awsPrincipalArns: ["arn:aws:iam::*:role/OrgBreakGlass*"],
      },
      scopes: {
        sandbox: {
          parent: "root",
          targets: {
            aws: [{ kind: "ou", id: "ou-ab12-sand0001" }],
          },
        },
        root: {
          aws: [{ kind: "root", id: "r-ab12" }],
          azure: [{ kind: "management_group", id: "mg-root" }],
          gcp: [{ kind: "organization", id: "organizations/123456789" }],
        },
        prod: {
          parent: "root",
          aws: [{ kind: "ou", id: "ou-ab12-prod0001" }],
          azure: [{ kind: "management_group", id: "mg-prod" }],
          gcp: [{ kind: "folder", id: "folders/987654321" }],
        },
      },
    });

    expect(isScopeHandle(org.scopes.root)).toBe(true);
    expect(isScopeHandle(org.scopes.prod)).toBe(true);
    expect(isScopeHandle(org.scopes.sandbox)).toBe(true);
    expect(isScopeHandle("prod")).toBe(false);
    expect(isScopeHandle({ name: "prod" })).toBe(false);

    expect(org.scopes.prod.name).toBe("prod");
    expect(Object.keys(org.graph.scopes)).toEqual(["prod", "root", "sandbox"]);
    expect(org.graph.breakGlass).toEqual({
      awsPrincipalArns: ["arn:aws:iam::*:role/OrgBreakGlass*"],
      azurePrincipalIds: [],
      gcpPrincipals: [],
    });
    expect(org.graph.scopes.root).toEqual({
      parent: null,
      targets: {
        aws: [{ id: "r-ab12", kind: "root" }],
        azure: [{ id: "mg-root", kind: "management_group" }],
        gcp: [{ id: "organizations/123456789", kind: "organization" }],
      },
    });
    expect(org.graph.scopes.sandbox).toEqual({
      parent: "root",
      targets: {
        aws: [{ id: "ou-ab12-sand0001", kind: "ou" }],
        azure: [],
        gcp: [],
      },
    });
  });

  it("includes awsOrgId in the OrgGraph only when provided", () => {
    const scopes = {
      root: { aws: [{ kind: "root" as const, id: "r-ab12" }] },
    };
    const withOrgId = defineOrg({ awsOrgId: "o-org1234567", scopes });
    expect(withOrgId.graph.awsOrgId).toBe("o-org1234567");
    expect(withOrgId.toOrgGraph().awsOrgId).toBe("o-org1234567");
    expect(Object.keys(withOrgId.graph)).toEqual(["awsOrgId", "breakGlass", "scopes"]);
    expect(
      definePolicySet({ org: withOrgId, policies: [] }).org.awsOrgId,
    ).toBe("o-org1234567");

    for (const org of [
      defineOrg({ scopes }),
      defineOrg({ awsOrgId: undefined, scopes }),
      defineOrg({ awsOrgId: null, scopes }),
    ]) {
      expect("awsOrgId" in org.graph).toBe(false);
      expect(JSON.stringify(org.toOrgGraph())).not.toContain("awsOrgId");
    }
  });

  it("rejects raw strings passed to .exempt(...) at runtime for untyped callers", () => {
    const untyped = policy("raw-exempt") as unknown as {
      exempt(target: unknown, options: unknown): unknown;
    };
    expect(() =>
      untyped.exempt("sandbox", {
        owner: "sec@example.com",
        reason: "Should not guess scope vs principal",
        until: "2026-09-01T00:00:00Z",
      }),
    ).toThrow(TypeError);
  });

  it("defaults breakGlass arrays to empty when omitted from defineOrg", () => {
    const org = defineOrg({
      scopes: {
        root: {
          aws: [{ kind: "root", id: "r-0001" }],
        },
      },
    });

    expect(org.graph.breakGlass).toEqual({
      awsPrincipalArns: [],
      azurePrincipalIds: [],
      gcpPrincipals: [],
    });
    expect("protectAwsRoleCreation" in org.graph.breakGlass).toBe(false);
  });

  it("serializes breakGlass.protectAwsRoleCreation only when enabled", () => {
    const scopes = { root: { aws: [{ kind: "root" as const, id: "r-0001" }] } };
    const awsPrincipalArns = ["arn:aws:iam::*:role/OrgBreakGlass*"];

    const enabled = defineOrg({
      breakGlass: { awsPrincipalArns, protectAwsRoleCreation: true },
      scopes,
    });
    expect(enabled.graph.breakGlass).toEqual({
      awsPrincipalArns,
      azurePrincipalIds: [],
      gcpPrincipals: [],
      protectAwsRoleCreation: true,
    });
    expect(Object.keys(enabled.graph.breakGlass)).toEqual([
      "awsPrincipalArns",
      "azurePrincipalIds",
      "gcpPrincipals",
      "protectAwsRoleCreation",
    ]);

    const disabled = defineOrg({
      breakGlass: { awsPrincipalArns, protectAwsRoleCreation: false },
      scopes,
    });
    expect("protectAwsRoleCreation" in disabled.graph.breakGlass).toBe(false);
  });

  it("builds all Golden 5 controls with exact schema fields and defaults", () => {
    expect(
      controls.restrictRegions({ regions: ["us-east-1", "eu-west-1"] }),
    ).toEqual({
      exemptGlobalServices: true,
      kind: "restrict_regions",
      regions: ["us-east-1", "eu-west-1"],
    });

    expect(
      controls.restrictRegions({
        regions: ["us-east-1"],
        exemptGlobalServices: false,
      }),
    ).toEqual({
      exemptGlobalServices: false,
      kind: "restrict_regions",
      regions: ["us-east-1"],
    });

    expect(controls.blockPublicStorage({ storageTypes: ["object"] })).toEqual({
      kind: "block_public_storage",
      requireOrgPerimeterRcp: false,
      storageTypes: ["object"],
    });

    expect(
      controls.blockPublicStorage({
        storageTypes: ["object", "block", "file"],
        requireOrgPerimeterRcp: true,
      }),
    ).toEqual({
      kind: "block_public_storage",
      requireOrgPerimeterRcp: true,
      storageTypes: ["object", "block", "file"],
    });

    const tagsIntent = controls.requireTagsOnCreate({
      requiredTags: {
        owner: {},
        env: { allowedValues: ["prod", "stage"] },
        costCenter: { allowedValues: undefined },
      },
      resourceTypes: ["ec2_instance", "storage_bucket"],
    });
    expect(tagsIntent).toEqual({
      kind: "require_tags_on_create",
      requiredTags: {
        costCenter: {},
        env: { allowedValues: ["prod", "stage"] },
        owner: {},
      },
      resourceTypes: ["ec2_instance", "storage_bucket"],
    });
    expect(Object.keys(tagsIntent.requiredTags)).toEqual(["costCenter", "env", "owner"]);
    assertNoUndefinedDeep(tagsIntent);

    const cmkDefault = controls.requireCmkEncryption({
      scopes: ["object_storage", "database"],
    });
    expect(cmkDefault).toEqual({
      kind: "require_cmk_encryption",
      scopes: ["object_storage", "database"],
    });
    expect("kmsKeyPattern" in cmkDefault).toBe(false);

    const cmkWithPattern = controls.requireCmkEncryption({
      scopes: ["object_storage", "block_storage", "secrets"],
      kmsKeyPattern: "arn:aws:kms:*:*:key/*",
    });
    expect(cmkWithPattern).toEqual({
      kind: "require_cmk_encryption",
      kmsKeyPattern: "arn:aws:kms:*:*:key/*",
      scopes: ["object_storage", "block_storage", "secrets"],
    });

    expect(
      controls.protectAuditLogging({
        targets: ["cloud_trail", "activity_log", "audit_log_sink", "org_membership"],
      }),
    ).toEqual({
      kind: "protect_audit_logging",
      targets: ["cloud_trail", "activity_log", "audit_log_sink", "org_membership"],
    });
  });

  it("builds all 5 v0.2 preventive controls with exact schema fields and defaults", () => {
    expect(controls.requireTlsInTransit({ services: ["object_storage"] })).toEqual({
      kind: "require_tls_in_transit",
      services: ["object_storage"],
      enforceRcp: false,
    });
    const tls = controls.requireTlsInTransit({
      services: ["object_storage", "database"],
      minTlsVersion: "1.2",
      enforceRcp: true,
    });
    expect(tls).toEqual({
      kind: "require_tls_in_transit",
      services: ["object_storage", "database"],
      minTlsVersion: "1.2",
      enforceRcp: true,
    });
    expect("minTlsVersion" in controls.requireTlsInTransit({ services: ["api"], minTlsVersion: null })).toBe(
      false,
    );

    expect(
      controls.blockPublicNetwork({ targets: ["compute_vm", "database", "internet_gateway"] }),
    ).toEqual({
      kind: "block_public_network",
      targets: ["compute_vm", "database", "internet_gateway"],
    });

    expect(controls.restrictStaticCredentials()).toEqual({
      kind: "restrict_static_credentials",
      blockRootUsage: true,
      blockLongLivedKeys: true,
      blockStorageSharedKeys: true,
    });
    expect(controls.restrictStaticCredentials({ blockStorageSharedKeys: false })).toEqual({
      kind: "restrict_static_credentials",
      blockRootUsage: true,
      blockLongLivedKeys: true,
      blockStorageSharedKeys: false,
    });

    expect(controls.restrictServices({ deniedServices: ["rds", "sagemaker"] })).toEqual({
      kind: "restrict_services",
      deniedServices: ["rds", "sagemaker"],
      allowedServices: [],
    });
    expect(controls.restrictServices({ allowedServices: ["s3", "ec2"] })).toEqual({
      kind: "restrict_services",
      deniedServices: [],
      allowedServices: ["s3", "ec2"],
    });

    expect(controls.enforceDataPerimeter()).toEqual({
      kind: "enforce_data_perimeter",
      allowedOrgIds: [],
      allowedDomains: [],
      services: [],
      requireSecureTransport: true,
    });
    expect(
      controls.enforceDataPerimeter({
        allowedOrgIds: ["o-org1234567"],
        allowedDomains: ["C03abc123"],
        services: ["s3", "kms"],
        requireSecureTransport: false,
      }),
    ).toEqual({
      kind: "enforce_data_perimeter",
      allowedOrgIds: ["o-org1234567"],
      allowedDomains: ["C03abc123"],
      services: ["s3", "kms"],
      requireSecureTransport: false,
    });

    // Builders copy caller arrays rather than aliasing them.
    const targets: ("compute_vm" | "database")[] = ["compute_vm"];
    const network = controls.blockPublicNetwork({ targets });
    targets.push("database");
    expect(network.targets).toEqual(["compute_vm"]);
  });

  it("builds the 3 v0.7 controls with exact schema fields and defaults", () => {
    expect(controls.protectKmsKeys()).toEqual({ kind: "protect_kms_keys", protectKeyPolicy: false });
    expect(controls.protectKmsKeys({ protectKeyPolicy: true })).toEqual({
      kind: "protect_kms_keys",
      protectKeyPolicy: true,
    });

    expect(controls.requireImdsv2()).toEqual({ kind: "require_imdsv2" });
    expect("maxHopLimit" in controls.requireImdsv2({ maxHopLimit: null })).toBe(false);
    expect(controls.requireImdsv2({ maxHopLimit: 1 })).toEqual({ kind: "require_imdsv2", maxHopLimit: 1 });
    expect(controls.requireImdsv2({ maxHopLimit: 0 })).toEqual({ kind: "require_imdsv2", maxHopLimit: 0 });
    for (const bad of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 32]) {
      expect(() => controls.requireImdsv2({ maxHopLimit: bad })).toThrow(/maxHopLimit must be a non-negative integer/);
    }

    expect(controls.hardenComputeRuntime()).toEqual({
      kind: "harden_compute_runtime",
      blockDefaultVpc: true,
      blockPublicSnapshots: true,
      requireShieldedVm: true,
    });
    expect(controls.hardenComputeRuntime({ blockDefaultVpc: false, requireShieldedVm: false })).toEqual({
      kind: "harden_compute_runtime",
      blockDefaultVpc: false,
      blockPublicSnapshots: true,
      requireShieldedVm: false,
    });

    // Every variant validates against the generated policy-spec.v1 ControlIntent schema.
    const org = defineOrg({ scopes: { root: { aws: [{ kind: "root", id: "r-ab12" }] } } });
    const intents = [
      controls.protectKmsKeys(),
      controls.protectKmsKeys({ protectKeyPolicy: true }),
      controls.requireImdsv2(),
      controls.requireImdsv2({ maxHopLimit: 2 }),
      controls.hardenComputeRuntime(),
      controls.hardenComputeRuntime({ blockPublicSnapshots: false }),
    ];
    const spec = definePolicySet({
      org,
      policies: intents.map((intent, i) =>
        policy(`v07-${i}`).in(org.scopes.root).clouds("aws", "azure", "gcp").sourceSpan(null).prevent(intent),
      ),
    });
    assertNoUndefinedDeep(spec);
    assertKeysSortedDeep(spec);
    const parsed: unknown = JSON.parse(serializePolicySet(spec));
    expect(validateAgainstSchema(POLICY_SPEC_SCHEMA, POLICY_SPEC_SCHEMA, parsed)).toEqual([]);
    expect(spec.policies.map((p) => p.intent?.kind)).toEqual([
      "protect_kms_keys",
      "protect_kms_keys",
      "require_imdsv2",
      "require_imdsv2",
      "harden_compute_runtime",
      "harden_compute_runtime",
    ]);

    // The schema itself rejects an out-of-range hop limit (guards the builder's validation).
    const negative = JSON.parse(serializePolicySet(spec)) as { policies: { intent: Record<string, unknown> }[] };
    const imds = negative.policies[3];
    if (imds === undefined) {
      throw new Error("expected an IMDSv2 policy");
    }
    imds.intent.maxHopLimit = -1;
    expect(validateAgainstSchema(POLICY_SPEC_SCHEMA, POLICY_SPEC_SCHEMA, negative)).not.toEqual([]);
  });

  it("preserves `__proto__` and `constructor` keys faithfully without prototype pollution", () => {
    // JSON.parse creates an own `__proto__` property (object literals would set the prototype instead).
    const input = JSON.parse('{"z":1,"__proto__":{"polluted":true},"constructor":"c","nested":{"__proto__":"x"}}') as Record<
      string,
      unknown
    >;
    const out = canonicalizeJson(input);
    expect(Object.keys(out)).toEqual(["__proto__", "constructor", "nested", "z"]);
    expect(Object.getPrototypeOf(out)).toBe(Object.prototype);
    expect(Object.getOwnPropertyDescriptor(out, "__proto__")?.value).toEqual({ polluted: true });
    expect(Object.getOwnPropertyDescriptor(out, "constructor")?.value).toBe("c");
    expect(JSON.stringify(out)).toBe('{"__proto__":{"polluted":true},"constructor":"c","nested":{"__proto__":"x"},"z":1}');
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect((Object.prototype as Record<string, unknown>).polluted).toBeUndefined();

    const requiredTags = JSON.parse('{"__proto__":{"allowedValues":["a"]},"constructor":{},"Owner":{}}') as Record<
      string,
      { allowedValues?: string[] }
    >;
    const tags = controls.requireTagsOnCreate({ requiredTags, resourceTypes: ["ec2_instance"] });
    expect(Object.keys(tags.requiredTags)).toEqual(["Owner", "__proto__", "constructor"]);
    expect(Object.getPrototypeOf(tags.requiredTags)).toBe(Object.prototype);
    expect(Object.getOwnPropertyDescriptor(tags.requiredTags, "__proto__")?.value).toEqual({ allowedValues: ["a"] });
    expect(JSON.parse(JSON.stringify(tags))).toEqual(
      JSON.parse(
        '{"kind":"require_tags_on_create","requiredTags":{"Owner":{},"__proto__":{"allowedValues":["a"]},"constructor":{}},"resourceTypes":["ec2_instance"]}',
      ),
    );
    expect((Object.prototype as Record<string, unknown>).allowedValues).toBeUndefined();
  });

  it("builds all 5 provider-native escape hatches cleanly", () => {
    const scp = escapeHatch.awsScp({
      statements: [
        {
          Sid: "DenyRootUser",
          Effect: "Deny",
          Action: "*",
          Resource: "*",
        },
      ],
    });
    expect(scp).toEqual({
      kind: "aws_scp",
      statements: [
        {
          Action: "*",
          Effect: "Deny",
          Resource: "*",
          Sid: "DenyRootUser",
        },
      ],
    });

    const rcp = escapeHatch.awsRcp({
      statements: [{ Sid: "EnforceOrg", Effect: "Deny", Principal: "*", Action: "s3:*", Resource: "*" }],
    });
    expect(rcp.kind).toBe("aws_rcp");

    const azure = escapeHatch.azurePolicy({
      mode: "Indexed",
      policyRule: {
        then: { effect: "deny" },
        if: { field: "type", equals: "Microsoft.Storage/storageAccounts" },
      },
    });
    expect(azure).toEqual({
      kind: "azure_policy",
      mode: "Indexed",
      parameters: {},
      policyRule: {
        if: { equals: "Microsoft.Storage/storageAccounts", field: "type" },
        then: { effect: "deny" },
      },
    });

    const gcpBool = escapeHatch.gcpOrgPolicy({
      constraint: "constraints/compute.disableSerialPortAccess",
      enforce: true,
    });
    expect(gcpBool).toEqual({
      allowedValues: [],
      constraint: "constraints/compute.disableSerialPortAccess",
      deniedValues: [],
      enforce: true,
      kind: "gcp_org_policy",
    });

    const gcpList = escapeHatch.gcpOrgPolicy({
      constraint: "constraints/gcp.resourceLocations",
      allowedValues: ["in:us-locations"],
    });
    expect("enforce" in gcpList).toBe(false);
    expect(gcpList.allowedValues).toEqual(["in:us-locations"]);

    const gcpCel = escapeHatch.gcpCel({
      resourceTypes: ["storage.googleapis.com/Bucket"],
      methodTypes: ["CREATE", "UPDATE"],
      conditionCel: "resource.encryption.defaultKmsKeyName.size() > 0",
      actionType: "ALLOW",
    });
    expect(gcpCel).toEqual({
      actionType: "ALLOW",
      conditionCel: "resource.encryption.defaultKmsKeyName.size() > 0",
      kind: "gcp_cel",
      methodTypes: ["CREATE", "UPDATE"],
      resourceTypes: ["storage.googleapis.com/Bucket"],
    });
  });

  it("emits conditional gcpOrgPolicy rules verbatim and validates them against the v1 schema", () => {
    const shorthand = escapeHatch.gcpOrgPolicy({
      constraint: "constraints/compute.disableSerialPortAccess",
      enforce: true,
      rules: [],
    });
    expect("rules" in shorthand).toBe(false);

    const conditional = escapeHatch.gcpOrgPolicy({
      constraint: "constraints/compute.requireOsLogin",
      rules: [
        {
          enforce: false,
          conditionCel: "resource.matchTag('123456789/env', 'sandbox')",
          allowAll: null,
        },
        { enforce: true },
      ],
    });
    expect(conditional).toEqual({
      allowedValues: [],
      constraint: "constraints/compute.requireOsLogin",
      deniedValues: [],
      kind: "gcp_org_policy",
      rules: [
        {
          allowedValues: [],
          conditionCel: "resource.matchTag('123456789/env', 'sandbox')",
          deniedValues: [],
          enforce: false,
        },
        { allowedValues: [], deniedValues: [], enforce: true },
      ],
    });
    expect("enforce" in conditional).toBe(false);

    const listRules = escapeHatch.gcpOrgPolicy({
      constraint: "constraints/gcp.resourceLocations",
      rules: [
        { allowAll: true, conditionCel: "resource.hasTagKey('123456789/global')" },
        { allowedValues: ["in:eu-locations"] },
      ],
    });
    expect(listRules.rules?.[0]).toEqual({
      allowAll: true,
      allowedValues: [],
      conditionCel: "resource.hasTagKey('123456789/global')",
      deniedValues: [],
    });

    const org = defineOrg({
      scopes: {
        root: { gcp: [{ kind: "organization", id: "organizations/123456789" }] },
      },
    });
    const spec = definePolicySet({
      org,
      policies: [
        policy("conditional-os-login")
          .in(org.scopes.root)
          .clouds("gcp")
          .escapeHatch("gcp", conditional)
          .sourceSpan(null),
        policy("conditional-locations")
          .in(org.scopes.root)
          .clouds("gcp")
          .escapeHatch("gcp", listRules)
          .sourceSpan(null),
      ],
    });
    assertNoUndefinedDeep(spec);
    assertKeysSortedDeep(spec);
    const parsed: unknown = JSON.parse(serializePolicySet(spec));
    expect(validateAgainstSchema(POLICY_SPEC_SCHEMA, POLICY_SPEC_SCHEMA, parsed)).toEqual([]);
  });

  it("supports fluent chaining, immutability, waivers, and captures call-site sourceSpan", () => {
    const org = defineOrg({
      breakGlass: {
        awsPrincipalArns: ["arn:aws:iam::*:role/BreakGlass*"],
      },
      scopes: {
        root: { aws: [{ kind: "root", id: "r-ab12" }] },
        prod: { parent: "root", aws: [{ kind: "ou", id: "ou-ab12-prod0001" }] },
        sandbox: { parent: "root", aws: [{ kind: "ou", id: "ou-ab12-sand0001" }] },
      },
    });

    // Keep policy("block-public-storage") on a known line to assert sourceSpan capture
    const baseBuilder = policy("block-public-storage")
      .description("Prevent public object storage access")
      .metadata({
        frameworks: ["FINOS-CCC-OBJ-01", "CIS-2.1.5"],
        owner: "cloud-sec@example.com",
        tags: { tier: "critical", domain: "storage" },
      })
      .in(org.scopes.prod, org.scopes.prod)
      .clouds("aws", "azure", "gcp", "aws")
      .mode("enforce")
      .onPartial("allow_with_warning")
      .onUnsupported("error")
      .prevent(controls.blockPublicStorage({ storageTypes: ["object"] }));

    // Branch off baseBuilder to prove immutability (does not mutate baseBuilder)
    const waivedBuilder = baseBuilder
      .exempt(org.scopes.sandbox, {
        id: "wv-sandbox-demo",
        owner: "platform-sec@example.com",
        reason: "Public static demo assets",
        until: "2026-09-01T00:00:00Z",
      })
      .exempt({ principal: "arn:aws:iam::123456789012:role/LegacyPublisher" }, {
        owner: "app-owner@example.com",
        reason: "Legacy migration window",
        until: "2026-10-01T00:00:00Z",
      })
      .exempt(
        { principal: "serviceAccount:legacy@proj.iam.gserviceaccount.com" },
        {
          owner: "gcp-team@example.com",
          reason: "Temporary GCP service account",
          until: "2026-11-01T00:00:00Z",
        },
      )
      .waiver(
        waiver({
          id: "wv-explicit",
          scope: org.scopes.sandbox,
          owner: "sec@example.com",
          reason: "Explicit standalone waiver",
          until: "2026-12-01T00:00:00Z",
        }),
      );

    expect(baseBuilder).toBeInstanceOf(PolicyBuilder);
    const baseDef = baseBuilder.build();
    const waivedDef = waivedBuilder.build();

    expect(baseDef.waivers).toEqual([]);
    expect(baseDef.scopes).toEqual(["prod"]);
    expect(baseDef.clouds).toEqual(["aws", "azure", "gcp"]);

    expect(waivedDef.waivers).toHaveLength(4);
    expect(waivedDef.waivers?.[0]).toEqual({
      expiresAt: "2026-09-01T00:00:00Z",
      id: "wv-sandbox-demo",
      owner: "platform-sec@example.com",
      reason: "Public static demo assets",
      scope: "sandbox",
    });
    expect("principal" in (waivedDef.waivers?.[0] ?? {})).toBe(false);

    expect(waivedDef.waivers?.[1]?.id).toMatch(/^wv-block-public-storage-/);
    expect(waivedDef.waivers?.[1]?.principal).toBe(
      "arn:aws:iam::123456789012:role/LegacyPublisher",
    );
    expect("scope" in (waivedDef.waivers?.[1] ?? {})).toBe(false);

    expect(waivedDef.waivers?.[2]?.principal).toBe(
      "serviceAccount:legacy@proj.iam.gserviceaccount.com",
    );
    expect(waivedDef.waivers?.[3]).toEqual({
      expiresAt: "2026-12-01T00:00:00Z",
      id: "wv-explicit",
      owner: "sec@example.com",
      reason: "Explicit standalone waiver",
      scope: "sandbox",
    });

    // Verify sourceSpan was automatically captured and points to this test file
    expect(baseDef.sourceSpan).toBeDefined();
    expect(baseDef.sourceSpan?.file).toContain("index.test.ts");
    expect(baseDef.sourceSpan?.line).toBeGreaterThan(300);
    expect(baseDef.sourceSpan?.col).toBeGreaterThan(0);
    // Cloned builder retains original policy(id) call-site sourceSpan
    expect(waivedDef.sourceSpan).toEqual(baseDef.sourceSpan);
  });

  it("parses V8, Bun, JSC, and file:// stack frame lines accurately", () => {
    expect(
      parseStackLine("    at defineAll (/repo/examples/policies.ts:14:3)"),
    ).toEqual({
      file: "/repo/examples/policies.ts",
      line: 14,
      col: 3,
    });

    expect(parseStackLine("    at /repo/examples/policies.ts:22:11")).toEqual({
      file: "/repo/examples/policies.ts",
      line: 22,
      col: 11,
    });

    expect(
      parseStackLine("    at async evalModule (file:///repo/examples/policies.ts:9:5)"),
    ).toEqual({
      file: "/repo/examples/policies.ts",
      line: 9,
      col: 5,
    });

    expect(parseStackLine("build@/repo/examples/policies.ts:31:7")).toEqual({
      file: "/repo/examples/policies.ts",
      line: 31,
      col: 7,
    });

    expect(parseStackLine("Error")).toBeUndefined();
    expect(parseStackLine("    at node:internal/modules/cjs/loader:10:2")).toBeUndefined();
  });

  it("produces deterministic canonical JSON matching policy-spec.v1.schema.json with zero undefined values", () => {
    const orgA = defineOrg({
      breakGlass: {
        gcpPrincipals: ["group:breakglass@example.com"],
        awsPrincipalArns: ["arn:aws:iam::*:role/OrgBreakGlass*"],
        azurePrincipalIds: ["00000000-0000-0000-0000-000000000001"],
      },
      scopes: {
        prod: {
          parent: "root",
          gcp: [{ kind: "folder", id: "folders/987654321" }],
          aws: [{ kind: "ou", id: "ou-ab12-prod0001" }],
          azure: [{ kind: "management_group", id: "mg-prod" }],
        },
        root: {
          azure: [{ kind: "management_group", id: "mg-root" }],
          gcp: [{ kind: "organization", id: "organizations/123456789" }],
          aws: [{ kind: "root", id: "r-ab12" }],
        },
      },
    });

    const orgB = defineOrg({
      breakGlass: {
        awsPrincipalArns: ["arn:aws:iam::*:role/OrgBreakGlass*"],
        azurePrincipalIds: ["00000000-0000-0000-0000-000000000001"],
        gcpPrincipals: ["group:breakglass@example.com"],
      },
      scopes: {
        root: {
          aws: [{ kind: "root", id: "r-ab12" }],
          azure: [{ kind: "management_group", id: "mg-root" }],
          gcp: [{ kind: "organization", id: "organizations/123456789" }],
        },
        prod: {
          parent: "root",
          aws: [{ kind: "ou", id: "ou-ab12-prod0001" }],
          azure: [{ kind: "management_group", id: "mg-prod" }],
          gcp: [{ kind: "folder", id: "folders/987654321" }],
        },
      },
    });

    const fixedSpan = { file: "policies.ts", line: 10, col: 5 };

    const buildPolicies = (org: typeof orgA) => [
      policy("restrict-regions")
        .description("Restrict deployments to approved US/EU regions")
        .metadata({ frameworks: ["FINOS-CCC-GEO-01"], owner: "sec@example.com", tags: { z: "1", a: "2" } })
        .in(org.scopes.root)
        .clouds("aws", "azure", "gcp")
        .prevent(controls.restrictRegions({ regions: ["us-east-1", "eu-west-1"] }))
        .sourceSpan(fixedSpan),

      policy("block-public-storage")
        .in(org.scopes.prod)
        .clouds("aws", "azure", "gcp")
        .onPartial("allow_with_warning")
        .prevent(controls.blockPublicStorage({ storageTypes: ["object"], requireOrgPerimeterRcp: true }))
        .exempt(org.scopes.prod, {
          id: "wv-prod-temp",
          owner: "platform@example.com",
          reason: "Temporary public download bucket",
          until: "2026-12-31T00:00:00Z",
        })
        .sourceSpan(null),

      policy("require-tags")
        .in(org.scopes.prod)
        .clouds("aws", "azure", "gcp")
        .onUnsupported("skip")
        .prevent(
          controls.requireTagsOnCreate({
            requiredTags: {
              owner: {},
              env: { allowedValues: ["prod", "stage"] },
            },
            resourceTypes: ["ec2_instance", "storage_bucket"],
          }),
        )
        .sourceSpan(null),

      policy("require-cmk")
        .in(org.scopes.prod)
        .clouds("aws", "azure", "gcp")
        .prevent(
          controls.requireCmkEncryption({
            scopes: ["object_storage", "block_storage"],
            kmsKeyPattern: "arn:aws:kms:*:*:key/*",
          }),
        )
        .sourceSpan(null),

      policy("protect-audit")
        .in(org.scopes.root)
        .clouds("aws", "azure", "gcp")
        .prevent(
          controls.protectAuditLogging({
            targets: ["cloud_trail", "activity_log", "audit_log_sink", "org_membership"],
          }),
        )
        .sourceSpan(null),

      policy("require-tls")
        .in(org.scopes.prod)
        .clouds("aws", "azure", "gcp")
        .prevent(controls.requireTlsInTransit({ services: ["object_storage", "database"], minTlsVersion: "1.2" }))
        .sourceSpan(null),

      policy("block-public-network")
        .in(org.scopes.prod)
        .clouds("aws", "azure", "gcp")
        .prevent(controls.blockPublicNetwork({ targets: ["compute_vm", "internet_gateway"] }))
        .sourceSpan(null),

      policy("restrict-static-credentials")
        .in(org.scopes.root)
        .clouds("aws", "azure", "gcp")
        .prevent(controls.restrictStaticCredentials({ blockStorageSharedKeys: false }))
        .sourceSpan(null),

      policy("restrict-services")
        .in(org.scopes.prod)
        .clouds("aws", "azure", "gcp")
        .prevent(controls.restrictServices({ deniedServices: ["rds"] }))
        .sourceSpan(null),

      policy("enforce-data-perimeter")
        .in(org.scopes.root)
        .clouds("aws", "azure", "gcp")
        .prevent(controls.enforceDataPerimeter({ allowedOrgIds: ["o-org1234567"], allowedDomains: ["C03abc123"] }))
        .sourceSpan(null),

      policy("native-escape-hatches")
        .description("Escape-hatch-only policy across all three clouds")
        .in(org.scopes.root)
        .clouds("aws", "azure", "gcp")
        .escapeHatch(
          "gcp",
          escapeHatch.gcpCel({
            resourceTypes: ["storage.googleapis.com/Bucket"],
            methodTypes: ["CREATE"],
            conditionCel: "resource.uniformBucketLevelAccess.enabled == true",
            actionType: "ALLOW",
          }),
        )
        .escapeHatch(
          "aws",
          escapeHatch.awsScp({
            statements: [{ Sid: "DenyLeaveOrg", Effect: "Deny", Action: "organizations:LeaveOrganization", Resource: "*" }],
          }),
        )
        .escapeHatch(
          "azure",
          escapeHatch.azurePolicy({
            mode: "All",
            policyRule: { if: { field: "type", equals: "Microsoft.Compute/virtualMachines" }, then: { effect: "deny" } },
            parameters: { effect: { type: "String" } },
          }),
        )
        .sourceSpan(null),

      policy("audit-mode-test")
        .in(org.scopes.prod)
        .clouds("azure")
        .mode("audit")
        .onPartial("error")
        .escapeHatch(
          "azure",
          escapeHatch.azurePolicy({
            mode: "Indexed",
            policyRule: { if: { field: "location", notIn: ["eastus"] }, then: { effect: "audit" } },
          }),
        )
        .sourceSpan(null),
    ];

    const specA: PolicySpec = definePolicySet({ org: orgA, policies: buildPolicies(orgA) });
    const specB: PolicySpec = definePolicySet({ org: orgB, policies: buildPolicies(orgB) });

    expect(specA.schemaVersion).toBe(POLICY_SPEC_VERSION);
    assertNoUndefinedDeep(specA);
    assertKeysSortedDeep(specA);

    const jsonA = serializePolicySet(specA);
    const jsonB = serializePolicySet(specB);
    expect(jsonA).toBe(jsonB);

    const compact = serializePolicySet(specA, { pretty: false });
    expect(compact.includes("\n")).toBe(false);
    expect(JSON.parse(compact)).toEqual(JSON.parse(jsonA));

    // Validate parsed JSON against the real generated `policy-spec.v1.schema.json`
    const parsed: unknown = JSON.parse(jsonA);
    const schemaErrors = validateAgainstSchema(POLICY_SPEC_SCHEMA, POLICY_SPEC_SCHEMA, parsed);
    expect(schemaErrors).toEqual([]);

    // Confirm canonicalizeJson strips nested undefined properties
    const cleaned = canonicalizeJson({ b: 1, a: undefined, c: { y: undefined, x: "ok" } });
    expect(cleaned as unknown).toEqual({ b: 1, c: { x: "ok" } });
    expect("a" in cleaned).toBe(false);
    expect("y" in cleaned.c).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Policy unit-test DSL (conformance.v1)
// ---------------------------------------------------------------------------

const PATH_AWS = ["r-ab12", "ou-ab12-prod0001"];
const NOW = "2026-12-02T00:00:00Z";

function sampleSuite(): ConformanceSuite {
  return definePolicyTests({
    control: "restrict_regions",
    vectors: [
      assertAllowed({
        id: "aws-allow-approved-region",
        description: "Allow EC2 RunInstances in approved region us-east-1",
        cloud: "aws",
        targetPath: PATH_AWS,
        nowUtc: NOW,
        input: awsCall({
          principalArn: "arn:aws:iam::111122223333:role/AppDeployer",
          action: "ec2:RunInstances",
          context: { "aws:RequestedRegion": "us-east-1" },
        }),
      }),
      assertDenied({
        id: "aws-deny-disallowed-region",
        description: "Deny EC2 RunInstances in unapproved region ap-southeast-1",
        cloud: "aws",
        targetPath: PATH_AWS,
        nowUtc: NOW,
        input: awsCall({
          principalArn: "arn:aws:iam::111122223333:role/AppDeployer",
          action: "ec2:RunInstances",
          context: { "aws:RequestedRegion": "ap-southeast-1" },
        }),
      }),
      assertAllowed({
        id: "azure-allow-approved-location",
        description: "Allow Azure Storage Account creation in approved location eastus",
        cloud: "azure",
        targetPath: ["mg-root", "mg-prod"],
        nowUtc: NOW,
        input: azureDeploy({ resourceType: "Microsoft.Storage/storageAccounts" }),
      }),
      assertAllowed({
        id: "gcp-allow-intersected-prod-location",
        description: "Allow GCP bucket in europe-west1 which survives prod folder intersection",
        cloud: "gcp",
        targetPath: ["organizations/123456789", "folders/987654321"],
        nowUtc: NOW,
        input: gcpOperation({
          resourceType: "storage.googleapis.com/Bucket",
          location: "europe-west1",
          resource: { name: "prod-eu-bucket", location: "europe-west1" },
        }),
      }),
    ],
  });
}

/** Applies the `poly-ir` serde defaults (`context`, `isRcpCheck`, `tags`) to a raw vector. */
function withSerdeDefaults(vector: Record<string, unknown>): Record<string, unknown> {
  const input = { ...(vector.input as Record<string, unknown>) };
  if (input.kind === "aws_api_call") {
    input.context ??= {};
    input.isRcpCheck ??= false;
  } else if (input.kind === "azure_arm_resource") {
    input.tags ??= {};
  } else if (input.location === null) {
    delete input.location;
  }
  return { ...vector, input };
}

/** Rebuilds a raw `conformance/*.json` vector purely through the DSL builders. */
function rebuild(raw: Record<string, unknown>): ConformanceVector {
  const input = raw.input as Record<string, unknown>;
  const common = {
    id: raw.id as string,
    description: raw.description as string,
    targetPath: raw.targetPath as string[],
    nowUtc: raw.nowUtc as string,
  };
  const assert = raw.expected === "deny" ? assertDenied : assertAllowed;
  switch (input.kind) {
    case "aws_api_call":
      return assert({
        ...common,
        cloud: "aws",
        input: awsCall({
          principalArn: input.principalArn as string,
          action: input.action as string,
          resource: input.resource as string,
          context: input.context as Record<string, JsonValue>,
          isRcpCheck: input.isRcpCheck as boolean,
        }),
      });
    case "azure_arm_resource":
      return assert({
        ...common,
        cloud: "azure",
        input: azureDeploy({
          resourceType: input.resourceType as string,
          location: input.location as string,
          properties: input.properties as JsonValue,
          tags: input.tags as Record<string, string>,
        }),
      });
    default:
      return assert({
        ...common,
        cloud: "gcp",
        input: gcpOperation({
          resourceType: input.resourceType as string,
          method: input.method as string,
          location: (input.location as string | null | undefined) ?? undefined,
          resource: input.resource as JsonValue,
        }),
      });
  }
}

describe("@poly/dsl policy unit-test builders", () => {
  it("applies documented input defaults", () => {
    expect(
      awsCall({ principalArn: "arn:aws:iam::1:role/R", action: "s3:GetObject" }),
    ).toEqual({
      action: "s3:GetObject",
      context: {},
      isRcpCheck: false,
      kind: "aws_api_call",
      principalArn: "arn:aws:iam::1:role/R",
      resource: "*",
    });
    expect(azureDeploy({ resourceType: "Microsoft.Storage/storageAccounts" })).toEqual({
      kind: "azure_arm_resource",
      location: "eastus",
      properties: {},
      resourceType: "Microsoft.Storage/storageAccounts",
      tags: {},
    });
    const gcp = gcpOperation({ resourceType: "storage.googleapis.com/Bucket" });
    expect(gcp).toEqual({
      kind: "gcp_resource_op",
      method: "CREATE",
      resource: {},
      resourceType: "storage.googleapis.com/Bucket",
    });
    expect("location" in gcp).toBe(false);
    expect(
      gcpOperation({ resourceType: "t", method: "DELETE", location: "us", resource: { a: 1 } }),
    ).toEqual({ kind: "gcp_resource_op", location: "us", method: "DELETE", resource: { a: 1 }, resourceType: "t" });
  });

  it("builds a canonical conformance.v1 suite that validates against the JSON schema", () => {
    const suite = sampleSuite();
    expect(CONFORMANCE_SUITE_VERSION).toBe("conformance.v1");
    expect(suite.schemaVersion).toBe("conformance.v1");
    expect(suite.control).toBe("restrict_regions");
    expect(suite.vectors.map((v) => v.expected)).toEqual(["allow", "deny", "allow", "allow"]);
    expect(isConformanceSuite(suite)).toBe(true);

    const parsed = JSON.parse(serializeConformanceSuite(suite)) as unknown;
    expect(parsed).toEqual(suite);
    expect(validateAgainstSchema(CONFORMANCE_SCHEMA, CONFORMANCE_SCHEMA, parsed)).toEqual([]);
    assertNoUndefinedDeep(parsed);
    assertKeysSortedDeep(parsed);
    expect(serializeConformanceSuite(suite, { pretty: false })).toBe(JSON.stringify(parsed));
    expect(serializeConformanceSuite(sampleSuite())).toBe(serializeConformanceSuite(suite));

    // The validator really enforces the schema.
    const broken = JSON.parse(JSON.stringify(parsed)) as { vectors: Array<Record<string, unknown>> };
    (broken.vectors[0] as Record<string, unknown>).input = { kind: "aws_api_call", action: "x" };
    expect(validateAgainstSchema(CONFORMANCE_SCHEMA, CONFORMANCE_SCHEMA, broken)).not.toEqual([]);
  });

  it("defaults control to custom", () => {
    const suite = definePolicyTests({ vectors: [] });
    expect(suite).toEqual({ control: "custom", schemaVersion: "conformance.v1", vectors: [] });
    expect(validateAgainstSchema(CONFORMANCE_SCHEMA, CONFORMANCE_SCHEMA, suite)).toEqual([]);
  });

  it("emits vectors byte-identical to the checked-in poly-ir conformance suites", () => {
    const files = fs
      .readdirSync(CONFORMANCE_DIR)
      .filter((f) => f.endsWith(".json"))
      .sort();
    expect(files.length).toBeGreaterThanOrEqual(13);
    let vectors = 0;
    for (const file of files) {
      const raw = JSON.parse(fs.readFileSync(path.join(CONFORMANCE_DIR, file), "utf8")) as {
        schemaVersion: string;
        control: string;
        vectors: Array<Record<string, unknown>>;
      };
      const rebuilt = definePolicyTests({ control: raw.control, vectors: raw.vectors.map(rebuild) });
      const expected = canonicalizeJson({ ...raw, vectors: raw.vectors.map(withSerdeDefaults) });
      expect(rebuilt).toEqual(expected as unknown as ConformanceSuite);
      expect(validateAgainstSchema(CONFORMANCE_SCHEMA, CONFORMANCE_SCHEMA, rebuilt)).toEqual([]);
      vectors += rebuilt.vectors.length;
    }
    expect(vectors).toBeGreaterThan(69);
  });

  it("rejects mismatched clouds, bad timestamps, empty paths and duplicate ids", () => {
    const input = awsCall({ principalArn: "arn:aws:iam::1:role/R", action: "s3:GetObject" });
    const base = { id: "v", description: "d", cloud: "aws" as const, targetPath: ["r-1"], nowUtc: NOW, input };
    expect(() =>
      assertDenied({
        ...base,
        cloud: "azure",
        // @ts-expect-error an azure vector requires an azure_arm_resource input
        input,
      }),
    ).toThrow(/requires input kind "azure_arm_resource", got "aws_api_call"/);
    expect(() => assertDenied({ ...base, nowUtc: "2026-12-02" })).toThrow(/RFC 3339/);
    expect(() => assertDenied({ ...base, nowUtc: "2026-13-45T00:00:00Z" })).toThrow(/RFC 3339/);
    expect(() => assertAllowed({ ...base, targetPath: [] })).toThrow(/targetPath/);
    expect(() => assertAllowed({ ...base, id: "" })).toThrow(/id must be a non-empty string/);
    expect(() => awsCall({ principalArn: "", action: "s3:GetObject" })).toThrow(/principalArn/);
    expect(() =>
      // @ts-expect-error tags must be strings
      azureDeploy({ resourceType: "t", tags: { env: 1 } }),
    ).toThrow(/tags\["env"\] must be a string/);
    expect(() =>
      definePolicyTests({ vectors: [assertDenied(base), assertAllowed(base)] }),
    ).toThrow(/duplicate vector id "v"/);
    expect(() =>
      // @ts-expect-error vectors must come from assertDenied/assertAllowed
      definePolicyTests({ vectors: [{ id: "raw" }] }),
    ).toThrow(/assertDenied/);
    expect(() => definePolicyTests({ control: "", vectors: [] })).toThrow(/control/);
    expect(assertDenied({ ...base, nowUtc: "2026-12-02T00:00:00.5+01:00" }).nowUtc).toBe(
      "2026-12-02T00:00:00.5+01:00",
    );
  });

  it("does not alias caller-owned arrays or objects", () => {
    const targetPath = ["r-ab12"];
    const context: Record<string, string> = { "aws:RequestedRegion": "us-east-1" };
    const vector = assertDenied({
      id: "alias",
      description: "",
      cloud: "aws",
      targetPath,
      nowUtc: NOW,
      input: awsCall({ principalArn: "arn:aws:iam::1:role/R", action: "ec2:RunInstances", context }),
    });
    targetPath.push("mutated");
    context["aws:RequestedRegion"] = "mutated";
    expect(vector.targetPath).toEqual(["r-ab12"]);
    expect(vector.input.context).toEqual({ "aws:RequestedRegion": "us-east-1" });
  });

  it("rejects non-suites in isConformanceSuite", () => {
    expect(isConformanceSuite(null)).toBe(false);
    expect(isConformanceSuite({ schemaVersion: "conformance.v2", control: "c", vectors: [] })).toBe(false);
    expect(isConformanceSuite({ schemaVersion: "conformance.v1", control: "c" })).toBe(false);
    expect(
      isConformanceSuite({ schemaVersion: "conformance.v1", control: "c", vectors: [{ id: 1 }] }),
    ).toBe(false);
  });
});
