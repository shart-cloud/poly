import { describe, expect, it } from "bun:test";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

import {
  controls,
  defineOrg,
  definePolicySet,
  policy,
  serializePolicySet,
  type PolicyBuilder,
  type PolicyDefinition,
  type PolicySpec,
} from "@poly/dsl";

import {
  CIS_BENCHMARKS,
  cisFoundationsBaseline,
  composePacks,
  definePack,
  excludePolicies,
  finosCccBaseline,
  HIPAA_DEFAULT_REGIONS,
  hipaaBaseline,
  nist80053Baseline,
  overridePolicy,
  pciDssBaseline,
  policyId,
  soc2Baseline,
  startupBaseline,
  withScopeWaiver,
  type PolicyPack,
} from "./index.ts";

const REPO_ROOT = path.resolve(import.meta.dir, "../../..");
const NOW = "2026-12-02T00:00:00Z";
const FIXTURE = "tests/v02-controls/spec-finos-ccc-baseline.json";

/** Same org graph as the playground presets and the v0.2 conformance suites. */
const org = defineOrg({
  awsOrgId: "o-org1234567",
  breakGlass: {
    awsPrincipalArns: ["arn:aws:iam::*:role/OrgBreakGlass*"],
    azurePrincipalIds: ["11111111-2222-3333-4444-555555555555"],
    gcpPrincipals: ["serviceAccount:org-breakglass@security-admin.iam.gserviceaccount.com"],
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
    sandbox: {
      parent: "root",
      aws: [{ kind: "ou", id: "ou-ab12-sand0002" }],
      azure: [{ kind: "management_group", id: "mg-sandbox" }],
      gcp: [{ kind: "folder", id: "folders/111222333" }],
    },
  },
});

const SANDBOX_WAIVER = {
  owner: "platform-sec@example.com",
  reason: "Sandbox lab environment for baseline exceptions",
  until: "2027-06-01T00:00:00Z",
} as const;

const FINOS_IDS = [
  "ccc-restrict-regions",
  "ccc-block-public-storage",
  "ccc-require-tags-on-create",
  "ccc-require-cmk-encryption",
  "ccc-protect-audit-logging",
  "ccc-require-tls-in-transit",
  "ccc-block-public-network",
  "ccc-restrict-static-credentials",
  "ccc-enforce-data-perimeter",
  "ccc-restrict-services",
] as const;

const CIS_IDS = [
  "cis-restrict-static-credentials",
  "cis-protect-audit-logging",
  "cis-block-public-storage",
  "cis-require-tls-in-transit",
  "cis-block-public-network",
  "cis-require-cmk-encryption",
] as const;

/** The full 10-control FINOS CCC baseline with a sandbox waiver (source of the committed fixture). */
function finosFixtureSpec(): PolicySpec {
  const baseline = finosCccBaseline({
    scope: org.scopes.root,
    allowedDomains: ["C03abc123"],
    deniedServices: ["relational_database"],
  });
  return definePolicySet({
    org,
    policies: composePacks(withScopeWaiver(baseline, org.scopes.sandbox, SANDBOX_WAIVER)),
  });
}

function cisSpec(): PolicySpec {
  return definePolicySet({ org, policies: composePacks(cisFoundationsBaseline({ scope: org.scopes.root })) });
}

function built(pack: PolicyPack): PolicyDefinition[] {
  return pack.policies.map((p) => p.build());
}

function byId(pack: PolicyPack, id: string): PolicyDefinition {
  const found = built(pack).find((d) => d.id === id);
  if (!found) {
    throw new Error(`missing policy ${id}`);
  }
  return found;
}

function simple(id: string): PolicyBuilder<"root"> {
  return policy(id)
    .in(org.scopes.root)
    .clouds("aws")
    .prevent(controls.restrictRegions({ regions: ["us-east-1"] }));
}

// ---------------------------------------------------------------------------------------------
// Composition helpers
// ---------------------------------------------------------------------------------------------

describe("definePack", () => {
  it("returns a frozen pack with frozen policy and framework lists", () => {
    const pack = definePack({
      id: "demo",
      name: "Demo",
      version: "1.0.0",
      frameworks: ["X"],
      policies: [simple("a"), simple("b")],
    });
    expect(Object.isFrozen(pack)).toBe(true);
    expect(Object.isFrozen(pack.policies)).toBe(true);
    expect(Object.isFrozen(pack.frameworks)).toBe(true);
    expect(pack.policies.map(policyId)).toEqual(["a", "b"]);
    expect(definePack({ id: "d", name: "D", version: "1", policies: [] }).frameworks).toEqual([]);
  });

  it("rejects duplicate policy ids and empty pack ids", () => {
    expect(() =>
      definePack({ id: "demo", name: "Demo", version: "1", policies: [simple("a"), simple("a")] }),
    ).toThrow(/definePack\("demo"\): duplicate policy id "a" \(entries #1 and #2\)/);
    expect(() => definePack({ id: " ", name: "x", version: "1", policies: [] })).toThrow(/non-empty/);
  });
});

describe("composePacks", () => {
  it("flattens packs, single policies, and policy arrays in order", () => {
    const pack = definePack({ id: "p", name: "P", version: "1", policies: [simple("a"), simple("b")] });
    const composed = composePacks(pack, simple("c"), [simple("d"), simple("e")]);
    expect(composed.map(policyId)).toEqual(["a", "b", "c", "d", "e"]);
    expect(Object.isFrozen(composed)).toBe(true);
    expect(composePacks()).toEqual([]);
  });

  it("throws an informative error on duplicate ids instead of silently dropping one", () => {
    const finos = finosCccBaseline({ scope: org.scopes.root });
    expect(() => composePacks(finos, simple("ccc-restrict-regions"))).toThrow(
      /composePacks: duplicate policy id "ccc-restrict-regions" \(entries #1 and #10\).*overridePolicy/,
    );
    // Two independent packs never collide: their ids are namespaced (ccc-* vs cis-*).
    const cis = cisFoundationsBaseline({ scope: org.scopes.root });
    expect(composePacks(finos, cis)).toHaveLength(finos.policies.length + cis.policies.length);
  });

  it("feeds definePolicySet directly", () => {
    const spec = finosFixtureSpec();
    expect(spec.schemaVersion).toBe("policy-spec.v1");
    expect(spec.policies.map((d) => d.id)).toEqual([...FINOS_IDS]);
  });
});

describe("excludePolicies", () => {
  it("drops the named policies without mutating the original pack", () => {
    const pack = finosCccBaseline({ scope: org.scopes.root });
    const trimmed = excludePolicies(pack, ["ccc-restrict-regions", "ccc-require-tags-on-create"]);
    expect(trimmed.policies.map(policyId)).toEqual(
      pack.policies.map(policyId).filter((id) => id !== "ccc-restrict-regions" && id !== "ccc-require-tags-on-create"),
    );
    expect(pack.policies).toHaveLength(9);
    expect(trimmed.id).toBe(pack.id);
    expect(Object.isFrozen(trimmed)).toBe(true);
  });

  it("throws on unknown ids so a typo never keeps a control you meant to drop", () => {
    const pack = finosCccBaseline({ scope: org.scopes.root });
    expect(() => excludePolicies(pack, ["ccc-restrict-region"])).toThrow(
      /excludePolicies: pack "finos-ccc" has no policy "ccc-restrict-region"/,
    );
  });
});

describe("overridePolicy", () => {
  it("replaces the policy with the same id in place", () => {
    const pack = finosCccBaseline({ scope: org.scopes.root });
    const replacement = policy("ccc-restrict-regions")
      .description("EU-only residency")
      .in(org.scopes.prod)
      .clouds("aws", "azure", "gcp")
      .prevent(controls.restrictRegions({ regions: ["eu-west-1"] }));
    const next = overridePolicy(pack, replacement);
    expect(next.policies.map(policyId)).toEqual(pack.policies.map(policyId));
    const def = byId(next, "ccc-restrict-regions");
    expect(def.description).toBe("EU-only residency");
    expect(def.scopes).toEqual(["prod"]);
    expect(def.intent).toEqual({ kind: "restrict_regions", regions: ["eu-west-1"], exemptGlobalServices: true });
    // Original untouched.
    expect(byId(pack, "ccc-restrict-regions").scopes).toEqual(["root"]);
  });

  it("throws when no policy has the replacement's id", () => {
    const pack = finosCccBaseline({ scope: org.scopes.root });
    expect(() => overridePolicy(pack, simple("nope"))).toThrow(/overridePolicy: pack "finos-ccc" has no policy "nope"/);
  });
});

describe("withScopeWaiver", () => {
  it("adds a deterministic, per-policy scope waiver to every policy without mutating the pack", () => {
    const pack = finosCccBaseline({ scope: org.scopes.root });
    const waived = withScopeWaiver(pack, org.scopes.sandbox, SANDBOX_WAIVER);
    for (const def of built(waived)) {
      expect(def.waivers).toEqual([
        {
          id: `wv-${def.id}-sandbox-1`,
          scope: "sandbox",
          owner: SANDBOX_WAIVER.owner,
          reason: SANDBOX_WAIVER.reason,
          expiresAt: SANDBOX_WAIVER.until,
        },
      ]);
    }
    for (const def of built(pack)) {
      expect(def.waivers).toEqual([]);
    }
  });

  it("can target a named subset and rejects unknown ids", () => {
    const pack = finosCccBaseline({ scope: org.scopes.root });
    const waived = withScopeWaiver(pack, org.scopes.sandbox, SANDBOX_WAIVER, ["ccc-block-public-network"]);
    for (const def of built(waived)) {
      expect(def.waivers?.length ?? 0).toBe(def.id === "ccc-block-public-network" ? 1 : 0);
    }
    expect(() => withScopeWaiver(pack, org.scopes.sandbox, SANDBOX_WAIVER, ["missing"])).toThrow(
      /withScopeWaiver: pack "finos-ccc" has no policy "missing"/,
    );
  });

  it("rejects raw strings at runtime for untyped JS callers", () => {
    const pack = finosCccBaseline({ scope: org.scopes.root });
    expect(() => withScopeWaiver(pack, "sandbox" as never, SANDBOX_WAIVER)).toThrow(/requires a ScopeHandle/);
  });
});

// ---------------------------------------------------------------------------------------------
// Baselines
// ---------------------------------------------------------------------------------------------

describe("finosCccBaseline", () => {
  it("covers 9 controls by default and all 10 with a service deny/allow list", () => {
    const nine = finosCccBaseline({ scope: org.scopes.root });
    expect(nine.policies.map(policyId)).toEqual(FINOS_IDS.slice(0, 9));
    const denied = finosCccBaseline({ scope: org.scopes.root, deniedServices: ["relational_database"] });
    expect(denied.policies.map(policyId)).toEqual([...FINOS_IDS]);
    expect(byId(denied, "ccc-restrict-services").intent).toEqual({
      kind: "restrict_services",
      deniedServices: ["relational_database"],
      allowedServices: [],
    });
    const allowed = finosCccBaseline({ scope: org.scopes.root, allowedServices: ["s3", "ec2"] });
    expect(byId(allowed, "ccc-restrict-services").intent).toEqual({
      kind: "restrict_services",
      deniedServices: [],
      allowedServices: ["s3", "ec2"],
    });
    expect(nine.frameworks).toEqual(["FINOS-CCC"]);
    expect(nine.id).toBe("finos-ccc");
  });

  it("rejects deniedServices + allowedServices together at runtime too", () => {
    const both = { scope: org.scopes.root, deniedServices: ["a"], allowedServices: ["b"] };
    expect(() => finosCccBaseline(both as never)).toThrow(/not both/);
  });

  it("carries rich metadata, descriptions, and explicit honesty modes on every policy", () => {
    const pack = finosCccBaseline({ scope: org.scopes.root, deniedServices: ["x"], owner: "grc@example.com" });
    const frameworks = built(pack).map((d) => d.metadata?.frameworks);
    expect(frameworks).toEqual([
      ["FINOS-CCC-GEO-01"],
      ["FINOS-CCC-OBJ-01"],
      ["FINOS-CCC-GOV-01"],
      ["FINOS-CCC-ENC-01"],
      ["FINOS-CCC-LOG-01"],
      ["FINOS-CCC-NET-01"],
      ["FINOS-CCC-NET-02"],
      ["FINOS-CCC-IAM-01"],
      ["FINOS-CCC-PER-01"],
      ["FINOS-CCC-SRV-01"],
    ]);
    for (const def of built(pack)) {
      expect(def.description?.length ?? 0).toBeGreaterThan(20);
      expect(def.metadata?.owner).toBe("grc@example.com");
      expect(def.metadata?.tags?.pack).toBe("finos-ccc");
      expect(["foundational", "extended"]).toContain(def.metadata?.tags?.tier ?? "");
      expect(def.mode).toBe("enforce");
      expect(def.onPartial).toBe("allow_with_warning");
      expect(def.onUnsupported).toBe(def.id === "ccc-require-tags-on-create" ? "skip" : "error");
      expect(def.scopes).toEqual(["root"]);
      expect(def.sourceSpan).toBeUndefined();
    }
  });

  it("lowers each control with the documented parameters and defaults", () => {
    const pack = finosCccBaseline({ scope: org.scopes.root, allowedDomains: ["C03abc123"], minTlsVersion: "1.3" });
    expect(byId(pack, "ccc-restrict-regions").intent).toEqual({
      kind: "restrict_regions",
      regions: ["us-east-1", "us-west-2", "eu-west-1"],
      exemptGlobalServices: true,
    });
    expect(byId(pack, "ccc-block-public-storage").intent).toMatchObject({ requireOrgPerimeterRcp: true });
    expect(byId(pack, "ccc-require-tags-on-create").intent).toEqual({
      kind: "require_tags_on_create",
      requiredTags: { CostCenter: {}, Environment: { allowedValues: ["prod", "staging", "dev"] }, Owner: {} },
      resourceTypes: ["ec2_instance", "storage_bucket", "rds_instance"],
    });
    expect(byId(pack, "ccc-require-cmk-encryption").intent).toEqual({
      kind: "require_cmk_encryption",
      scopes: ["object_storage", "database"],
    });
    expect(byId(pack, "ccc-protect-audit-logging").intent).toEqual({
      kind: "protect_audit_logging",
      targets: ["cloud_trail", "audit_log_sink"],
    });
    expect(byId(pack, "ccc-require-tls-in-transit").intent).toEqual({
      kind: "require_tls_in_transit",
      services: ["object_storage", "database"],
      minTlsVersion: "1.3",
      enforceRcp: true,
    });
    expect(byId(pack, "ccc-block-public-network").intent).toEqual({
      kind: "block_public_network",
      targets: ["compute_vm", "database", "internet_gateway"],
    });
    expect(byId(pack, "ccc-restrict-static-credentials").intent).toEqual({
      kind: "restrict_static_credentials",
      blockRootUsage: true,
      blockLongLivedKeys: true,
      blockStorageSharedKeys: true,
    });
    expect(byId(pack, "ccc-enforce-data-perimeter").intent).toEqual({
      kind: "enforce_data_perimeter",
      allowedOrgIds: [],
      allowedDomains: ["C03abc123"],
      services: [],
      requireSecureTransport: true,
    });
  });

  it("targets all three clouds by default and enforces the data perimeter on GCP only with allowedDomains", () => {
    const withoutDomains = finosCccBaseline({ scope: org.scopes.root, allowedOrgIds: ["o-org1234567"] });
    for (const def of built(withoutDomains)) {
      expect(def.clouds).toEqual(def.id === "ccc-enforce-data-perimeter" ? ["aws", "azure"] : ["aws", "azure", "gcp"]);
    }
    const withDomains = finosCccBaseline({ scope: org.scopes.root, allowedDomains: ["C03abc123"] });
    expect(byId(withDomains, "ccc-enforce-data-perimeter").clouds).toEqual(["aws", "azure", "gcp"]);
  });

  it("honours a clouds subset, de-duplicates it, and rejects empty or unknown clouds", () => {
    const aws = finosCccBaseline({ scope: org.scopes.prod, clouds: ["aws", "aws"] });
    for (const def of built(aws)) {
      expect(def.clouds).toEqual(["aws"]);
      expect(def.scopes).toEqual(["prod"]);
    }
    expect(() => finosCccBaseline({ scope: org.scopes.root, clouds: [] })).toThrow(/at least one cloud/);
    expect(() => finosCccBaseline({ scope: org.scopes.root, clouds: ["oci" as never] })).toThrow(/unknown cloud "oci"/);
  });
});

describe("cisFoundationsBaseline", () => {
  it("is a focused 6-control preventive baseline mapped to the per-cloud CIS benchmarks", () => {
    const pack = cisFoundationsBaseline({ scope: org.scopes.root });
    expect(pack.policies.map(policyId)).toEqual([...CIS_IDS]);
    expect(pack.frameworks).toEqual(["CIS-AWS-3.0", "CIS-Azure-2.1", "CIS-GCP-3.0"]);
    for (const def of built(pack)) {
      expect(def.metadata?.frameworks).toEqual(["CIS-AWS-3.0", "CIS-Azure-2.1", "CIS-GCP-3.0"]);
      expect(def.metadata?.tags).toEqual({ pack: "cis-foundations", tier: "level-1" });
      expect(def.metadata?.owner).toBe("platform-security");
      expect(def.onPartial).toBe("allow_with_warning");
      expect(def.clouds).toEqual(["aws", "azure", "gcp"]);
      expect(def.description?.startsWith("CIS ")).toBe(true);
    }
    expect(byId(pack, "cis-require-tls-in-transit").intent).toMatchObject({ minTlsVersion: "1.2", enforceRcp: true });
  });

  it("maps only the requested clouds' benchmarks", () => {
    const pack = cisFoundationsBaseline({ scope: org.scopes.prod, clouds: ["gcp", "azure"] });
    expect(pack.frameworks).toEqual([CIS_BENCHMARKS.gcp, CIS_BENCHMARKS.azure]);
    expect(byId(pack, "cis-block-public-network").clouds).toEqual(["gcp", "azure"]);
  });
});

// ---------------------------------------------------------------------------------------------
// v0.7 practical + compliance baselines
// ---------------------------------------------------------------------------------------------

/** Minimal JSON Schema validator for `schemas/generated/policy-spec.v1.schema.json`. */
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

const POLICY_SPEC_SCHEMA = JSON.parse(
  readFileSync(path.join(REPO_ROOT, "schemas/generated/policy-spec.v1.schema.json"), "utf8"),
) as JsonSchema;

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

function schemaErrors(schema: JsonSchema, value: unknown, pointer = "$"): string[] {
  if (schema.$ref !== undefined) {
    const name = schema.$ref.replace("#/definitions/", "");
    const def = POLICY_SPEC_SCHEMA.definitions?.[name];
    if (def === undefined) {
      throw new Error(`Missing schema definition: ${name}`);
    }
    return schemaErrors(def, value, pointer);
  }
  const errors: string[] = [];
  for (const sub of schema.allOf ?? []) {
    errors.push(...schemaErrors(sub, value, pointer));
  }
  if (schema.anyOf && !schema.anyOf.some((sub) => schemaErrors(sub, value, pointer).length === 0)) {
    errors.push(`${pointer}: matches no anyOf branch`);
  }
  if (schema.oneOf) {
    const passing = schema.oneOf.filter((sub) => schemaErrors(sub, value, pointer).length === 0).length;
    if (passing !== 1) {
      errors.push(`${pointer}: matches ${passing} oneOf branches (expected exactly 1)`);
    }
  }
  if (schema.type !== undefined) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!types.some((t) => matchesType(value, t))) {
      errors.push(`${pointer}: expected ${types.join("|")}, got ${JSON.stringify(value)}`);
      return errors;
    }
  }
  if (schema.enum !== undefined && !schema.enum.includes(value)) {
    errors.push(`${pointer}: ${JSON.stringify(value)} not in enum`);
  }
  if (typeof value === "number" && schema.minimum !== undefined && value < schema.minimum) {
    errors.push(`${pointer}: ${value} < minimum ${schema.minimum}`);
  }
  if (Array.isArray(value) && typeof schema.items === "object") {
    const items = schema.items;
    value.forEach((item, i) => errors.push(...schemaErrors(items, item, `${pointer}[${i}]`)));
  }
  if (matchesType(value, "object")) {
    const record = value as Record<string, unknown>;
    for (const req of schema.required ?? []) {
      if (!(req in record)) {
        errors.push(`${pointer}: missing required "${req}"`);
      }
    }
    for (const [key, entry] of Object.entries(record)) {
      const prop = schema.properties?.[key];
      if (prop !== undefined) {
        errors.push(...schemaErrors(prop, entry, `${pointer}.${key}`));
      } else if (schema.additionalProperties === false) {
        errors.push(`${pointer}: unexpected property "${key}"`);
      } else if (typeof schema.additionalProperties === "object") {
        errors.push(...schemaErrors(schema.additionalProperties, entry, `${pointer}.${key}`));
      }
    }
  }
  return errors;
}

function specOf(pack: PolicyPack<"root" | "prod" | "sandbox">): PolicySpec {
  return definePolicySet({ org, policies: composePacks(pack) });
}

interface NewPackCase {
  readonly name: string;
  readonly id: string;
  readonly frameworks: readonly string[];
  readonly prefix: string;
  /** Every per-policy framework tag must start with this. */
  readonly tagPrefix: string;
  readonly tier: string;
  readonly minimal: () => PolicyPack<"root">;
  readonly full: () => PolicyPack<"root">;
  readonly minimalIds: readonly string[];
  readonly fullIds: readonly string[];
}

const STARTUP_IDS = [
  "startup-restrict-regions",
  "startup-block-public-storage",
  "startup-block-public-network",
  "startup-require-imdsv2",
  "startup-restrict-static-credentials",
  "startup-protect-audit-logging",
  "startup-protect-kms-keys",
  "startup-harden-compute-runtime",
] as const;

const SOC2_IDS = [
  "soc2-restrict-static-credentials",
  "soc2-require-imdsv2",
  "soc2-restrict-regions",
  "soc2-block-public-storage",
  "soc2-block-public-network",
  "soc2-harden-compute-runtime",
  "soc2-enforce-data-perimeter",
  "soc2-require-tls-in-transit",
  "soc2-require-cmk-encryption",
  "soc2-protect-kms-keys",
  "soc2-protect-audit-logging",
  "soc2-require-tags-on-create",
] as const;

const PCI_IDS = [
  "pci-block-public-network",
  "pci-block-public-storage",
  "pci-harden-compute-runtime",
  "pci-restrict-regions",
  "pci-require-imdsv2",
  "pci-restrict-services",
  "pci-require-cmk-encryption",
  "pci-protect-kms-keys",
  "pci-require-tls-in-transit",
  "pci-restrict-static-credentials",
  "pci-enforce-data-perimeter",
  "pci-protect-audit-logging",
] as const;

const HIPAA_IDS = [
  "hipaa-restrict-regions",
  "hipaa-block-public-storage",
  "hipaa-block-public-network",
  "hipaa-restrict-static-credentials",
  "hipaa-require-imdsv2",
  "hipaa-enforce-data-perimeter",
  "hipaa-require-cmk-encryption",
  "hipaa-protect-kms-keys",
  "hipaa-protect-audit-logging",
  "hipaa-require-tls-in-transit",
] as const;

const NIST_IDS = [
  "nist-enforce-data-perimeter",
  "nist-restrict-static-credentials",
  "nist-restrict-services",
  "nist-protect-audit-logging",
  "nist-require-imdsv2",
  "nist-harden-compute-runtime",
  "nist-require-tags-on-create",
  "nist-block-public-network",
  "nist-block-public-storage",
  "nist-restrict-regions",
  "nist-require-tls-in-transit",
  "nist-require-cmk-encryption",
  "nist-protect-kms-keys",
] as const;

const root = org.scopes.root;
const NEW_PACKS: readonly NewPackCase[] = [
  {
    name: "startupBaseline",
    id: "poly-startup",
    frameworks: ["POLY-STARTUP-BASELINE"],
    prefix: "startup-",
    tagPrefix: "POLY-STARTUP-BASELINE",
    tier: "day-1",
    minimal: () => startupBaseline({ scope: root }),
    full: () => startupBaseline({ scope: root, regions: ["us-east-1"], protectKeyPolicy: true }),
    minimalIds: STARTUP_IDS.slice(1),
    fullIds: STARTUP_IDS,
  },
  {
    name: "soc2Baseline",
    id: "soc2",
    frameworks: ["AICPA-SOC2"],
    prefix: "soc2-",
    tagPrefix: "SOC2-CC",
    tier: "type-ii",
    minimal: () => soc2Baseline({ scope: root }),
    full: () =>
      soc2Baseline({
        scope: root,
        regions: ["us-east-1", "eu-west-1"],
        allowedOrgIds: ["o-org1234567"],
        allowedDomains: ["C03abc123"],
        maxImdsHopLimit: 2,
      }),
    minimalIds: SOC2_IDS.filter((id) => id !== "soc2-restrict-regions" && id !== "soc2-enforce-data-perimeter"),
    fullIds: SOC2_IDS,
  },
  {
    name: "pciDssBaseline",
    id: "pci-dss",
    frameworks: ["PCI-DSS-4.0"],
    prefix: "pci-",
    tagPrefix: "PCI-DSS-",
    tier: "cde",
    minimal: () => pciDssBaseline({ scope: root, regions: ["us-east-1"] }),
    full: () =>
      pciDssBaseline({
        scope: root,
        regions: ["us-east-1"],
        allowedDomains: ["C03abc123"],
        deniedServices: ["relational_database"],
      }),
    minimalIds: PCI_IDS.filter((id) => id !== "pci-restrict-services"),
    fullIds: PCI_IDS,
  },
  {
    name: "hipaaBaseline",
    id: "hipaa",
    frameworks: ["HIPAA-SECURITY-RULE"],
    prefix: "hipaa-",
    tagPrefix: "HIPAA-164.",
    tier: "security-rule",
    minimal: () => hipaaBaseline({ scope: root }),
    full: () => hipaaBaseline({ scope: root, regions: ["us-east-2"], allowedDomains: ["C03abc123"] }),
    minimalIds: HIPAA_IDS,
    fullIds: HIPAA_IDS,
  },
  {
    name: "nist80053Baseline",
    id: "nist-800-53",
    frameworks: ["NIST-SP-800-53-R5"],
    prefix: "nist-",
    tagPrefix: "NIST-800-53-",
    tier: "moderate-high",
    minimal: () => nist80053Baseline({ scope: root, regions: ["us-east-1"] }),
    full: () =>
      nist80053Baseline({
        scope: root,
        regions: ["us-east-1", "us-west-2"],
        allowedDomains: ["C03abc123"],
        allowedServices: ["object_storage", "compute", "kms"],
        maxImdsHopLimit: 1,
      }),
    minimalIds: NIST_IDS.filter((id) => id !== "nist-restrict-services"),
    fullIds: NIST_IDS,
  },
];

/** Policies the compiler reports as Skipped (not failed) on clouds without a preventive primitive. */
const SKIP_ON_UNSUPPORTED = /-(require-imdsv2|require-tags-on-create)$/;

for (const c of NEW_PACKS) {
  describe(c.name, () => {
    it("emits the documented policy ids for minimal and full options", () => {
      expect(c.minimal().policies.map(policyId)).toEqual([...c.minimalIds]);
      expect(c.full().policies.map(policyId)).toEqual([...c.fullIds]);
      expect(c.full().id).toBe(c.id);
      expect(c.full().version).toBe("0.1.0");
      expect(c.full().frameworks).toEqual([...c.frameworks]);
      expect(Object.isFrozen(c.full())).toBe(true);
    });

    it("validates every generated PolicySpec against policy-spec.v1.schema.json", () => {
      for (const pack of [c.minimal(), c.full()]) {
        const spec = specOf(pack);
        expect(schemaErrors(POLICY_SPEC_SCHEMA, JSON.parse(serializePolicySet(spec)))).toEqual([]);
        const waived = specOf(withScopeWaiver(pack, org.scopes.sandbox, SANDBOX_WAIVER));
        expect(schemaErrors(POLICY_SPEC_SCHEMA, JSON.parse(serializePolicySet(waived)))).toEqual([]);
      }
    });

    it("has zero duplicate ids, a namespaced id prefix, and is deterministic across calls", () => {
      const ids = c.full().policies.map(policyId);
      expect(new Set(ids).size).toBe(ids.length);
      expect(ids.every((id) => id.startsWith(c.prefix))).toBe(true);
      expect(serializePolicySet(specOf(c.full()))).toBe(serializePolicySet(specOf(c.full())));
      expect(serializePolicySet(specOf(c.minimal()))).toBe(serializePolicySet(specOf(c.minimal())));
    });

    it("carries accurate framework tags, metadata, and explicit honesty modes", () => {
      for (const def of built(c.full())) {
        const tags = def.metadata?.frameworks ?? [];
        expect(tags.length).toBeGreaterThan(0);
        expect(tags.every((t) => t.startsWith(c.tagPrefix))).toBe(true);
        expect(def.metadata?.tags).toEqual({ pack: c.id, tier: c.tier });
        expect(def.metadata?.owner).toBe("platform-security");
        expect(def.description?.length ?? 0).toBeGreaterThan(20);
        expect(def.mode).toBe("enforce");
        expect(def.onPartial).toBe("allow_with_warning");
        expect(def.onUnsupported).toBe(SKIP_ON_UNSUPPORTED.test(def.id) ? "skip" : "error");
        expect(def.scopes).toEqual(["root"]);
        expect(def.sourceSpan).toBeUndefined();
        expect(def.waivers).toEqual([]);
      }
    });

    it("composes with excludePolicies, overridePolicy, and withScopeWaiver without mutation", () => {
      const pack = c.full();
      const [first, second] = c.fullIds;
      if (first === undefined || second === undefined) {
        throw new Error("expected at least two policies");
      }
      const trimmed = excludePolicies(pack, [first]);
      expect(trimmed.policies.map(policyId)).toEqual(c.fullIds.slice(1));

      const replacement = policy(second)
        .description("Tailored replacement")
        .in(org.scopes.prod)
        .clouds("aws")
        .prevent(controls.restrictRegions({ regions: ["eu-west-1"] }));
      const overridden = overridePolicy(pack, replacement);
      expect(overridden.policies.map(policyId)).toEqual([...c.fullIds]);
      expect(byId(overridden, second).scopes).toEqual(["prod"]);

      const waived = withScopeWaiver(pack, org.scopes.sandbox, SANDBOX_WAIVER, [second]);
      for (const def of built(waived)) {
        expect(def.waivers?.length ?? 0).toBe(def.id === second ? 1 : 0);
      }
      expect(built(pack).every((d) => (d.waivers ?? []).length === 0)).toBe(true);
      expect(byId(pack, second).scopes).toEqual(["root"]);
      expect(() => excludePolicies(pack, ["nope"])).toThrow(new RegExp(`pack "${c.id}" has no policy "nope"`));
    });

    it("honours a clouds subset and rejects empty or unknown clouds", () => {
      const awsOnly = c.name === "startupBaseline"
        ? startupBaseline({ scope: root, clouds: ["aws", "aws"] })
        : c.name === "soc2Baseline"
          ? soc2Baseline({ scope: root, clouds: ["aws"] })
          : c.name === "pciDssBaseline"
            ? pciDssBaseline({ scope: root, regions: ["us-east-1"], clouds: ["aws"] })
            : c.name === "hipaaBaseline"
              ? hipaaBaseline({ scope: root, clouds: ["aws"] })
              : nist80053Baseline({ scope: root, regions: ["us-east-1"], clouds: ["aws"] });
      for (const def of built(awsOnly)) {
        expect(def.clouds).toEqual(["aws"]);
      }
      expect(() => startupBaseline({ scope: root, clouds: [] })).toThrow(/startupBaseline: .*at least one cloud/);
      expect(() => hipaaBaseline({ scope: root, clouds: ["oci" as never] })).toThrow(/unknown cloud "oci"/);
    });
  });
}

describe("v0.7 baselines — control parameters", () => {
  it("startupBaseline: Day-1 defaults, optional region fence, internet gateways allowed", () => {
    const pack = startupBaseline({ scope: root });
    expect(byId(pack, "startup-require-imdsv2").intent).toEqual({ kind: "require_imdsv2", maxHopLimit: 1 });
    expect(byId(pack, "startup-protect-kms-keys").intent).toEqual({ kind: "protect_kms_keys", protectKeyPolicy: false });
    expect(byId(pack, "startup-block-public-storage").intent).toEqual({
      kind: "block_public_storage",
      storageTypes: ["object"],
      requireOrgPerimeterRcp: false,
    });
    expect(byId(pack, "startup-block-public-network").intent).toEqual({
      kind: "block_public_network",
      targets: ["compute_vm", "database"],
    });
    expect(byId(pack, "startup-harden-compute-runtime").intent).toEqual({
      kind: "harden_compute_runtime",
      blockDefaultVpc: true,
      blockPublicSnapshots: true,
      requireShieldedVm: true,
    });
    for (const def of built(pack)) {
      expect(def.metadata?.frameworks).toEqual(["POLY-STARTUP-BASELINE"]);
    }

    const tuned = startupBaseline({
      scope: root,
      regions: ["eu-west-1"],
      protectKeyPolicy: true,
      maxImdsHopLimit: 2,
      requireOrgPerimeterRcp: true,
      owner: "cto@example.com",
    });
    expect(byId(tuned, "startup-restrict-regions").intent).toEqual({
      kind: "restrict_regions",
      regions: ["eu-west-1"],
      exemptGlobalServices: true,
    });
    expect(byId(tuned, "startup-require-imdsv2").intent).toEqual({ kind: "require_imdsv2", maxHopLimit: 2 });
    expect(byId(tuned, "startup-protect-kms-keys").intent).toMatchObject({ protectKeyPolicy: true });
    expect(byId(tuned, "startup-block-public-storage").intent).toMatchObject({ requireOrgPerimeterRcp: true });
    expect(byId(tuned, "startup-require-imdsv2").metadata?.owner).toBe("cto@example.com");
    expect(byId(startupBaseline({ scope: root, maxImdsHopLimit: null }), "startup-require-imdsv2").intent).toEqual({
      kind: "require_imdsv2",
    });
    expect(() => startupBaseline({ scope: root, regions: [] })).toThrow(/at least one region/);
    expect(() => startupBaseline({ scope: root, maxImdsHopLimit: -1 })).toThrow(/maxHopLimit/);
  });

  it("soc2Baseline: TSC mapping, default tags, perimeter only when org ids or domains are supplied", () => {
    const pack = soc2Baseline({ scope: root, regions: ["us-east-1"], allowedOrgIds: ["o-org1234567"] });
    expect(Object.fromEntries(built(pack).map((d) => [d.id, d.metadata?.frameworks]))).toEqual({
      "soc2-restrict-static-credentials": ["SOC2-CC6.1"],
      "soc2-require-imdsv2": ["SOC2-CC6.1"],
      "soc2-restrict-regions": ["SOC2-CC6.1-GEO"],
      "soc2-block-public-storage": ["SOC2-CC6.6"],
      "soc2-block-public-network": ["SOC2-CC6.6"],
      "soc2-harden-compute-runtime": ["SOC2-CC6.6"],
      "soc2-enforce-data-perimeter": ["SOC2-CC6.6"],
      "soc2-require-tls-in-transit": ["SOC2-CC6.7"],
      "soc2-require-cmk-encryption": ["SOC2-CC6.7"],
      "soc2-protect-kms-keys": ["SOC2-CC6.7"],
      "soc2-protect-audit-logging": ["SOC2-CC7.2"],
      "soc2-require-tags-on-create": ["SOC2-CC8.1"],
    });
    // Without allowedDomains, GCP has nothing honest to enforce for the perimeter.
    expect(byId(pack, "soc2-enforce-data-perimeter").clouds).toEqual(["aws", "azure"]);
    expect(byId(pack, "soc2-enforce-data-perimeter").intent).toMatchObject({ allowedOrgIds: ["o-org1234567"] });
    expect(byId(pack, "soc2-require-imdsv2").intent).toEqual({ kind: "require_imdsv2" });
    expect(byId(pack, "soc2-require-tags-on-create").intent).toEqual({
      kind: "require_tags_on_create",
      requiredTags: { env: { allowedValues: ["prod", "staging", "dev"] }, owner: {} },
      resourceTypes: ["ec2_instance", "storage_bucket", "rds_instance"],
    });
    expect(byId(pack, "soc2-require-tls-in-transit").intent).toMatchObject({ minTlsVersion: "1.2", enforceRcp: true });

    const custom = soc2Baseline({ scope: root, requiredTags: { team: {} }, allowedDomains: ["C03abc123"] });
    expect(byId(custom, "soc2-require-tags-on-create").intent).toMatchObject({ requiredTags: { team: {} } });
    expect(byId(custom, "soc2-enforce-data-perimeter").clouds).toEqual(["aws", "azure", "gcp"]);
    // A GCP-only SOC 2 scope with no domains has no perimeter cloud left, so the policy is omitted.
    const gcpOnly = soc2Baseline({ scope: root, clouds: ["gcp"], allowedOrgIds: ["o-org1234567"] });
    expect(gcpOnly.policies.map(policyId)).not.toContain("soc2-enforce-data-perimeter");
    expect(soc2Baseline({ scope: root, allowedOrgIds: [] }).policies.map(policyId)).not.toContain(
      "soc2-enforce-data-perimeter",
    );
  });

  it("pciDssBaseline: strict CDE parameters and exact PCI DSS v4.0 requirement tags", () => {
    const pack = pciDssBaseline({ scope: root, regions: ["us-east-1"], allowedServices: ["s3", "ec2"] });
    expect(byId(pack, "pci-block-public-network").metadata?.frameworks).toEqual(["PCI-DSS-1.3", "PCI-DSS-1.4"]);
    expect(byId(pack, "pci-block-public-network").intent).toMatchObject({
      targets: ["compute_vm", "database", "internet_gateway"],
    });
    expect(byId(pack, "pci-restrict-services").intent).toEqual({
      kind: "restrict_services",
      deniedServices: [],
      allowedServices: ["s3", "ec2"],
    });
    expect(byId(pack, "pci-restrict-services").metadata?.frameworks).toEqual(["PCI-DSS-2.2"]);
    expect(byId(pack, "pci-require-imdsv2").intent).toEqual({ kind: "require_imdsv2", maxHopLimit: 1 });
    expect(byId(pack, "pci-protect-kms-keys").intent).toEqual({ kind: "protect_kms_keys", protectKeyPolicy: true });
    expect(byId(pack, "pci-protect-kms-keys").metadata?.frameworks).toEqual(["PCI-DSS-3.5", "PCI-DSS-3.6"]);
    expect(byId(pack, "pci-require-tls-in-transit").intent).toEqual({
      kind: "require_tls_in_transit",
      services: ["object_storage", "database"],
      minTlsVersion: "1.2",
      enforceRcp: true,
    });
    expect(byId(pack, "pci-require-tls-in-transit").metadata?.frameworks).toEqual(["PCI-DSS-4.2"]);
    expect(byId(pack, "pci-enforce-data-perimeter").metadata?.frameworks).toEqual(["PCI-DSS-7.2", "PCI-DSS-8.3"]);
    expect(byId(pack, "pci-enforce-data-perimeter").clouds).toEqual(["aws", "azure"]);
    expect(byId(pack, "pci-protect-audit-logging").metadata?.frameworks).toEqual(["PCI-DSS-10.2", "PCI-DSS-10.3"]);
    expect(byId(pack, "pci-require-cmk-encryption").intent).toMatchObject({
      scopes: ["object_storage", "block_storage", "database"],
    });

    expect(() => pciDssBaseline({ scope: root, regions: [] })).toThrow(/at least one approved CDE region/);
    const both = { scope: root, regions: ["us-east-1"], deniedServices: ["a"], allowedServices: ["b"] };
    expect(() => pciDssBaseline(both as never)).toThrow(/not both/);
  });

  it("hipaaBaseline: US-region default and exact 45 CFR citations", () => {
    const pack = hipaaBaseline({ scope: root });
    expect(byId(pack, "hipaa-restrict-regions").intent).toEqual({
      kind: "restrict_regions",
      regions: [...HIPAA_DEFAULT_REGIONS],
      exemptGlobalServices: true,
    });
    expect(HIPAA_DEFAULT_REGIONS).toEqual(["us-east-1", "us-west-2"]);
    expect(Object.fromEntries(built(pack).map((d) => [d.id, d.metadata?.frameworks]))).toEqual({
      "hipaa-restrict-regions": ["HIPAA-164.308(a)(1)"],
      "hipaa-block-public-storage": ["HIPAA-164.312(a)(1)"],
      "hipaa-block-public-network": ["HIPAA-164.312(a)(1)"],
      "hipaa-restrict-static-credentials": ["HIPAA-164.312(a)(1)"],
      "hipaa-require-imdsv2": ["HIPAA-164.312(a)(1)"],
      "hipaa-enforce-data-perimeter": ["HIPAA-164.312(a)(1)"],
      "hipaa-require-cmk-encryption": ["HIPAA-164.312(a)(2)(iv)"],
      "hipaa-protect-kms-keys": ["HIPAA-164.312(a)(2)(iv)"],
      "hipaa-protect-audit-logging": ["HIPAA-164.312(b)"],
      "hipaa-require-tls-in-transit": ["HIPAA-164.312(e)(1)"],
    });
    expect(byId(pack, "hipaa-require-tls-in-transit").intent).toMatchObject({ minTlsVersion: "1.2", enforceRcp: true });
    expect(byId(hipaaBaseline({ scope: root, regions: ["eu-central-1"] }), "hipaa-restrict-regions").intent).toMatchObject(
      { regions: ["eu-central-1"] },
    );
    expect(() => hipaaBaseline({ scope: root, regions: [] })).toThrow(/at least one approved ePHI region/);
  });

  it("nist80053Baseline: Rev. 5 control families, FIPS 199 inventory tags, key-policy protection", () => {
    const pack = nist80053Baseline({ scope: root, regions: ["us-gov-west-1"], deniedServices: ["sagemaker"] });
    const families = built(pack).flatMap((d) => d.metadata?.frameworks ?? []);
    expect(new Set(families)).toEqual(
      new Set([
        "NIST-800-53-AC-3",
        "NIST-800-53-AC-4",
        "NIST-800-53-AC-6",
        "NIST-800-53-AU-9",
        "NIST-800-53-CM-7",
        "NIST-800-53-CM-8",
        "NIST-800-53-SC-7",
        "NIST-800-53-SC-8",
        "NIST-800-53-SC-12",
        "NIST-800-53-SC-28",
      ]),
    );
    expect(byId(pack, "nist-protect-kms-keys").intent).toEqual({ kind: "protect_kms_keys", protectKeyPolicy: true });
    expect(byId(pack, "nist-require-imdsv2").intent).toEqual({ kind: "require_imdsv2" });
    expect(byId(pack, "nist-restrict-services").intent).toMatchObject({ deniedServices: ["sagemaker"] });
    expect(byId(pack, "nist-require-tags-on-create").intent).toMatchObject({
      requiredTags: {
        env: { allowedValues: ["prod", "staging", "dev"] },
        "fips-199-impact": { allowedValues: ["low", "moderate", "high"] },
        owner: {},
      },
    });
    expect(byId(pack, "nist-enforce-data-perimeter").clouds).toEqual(["aws", "azure"]);
    expect(() => nist80053Baseline({ scope: root, regions: [] })).toThrow(/at least one approved region/);
    const both = { scope: root, regions: ["x"], deniedServices: ["a"], allowedServices: ["b"] };
    expect(() => nist80053Baseline(both as never)).toThrow(/not both/);
  });

  it("all 7 packs compose into one schema-valid spec with zero duplicate policy ids", () => {
    const packs = [
      startupBaseline({ scope: root, regions: ["us-east-1"] }),
      soc2Baseline({ scope: root, regions: ["us-east-1"], allowedDomains: ["C03abc123"] }),
      pciDssBaseline({ scope: org.scopes.prod, regions: ["us-east-1"], deniedServices: ["sagemaker"] }),
      hipaaBaseline({ scope: org.scopes.prod }),
      nist80053Baseline({ scope: root, regions: ["us-east-1"], allowedServices: ["s3"] }),
      cisFoundationsBaseline({ scope: root }),
      finosCccBaseline({ scope: root, deniedServices: ["relational_database"] }),
    ];
    const policies = composePacks(...packs);
    const ids = policies.map(policyId);
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids.length).toBe(packs.reduce((n, p) => n + p.policies.length, 0));
    const spec = definePolicySet({ org, policies });
    expect(schemaErrors(POLICY_SPEC_SCHEMA, JSON.parse(serializePolicySet(spec)))).toEqual([]);
    expect(serializePolicySet(spec)).toBe(serializePolicySet(definePolicySet({ org, policies: composePacks(...packs) })));
  });
});

// ---------------------------------------------------------------------------------------------
// Committed fixture (zero drift) — regenerate with POLY_UPDATE_FIXTURES=1 bun test packages/packs
// ---------------------------------------------------------------------------------------------

describe(FIXTURE, () => {
  it("matches serializePolicySet(finosCccBaseline(...)) byte-for-byte", () => {
    const expected = `${serializePolicySet(finosFixtureSpec())}\n`;
    const file = path.join(REPO_ROOT, FIXTURE);
    if (process.env.POLY_UPDATE_FIXTURES === "1") {
      writeFileSync(file, expected);
    }
    expect(readFileSync(file, "utf8")).toBe(expected);
  });

  it("is deterministic across evaluations", () => {
    expect(serializePolicySet(finosFixtureSpec())).toBe(serializePolicySet(finosFixtureSpec()));
  });
});

// ---------------------------------------------------------------------------------------------
// Real compiler: the `poly_wasm` build (`make wasm-build`; gitignored, so optional).
// ---------------------------------------------------------------------------------------------

const WASM_DIR = path.join(REPO_ROOT, "packages/playground/public/wasm");
const HAS_WASM = existsSync(path.join(WASM_DIR, "poly_wasm_bg.wasm"));

interface WasmModule {
  initSync(input: { module: BufferSource }): unknown;
  compile_json(spec: string, schemaPack: string, lockfile: string, nowUtc: string, repack: boolean): string;
  emit_terraform_json(bundle: string): string;
}

interface Compiled {
  readonly bundle?: {
    readonly aws: { readonly scps: unknown[]; readonly rcps: unknown[]; readonly attachments: unknown[] };
    readonly azure: { readonly initiatives: unknown[]; readonly assignments: unknown[]; readonly exemptions: unknown[] };
    readonly gcp: { readonly orgPolicies: unknown[]; readonly customConstraints: unknown[] };
  } | null;
  readonly coverage: { readonly entries: readonly { policyId: string; cloud: string; status: string }[] };
  readonly diagnostics: readonly { readonly code: string; readonly severity: string; readonly message: string }[];
}

let wasmPromise: Promise<WasmModule> | undefined;
function loadWasm(): Promise<WasmModule> {
  wasmPromise ??= (async () => {
    const wasm = (await import(path.join(WASM_DIR, "poly_wasm.js"))) as WasmModule;
    wasm.initSync({ module: readFileSync(path.join(WASM_DIR, "poly_wasm_bg.wasm")) });
    return wasm;
  })();
  return wasmPromise;
}

async function compileAndEmit(spec: PolicySpec): Promise<{ compiled: Compiled; tf: Record<string, string | null> }> {
  const wasm = await loadWasm();
  const schemaPack = readFileSync(path.join(REPO_ROOT, "schemas/snapshots/schema-pack.v1.json"), "utf8");
  const compiled = JSON.parse(wasm.compile_json(serializePolicySet(spec), schemaPack, "", NOW, false)) as Compiled;
  expect(compiled.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
  expect(compiled.diagnostics.filter((d) => d.code === "E_SCHEMA_DRIFT")).toEqual([]);
  if (!compiled.bundle) {
    throw new Error("expected a PolicyBundle");
  }
  const tf = JSON.parse(wasm.emit_terraform_json(JSON.stringify(compiled.bundle))) as Record<string, string | null>;
  return { compiled, tf };
}

function expectTerraformRoots(tf: Record<string, string | null>): void {
  const expectations: Record<string, string[]> = {
    awsTfJson: ["aws_organizations_policy", "aws_organizations_policy_attachment"],
    azureTfJson: ["azurerm_management_group_policy_set_definition", "azurerm_management_group_policy_assignment"],
    gcpTfJson: ["google_org_policy_policy", "google_org_policy_custom_constraint"],
  };
  for (const [key, resources] of Object.entries(expectations)) {
    const text = tf[key];
    expect(typeof text).toBe("string");
    const root = JSON.parse(text ?? "null") as { resource?: Record<string, Record<string, unknown>> };
    for (const type of resources) {
      expect(Object.keys(root.resource?.[type] ?? {}).length).toBeGreaterThan(0);
    }
  }
}

describe.skipIf(!HAS_WASM)("baselines through the real poly_wasm compiler", () => {
  it("the full 10-control FINOS CCC baseline compiles with 0 errors / 0 drift and emits all 3 clouds", async () => {
    const { compiled, tf } = await compileAndEmit(finosFixtureSpec());
    const bundle = compiled.bundle;
    expect(bundle?.aws.scps.length).toBeGreaterThan(0);
    expect(bundle?.aws.rcps.length).toBeGreaterThan(0);
    expect(bundle?.aws.attachments.length).toBeGreaterThan(0);
    expect(bundle?.azure.initiatives.length).toBeGreaterThan(0);
    expect(bundle?.azure.assignments.length).toBeGreaterThan(0);
    expect(bundle?.azure.exemptions.length).toBeGreaterThan(0);
    expect(bundle?.gcp.orgPolicies.length).toBeGreaterThan(0);
    expect(bundle?.gcp.customConstraints.length).toBeGreaterThan(0);
    expectTerraformRoots(tf);

    // Honest coverage: every policy is covered on every cloud, and GCP tags are reported Skipped.
    const entries = compiled.coverage.entries;
    expect(new Set(entries.map((e) => e.policyId))).toEqual(new Set(FINOS_IDS));
    const notEnforced = entries.filter((e) => e.status !== "enforced");
    expect(notEnforced).toEqual([
      expect.objectContaining({ policyId: "ccc-require-tags-on-create", cloud: "gcp", status: "skipped" }),
    ]);
    expect(compiled.diagnostics.some((d) => d.code === "W_PARTIAL_ENFORCEMENT")).toBe(true);
  });

  it("the CIS Foundations baseline compiles with 0 errors / 0 drift — even without awsOrgId", async () => {
    const spec = cisSpec();
    const { awsOrgId: _dropped, ...orgWithoutId } = spec.org;
    const { compiled, tf } = await compileAndEmit({ ...spec, org: orgWithoutId });
    const bundle = compiled.bundle;
    expect(bundle?.aws.scps.length).toBeGreaterThan(0);
    expect(bundle?.aws.rcps.length).toBeGreaterThan(0);
    expect(bundle?.azure.initiatives.length).toBeGreaterThan(0);
    expect(bundle?.azure.assignments.length).toBeGreaterThan(0);
    expect(bundle?.gcp.orgPolicies.length).toBeGreaterThan(0);
    expect(bundle?.gcp.customConstraints.length).toBeGreaterThan(0);
    expectTerraformRoots(tf);
    expect(compiled.coverage.entries.every((e) => e.status === "enforced")).toBe(true);
  });

  it("FINOS + CIS compose into one spec that still compiles cleanly", async () => {
    const policies = composePacks(
      finosCccBaseline({ scope: org.scopes.prod, allowedDomains: ["C03abc123"] }),
      cisFoundationsBaseline({ scope: org.scopes.root }),
    );
    const { compiled } = await compileAndEmit(definePolicySet({ org, policies }));
    expect(new Set(compiled.coverage.entries.map((e) => e.policyId)).size).toBe(15);
  });
});

/** True once the local `poly_wasm` build understands the v0.7 control kinds (rebuilt in v0.7-03). */
async function wasmSupportsV07Controls(): Promise<boolean> {
  if (!HAS_WASM) {
    return false;
  }
  const wasm = await loadWasm();
  const spec = specOf(startupBaseline({ scope: root, clouds: ["aws"] }));
  const schemaPack = readFileSync(path.join(REPO_ROOT, "schemas/snapshots/schema-pack.v1.json"), "utf8");
  const out = JSON.parse(wasm.compile_json(serializePolicySet(spec), schemaPack, "", NOW, false)) as { error?: unknown };
  return out.error === undefined;
}

const HAS_V07_WASM = await wasmSupportsV07Controls();

describe.skipIf(!HAS_V07_WASM)("v0.7 baselines through the real poly_wasm compiler", () => {
  for (const c of NEW_PACKS) {
    it(`${c.name} compiles with 0 errors / 0 drift; only IMDSv2 and tags are Skipped off-AWS`, async () => {
      const { compiled, tf } = await compileAndEmit(specOf(c.full()));
      expectTerraformRoots(tf);
      const entries = compiled.coverage.entries;
      expect(new Set(entries.map((e) => e.policyId))).toEqual(new Set(c.fullIds));
      expect(entries.filter((e) => e.status === "failed")).toEqual([]);
      for (const e of entries.filter((entry) => entry.status === "skipped")) {
        expect(SKIP_ON_UNSUPPORTED.test(e.policyId)).toBe(true);
        expect(e.cloud).not.toBe("aws");
      }
    });
  }
});
