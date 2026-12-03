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
  overridePolicy,
  policyId,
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
