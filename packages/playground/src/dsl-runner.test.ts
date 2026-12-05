import { describe, expect, it } from "bun:test";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";

import type { PolicySpec } from "../../dsl/src/index.ts";
import { DSL_MODULE_ID, evaluateDslInBrowser, PACKS_MODULE_ID, type DslResult, type DslSuccess } from "./dsl-runner.ts";
import { PolyEngine, WASM_EXPORT_MISSING, type PolyWasmModule } from "./engine.ts";
import { CONFORMANCE_SUITES, findPreset, PRESETS, type Preset } from "./presets.ts";
import { AWS_POLICY_BYTE_LIMIT, IMPORT_SAMPLES, IMPORT_SOURCES, summarizeImport } from "./render.ts";
import { runSimulation } from "./simulator.ts";
import type { ConformanceSuite, PolicyBundle } from "./types.ts";

const REPO_ROOT = path.resolve(import.meta.dir, "../../..");
const REFERENCE_CLOCK = "2026-12-02T00:00:00Z";
const AFTER_WAIVER_CLOCK = "2027-06-02T00:00:00Z";
/** Every preset paired with a conformance suite: Golden 5 (01–05) + v0.2 (07–11) + v0.7 (14–16). */
const CONTROL_PRESETS = PRESETS.filter((p) => p.conformance !== null);
const V02_PRESETS = PRESETS.filter((p) => /^(07|08|09|10|11)-/.test(p.id));
const TOTAL_CONFORMANCE_VECTORS = 186;

function repoText(rel: string): string {
  return readFileSync(path.join(REPO_ROOT, rel), "utf8");
}

function repoJson<T>(rel: string): T {
  return JSON.parse(repoText(rel)) as T;
}

function expectOk(result: DslResult): DslSuccess {
  if (!result.ok) {
    throw new Error(`expected DSL evaluation to succeed:\n${result.error}`);
  }
  return result;
}

function preset(id: string): Preset {
  const found = findPreset(id);
  if (!found) {
    throw new Error(`missing preset ${id}`);
  }
  return found;
}

// ---------------------------------------------------------------------------------------------
// Minimal Draft-07 validator for `schemas/generated/policy-spec.v1.schema.json`.
// ---------------------------------------------------------------------------------------------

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

function validate(root: JsonSchema, schema: JsonSchema, value: unknown, at = "$"): string[] {
  if (schema.$ref) {
    const name = schema.$ref.replace("#/definitions/", "");
    const def = root.definitions?.[name];
    if (!def) {
      return [`${at}: unresolved $ref ${schema.$ref}`];
    }
    return validate(root, def, value, at);
  }
  const errors: string[] = [];
  for (const sub of schema.allOf ?? []) {
    errors.push(...validate(root, sub, value, at));
  }
  if (schema.anyOf && !schema.anyOf.some((s) => validate(root, s, value, at).length === 0)) {
    errors.push(`${at}: no anyOf branch matched`);
  }
  if (schema.oneOf) {
    const n = schema.oneOf.filter((s) => validate(root, s, value, at).length === 0).length;
    if (n !== 1) {
      errors.push(`${at}: ${n} oneOf branches matched`);
    }
  }
  if (schema.type !== undefined) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!types.some((t) => matchesType(value, t))) {
      return [...errors, `${at}: expected ${types.join("|")}`];
    }
  }
  if (schema.enum && !schema.enum.includes(value)) {
    errors.push(`${at}: ${JSON.stringify(value)} not in enum`);
  }
  if (typeof value === "number" && schema.minimum !== undefined && value < schema.minimum) {
    errors.push(`${at}: below minimum`);
  }
  if (Array.isArray(value) && schema.items && typeof schema.items !== "boolean") {
    const items = schema.items;
    value.forEach((v, i) => errors.push(...validate(root, items, v, `${at}[${i}]`)));
  }
  if (matchesType(value, "object")) {
    const record = value as Record<string, unknown>;
    for (const req of schema.required ?? []) {
      if (!(req in record)) {
        errors.push(`${at}: missing "${req}"`);
      }
    }
    for (const [key, v] of Object.entries(record)) {
      const prop = schema.properties?.[key];
      if (prop) {
        errors.push(...validate(root, prop, v, `${at}.${key}`));
      } else if (schema.additionalProperties === false) {
        errors.push(`${at}.${key}: unknown property`);
      } else if (typeof schema.additionalProperties === "object") {
        errors.push(...validate(root, schema.additionalProperties, v, `${at}.${key}`));
      }
    }
  }
  return errors;
}

const POLICY_SPEC_SCHEMA = repoJson<JsonSchema>("schemas/generated/policy-spec.v1.schema.json");

/** Drops `sourceSpan` and explicit `null`s so DSL output and hand-written goldens compare semantically. */
function semantic(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(semantic);
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, v] of Object.entries(value as Record<string, unknown>)) {
      if (key === "sourceSpan" || v === null) {
        continue;
      }
      out[key] = semantic(v);
    }
    return out;
  }
  return value;
}

function lineOf(source: string, needle: string): number {
  const index = source.indexOf(needle);
  expect(index).toBeGreaterThanOrEqual(0);
  return source.slice(0, index).split("\n").length;
}

// ---------------------------------------------------------------------------------------------

describe("presets", () => {
  it("ships seventeen presets with unique ids, conformance suites for 01–05, and the golden fixtures they mirror", () => {
    expect(PRESETS.map((p) => p.id)).toEqual([
      "01-restrict-regions",
      "02-block-public-storage",
      "03-require-tags",
      "04-require-cmk",
      "05-protect-audit",
      "06-fail-closed-demo",
      "07-require-tls-in-transit",
      "08-block-public-network",
      "09-restrict-static-credentials",
      "10-restrict-services",
      "11-enforce-data-perimeter",
      "12-finos-ccc-baseline",
      "13-v04-subscriptions-and-breakglass",
      "14-protect-kms-keys",
      "15-require-imdsv2",
      "16-harden-compute-runtime",
      "17-soc2-and-v07-controls",
    ]);
    expect(new Set(PRESETS.map((p) => p.fileName)).size).toBe(PRESETS.length);
    for (const p of PRESETS.slice(0, 5)) {
      expect(p.conformance).not.toBeNull();
      expect(existsSync(path.join(REPO_ROOT, "conformance", p.conformance ?? ""))).toBe(true);
      expect(existsSync(path.join(REPO_ROOT, p.golden ?? ""))).toBe(true);
      expect(p.source).toContain('from "@poly/dsl"');
      expect(p.source).toContain("export default definePolicySet(");
    }
    expect(preset("03-require-tags").source).toContain('.onUnsupported("skip")');
    expect(preset("03-require-tags").source).toMatch(/flip "skip" to "error"/);
  });

  it("pairs all thirteen controls with a distinct conformance suite, and the UI loads every suite on disk", () => {
    expect(CONTROL_PRESETS.map((p) => p.id)).toEqual([
      "01-restrict-regions",
      "02-block-public-storage",
      "03-require-tags",
      "04-require-cmk",
      "05-protect-audit",
      "07-require-tls-in-transit",
      "08-block-public-network",
      "09-restrict-static-credentials",
      "10-restrict-services",
      "11-enforce-data-perimeter",
      "14-protect-kms-keys",
      "15-require-imdsv2",
      "16-harden-compute-runtime",
    ]);
    const paired = CONTROL_PRESETS.map((p) => p.conformance ?? "");
    expect(new Set(paired).size).toBe(13);
    const onDisk = readdirSync(path.join(REPO_ROOT, "conformance")).filter((f) => f.endsWith(".json")).sort();
    const loaded: string[] = [...CONFORMANCE_SUITES].sort();
    expect(loaded).toEqual(onDisk);
    expect([...paired].sort()).toEqual(onDisk);
    const vectors = onDisk.reduce((n, f) => n + repoJson<ConformanceSuite>(`conformance/${f}`).vectors.length, 0);
    expect(vectors).toBe(TOTAL_CONFORMANCE_VECTORS);
  });

  it("07–11 use the shared org graph the conformance vectors target", () => {
    for (const p of V02_PRESETS) {
      for (const needle of [
        '"o-org1234567"',
        '"r-ab12"',
        '"ou-ab12-prod0001"',
        '"ou-ab12-sand0002"',
        '"mg-root"',
        '"mg-prod"',
        '"mg-sandbox"',
        '"organizations/123456789"',
        '"folders/987654321"',
        "role/OrgBreakGlass*",
      ]) {
        expect(p.source).toContain(needle);
      }
      expect(p.golden).toBeNull();
      expect(p.source).toContain('from "@poly/dsl"');
    }
    for (const p of V02_PRESETS.slice(0, 4)) {
      expect(p.source).toContain('until: "2027-06-01T00:00:00Z"');
    }
  });

  it("12 imports the FINOS CCC baseline from @poly/packs in ~25 lines of policy code", () => {
    const p = preset("12-finos-ccc-baseline");
    expect(p.conformance).toBeNull();
    expect(p.source).toContain('import { composePacks, finosCccBaseline, withScopeWaiver } from "@poly/packs";');
    const policyCode = p.source.slice(p.source.indexOf("const baseline"));
    expect(policyCode.split("\n").length).toBeLessThanOrEqual(25);
  });
});

describe("evaluateDslInBrowser — Golden 5 presets", () => {
  for (const p of PRESETS.slice(0, 5)) {
    it(`${p.id} produces a policy-spec.v1 PolicySpec matching ${p.golden}`, () => {
      const result = expectOk(evaluateDslInBrowser(p.source, { fileName: p.fileName }));

      expect(validate(POLICY_SPEC_SCHEMA, POLICY_SPEC_SCHEMA, result.spec)).toEqual([]);
      expect(JSON.parse(result.specJson)).toEqual(result.spec);

      const golden = repoJson<PolicySpec>(p.golden ?? "");
      expect(semantic(result.spec)).toEqual(semantic(golden));

      for (const def of result.spec.policies) {
        expect(def.sourceSpan).toEqual({
          file: p.fileName,
          line: lineOf(p.source, `policy("${def.id}")`),
          col: 5,
        });
      }
    });
  }

  it("is deterministic: identical source yields byte-identical canonical spec JSON", () => {
    const p = preset("02-block-public-storage");
    const a = expectOk(evaluateDslInBrowser(p.source, { fileName: p.fileName }));
    const b = expectOk(evaluateDslInBrowser(p.source, { fileName: p.fileName }));
    expect(a.specJson).toBe(b.specJson);
  });
});

describe("evaluateDslInBrowser — v0.2 control presets (07–11)", () => {
  for (const p of V02_PRESETS) {
    it(`${p.id} produces a schema-valid single-control PolicySpec with editor source spans`, () => {
      const result = expectOk(evaluateDslInBrowser(p.source, { fileName: p.fileName }));
      expect(validate(POLICY_SPEC_SCHEMA, POLICY_SPEC_SCHEMA, result.spec)).toEqual([]);
      expect(result.spec.policies).toHaveLength(1);
      const def = result.spec.policies[0];
      expect(`${def?.intent?.kind}.json`).toBe(p.conformance ?? "");
      expect(def?.sourceSpan).toEqual({ file: p.fileName, line: lineOf(p.source, `policy("${def?.id}")`), col: 5 });
    });
  }
});

describe("evaluateDslInBrowser — 12 FINOS CCC baseline via @poly/packs", () => {
  it("evaluates @poly/packs in the sandbox into the committed 10-control fixture, byte-for-byte", () => {
    const p = preset("12-finos-ccc-baseline");
    const result = expectOk(evaluateDslInBrowser(p.source, { fileName: p.fileName }));
    expect(validate(POLICY_SPEC_SCHEMA, POLICY_SPEC_SCHEMA, result.spec)).toEqual([]);
    expect(result.spec.policies.map((d) => d.id)).toEqual([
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
    ]);
    for (const def of result.spec.policies) {
      expect(def.waivers?.map((w) => w.scope)).toEqual(["sandbox"]);
      // Pack policies have no literal policy("...") call in the editor, so they carry no span.
      expect(def.sourceSpan).toBeUndefined();
    }
    expect(`${result.specJson}\n`).toBe(repoText(p.golden ?? ""));
  });
});

describe("evaluateDslInBrowser — 13 v0.4 subscriptions & break-glass", () => {
  it("evaluates to a schema-valid spec with protectAwsRoleCreation, an Azure subscription, and a principal waiver", () => {
    const p = preset("13-v04-subscriptions-and-breakglass");
    expect(p.conformance).toBeNull();
    const { spec } = expectOk(evaluateDslInBrowser(p.source, { fileName: p.fileName }));
    expect(validate(POLICY_SPEC_SCHEMA, POLICY_SPEC_SCHEMA, spec)).toEqual([]);

    expect(spec.org.breakGlass.protectAwsRoleCreation).toBe(true);
    expect(spec.org.scopes.payments?.targets.azure).toEqual([
      { kind: "subscription", id: "00000000-1111-2222-3333-444444444444" },
    ]);

    const tags = spec.policies.find((d) => d.id === "v04-payments-require-tags");
    expect(tags?.intent).toMatchObject({
      kind: "require_tags_on_create",
      resourceTypes: ["storage_bucket", "compute_vm"],
    });

    const cmk = spec.policies.find((d) => d.id === "v04-payments-require-cmk");
    expect(cmk?.clouds).toEqual(["aws", "azure", "gcp"]);
    expect(cmk?.waivers?.map((w) => [w.principal, w.scope ?? null])).toEqual([
      ["arn:aws:iam::444455556666:role/PaymentsMigration", null],
    ]);
    for (const def of spec.policies) {
      expect(def.sourceSpan).toEqual({ file: p.fileName, line: lineOf(p.source, `policy("${def.id}")`), col: 5 });
    }
  });
});

describe("evaluateDslInBrowser — 06 fail-closed demo", () => {
  it("evaluates to a valid spec carrying an audit-mode policy and an expired waiver", () => {
    const p = preset("06-fail-closed-demo");
    const { spec } = expectOk(evaluateDslInBrowser(p.source, { fileName: p.fileName }));
    expect(validate(POLICY_SPEC_SCHEMA, POLICY_SPEC_SCHEMA, spec)).toEqual([]);

    const audit = spec.policies.find((d) => d.id === "audit-mode-rejected");
    expect(audit?.mode).toBe("audit");
    expect(audit?.intent?.kind).toBe("restrict_regions");

    const expired = spec.policies.find((d) => d.id === "block-public-storage-expired-waiver");
    expect(expired?.mode).toBe("enforce");
    expect(expired?.waivers).toEqual([
      {
        id: "wv-expired-demo",
        scope: "sandbox",
        owner: "legacy-team@example.com",
        reason: "Legacy migration window that expired in June 2026",
        expiresAt: "2026-06-01T00:00:00Z",
      },
    ]);
    expect(Date.parse(expired?.waivers?.[0]?.expiresAt ?? "")).toBeLessThan(Date.parse(REFERENCE_CLOCK));
  });
});

describe("evaluateDslInBrowser — sandbox and error reporting", () => {
  it("rejects `import ... from \"node:fs\"` with a clean SandboxRequireError at the import line", () => {
    const source = [
      'import { definePolicySet } from "@poly/dsl";',
      'import { readFileSync } from "node:fs";',
      "",
      'export default JSON.parse(readFileSync("/etc/passwd", "utf8"));',
    ].join("\n");
    const result = evaluateDslInBrowser(source, { fileName: "policies/evil.ts" });
    expect(result.ok).toBe(false);
    if (result.ok) {
      return;
    }
    expect(result.phase).toBe("runtime");
    expect(result.message).toContain('Cannot import "node:fs"');
    expect(result.message).toContain('only provides "@poly/dsl" and "@poly/packs"');
    expect(result.location?.line).toBe(2);
    expect(result.error).toStartWith("policies/evil.ts:2:");
  });

  it("provides exactly @poly/dsl and @poly/packs — nothing else, not even sub-paths", () => {
    expect([DSL_MODULE_ID, PACKS_MODULE_ID]).toEqual(["@poly/dsl", "@poly/packs"]);
    const ok = evaluateDslInBrowser(
      [
        'import { defineOrg, definePolicySet } from "@poly/dsl";',
        'import { cisFoundationsBaseline, composePacks } from "@poly/packs";',
        "const org = defineOrg({ scopes: { root: { aws: [{ kind: \"root\", id: \"r-ab12\" }] } } });",
        "export default definePolicySet({ org, policies: composePacks(cisFoundationsBaseline({ scope: org.scopes.root })) });",
      ].join("\n"),
    );
    expect(expectOk(ok).spec.policies).toHaveLength(6);
    for (const id of ["@poly/packs/src/compose.ts", "@poly/dsl/eval", "fs", "node:child_process", "../../packs/src/index.ts"]) {
      const result = evaluateDslInBrowser(`import * as m from ${JSON.stringify(id)};\nexport default m;\n`);
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.phase).toBe("runtime");
        expect(result.message).toContain(`Cannot import ${JSON.stringify(id)}`);
        expect(result.location?.line).toBe(1);
      }
    }
  });

  it("rejects a direct require(\"node:fs\") call too", () => {
    const source = 'declare const require: (id: string) => unknown;\nconst fs = require("node:fs");\nexport default fs;\n';
    const result = evaluateDslInBrowser(source);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.message).toContain('Cannot import "node:fs"');
      expect(result.location?.line).toBe(2);
    }
  });

  it("returns { ok: false } with file:line:col and a code frame for invalid TypeScript syntax", () => {
    const source = 'import { policy } from "@poly/dsl";\n\nconst broken = policy("x"\n  .description("oops";\n';
    const result = evaluateDslInBrowser(source, { fileName: "policies/broken.ts" });
    expect(result.ok).toBe(false);
    if (result.ok) {
      return;
    }
    expect(result.phase).toBe("syntax");
    expect(result.message).toMatch(/^TS\d+: /);
    expect(result.location).toEqual({ line: 4, col: 22 });
    expect(result.error).toStartWith("policies/broken.ts:4:22 - syntax error: TS");
    expect(result.error).toContain('4 |   .description("oops";');
    expect(result.error).toContain("^");
  });

  it("maps DSL runtime errors back to the TypeScript source line via the source map", () => {
    const source = [
      'import { defineOrg, definePolicySet, policy } from "@poly/dsl";',
      "",
      "const org = defineOrg({ scopes: { root: {} } });",
      "",
      "export default definePolicySet({",
      "  org,",
      "  policies: [",
      '    policy("p")',
      '      .exempt("sandbox" as never, { owner: "a", reason: "b", until: "2027-01-01T00:00:00Z" }),',
      "  ],",
      "});",
    ].join("\n");
    const result = evaluateDslInBrowser(source);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.phase).toBe("runtime");
      expect(result.message).toContain("requires a ScopeHandle");
      expect(result.location?.line).toBe(9);
    }
  });

  it("reports a missing or non-PolicySpec default export", () => {
    const missing = evaluateDslInBrowser('import { controls } from "@poly/dsl";\nexport const x = 1;\n');
    expect(missing.ok).toBe(false);
    if (!missing.ok) {
      expect(missing.phase).toBe("export");
      expect(missing.message).toContain("no default export");
    }
    const wrong = evaluateDslInBrowser("export default { hello: 'world' };\n");
    expect(wrong.ok).toBe(false);
    if (!wrong.ok) {
      expect(wrong.message).toContain("not a PolicySpec");
    }
  });

  it("accepts a zero-arg factory default export", () => {
    const p = preset("01-restrict-regions");
    const factory = p.source.replace("export default definePolicySet(", "export default () => definePolicySet(");
    const viaFactory = expectOk(evaluateDslInBrowser(factory, { fileName: p.fileName }));
    const direct = expectOk(evaluateDslInBrowser(p.source, { fileName: p.fileName }));
    expect(viaFactory.specJson).toBe(direct.specJson);
  });
});

// ---------------------------------------------------------------------------------------------
// End-to-end through the real WASM bridge (built by `make wasm-build`; gitignored, so optional).
// ---------------------------------------------------------------------------------------------

const WASM_DIR = path.join(import.meta.dir, "../public/wasm");
const HAS_WASM = existsSync(path.join(WASM_DIR, "poly_wasm_bg.wasm"));

async function loadEngine(): Promise<PolyEngine> {
  const glue = path.join(WASM_DIR, "poly_wasm.js");
  const wasm = (await import(glue)) as PolyWasmModule;
  wasm.initSync({ module: readFileSync(path.join(WASM_DIR, "poly_wasm_bg.wasm")) });
  return new PolyEngine(wasm, repoText("schemas/snapshots/schema-pack.v1.json"));
}

describe.skipIf(!HAS_WASM)("presets through poly_wasm (requires `make wasm-build`)", () => {
  for (const p of CONTROL_PRESETS) {
    it(`${p.id} compiles with no errors, emits Terraform, and passes every ${p.conformance} vector`, async () => {
      const engine = await loadEngine();
      const { specJson } = expectOk(evaluateDslInBrowser(p.source, { fileName: p.fileName }));
      const compiled = engine.compile({ specJson, nowUtc: REFERENCE_CLOCK, repack: false });
      if (!compiled.ok) {
        throw new Error(compiled.error.message);
      }
      expect(compiled.value.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
      const bundle = compiled.value.bundle;
      expect(bundle).toBeTruthy();
      if (!bundle) {
        return;
      }

      const tf = engine.emitTerraform(bundle);
      expect(tf.ok).toBe(true);
      if (tf.ok) {
        for (const text of [tf.value.awsTfJson, tf.value.azureTfJson, tf.value.gcpTfJson]) {
          if (text !== null) {
            expect(() => JSON.parse(text)).not.toThrow();
          }
        }
      }

      const suite = repoJson<ConformanceSuite>(`conformance/${p.conformance}`);
      const view = runSimulation(engine, { specJson, suite, repack: false, overrideClock: null });
      expect(view.status).toBe("ok");
      if (view.status === "ok") {
        expect(view.report.failed).toBe(0);
        expect(view.report.passed).toBe(suite.vectors.length);
      }
    });
  }

  it(`all 10 control presets pass ${TOTAL_CONFORMANCE_VECTORS}/${TOTAL_CONFORMANCE_VECTORS} paired conformance vectors`, async () => {
    const engine = await loadEngine();
    let total = 0;
    let passed = 0;
    for (const p of CONTROL_PRESETS) {
      const { specJson } = expectOk(evaluateDslInBrowser(p.source, { fileName: p.fileName }));
      const suite = repoJson<ConformanceSuite>(`conformance/${p.conformance}`);
      const view = runSimulation(engine, { specJson, suite, repack: false, overrideClock: null });
      if (view.status !== "ok") {
        throw new Error(`${p.id}: ${view.status}`);
      }
      total += view.report.total;
      passed += view.report.passed;
    }
    expect({ total, passed }).toEqual({ total: TOTAL_CONFORMANCE_VECTORS, passed: TOTAL_CONFORMANCE_VECTORS });
  });

  it("12-finos-ccc-baseline compiles all 10 controls with 0 errors, 0 E_SCHEMA_DRIFT, and valid Terraform", async () => {
    const engine = await loadEngine();
    const p = preset("12-finos-ccc-baseline");
    const { specJson } = expectOk(evaluateDslInBrowser(p.source, { fileName: p.fileName }));
    const compiled = engine.compile({ specJson, nowUtc: REFERENCE_CLOCK, repack: false });
    if (!compiled.ok) {
      throw new Error(compiled.error.message);
    }
    const { diagnostics, bundle, coverage } = compiled.value;
    expect(diagnostics.filter((d) => d.severity === "error")).toEqual([]);
    expect(diagnostics.filter((d) => d.code === "E_SCHEMA_DRIFT")).toEqual([]);
    if (!bundle) {
      throw new Error("expected a bundle");
    }
    expect(new Set(coverage.entries.map((e) => e.policyId)).size).toBe(10);
    expect(coverage.entries.filter((e) => e.status === "skipped").map((e) => `${e.policyId}/${e.cloud}`)).toEqual([
      "ccc-require-tags-on-create/gcp",
    ]);

    const tf = engine.emitTerraform(bundle);
    if (!tf.ok) {
      throw new Error(tf.error.message);
    }
    for (const text of [tf.value.awsTfJson, tf.value.azureTfJson, tf.value.gcpTfJson]) {
      expect(text).not.toBeNull();
      const root = JSON.parse(text ?? "null") as { resource?: Record<string, unknown> };
      expect(Object.keys(root.resource ?? {}).length).toBeGreaterThan(0);
    }
    const aws = JSON.parse(tf.value.awsTfJson ?? "{}") as { resource: Record<string, Record<string, { type?: string }>> };
    const types = Object.values(aws.resource.aws_organizations_policy ?? {}).map((r) => r.type);
    expect(types).toContain("SERVICE_CONTROL_POLICY");
    expect(types).toContain("RESOURCE_CONTROL_POLICY");
  });

  it("overriding vector clocks with the After Waiver clock flips waived vectors to DENY", async () => {
    const engine = await loadEngine();
    const p = preset("02-block-public-storage");
    const { specJson } = expectOk(evaluateDslInBrowser(p.source, { fileName: p.fileName }));
    const suite = repoJson<ConformanceSuite>("conformance/block_public_storage.json");

    const after = runSimulation(engine, { specJson, suite, repack: false, overrideClock: AFTER_WAIVER_CLOCK });
    expect(after.status).toBe("ok");
    if (after.status !== "ok") {
      return;
    }
    const flipped = after.rows.filter((r) => r.flippedByClock).map((r) => r.vector.id).sort();
    expect(flipped).toEqual([
      "aws-allow-sandbox-waiver-before-expiry",
      "azure-allow-sandbox-exemption-before-expiry",
      "gcp-allow-sandbox-waiver-before-expiry",
    ]);
    for (const row of after.rows.filter((r) => r.flippedByClock)) {
      expect(row.result?.decision).toBe("deny");
    }

    // ...and at the Before Waiver clock, the after-expiry vectors flip back to ALLOW.
    const before = runSimulation(engine, { specJson, suite, repack: false, overrideClock: REFERENCE_CLOCK });
    expect(before.status).toBe("ok");
    if (before.status === "ok") {
      expect(before.rows.filter((r) => r.flippedByClock).every((r) => r.result?.decision === "allow")).toBe(true);
      expect(before.flipped).toBe(3);
    }
  });

  it("06-fail-closed-demo fails closed with E_PREVENTIVE_ONLY and E_WAIVER_EXPIRED", async () => {
    const engine = await loadEngine();
    const p = preset("06-fail-closed-demo");
    const { specJson } = expectOk(evaluateDslInBrowser(p.source, { fileName: p.fileName }));
    const compiled = engine.compile({ specJson, nowUtc: REFERENCE_CLOCK, repack: false });
    expect(compiled.ok).toBe(true);
    if (!compiled.ok) {
      return;
    }
    expect(compiled.value.bundle ?? null).toBeNull();
    const codes = compiled.value.diagnostics.filter((d) => d.severity === "error").map((d) => d.code).sort();
    expect(codes).toEqual(["E_PREVENTIVE_ONLY", "E_WAIVER_EXPIRED"]);
    const preventive = compiled.value.diagnostics.find((d) => d.code === "E_PREVENTIVE_ONLY");
    expect(preventive?.sourceSpan).toEqual({
      file: p.fileName,
      line: lineOf(p.source, 'policy("audit-mode-rejected")'),
      col: 5,
    });

    // Applying both suggested fixes makes the same preset compile cleanly.
    const fixed = p.source.replace('.mode("audit")', '.mode("enforce")').replace('"2026-06-01T00:00:00Z"', '"2027-06-01T00:00:00Z"');
    const fixedSpec = expectOk(evaluateDslInBrowser(fixed, { fileName: p.fileName }));
    const recompiled = engine.compile({ specJson: fixedSpec.specJson, nowUtc: REFERENCE_CLOCK, repack: false });
    expect(recompiled.ok && recompiled.value.bundle).toBeTruthy();
  });

  it("03-require-tags fails closed with E_UNSUPPORTED_CONTROL when onUnsupported flips to \"error\"", async () => {
    const engine = await loadEngine();
    const p = preset("03-require-tags");
    const flipped = p.source.replace('.onUnsupported("skip")', '.onUnsupported("error")');
    const { specJson } = expectOk(evaluateDslInBrowser(flipped, { fileName: p.fileName }));
    const compiled = engine.compile({ specJson, nowUtc: REFERENCE_CLOCK, repack: false });
    expect(compiled.ok).toBe(true);
    if (compiled.ok) {
      expect(compiled.value.bundle ?? null).toBeNull();
      expect(compiled.value.diagnostics.map((d) => d.code)).toContain("E_UNSUPPORTED_CONTROL");
    }
  });

  it("13-v04-subscriptions-and-breakglass compiles cleanly and surfaces v0.4 break-glass, subscription, and waiver honesty", async () => {
    const engine = await loadEngine();
    const p = preset("13-v04-subscriptions-and-breakglass");
    const { specJson } = expectOk(evaluateDslInBrowser(p.source, { fileName: p.fileName }));
    const compiled = engine.compile({ specJson, nowUtc: REFERENCE_CLOCK, repack: false });
    if (!compiled.ok) {
      throw new Error(compiled.error.message);
    }
    const { diagnostics, bundle } = compiled.value;
    expect(diagnostics.filter((d) => d.severity === "error")).toEqual([]);
    if (!bundle) {
      throw new Error("expected a bundle");
    }

    // breakGlass.protectAwsRoleCreation -> ProtectBreakGlassRoles SCP statement.
    const scpStatements = (bundle.aws.scps ?? []).flatMap((doc) => doc.statementIds);
    expect(scpStatements.some((sid) => sid.includes("ProtectBreakGlassRoles"))).toBe(true);
    expect((bundle.aws.scps ?? []).some((doc) => doc.documentJson.includes("ProtectBreakGlassRoles"))).toBe(true);

    // Type-scoped requireTagsOnCreate -> custom mode "Indexed" Azure definitions.
    const tagDefs = (bundle.azure.customDefinitions ?? []).filter((d) => d.logicalId.includes("require_tags"));
    expect(tagDefs.length).toBeGreaterThan(0);
    for (const def of tagDefs) {
      expect(def.mode).toBe("Indexed");
      const rule = JSON.stringify(def.policyRule);
      expect(rule).toContain("Microsoft.Storage/storageAccounts");
      expect(rule).toContain("Microsoft.Compute/virtualMachines");
    }

    // Azure kind: "subscription" -> azurerm_subscription_policy_assignment in Terraform.
    const tf = engine.emitTerraform(bundle);
    if (!tf.ok) {
      throw new Error(tf.error.message);
    }
    const azure = JSON.parse(tf.value.azureTfJson ?? "{}") as { resource?: Record<string, Record<string, unknown>> };
    const subscriptionAssignments = Object.values(azure.resource?.azurerm_subscription_policy_assignment ?? {});
    expect(subscriptionAssignments.length).toBeGreaterThan(0);
    expect(JSON.stringify(subscriptionAssignments)).toContain("00000000-1111-2222-3333-444444444444");

    // Principal-only waiver: AWS applies it (ArnNotLike), Azure and GCP report it honestly.
    const notEnforceable = diagnostics.filter((d) => d.code === "W_WAIVER_NOT_ENFORCEABLE");
    expect(notEnforceable.map((d) => `${d.policyId}/${d.cloud}`).sort()).toEqual([
      "v04-payments-require-cmk/azure",
      "v04-payments-require-cmk/gcp",
    ]);
    for (const d of notEnforceable) {
      expect(d.severity).toBe("warning");
      expect(d.sourceSpan).toEqual({ file: p.fileName, line: lineOf(p.source, 'policy("v04-payments-require-cmk")'), col: 5 });
    }
    expect((bundle.aws.scps ?? []).some((doc) => doc.documentJson.includes("role/PaymentsMigration"))).toBe(true);
  });

  it("12-finos-ccc-baseline with balance: true keeps every AWS SCP slot at or below 80% of 5,120 bytes", async () => {
    const engine = await loadEngine();
    const p = preset("12-finos-ccc-baseline");
    const { specJson } = expectOk(evaluateDslInBrowser(p.source, { fileName: p.fileName }));
    const slotBytes = (balance: boolean): number[] => {
      const compiled = engine.compile({ specJson, nowUtc: REFERENCE_CLOCK, repack: false, balance });
      if (!compiled.ok) {
        throw new Error(compiled.error.message);
      }
      expect(compiled.value.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
      return (compiled.value.bundle?.aws.scps ?? []).map((doc) => doc.byteLen);
    };
    const firstFit = slotBytes(false);
    const balanced = slotBytes(true);
    expect(firstFit[0] ?? 0).toBeGreaterThan(0.9 * AWS_POLICY_BYTE_LIMIT);
    expect(balanced.length).toBe(firstFit.length);
    for (const bytes of balanced) {
      expect(bytes).toBeLessThanOrEqual(0.8 * AWS_POLICY_BYTE_LIMIT);
    }
  });

  it("falls back to compile_json when the WASM module predates compile_json_with_options", async () => {
    const real = await loadEngine();
    const glue = path.join(WASM_DIR, "poly_wasm.js");
    const wasm = (await import(glue)) as PolyWasmModule;
    // Only the v0.4 exports — no compile_json_with_options.
    const legacy: PolyWasmModule = {
      default: wasm.default,
      initSync: wasm.initSync,
      compile_json: wasm.compile_json,
      emit_terraform_json: wasm.emit_terraform_json,
      simulate_json: wasm.simulate_json,
      validate_bundle_json: wasm.validate_bundle_json,
      versions_json: wasm.versions_json,
    };
    const engine = new PolyEngine(legacy, repoText("schemas/snapshots/schema-pack.v1.json"));
    const p = preset("02-block-public-storage");
    const { specJson } = expectOk(evaluateDslInBrowser(p.source, { fileName: p.fileName }));
    const request = { specJson, nowUtc: REFERENCE_CLOCK, repack: false };
    expect(engine.compile({ ...request, balance: true })).toEqual(real.compile(request));
  });
});

// ---------------------------------------------------------------------------------------------
// v0.11 workbench: check / diff / import / explain / report through the real WASM bridge.
// ---------------------------------------------------------------------------------------------

function compilePreset(engine: PolyEngine, id: string, balance = false): { specJson: string; bundle: PolicyBundle } {
  const p = preset(id);
  const { specJson } = expectOk(evaluateDslInBrowser(p.source, { fileName: p.fileName }));
  const compiled = engine.compile({ specJson, nowUtc: REFERENCE_CLOCK, repack: false, balance });
  if (!compiled.ok) {
    throw new Error(compiled.error.message);
  }
  const bundle = compiled.value.bundle;
  if (!bundle) {
    throw new Error(`${id} failed closed`);
  }
  return { specJson, bundle };
}

const BUDGET_CODES = ["W_SCP_BUDGET_HIGH", "E_AWS_SCP_BUDGET_EXCEEDED"];

describe.skipIf(!HAS_WASM)("workbench through poly_wasm (requires `make wasm-build`)", () => {
  it("check: 12-finos-ccc-baseline reports W_SCP_BUDGET_HIGH first-fit, and no budget warnings with balance: true", async () => {
    const engine = await loadEngine();

    const unbalanced = compilePreset(engine, "12-finos-ccc-baseline", false);
    const before = engine.check(unbalanced.specJson, unbalanced.bundle, REFERENCE_CLOCK, 30, 85);
    if (!before.ok) {
      throw new Error(before.error.message);
    }
    expect(before.value.report.diagnostics.map((d) => d.code)).toContain("W_SCP_BUDGET_HIGH");
    expect(before.value.report.hasWarnings).toBe(true);
    expect(before.value.report.awsBudgets.some((b) => b.status === "high")).toBe(true);
    expect(before.value.report.awsBudgets.length).toBe((unbalanced.bundle.aws.scps?.length ?? 0) + (unbalanced.bundle.aws.rcps?.length ?? 0));
    expect(before.value.text.length).toBeGreaterThan(0);

    const balanced = compilePreset(engine, "12-finos-ccc-baseline", true);
    const after = engine.check(balanced.specJson, balanced.bundle, REFERENCE_CLOCK, 30, 85);
    if (!after.ok) {
      throw new Error(after.error.message);
    }
    expect(after.value.report.diagnostics.filter((d) => BUDGET_CODES.includes(d.code))).toEqual([]);
    expect(after.value.report.awsBudgets.every((b) => b.status === "healthy")).toBe(true);
    expect(after.value.report.hasErrors).toBe(false);
  });

  it("check: a null bundle skips the byte budget and still forecasts waivers", async () => {
    const engine = await loadEngine();
    const { specJson } = compilePreset(engine, "02-block-public-storage");
    const result = engine.check(specJson, null, AFTER_WAIVER_CLOCK);
    if (!result.ok) {
      throw new Error(result.error.message);
    }
    expect(result.value.report.awsBudgets).toEqual([]);
    expect(result.value.report.waivers.length).toBeGreaterThan(0);
    expect(result.value.report.waivers.every((w) => w.status === "expired")).toBe(true);
    expect(result.value.report.hasErrors).toBe(true);
  });

  it("diff: Golden 01 -> Golden 02 has semantic changes and DENY -> ALLOW regression flips", async () => {
    const engine = await loadEngine();
    const golden01 = compilePreset(engine, "01-restrict-regions").bundle;
    const golden02 = compilePreset(engine, "02-block-public-storage").bundle;
    const suites = JSON.stringify([
      repoJson<ConformanceSuite>("conformance/restrict_regions.json"),
      repoJson<ConformanceSuite>("conformance/block_public_storage.json"),
    ]);
    const result = engine.diff(golden01, golden02, suites);
    if (!result.ok) {
      throw new Error(result.error.message);
    }
    const { diff, text } = result.value;
    expect(diff.hasChanges).toBe(true);
    expect(diff.summary.added + diff.summary.removed + diff.summary.modified).toBeGreaterThan(0);
    expect(diff.coverage.length).toBe(diff.summary.coverageChanged);
    expect(diff.behaviorFlips.length).toBeGreaterThan(0);
    // Golden 02 drops the region guardrail, so deny-expected region vectors now ALLOW (regressions).
    const opened = diff.behaviorFlips.filter((f) => f.oldDecision === "deny" && f.newDecision === "allow" && f.expected === "deny");
    expect(opened.length).toBeGreaterThan(0);
    expect(opened.every((f) => f.regression)).toBe(true);
    expect(opened.some((f) => f.suite === "restrict_regions")).toBe(true);
    // A flip that lands on the expected decision is a fix, never a regression.
    expect(diff.behaviorFlips.filter((f) => f.newDecision === f.expected).every((f) => !f.regression)).toBe(true);
    for (const flip of diff.behaviorFlips) {
      expect(flip.oldDecision).not.toBe(flip.newDecision);
    }
    expect(text.length).toBeGreaterThan(0);

    // Without suites there is no behavioral comparison.
    const plain = engine.diff(golden01, golden02);
    expect(plain.ok && plain.value.diff.behaviorFlips).toEqual([]);
  });

  it("diff: identical bundles report hasChanges === false with zeroed summary and no flips", async () => {
    const engine = await loadEngine();
    const bundle = compilePreset(engine, "01-restrict-regions").bundle;
    const result = engine.diff(bundle, bundle, repoText("conformance/restrict_regions.json"));
    if (!result.ok) {
      throw new Error(result.error.message);
    }
    expect(result.value.diff.hasChanges).toBe(false);
    expect(result.value.diff.behaviorFlips).toEqual([]);
    expect(result.value.diff.summary).toEqual({ added: 0, removed: 0, modified: 0, coverageChanged: 0, awsByteDelta: 0 });
  });

  it("diff: --balance changes slot bytes but no behavior on 12-finos-ccc-baseline", async () => {
    const engine = await loadEngine();
    const firstFit = compilePreset(engine, "12-finos-ccc-baseline", false).bundle;
    const balanced = compilePreset(engine, "12-finos-ccc-baseline", true).bundle;
    const result = engine.diff(firstFit, balanced);
    if (!result.ok) {
      throw new Error(result.error.message);
    }
    expect(result.value.diff.hasChanges).toBe(true);
    expect(result.value.diff.aws.scps.length).toBeGreaterThan(0);
  });

  for (const sample of IMPORT_SAMPLES) {
    it(`importCloud: sample ${sample.id} lifts into @poly/dsl that evaluates and compiles with 0 errors`, async () => {
      const engine = await loadEngine();
      const target = IMPORT_SOURCES[sample.source];
      const result = engine.importCloud(target.cloud, sample.name, sample.documentJson, target.isRcp);
      if (!result.ok) {
        throw new Error(result.error.message);
      }
      expect(result.value.cloud).toBe(target.cloud);
      const view = summarizeImport(result.value);
      expect(view.lifted).toBeGreaterThan(0);
      expect(view.generatedTs).toContain("@poly/dsl");

      const evaluated = expectOk(evaluateDslInBrowser(view.generatedTs, { fileName: "imported.ts" }));
      const compiled = engine.compile({ specJson: evaluated.specJson, nowUtc: REFERENCE_CLOCK, repack: false });
      if (!compiled.ok) {
        throw new Error(compiled.error.message);
      }
      expect(compiled.value.diagnostics.filter((d) => d.severity === "error")).toEqual([]);
      expect(compiled.value.bundle).toBeTruthy();
    });
  }

  it("importCloud: the legacy AWS SCP sample flags missing break-glass and keeps an escape hatch", async () => {
    const engine = await loadEngine();
    const sample = IMPORT_SAMPLES.find((s) => s.source === "aws-scp");
    if (!sample) {
      throw new Error("missing AWS sample");
    }
    const result = engine.importCloud("aws", sample.name, sample.documentJson, false);
    if (!result.ok || result.value.cloud !== "aws") {
      throw new Error("expected an AWS import report");
    }
    const kinds = result.value.report.findings.map((f) => f.kind);
    expect(kinds).toContain("missing_break_glass");
    expect(kinds).toContain("lockout_risk");
    const view = summarizeImport(result.value);
    expect(view.escapeHatches).toBe(1);
    expect(view.lifted).toBe(2);
    expect(view.errors).toBeGreaterThan(0);
    expect(view.warnings).toBeGreaterThan(0);

    // RCP mode is accepted for the same document.
    expect(engine.importCloud("aws", "rcp.json", sample.documentJson, true).ok).toBe(true);
  });

  it("importCloud: malformed JSON returns a structured invalid_json error, never a throw", async () => {
    const engine = await loadEngine();
    for (const cloud of ["aws", "azure", "gcp"] as const) {
      const result = engine.importCloud(cloud, "broken.json", "{ not json");
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.kind).toBe("invalid_json");
        expect(result.error.argument).toBe("document_json");
      }
    }
  });

  it("explain + report round-trip a compiled preset through the bridge", async () => {
    const engine = await loadEngine();
    const p = preset("01-restrict-regions");
    const { specJson } = expectOk(evaluateDslInBrowser(p.source, { fileName: p.fileName }));
    const compiled = engine.compile({ specJson, nowUtc: REFERENCE_CLOCK, repack: false });
    if (!compiled.ok || !compiled.value.bundle) {
      throw new Error("expected a bundle");
    }
    const suite = repoJson<ConformanceSuite>("conformance/restrict_regions.json");
    const vector = suite.vectors[0];
    if (!vector) {
      throw new Error("empty suite");
    }
    const explained = engine.explain(compiled.value.bundle, vector);
    if (!explained.ok) {
      throw new Error(explained.error.message);
    }
    expect(explained.value.explanation.vectorId).toBe(vector.id);
    expect(explained.value.explanation.decision).toBe(vector.expected);
    expect(explained.value.explanation.passed).toBe(true);

    const simulated = engine.simulate(compiled.value.bundle, JSON.stringify(suite));
    if (!simulated.ok) {
      throw new Error(simulated.error.message);
    }
    const report = engine.report(specJson, compiled.value, JSON.stringify(simulated.value));
    if (!report.ok) {
      throw new Error(report.error.message);
    }
    expect(report.value.evidence.summary.conformanceTotal).toBe(suite.vectors.length);
    expect(report.value.evidence.summary.conformanceFailed).toBe(0);
    expect(report.value.markdown.length).toBeGreaterThan(0);
    expect(() => JSON.parse(report.value.sarifJson)).not.toThrow();
  });

  it("workbench methods degrade to WASM_EXPORT_MISSING on builds that predate them", async () => {
    const glue = path.join(WASM_DIR, "poly_wasm.js");
    const wasm = (await import(glue)) as PolyWasmModule;
    const legacy: PolyWasmModule = {
      default: wasm.default,
      initSync: wasm.initSync,
      compile_json: wasm.compile_json,
      emit_terraform_json: wasm.emit_terraform_json,
      simulate_json: wasm.simulate_json,
      validate_bundle_json: wasm.validate_bundle_json,
      versions_json: wasm.versions_json,
    };
    const engine = new PolyEngine(legacy, repoText("schemas/snapshots/schema-pack.v1.json"));
    const real = await loadEngine();
    const { specJson, bundle } = compilePreset(real, "01-restrict-regions");
    const results = [
      engine.diff(bundle, bundle),
      engine.check(specJson, bundle, REFERENCE_CLOCK),
      engine.importCloud("gcp", "x.json", "[]"),
      engine.explain(bundle, "{}"),
    ];
    for (const result of results) {
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.kind).toBe(WASM_EXPORT_MISSING);
      }
    }
  });

  it("guarded workbench calls convert a trapping export into a structured WASM_RUNTIME_ERROR", async () => {
    const glue = path.join(WASM_DIR, "poly_wasm.js");
    const wasm = (await import(glue)) as PolyWasmModule;
    const trapping: PolyWasmModule = {
      ...wasm,
      diff_json: () => {
        throw new Error("unreachable executed");
      },
    };
    const engine = new PolyEngine(trapping, repoText("schemas/snapshots/schema-pack.v1.json"));
    const bundle = compilePreset(await loadEngine(), "01-restrict-regions").bundle;
    const result = engine.diff(bundle, bundle);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.kind).toBe("WASM_RUNTIME_ERROR");
      expect(result.error.message).toContain("unreachable executed");
    }
  });
});
