import { describe, expect, it } from "bun:test";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";

import type { PolicySpec } from "../../dsl/src/index.ts";
import { evaluateDslInBrowser, type DslResult, type DslSuccess } from "./dsl-runner.ts";
import { PolyscriptEngine, type PolyscriptWasmModule } from "./engine.ts";
import { findPreset, PRESETS, type Preset } from "./presets.ts";
import { runSimulation } from "./simulator.ts";
import type { ConformanceSuite } from "./types.ts";

const REPO_ROOT = path.resolve(import.meta.dir, "../../..");
const REFERENCE_CLOCK = "2026-12-02T00:00:00Z";
const AFTER_WAIVER_CLOCK = "2027-06-02T00:00:00Z";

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
  it("ships six presets with unique ids, conformance suites for 01–05, and the golden fixtures they mirror", () => {
    expect(PRESETS.map((p) => p.id)).toEqual([
      "01-restrict-regions",
      "02-block-public-storage",
      "03-require-tags",
      "04-require-cmk",
      "05-protect-audit",
      "06-fail-closed-demo",
    ]);
    for (const p of PRESETS.slice(0, 5)) {
      expect(p.conformance).not.toBeNull();
      expect(existsSync(path.join(REPO_ROOT, "conformance", p.conformance ?? ""))).toBe(true);
      expect(existsSync(path.join(REPO_ROOT, p.golden ?? ""))).toBe(true);
      expect(p.source).toContain('from "@polyscript/dsl"');
      expect(p.source).toContain("export default definePolicySet(");
    }
    expect(preset("03-require-tags").source).toContain('.onUnsupported("skip")');
    expect(preset("03-require-tags").source).toMatch(/flip "skip" to "error"/);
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
      'import { definePolicySet } from "@polyscript/dsl";',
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
    expect(result.message).toContain('only provides "@polyscript/dsl"');
    expect(result.location?.line).toBe(2);
    expect(result.error).toStartWith("policies/evil.ts:2:");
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
    const source = 'import { policy } from "@polyscript/dsl";\n\nconst broken = policy("x"\n  .description("oops";\n';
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
      'import { defineOrg, definePolicySet, policy } from "@polyscript/dsl";',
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
    const missing = evaluateDslInBrowser('import { controls } from "@polyscript/dsl";\nexport const x = 1;\n');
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
const HAS_WASM = existsSync(path.join(WASM_DIR, "polyscript_wasm_bg.wasm"));

async function loadEngine(): Promise<PolyscriptEngine> {
  const glue = path.join(WASM_DIR, "polyscript_wasm.js");
  const wasm = (await import(glue)) as PolyscriptWasmModule;
  wasm.initSync({ module: readFileSync(path.join(WASM_DIR, "polyscript_wasm_bg.wasm")) });
  return new PolyscriptEngine(wasm, repoText("schemas/snapshots/schema-pack.v1.json"));
}

describe.skipIf(!HAS_WASM)("presets through polyscript_wasm (requires `make wasm-build`)", () => {
  for (const p of PRESETS.slice(0, 5)) {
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
});
