import path from "node:path";
import { pathToFileURL } from "node:url";

import { canonicalizeJson, serializePolicySet } from "./canonical.ts";
import type { PolicySpec } from "./generated/policy-spec.ts";
import { POLICY_SPEC_VERSION } from "./policy.ts";
import {
  CONFORMANCE_SUITE_VERSION,
  type ConformanceSuite,
  isConformanceSuite,
  serializeConformanceSuite,
} from "./testing.ts";

const USAGE =
  "Usage: bun packages/dsl/src/eval.ts <policies.ts>\n" +
  "       bun packages/dsl/src/eval.ts --suite <policies.test.ts>\n";

function isPolicySpec(value: unknown): value is PolicySpec {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const obj = value as Record<string, unknown>;
  return (
    obj.schemaVersion === POLICY_SPEC_VERSION &&
    typeof obj.org === "object" &&
    obj.org !== null &&
    !Array.isArray(obj.org) &&
    Array.isArray(obj.policies)
  );
}

/**
 * Imports `filePath` and resolves its default export (awaiting a zero-arg factory or promise).
 */
async function resolveDefaultExport(filePath: string, factoryHint: string): Promise<unknown> {
  const absPath = path.resolve(process.cwd(), filePath);
  const fileUrl = pathToFileURL(absPath).href;
  const mod = (await import(fileUrl)) as { default?: unknown };

  if (mod.default === undefined) {
    throw new Error(`Policy module "${filePath}" must have a default export created with ${factoryHint}`);
  }

  return typeof mod.default === "function"
    ? await (mod.default as () => unknown | Promise<unknown>)()
    : await mod.default;
}

/**
 * Dynamically imports a user's TypeScript policy module, resolves its default-exported
 * {@link PolicySpec} (or zero-arg factory returning one), and returns the canonical spec.
 */
export async function evaluatePolicyFile(filePath: string): Promise<PolicySpec> {
  const resolved = await resolveDefaultExport(filePath, "definePolicySet(...)");

  if (!isPolicySpec(resolved)) {
    throw new Error(
      `Default export of "${filePath}" is not a valid PolicySpec (expected schemaVersion "${POLICY_SPEC_VERSION}", org, and policies[])`,
    );
  }

  return canonicalizeJson(resolved);
}

/**
 * Dynamically imports a policy unit-test module (e.g. `policies.test.ts`), resolves its
 * default-exported {@link ConformanceSuite} (or zero-arg factory returning one), and returns
 * the canonical `conformance.v1` suite.
 */
export async function evaluateConformanceFile(filePath: string): Promise<ConformanceSuite> {
  const resolved = await resolveDefaultExport(filePath, "definePolicyTests(...)");

  if (!isConformanceSuite(resolved)) {
    throw new Error(
      `Default export of "${filePath}" is not a valid ConformanceSuite (expected schemaVersion "${CONFORMANCE_SUITE_VERSION}", control, and vectors[] built with assertDenied/assertAllowed)`,
    );
  }

  return canonicalizeJson(resolved);
}

async function main(argv: readonly string[]): Promise<void> {
  const args = argv.slice(2);
  const suiteMode = args[0] === "--suite";
  const target = suiteMode ? args[1] : args[0];
  if (!target || target.startsWith("--")) {
    process.stderr.write(USAGE);
    process.exit(2);
    return;
  }

  try {
    const output = suiteMode
      ? serializeConformanceSuite(await evaluateConformanceFile(target))
      : serializePolicySet(await evaluatePolicyFile(target));
    process.stdout.write(`${output}\n`);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    const what = suiteMode ? "policy test file" : "policy file";
    process.stderr.write(`Error evaluating ${what} "${target}": ${message}\n`);
    process.exit(1);
  }
}

if (import.meta.main) {
  await main(process.argv);
}
