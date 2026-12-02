import path from "node:path";
import { pathToFileURL } from "node:url";

import { canonicalizeJson, serializePolicySet } from "./canonical.ts";
import type { PolicySpec } from "./generated/policy-spec.ts";
import { POLICY_SPEC_VERSION } from "./policy.ts";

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
 * Dynamically imports a user's TypeScript policy module, resolves its default-exported
 * {@link PolicySpec} (or zero-arg factory returning one), and returns the canonical spec.
 */
export async function evaluatePolicyFile(filePath: string): Promise<PolicySpec> {
  const absPath = path.resolve(process.cwd(), filePath);
  const fileUrl = pathToFileURL(absPath).href;
  const mod = (await import(fileUrl)) as { default?: unknown };

  if (mod.default === undefined) {
    throw new Error(
      `Policy module "${filePath}" must have a default export created with definePolicySet(...)`,
    );
  }

  const resolved =
    typeof mod.default === "function"
      ? await (mod.default as () => unknown | Promise<unknown>)()
      : await mod.default;

  if (!isPolicySpec(resolved)) {
    throw new Error(
      `Default export of "${filePath}" is not a valid PolicySpec (expected schemaVersion "${POLICY_SPEC_VERSION}", org, and policies[])`,
    );
  }

  return canonicalizeJson(resolved);
}

async function main(argv: readonly string[]): Promise<void> {
  const target = argv[2];
  if (!target) {
    process.stderr.write("Usage: bun packages/dsl/src/eval.ts <policies.ts>\n");
    process.exit(2);
    return;
  }

  try {
    const spec = await evaluatePolicyFile(target);
    process.stdout.write(`${serializePolicySet(spec)}\n`);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`Error evaluating policy file "${target}": ${message}\n`);
    process.exit(1);
  }
}

if (import.meta.main) {
  await main(process.argv);
}
