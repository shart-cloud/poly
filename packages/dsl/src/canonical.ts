import type { PolicySpec } from "./generated/policy-spec.ts";

/**
 * Options controlling JSON serialization of a {@link PolicySpec}.
 */
export interface SerializeOptions {
  /**
   * Format with 2-space indentation when true (default), or compact single-line JSON when false.
   */
  readonly pretty?: boolean | undefined;
}

function compareKeys(a: string, b: string): number {
  if (a < b) {
    return -1;
  }
  if (a > b) {
    return 1;
  }
  return 0;
}

/**
 * Sets `record[key] = value` as an own, enumerable data property.
 *
 * Plain assignment would treat `"__proto__"` as the prototype setter: the key would vanish from
 * the JSON output and the value would become the object's prototype. Defining the property keeps
 * user-supplied keys such as `"__proto__"` and `"constructor"` faithful and never pollutes a prototype.
 */
export function setOwnProperty(record: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(record, key, { value, enumerable: true, writable: true, configurable: true });
}

/**
 * Recursively clones a JSON-compatible value with deterministically sorted object keys
 * and all `undefined` object properties omitted. Keys like `"__proto__"` are preserved as
 * own properties.
 */
export function canonicalizeJson<T>(value: T): T {
  if (value === null || typeof value !== "object") {
    return value;
  }

  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeJson(item)) as unknown as T;
  }

  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort(compareKeys);
  const out: Record<string, unknown> = {};
  for (const key of keys) {
    const entry = record[key];
    if (entry !== undefined) {
      setOwnProperty(out, key, canonicalizeJson(entry));
    }
  }
  return out as T;
}

/**
 * Serializes a {@link PolicySpec} to canonical, deterministic JSON with sorted object keys
 * and no `undefined` properties.
 */
export function serializePolicySet(
  spec: PolicySpec,
  options?: SerializeOptions | undefined,
): string {
  const canonical = canonicalizeJson(spec);
  const pretty = options?.pretty ?? true;
  return pretty ? JSON.stringify(canonical, null, 2) : JSON.stringify(canonical);
}
