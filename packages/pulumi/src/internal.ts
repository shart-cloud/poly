import type * as pulumi from "@pulumi/pulumi";

/** Collects the provider IDs of a logicalId-keyed resource map for `registerOutputs`. */
export function idsOf(
  resources: Readonly<Record<string, pulumi.CustomResource>>,
): Record<string, pulumi.Output<string>> {
  return Object.fromEntries(Object.entries(resources).map(([key, r]) => [key, r.id]));
}

/** Looks up a bundle-internal reference, failing loudly on a dangling `StableLogicalId`. */
export function resolveRef<T>(
  map: Readonly<Record<string, T>>,
  logicalId: string,
  context: string,
): T {
  const found = map[logicalId];
  if (found === undefined) {
    throw new Error(`${context} references unknown logicalId '${logicalId}'`);
  }
  return found;
}
