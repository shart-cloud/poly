/**
 * @polyscript/pulumi — Thin Pulumi ComponentResource driver consuming `policy-bundle.v1.json`.
 * Owned by ticket `12-pulumi-adapter`.
 */
export const POLICY_BUNDLE_VERSION = "policy-bundle.v1" as const;

export type * from "./generated/policy-bundle.ts";
