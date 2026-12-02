/**
 * @polyscript/alchemy — Thin Alchemy.run Effect Stack/Module driver consuming `policy-bundle.v1.json`.
 * Owned by ticket `13-alchemy-adapter`.
 */
export const POLICY_BUNDLE_VERSION = "policy-bundle.v1" as const;

export type * from "./generated/policy-bundle.ts";
