/**
 * @polyscript/dsl — TypeScript fluent DSL compiling to `policy-spec.v1.json`.
 * Owned by ticket `05-ts-fluent-dsl`.
 */
export const POLICY_SPEC_VERSION = "policy-spec.v1" as const;

export type * from "./generated/policy-spec.ts";
