# Ticket 05: TypeScript Fluent DSL (`@polyscript/dsl`)

Status: done
Wave: 1
Label: adapter
Depends on: 02
Owns: `packages/dsl/**`

## Objective

Implement the ergonomic, strictly-typed TypeScript fluent DSL (`@polyscript/dsl`) that evaluates under Bun to emit valid `policy-spec.v1.json`.

## Contract Details

- Export `defineOrg`, `definePolicySet`, `policy`, `controls` (for all Golden 5 controls), `escapeHatch`, and `waiver`.
- Capture lightweight call-site source spans (`file`, `line`, `col`) via `new Error().stack` helper so compiler diagnostics point back to the author's `.ts` file!
- Enforce compile-time TypeScript ergonomics:
  - `.in(org.scopes.prod)` only accepts valid scope handles from `defineOrg`.
  - `.clouds("aws", "azure", "gcp")` uses typed string literal unions.
  - `.prevent(controls.*)` enforces exact generated parameter types from `polyscript-ir`.
  - `.exempt(scope, { owner, reason, until })` requires mandatory justification & ISO-8601 expiry.
- Export `serializePolicySet(set)` producing canonical deterministic JSON matching `policy-spec.v1.schema.json`.

## Acceptance Criteria

- [ ] `packages/dsl` implements fluent builders for all Golden 5 controls + native `EscapeHatch` blocks (`awsScp`, `awsRcp`, `azurePolicy`, `gcpOrgPolicy`, `gcpCel`).
- [ ] Strict TypeScript typecheck passes (`bunx tsc --noEmit`) with negative `@ts-expect-error` tests proving invalid scopes/controls fail at TS compile time.
- [ ] Serialized outputs match `tests/golden/*/spec.json` (where applicable) and pass strict Rust `PolicySpec` deserialization.

## Verify

```bash
bun test packages/dsl && make verify
```

## Comments

- Implemented `@polyscript/dsl` under `packages/dsl/src/`:
  - `org.ts`: `defineOrg(...)` returning `OrgHandle<TScopeName>` with branded `ScopeHandle<K>` entries (`org.scopes.<name>`), supporting both flat and nested target declarations and normalized `breakGlass` defaults.
  - `controls.ts`: typed Golden 5 control builders (`restrictRegions`, `blockPublicStorage`, `requireTagsOnCreate`, `requireCmkEncryption`, `protectAuditLogging`).
  - `escape-hatch.ts`: typed provider-native escape hatch builders (`awsScp`, `awsRcp`, `azurePolicy`, `gcpOrgPolicy`, `gcpCel`) with cloud-to-hatch compile-time matching (`EscapeHatchForCloud<C>`).
  - `waiver.ts`: `waiver(...)` helper and `.exempt(...)` target/ID normalization requiring `owner`, `reason`, and RFC 3339 `until`.
  - `source-span.ts`: `new Error().stack` call-site span capture (`captureSourceSpan`, `parseStackLine`).
  - `policy.ts`: immutable fluent `policy(id)` builder (`PolicyBuilder<TScope>`) and `definePolicySet({ org, policies })` enforcing org-scope membership via `NoInfer<TScope>`.
  - `canonical.ts`: `canonicalizeJson` and `serializePolicySet` (sorted keys at every depth, zero `undefined` values).
  - `eval.ts`: Bun CLI entry (`bun packages/dsl/src/eval.ts <policies.ts>`) and `evaluatePolicyFile`.
- Verified:
  - `bun test packages/dsl`: 9 passed, 0 failed (135 `expect()` calls) including full validation of serialized JSON against `schemas/generated/policy-spec.v1.schema.json`.
  - Strict `tsc --noEmit` (`strict`, `exactOptionalPropertyTypes`, `noUncheckedIndexedAccess`) passed with 0 errors across `packages/dsl/src/index.ts` and all 12 `@ts-expect-error` negative tests in `packages/dsl/src/types.test-d.ts`.
