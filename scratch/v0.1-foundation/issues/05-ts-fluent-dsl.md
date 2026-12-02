# Ticket 05: TypeScript Fluent DSL (`@polyscript/dsl`)

Status: ready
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
