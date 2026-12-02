# Ticket 02: Canonical IR Contracts & Rust-to-TypeScript Codegen

Status: ready
Wave: 0
Label: foundation
Depends on: 01
Owns: `crates/polyscript-ir/**`, `schemas/generated/**`, `packages/*/src/generated/**`, `scripts/codegen.sh`, `Makefile` (codegen target)

## Objective

Define all canonical versioned data contracts in `crates/polyscript-ir` (`PolicySpec`, `OrgGraph`, `BreakGlassConfig`, `ControlIntent`, `EscapeHatch`, `Waiver`, `SchemaPack`, `PolicyBundle`, `CoverageReport`, `Diagnostic`, `Lockfile`), export JSON Schemas via `schemars`, and generate matching strict TypeScript types for `packages/dsl`, `packages/pulumi`, and `packages/alchemy`.

## Contract Details

- Use `serde` (strict `deny_unknown_fields` on inputs) + `schemars` for JSON Schema generation.
- `ControlIntent` MUST include the Golden 5 variants (`RestrictRegions`, `BlockPublicStorage`, `RequireTagsOnCreate`, `RequireCmkEncryption`, `ProtectAuditLogging`) with tagged enum serialization (`#[serde(tag = "kind", rename_all = "snake_case")]`).
- `PolicyBundle` MUST include deterministic `BTreeMap` / sorted `Vec` collections so JSON serialization is byte-for-byte deterministic.
- `Diagnostic` MUST include `code` (typed enum: `E_SCHEMA_DRIFT`, `E_PREVENTIVE_ONLY`, `E_UNSUPPORTED_CONTROL`, `W_PARTIAL_ENFORCEMENT`, `E_WAIVER_EXPIRED`, `E_AWS_SCP_BUDGET_EXCEEDED`, `E_GCP_CONSTRAINT_CONFLICT`, `E_INVALID_SPEC`), `severity`, `policy_id`, `cloud`, `source_span`, `message`, and `remediation`.
- Wire `make codegen` and add a drift check into `scripts/verify.sh` so modifying `polyscript-ir` without regenerating TS types fails `make verify`.

## Acceptance Criteria

- [ ] All IR structs/enums compile cleanly for native and `wasm32-unknown-unknown`.
- [ ] Round-trip JSON serialization tests pass with deterministic key ordering.
- [ ] `make codegen` emits `policy-spec.v1.schema.json`, `policy-bundle.v1.schema.json`, and generated TypeScript `.d.ts`/`.ts` types.
- [ ] `make verify` fails if generated TS types drift from Rust IR.

## Verify

```bash
make codegen && make verify
```

## Comments
