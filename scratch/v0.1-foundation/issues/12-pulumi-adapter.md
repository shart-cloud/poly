# Ticket 12: Pulumi TypeScript Adapter (`@polyscript/pulumi`)

Status: ready
Wave: 3
Label: adapter
Depends on: 02, 04
Owns: `packages/pulumi/**`

## Objective

Implement `@polyscript/pulumi`, a thin Pulumi TypeScript `ComponentResource` runtime driver that consumes `PolicyBundle` JSON and instantiates the corresponding AWS, Azure, and GCP governance resources, verified offline via `tsc --strict` and `pulumi.runtime.setMocks`.

## Contract Details

- Export `PolyscriptGuardrails` (extends `pulumi.ComponentResource`) taking `(name, bundle: PolicyBundle, opts?)` plus per-cloud sub-components (`AwsGuardrails`, `AzureGuardrails`, `GcpGuardrails`).
- Use `StableLogicalId` as the Pulumi resource `name` for 100% state stability across runs.
- Zero policy lowering or SCP packing logic in TypeScript—consume `PolicyBundle` verbatim using generated types from ticket `02`.
- Build an offline mock parity test suite using `pulumi.runtime.setMocks(...)` that runs real Pulumi execution against the Golden 5 `PolicyBundle`s and asserts every registered resource type, logical name, and input payload matches `PolicyBundle` 1:1.

## Acceptance Criteria

- [ ] `bunx tsc --noEmit` passes strictly against real `@pulumi/pulumi`, `@pulumi/aws`, `@pulumi/azure-native`, `@pulumi/gcp` types.
- [ ] `bun test packages/pulumi` executes full `pulumi.runtime.setMocks` parity checks offline in < 3s.
- [ ] Integrated into `scripts/verify.sh`.

## Verify

```bash
bun test packages/pulumi && make verify
```

## Comments
