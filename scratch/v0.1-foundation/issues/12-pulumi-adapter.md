# Ticket 12: Pulumi TypeScript Adapter (`@polyscript/pulumi`)

Status: done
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

- 2026-12-02 (impl agent): Done.
  - Files: `packages/pulumi/src/{index,aws,azure,gcp,load,internal}.ts`, `src/index.test.ts`. No dependency, lockfile, or `scripts/verify.sh` edits.
  - `PolyscriptGuardrails` composes `AwsGuardrails` / `AzureGuardrails` / `GcpGuardrails` (named `<name>-aws|-azure|-gcp`). Every bundle object becomes one resource named by its `logicalId`. Each component exposes logicalId-keyed resource maps.
  - Mapping is format adaptation only, with no lowering:
    - Azure: bare `scopeId` → `/providers/Microsoft.Management/managementGroups/<id>`; `managementGroupId` is normalized to the bare MG name; `policyRef` resolves to the builtin ID or the custom/initiative resource `.id`; exemptions link to the assignment `.id` and carry `metadata.polyscriptWaiverId`.
    - GCP: `CustomConstraint.name` uses the short name (`custom.x`); org policy `name` = `{parentTarget}/policies/{constraint without "constraints/"}`; rule booleans → `"TRUE"`/`"FALSE"`; empty `allowedValues`/`deniedValues` are omitted (no `values` block); `conditionCel` → `condition.expression`; `dependsOn` points at the bundle custom constraint whose short name matches.
  - `loadPolicyBundle(jsonOrObj)` validates the structure, enums, and `schemaVersion`. It also rejects dangling cross-refs, attachment policyType mismatches, nested initiatives, and duplicate StableLogicalIds bundle-wide, throwing `PolicyBundleError` with a list of issues. `PolyscriptGuardrails` runs it first, so an invalid bundle fails closed before any resource is declared.
  - Tests: 31 pass in ~1.3s using `pulumi.runtime.setMocks`. Every golden (01–05) gets a 1:1 type/name/inputs parity check against an independent oracle, plus checks on per-type counts, URN/parent hierarchy, determinism, and non-mutation of the input. The `dependsOn` ordering check uses a delayed mock; I confirmed by mutation that it fails without `dependsOn`. There are also validator negative cases.
  - Notes: the azure-native SDK injects `assignmentScopeValidation: "Default"` on exemptions, and the oracle accounts for it. Imports use deep provider subpaths (`@pulumi/aws/organizations`, and so on), which cuts about 0.6s of load time. `scripts/verify.sh` already covers this package via `bun run typecheck` and `bun test packages`.
  - Upstream concern for compiler owners: Azure limits MG-scope assignment names to 24 chars, but golden names like `ps-restrict-regions-prod-us-eu` (30 chars) exceed that. The adapter passes them through verbatim, so the length limit should be enforced in core or the schema gate.
