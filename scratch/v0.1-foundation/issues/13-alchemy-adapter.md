# Ticket 13: Alchemy.run Effect Adapter (`@polyscript/alchemy`)

Status: done
Wave: 3
Label: adapter
Depends on: 02, 04
Owns: `packages/alchemy/**`

## Objective

Implement `@polyscript/alchemy`, a thin Effect-native Alchemy.run module that consumes `PolicyBundle` JSON and provisions the AWS, Azure, and GCP governance resources—including typed custom Effect resource handlers for org-policy APIs that Alchemy does not natively wrap yet—verified offline via mock Effect `Layer`s.

## Contract Details

- Export `PolyscriptGuardrails(bundle: PolicyBundle)` returning an Effect program composable inside any `Alchemy.Stack`.
- Use native `@alchemy.run/*` resources where available and define clean, typed custom Alchemy/Effect resources behind a provider `Context.Tag` service interface for missing org-governance endpoints (e.g., AWS RCPs, Azure MG Policy Exemptions, GCP Custom Org Policies), documenting each in an explicit adapter capability table.
- Zero policy lowering or SCP packing logic—consume `PolicyBundle` verbatim via generated types from ticket `02`.
- Build an offline **Effect Mock Layer** test suite that executes the real Alchemy Effect stack in-process against the Golden 5 `PolicyBundle`s and asserts 1:1 parity of resource IDs, dependency order, and payloads.

## Acceptance Criteria

- [ ] `bunx tsc --noEmit` passes strictly against real `alchemy` and `effect` types.
- [ ] `bun test packages/alchemy` runs the Effect Mock `Layer` parity suite offline in < 2s.
- [ ] Integrated into `scripts/verify.sh`.

## Verify

```bash
bun test packages/alchemy && make verify
```

## Comments

- 2026-12-02 (impl agent): Implemented `@polyscript/alchemy` against installed `alchemy@2.0.0-beta.87` + `effect@4.2.0`.
  - `src/providers.ts`: `AwsGovernanceDriver` / `AzureGovernanceDriver` / `GcpGovernanceDriver` (`Context.Service`), typed `createOrUpdate*` + `delete`, `GovernanceDriverError` (`Data.TaggedError`), `PolyscriptGovernanceLayer`, and `makeRecordingGovernanceLayer()`. The recording mock captures operation order, `StableLogicalId`s, dependency edges, and exact payloads. It also rejects any child whose parent physical ID is not live.
  - `src/guardrails.ts`: `PolyscriptGuardrails` / `AwsGuardrails` / `AzureGuardrails` / `GcpGuardrails`, plus `planPolyscriptGuardrails`. The whole bundle is integrity-checked first: dangling or duplicate IDs, wrong `schemaVersion`, and a `custom.*` GCP constraint missing from the bundle each fail closed with `PolicyBundleIntegrityError` before any driver call. Resources are then provisioned in topological order. Error channel = `GovernanceDriverError | PolicyBundleIntegrityError`.
  - `src/capabilities.ts`: `ALCHEMY_CAPABILITY_TABLE`. All 9 kinds are `custom-effect-resource`, because the installed alchemy has no AWS Organizations, Azure Policy, or GCP Org Policy resources.
  - `src/alchemy.ts`: 9 custom resources made with `Resource<...>("Polyscript.*")`, `PolyscriptGuardrailProviders()` (`Provider.effect` → drivers), and `AlchemyPolyscriptGuardrails(bundle)`, which declares the bundle inside a Stack and wires each parent's `physicalId` Output into its children.
  - Tests: 38 pass, about 0.6s offline. They cover Golden 5 parity through the direct mock Layer and through Alchemy's real `Plan.make` + `apply` with `inMemoryState`, including destroy ordering with children deleted first, plus typed-error and integrity cases. `tsc --noEmit` is clean.
  - `scripts/verify.sh` already runs `bun test packages`, which picks up this suite. `verify.sh` was not edited.
