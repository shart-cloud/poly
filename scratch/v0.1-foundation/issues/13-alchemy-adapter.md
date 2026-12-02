# Ticket 13: Alchemy.run Effect Adapter (`@polyscript/alchemy`)

Status: ready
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
