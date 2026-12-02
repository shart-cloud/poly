# Triage Labels & Ticket Statuses

## Ticket `Status:` values

- `ready` — Dependencies are defined; ready to be picked up once `Depends on:` tickets are `done`.
- `in-progress` — Actively claimed by an agent or human.
- `blocked` — Waiting on a human decision, external schema clarification, or upstream bug (explain blocker in `## Comments`).
- `review` — Implementation & `make verify` pass; awaiting human review (e.g., golden snapshot approval).
- `done` — Verified and landed on `main`.

## Priority / Role Labels

- `foundation` — Contracts, schemas, architecture guardrails, or factory tooling.
- `compiler` — Sans-IO IR passes, lowering, optimization, or live-schema gate.
- `simulator` — Offline behavioral evaluators and `conformance/` test vectors.
- `adapter` — DSL frontend or IaC emitters/drivers (Terraform, Pulumi, Alchemy, WASM).
- `drift` — Upstream cloud/IaC schema breakage surfaced by `make schemas-live`.
