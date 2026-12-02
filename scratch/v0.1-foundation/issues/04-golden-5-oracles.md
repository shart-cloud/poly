# Ticket 04: Golden 5 End-to-End Oracles & Behavioral Conformance Vectors

Status: ready
Wave: 0
Label: simulator
Depends on: 02, 03
Owns: `tests/golden/**`, `conformance/**`

## Objective

Hand-author the 5 realistic multi-cloud oracle fixtures (`PolicySpec` inputs + expected `PolicyBundle` & `CoverageReport` structures) and the cloud-agnostic behavioral `ConformanceVector` suite (`allow` / `deny` / `break-glass` / `waiver-expiry`) that downstream lowering, simulator, and adapter tickets build against.

## Contract Details

Create 5 fixture directories under `tests/golden/`:
1. `01-restrict-regions` — clean 1:1 multi-cloud baseline + nested scope region intersection on GCP.
2. `02-block-public-storage` — AWS SCP + RCP (`preventive_partial`), Azure built-in GUID (`preventive_full`), GCP managed boolean (`preventive_full`).
3. `03-require-tags-on-create` — exercises `preventive_partial` on AWS, `Deny` on Azure, and `unsupported` fail-closed error vs `onUnsupported = "skip"` on GCP.
4. `04-require-cmk-encryption` — exercises AWS KMS condition keys, Azure CMK policy, and GCP Custom Org Policy CEL expression.
5. `05-org-edge-cases` — break-glass exclusion, active waiver vs expired waiver (via injected `now_utc`), `mode = "audit"` rejection (`E_PREVENTIVE_ONLY`), conflicting GCP region allowlists (`E_GCP_CONSTRAINT_CONFLICT`), and deliberate AWS SCP > 5,120-byte overflow (`E_AWS_SCP_BUDGET_EXCEEDED`).

Create `conformance/<control-slug>.json` for every Golden 5 control containing positive (`allow`), negative (`deny`), break-glass (`allow`), and waiver-expiry (`allow` before / `deny` after) vectors across AWS, Azure, and GCP.

## Acceptance Criteria

- [ ] Every fixture `PolicySpec` deserializes strictly against `polyscript-ir::PolicySpec`.
- [ ] Every `ConformanceVector` file validates against `conformance` schema and covers all 3 clouds where supported.
- [ ] Add an executable guardrail test in `arch_guardrails.rs` asserting every `ControlIntent` has a matching `conformance/<control>.json` file.

## Verify

```bash
make verify
```

## Comments
