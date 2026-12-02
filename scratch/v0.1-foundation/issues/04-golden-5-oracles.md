# Ticket 04: Golden 5 End-to-End Oracles & Behavioral Conformance Vectors

Status: done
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

- [x] Every fixture `PolicySpec` deserializes strictly against `polyscript-ir::PolicySpec`.
- [x] Every `ConformanceVector` file validates against `conformance` schema and covers all 3 clouds where supported.
- [ ] Add an executable guardrail test in `arch_guardrails.rs` asserting every `ControlIntent` has a matching `conformance/<control>.json` file. _(Parent agent owns `crates/` and will wire this up alongside `make verify`.)_

## Verify

```bash
make verify
```

## Comments

- **2026-12-02**: Authored all 5 Golden fixture directories under `tests/golden/01-restrict-regions` through `05-org-edge-cases` (15 JSON files + 5 `README.md`s) and all 5 behavioral conformance suites under `conformance/` (62 total vectors across `restrict_regions`, `block_public_storage`, `require_tags_on_create`, `require_cmk_encryption`, and `protect_audit_logging`).
- Verified all 20 JSON files with strict recursive JSON Schema validation against `policy-spec.v1.schema.json`, `policy-bundle.v1.schema.json`, and `conformance.v1.schema.json` (enforcing `additionalProperties: false`), exact AWS SCP/RCP `byteLen === Buffer.byteLength(documentJson)` (`<= 5120`), break-glass `ArnNotLike` presence on every SCP `Deny`, and 100% live-symbol verification against `schemas/snapshots/schema-pack.v1.json` (AWS SAR/RCP actions & condition keys, Azure built-in GUIDs/parameters/ARM aliases, GCP managed constraints & Custom Org Policy CEL resource types/methods/fields).
- `05-org-edge-cases/spec-scp-overflow.json` includes 48 non-coalesceable verified SAR statements totaling 22,814 minified bytes (> 4 x 5,120 = 20,480) to trigger `E_AWS_SCP_BUDGET_EXCEEDED` cleanly without schema drift.
- Handing off to parent agent to add the `arch_guardrails.rs` conformance-coverage test and run `make verify`.
