# Ticket 03: Live Upstream Schema Fetcher & Conformance Validator

Status: ready
Wave: 0
Label: foundation
Depends on: 02
Owns: `crates/polyscript-schemas/**`, `schemas/snapshots/**`, `Makefile` (`schemas-live` target)

## Objective

Implement `crates/polyscript-schemas` per ADR 0003: fetch live upstream cloud schemas listed in `schemas/sources.toml`, normalize them into a compact `SchemaPack` (`schemas/snapshots/schema-pack.v1.json`) with SHA-256 digests and fetch timestamps, and provide pure validation routines used by `polyscript-core`'s Stage 5 Live-Schema Gate.

## Contract Details

- **AWS SAR fetcher:** Fetch live JSON from AWS Service Authorization Reference (`https://servicereference.us-east-1.amazonaws.com/`) for all configured services; normalize into `service -> { actions[], condition_keys[], global_condition_keys[] }` plus RCP supported-service/condition table.
- **Azure catalog fetcher:** Fetch live built-in policy JSONs from `Azure/azure-policy` raw GitHub URLs (extracting real built-in GUIDs, parameter schemas, and `field` aliases) + normalized ARM alias registry.
- **GCP catalog fetcher:** Normalize managed Org Policy constraints (boolean/list names + allowed value formats) and Custom Org Policy supported resource types & field schemas.
- **Caching & Lock:** Write `schemas/snapshots/schema-pack.v1.json` + `schemas/snapshots/schemas.lock.json`.
- **Hard failure:** Fetching a broken/unreachable upstream or missing an expected required service returns a clear operating error (never a silent empty schema!).
- Wire `make schemas-live` to run live fetch + verify against existing snapshots/policies.

## Acceptance Criteria

- [ ] `cargo test -p polyscript-schemas` verifies parser/normalizer logic offline with mock HTTP fixtures.
- [ ] `make schemas-live` successfully fetches real AWS SAR + Azure built-in policies and writes `schemas/snapshots/schema-pack.v1.json`.
- [ ] Validation helpers reject unknown AWS actions/condition keys, unknown Azure GUIDs/aliases, and unknown GCP constraints with structured `E_SCHEMA_DRIFT` errors.
- [ ] `make verify` remains 100% offline using the checked-in `schemas/snapshots/schema-pack.v1.json`.

## Verify

```bash
cargo test -p polyscript-schemas && make schemas-live && make verify
```

## Comments
