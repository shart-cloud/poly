# ADR 0003: Live Upstream Schema Gate

Status: Accepted
Date: 2026-12-02

## Context

Cloud policy engines change frequently (new AWS RCP-supported services, renamed IAM condition keys, deprecated Azure Policy aliases or built-in GUIDs, new GCP Custom Org Policy resource schemas), and both humans and LLMs frequently hallucinate invalid actions, condition keys, or ARM property paths. Catching these errors only at `terraform apply` time in a live organization is slow and risky.

## Decision

- `crates/polyscript-schemas` fetches live upstream cloud and IaC truth documents declared in `schemas/sources.toml` (AWS Service Authorization Reference, Azure Policy built-in catalog and aliases, GCP Org Policy managed/custom schemas, and IaC provider schemas) and normalizes them into a content-addressed **`SchemaPack` (`schema-pack.v1`)**.
- During compilation, `polyscript-core` executes a mandatory **Schema Conformance Gate** verifying every lowered AWS action/condition key, Azure built-in GUID/alias, and GCP managed constraint/CEL expression against the active `SchemaPack`.
- Any mismatch **hard-fails compilation** with structured diagnostic `E_SCHEMA_DRIFT` identifying the offending policy, cloud target, and mismatched symbol.
- `--live-schemas` (and `make schemas-live` in scheduled CI) fetches fresh upstream documents and fails loudly on platform drift.
- The offline developer/agent inner loop (`make verify`) uses the locally cached normalized `SchemaPack` snapshot under `schemas/snapshots/` so verification stays deterministic and under 10 seconds.

## Consequences

- Hallucinated IAM actions, condition keys, Azure GUIDs/aliases, or GCP constraints cannot compile.
- Upstream cloud changes surface immediately in CI drift checks with surgical diagnostics rather than failing during deployment.
- Every `PolicyBundle` records the exact `SchemaPack` digest and fetch timestamps used to validate it.
