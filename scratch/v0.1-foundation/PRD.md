# PRD: Polyscript v0.1 Foundation (Preventive Guardrail Compiler)

Status: **Active**
Milestone: `v0.1-foundation`
Authoritative Spec: `SPEC.md`

## Goal

Ship a working, end-to-end **preventive multi-cloud policy compiler** covering the **Golden 5 controls** (`restrict_regions`, `block_public_storage`, `require_tags_on_create`, `require_cmk_encryption`, `protect_audit_logging`) + native `EscapeHatch` blocks across:
- **Clouds:** AWS (SCP + RCP), Azure (Azure Policy + Initiatives + Exemptions), GCP (Managed Org Policy + Custom Org Policy CEL).
- **IaC Drivers:** Terraform/OpenTofu (`*.tf.json`), Pulumi (`@polyscript/pulumi`), Alchemy.run (`@polyscript/alchemy`).
- **Targets:** Native CLI binary (`polyscript`) and WebAssembly bridge (`polyscript-wasm`).

## Execution Wave DAG

```text
Wave 0 (Foundation & Contracts):
  01 (done) -> 02 (IR + TS codegen) -> 03 (Live Schema Fetcher) -> 04 (Golden 5 Oracles & Conformance Vectors)

Wave 1 (Frontend & Local Simulators — parallel after 02/04):
  05 (TS Fluent DSL)          [depends on: 02]
  06 (Offline Simulators)     [depends on: 02, 04]

Wave 2 (Sans-IO Core Compiler & Cloud Lowering):
  07 (Core Pipeline, Honesty Pass, Live-Schema Gate) [depends on: 02, 03]
    ├── 08 (AWS Lowering + Break-Glass + Sticky ≤5120B Packer) [depends on: 04, 06, 07]
    ├── 09 (Azure Lowering + Built-in GUIDs + Initiatives)     [depends on: 04, 06, 07]
    └── 10 (GCP Lowering + Conflict Merger + Custom CEL)       [depends on: 04, 06, 07]

Wave 3 (Thin IaC Adapters, CLI, WASM — all parallel after 02/08..10):
  11 (Terraform *.tf.json Emitter + offline tofu validate) [depends on: 02, 04]
  12 (Pulumi Adapter + runtime.setMocks parity suite)      [depends on: 02, 04]
  13 (Alchemy.run Effect Adapter + mock Layer parity)      [depends on: 02, 04]
  14 (CLI Shell + Live Schema Wiring + WASM Bridge)        [depends on: 03, 05, 08, 09, 10, 11]
```

## Definition of Done (v0.1)

1. `make verify` passes 100% offline in < 10 seconds across Rust, WASM, Bun/TS, simulators, Terraform validate, Pulumi mocks, and Alchemy Effect mocks.
2. `make schemas-live` fetches live upstream cloud schemas and validates all Golden 5 lowered outputs with zero `E_SCHEMA_DRIFT` errors.
3. Every Golden 5 control passes behavioral `allow`, `deny`, `break-glass`, and `waiver-expiry` ConformanceVectors in `polyscript-sim`.
4. `polyscript-wasm` compiles cleanly for `wasm32-unknown-unknown` and exports `compile()` + `simulate()`.
