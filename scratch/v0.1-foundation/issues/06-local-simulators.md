# Ticket 06: Offline Behavioral Policy Simulators (`crates/polyscript-sim`)

Status: ready
Wave: 1
Label: simulator
Depends on: 02, 04
Owns: `crates/polyscript-sim/**`

## Objective

Build the pure, Sans-IO offline policy evaluation engine (`crates/polyscript-sim`) that executes `ConformanceVector` test cases directly against the cloud-native policy objects inside a `PolicyBundle`.

## Contract Details

Implement 3 faithful evaluators (pure Rust, WASM-compatible, zero IO):
1. **AWS IAM/SCP/RCP Evaluator:**
   - Evaluates SCP & RCP documents attached along the org path (Root → OU → Account) using AWS's exact explicit-Deny / implicit-Deny / Allow intersection semantics.
   - Supports wildcard action matching (`s3:*`, `ec2:Run*`), `NotAction`, `Resource`, `Principal`/`NotPrincipal` (for RCP), and core IAM Condition operators (`StringEquals`, `StringNotEquals`, `StringLike`, `StringNotLike`, `ArnLike`, `ArnNotLike`, `Bool`, `Null`, `ForAnyValue:*`, `ForAllValues:*`).
2. **Azure ARM Policy Evaluator:**
   - Evaluates custom ARM `policyRule` trees (`allOf`, `anyOf`, `not`, `field`, `equals`, `notEquals`, `in`, `notIn`, `like`, `exists`, `contains`) against simulated ARM resource payloads, plus built-in policy simulation hooks for the Golden 5 built-in GUIDs, plus active `PolicyExemption` checking against `now_utc`.
3. **GCP Org Policy + CEL Evaluator:**
   - Evaluates managed boolean constraints (`enforce: true/false`), managed list constraints (`allowAll`, `denyAll`, `allowedValues`, `deniedValues` with `in:` prefix matching), and Custom Org Policy **CEL** expressions (using a pure-Rust CEL crate such as `cel-interpreter` that compiles for `wasm32-unknown-unknown`) against simulated GCP resource JSON.

## Acceptance Criteria

- [ ] `polyscript-sim` passes all hand-authored unit tests and executes `conformance/*.json` fixtures against sample `PolicyBundle`s.
- [ ] Compiles cleanly for `wasm32-unknown-unknown` (no IO/wall-clock dependencies; verified by `arch_guardrails.rs`).
- [ ] Returns rich failure traces (which SCP statement / Azure rule / GCP constraint matched and why) so agents get surgical failure messages.

## Verify

```bash
cargo test -p polyscript-sim && make verify
```

## Comments
