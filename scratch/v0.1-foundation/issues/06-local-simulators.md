# Ticket 06: Offline Behavioral Policy Simulators (`crates/polyscript-sim`)

Status: done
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

- 2026-12-02 (impl sub-agent): Implemented `crates/polyscript-sim` (pure Rust, no new deps; `cel-interpreter` not used because external crates were out of scope, so `src/cel.rs` is a hand-rolled bounded-depth CEL subset).
  - Public API: `evaluate_vector(&PolicyBundle, &ConformanceVector) -> SimResult` and `evaluate_suite(&PolicyBundle, &ConformanceSuite) -> SuiteReport`. `SimResult` carries `decision`, `passed`, `matched_artifacts` (e.g. `aws:<scp>#<Sid>@<target>`, `azure:<assignment>#<member>`, `gcp:<orgpol>#<constraint>`), `unsimulated`, and a step-by-step `trace`; `failure_report()` renders a surgical explanation.
  - Fail-closed: unknown IAM operators, unmodelled Azure built-in GUIDs / `count` / ARM template expressions, unknown GCP managed constraints, and CEL runtime errors land in `unsimulated` and fail the vector rather than being guessed.
  - Modules: `time.rs` (RFC 3339 with offsets/fractions), `aws.rs` (SCP/RCP along the path, FullAWSAccess assumed per level, Action/NotAction/Resource/Principal, full condition-operator matrix incl. IfExists / ForAnyValue / ForAllValues / Null / Date* / Numeric*), `azure.rs` (assignments + initiatives + exemptions with expiry, policyRule engine, `[*]` aliases, 4 Golden built-ins), `gcp.rs` (effective-policy resolution with inherit/reset, conditional rules on `request.time`, `gcp.resourceLocations` `in:` groups, `storage.publicAccessPrevention`, `storage.uniformBucketLevelAccess`, custom CEL constraints).
  - Verified: `cargo clippy -p polyscript-sim --all-targets -- -D warnings` clean; `cargo test -p polyscript-sim` 42/42 (24 unit + 18 integration); `cargo check -p polyscript-sim --target wasm32-unknown-unknown` clean; `arch_guardrails` 6/6. Full `make verify` not run (other crates were mid-edit by parallel tickets).
  - **Conformance: 59/62 against the unmodified Golden bundles.** The 3 failures are fixture inconsistencies, not simulator bugs. Each assumes an AWS sandbox-OU waiver that the paired golden `spec.json` does not declare (goldens 01/03/04 have no `sandbox` scope and no waivers):
    - `restrict_regions/aws-allow-waived-sandbox-before-expiry`: golden 01 root SCP `RestrictRegionsGlobal` correctly denies ap-southeast-1 for `SandboxDev`.
    - `require_tags_on_create/aws-deny-waived-untagged-after-expiry`: golden 03 attaches its SCP only to `ou-ab12-prod0001`, so nothing applies on `r-ab12 > ou-ab12-sand0002`.
    - `require_cmk_encryption/aws-deny-waived-sandbox-after-expiry`: same as above for golden 04.
    `tests/conformance_oracle.rs` pins exactly these 3 in `KNOWN_FIXTURE_GAPS` (each must be a pure decision mismatch with nothing unsimulated) and fails if any other vector fails or if a listed gap starts passing. Follow-up (owner of ticket 04 / goldens): either add a sandbox scope + waiver to goldens 01/03/04 and regenerate, or rescope those 3 vectors. Then delete the entries.
