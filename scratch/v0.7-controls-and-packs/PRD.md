# PRD: Poly v0.7 — Control Catalog Expansion, High-Value Compliance Packs & Semantic Polish

Status: **Done**
Milestone: `v0.7-controls-and-packs`

## Goal

Expand Poly's portable preventive control catalog from 10 to **13 controls** (live-schema-verified via `make schemas-live`) and ship **5 practical, widely adopted compliance and security baselines** in `@poly/packs` beyond FINOS & CIS:

1. **`v0.7-01` — 3 New Preventive Controls (`protect_kms_keys`, `require_imdsv2`, `harden_compute_runtime`) + Simulator + Conformance Suites + Azure Scope+Principal Waiver Honesty:**
   - `protect_kms_keys`: AWS SCP (`kms:ScheduleKeyDeletion`, `kms:DisableKey`, `kms:DisableKeyRotation`, optional `kms:PutKeyPolicy`), Azure built-in `0b60c0b2-2dc2-4e1c-b5c9-abbed971de53` (`effect: Deny`, soft-delete + purge protection), GCP `constraints/cloudkms.disableBeforeDestroy`.
   - `require_imdsv2`: AWS SCP (`ec2:MetadataHttpTokens != "required"` on `ec2:RunInstances` & `ec2:ModifyInstanceMetadataOptions`, plus optional `ec2:MetadataHttpPutResponseHopLimit`); honestly `unsupported` on Azure & GCP (header-gated by platform default, ADR 0004).
   - `harden_compute_runtime`: AWS SCP (`ec2:CreateDefaultVpc`, `ec2:DisableSnapshotBlockPublicAccess`, `ec2:DisableEbsEncryptionByDefault`), Azure built-in `8405fdab-1faf-48aa-b702-999c9c172094` (`effect: Deny`, managed disks disable public network access/export), GCP (`constraints/compute.skipDefaultNetworkCreation`, `constraints/compute.requireShieldedVm`, `constraints/compute.disableSerialPortAccess`).
   - Emit `W_WAIVER_NOT_ENFORCEABLE` when an Azure waiver has both `scope` and `principal` (widening a principal-scoped waiver to the whole scope, matching GCP).
   - Add simulator support (`NumericGreaterThan` in `poly-sim/src/aws.rs`, built-in checks in `poly-sim/src/azure.rs`) and full conformance suites in `conformance/{protect_kms_keys,require_imdsv2,harden_compute_runtime}.json`.
2. **`v0.7-02` — `@poly/dsl` Control Builders, `__proto__` Safety Fix & 5 New `@poly/packs` Baselines:**
   - Add `controls.protectKmsKeys`, `controls.requireImdsv2`, and `controls.hardenComputeRuntime` to `@poly/dsl` + fix `__proto__` key handling in `canonicalizeJson` / `requireTagsOnCreate`.
   - Ship 5 high-value packs in `@poly/packs`:
     - `startupBaseline` — opinionated Day-1 Cloud Security Baseline (80/20 breach prevention without formal compliance overhead)
     - `soc2Baseline` — AICPA SOC 2 Type II (Trust Services Criteria CC6/CC7/CC8)
     - `pciDssBaseline` — PCI DSS v4.0 Cardholder Data Environment
     - `hipaaBaseline` — HIPAA Security Rule (ePHI Technical Safeguards)
     - `nist80053Baseline` — NIST SP 800-53 Rev. 5 (FedRAMP preventive subset)
3. **`v0.7-03` — Playground, Verification & Docs Integration:**
   - Register the 3 new conformance suites + add a `SOC 2` / `Startup` preset in `@poly/playground`, rebuild WASM, pass all 7 `make verify` gates, and update docs.

## Tickets
- [x] `v0.7-01`: Core lowering, simulator, 3 conformance suites, and Azure scope+principal waiver warning
- [x] `v0.7-02`: `@poly/dsl` builders + `__proto__` fix + 5 new `@poly/packs` baselines (`startup`, `soc2`, `pciDss`, `hipaa`, `nist80053`)
- [x] `v0.7-03`: Playground suites + preset, WASM rebuild, `make verify`, and commit/push
