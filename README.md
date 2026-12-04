# Poly

[![CI](https://github.com/shart-cloud/poly/actions/workflows/ci.yml/badge.svg)](https://github.com/shart-cloud/poly/actions/workflows/ci.yml)
[![Playground](https://img.shields.io/badge/playground-shart.cloud%2Fpoly-0ea5e9)](https://shart.cloud/poly)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Cloud-agnostic preventive policy compiler for AWS, Azure, and GCP.**

Write organizational guardrails once in strongly-typed TypeScript (`@poly/dsl` & `@poly/packs`), compile them deterministically through a pure Sans-IO Rust + WebAssembly core against live-fetched upstream cloud schemas, simulate behavioral conformance offline, and emit native IaC for **Terraform/OpenTofu**, **Pulumi**, or **Alchemy.run**.

> **Live playground:** Try all 10 controls, `@poly/packs` FINOS CCC baseline, Terraform emission, and 119 live-simulated vectors right in your browser at **[shart.cloud/poly](https://shart.cloud/poly)** — no install, no backend.

```text
@poly/dsl + @poly/packs (TypeScript)
        │  policy-spec.v1.json
        ▼
poly-core (Sans-IO Rust / WASM) ◄── live upstream SchemaPack (AWS SAR, Azure, GCP)
        │  policy-bundle.v1.json + coverage-report.v1.json + policy.lock.json
        ├──────────────────┬──────────────────┬───────────────────┐
        ▼                  ▼                  ▼                   ▼
   poly-emit-tf       @poly/pulumi      @poly/alchemy        poly-sim (offline
  (*.tf.json /       (Pulumi native     (Effect v4 +        AWS/Azure/GCP/CEL
   OpenTofu)          ComponentResource) Alchemy v2)         conformance sim)
```

## Key Properties

- **Preventive & Fail-Closed ([ADR 0004](docs/adr/0004-fail-closed-preventive-honesty-and-coverage.md)):** Every control is classified per cloud (`preventive_full`, `preventive_partial`, or `unsupported`). Partial enforcement requires explicit opt-in (`onPartial: "allow_with_warning"`), unsupported controls fail closed unless explicitly skipped or overridden via `.escapeHatch(...)`, and `mode: "audit"` fails closed.
- **Live Upstream Schema Gate ([ADR 0003](docs/adr/0003-live-upstream-schema-gate.md)):** Every emitted AWS action/condition key, Azure built-in GUID/alias, and GCP constraint/CEL field is validated against a lockfile-pinned snapshot fetched from live AWS Service Authorization Reference, `Azure/azure-policy`, and GCP Org Policy catalogs (`make schemas-live`). Any mismatch fails compilation with `E_SCHEMA_DRIFT`.
- **Break-Glass & Time-Bound Waivers:** Every AWS SCP `Deny` statement is statically asserted to exclude `org.breakGlass.awsPrincipalArns` (anti-lockout). Time-bound waivers evaluate deterministically against an injected UTC clock (`--now`) and fail closed with `E_WAIVER_EXPIRED` when expired. *Operational security:* a wildcard break-glass ARN such as `arn:aws:iam::*:role/OrgBreakGlass*` is only as strong as control over who can create matching roles. Restrict `iam:CreateRole` / `iam:AttachRolePolicy` (and `iam:PutRolePolicy`) on `role/OrgBreakGlass*` to your break-glass administrators, e.g. via an IAM permission boundary or a dedicated escape-hatch SCP, so member accounts cannot mint a matching role name and bypass every Deny.
- **Sticky AWS SCP Packing & Azure Initiatives:** Automatically coalesces AWS SCP statements into deterministic `<= 5,120`-byte slots pinned in `policy.lock.json`, bundles co-scoped Azure policies into Initiatives (`<= 24`-char Management Group assignment names with member-level `policyDefinitionReferenceIds` exemptions), and enforces GCP hierarchy region-widening & constraint conflict merging.
- **Pure Sans-IO Core + Browser Playground ([ADR 0001](docs/adr/0001-sans-io-rust-wasm-core.md)):** The exact same Rust compiler and simulator run natively in the `poly` CLI and in-browser via `poly-wasm` (`@poly/playground`).

## Preventive Control Catalog (10 Controls)

| Control | AWS (`poly-core`) | Azure (`poly-core`) | GCP (`poly-core`) |
|---|---|---|---|
| `restrict_regions` | SCP `aws:RequestedRegion` (global service carveout) | Built-in `Allowed locations` | Managed `gcp.resourceLocations` (hierarchy clamping) |
| `block_public_storage` | SCP S3 Block Public Access + optional org-perimeter RCP | Built-in `Storage accounts should disable public network access` | Managed `storage.publicAccessPrevention` |
| `require_tags_on_create` | SCP `aws:RequestTag` | Built-in `Require a tag` / `Require a tag and its value` | `unsupported` (fail-closed / explicit skip) |
| `require_cmk_encryption` | SCP KMS encryption enforcement on creation/write APIs | Custom Deny (`encryption.keySource == Microsoft.Keyvault`) | Custom Org Policy CEL (GCS Bucket, Cloud SQL) |
| `protect_audit_logging` | SCP `cloudtrail:*` + `logs:Delete{LogGroup,RetentionPolicy}` | Custom Deny (`diagnosticSettings` / `ActivityLogAlerts`) | Custom Org Policy CEL (`logging/LogSink`) |
| `require_tls_in_transit` | SCP `aws:SecureTransport` + `s3:TlsVersion` + optional RCP | Custom Deny (`supportsHttpsTrafficOnly` + `minimumTlsVersion`) | Custom Org Policy CEL (`sqladmin/Instance` `requireSsl`) |
| `block_public_network` | SCP `ec2:{Create,Attach}InternetGateway` + `{Allocate,Associate}Address` | Built-in `Network interfaces should not have public IPs` | Managed `compute.vmExternalIpAccess` (`denyAll`) + `sql.restrictPublicIp` |
| `restrict_static_credentials` | SCP root `ArnLike` (`arn:aws:iam::*:root`) + `iam:CreateAccessKey` | Custom Deny (`allowSharedKeyAccess`) | Managed `iam.disableServiceAccountKeyCreation` |
| `restrict_services` | SCP `Action` (deny-list) or `NotAction` (allow-list), SAR-gated | Custom Deny on `type` (`in` / `notIn` / `like`) | Managed `gcp.restrictServiceUsage` |
| `enforce_data_perimeter` | RCP `aws:PrincipalOrgID` (`PrincipalIsAWSService` safe) + TLS RCP | Custom Deny (`publicNetworkAccess` + `allowBlobPublicAccess`) | Managed `iam.allowedPolicyMemberDomains` |

## Quickstart

```ts
import { defineOrg, definePolicySet } from "@poly/dsl";
import { finosCccBaseline, withScopeWaiver } from "@poly/packs";

const org = defineOrg({
  awsOrgId: "o-org1234567",
  breakGlass: { awsPrincipalArns: ["arn:aws:iam::*:role/OrgBreakGlass*"] },
  scopes: {
    root: {
      aws: [{ kind: "root", id: "r-ab12" }],
      azure: [{ kind: "management_group", id: "mg-root" }],
      gcp: [{ kind: "organization", id: "organizations/123456789" }],
    },
    sandbox: {
      parent: "root",
      aws: [{ kind: "ou", id: "ou-ab12-sand0002" }],
      azure: [{ kind: "management_group", id: "mg-sandbox" }],
      gcp: [{ kind: "folder", id: "folders/111222333" }],
    },
  },
});

const baseline = withScopeWaiver(
  finosCccBaseline({
    scope: org.scopes.root,
    regions: ["us-east-1", "us-west-2", "eu-west-1"],
    allowedDomains: ["C03abc123"],
    deniedServices: ["relational_database"],
  }),
  org.scopes.sandbox,
  { owner: "platform-security", reason: "Sandbox testing window", until: "2027-06-01T00:00:00Z" },
);

export default definePolicySet({ org, policies: baseline.policies });
```

Compile, simulate, diff, check, import legacy SCPs, and emit Terraform via the `poly` CLI (prebuilt Linux x86_64 and macOS arm64 binaries are attached to each [GitHub Release](https://github.com/shart-cloud/poly/releases); `cargo run -p poly-cli --` works from source):

```bash
# Compile TypeScript policies -> PolicyBundle + CoverageReport + Terraform JSON
poly compile policies.ts --now 2026-12-02T00:00:00Z --emit tf --out ./dist

# Run offline behavioral conformance vectors against a compiled bundle
poly simulate ./dist/policy-bundle.v1.json conformance/block_public_storage.json

# Semantic PolicyBundle diff (SCP/RCP statements + byte budgets, Azure Initiatives, GCP org policies)
# plus behavioral ALLOW <-> DENY flips across the conformance suites (text | markdown | json)
poly diff old/policy-bundle.v1.json new/policy-bundle.v1.json --suite conformance --format markdown

# Day-2 health check: waivers expiring within 30 days + AWS SCP/RCP byte-budget headroom (--strict to fail CI)
poly check policies.ts --now 2026-12-02T00:00:00Z --warn-expiring-days 30

# Audit legacy AWS SCP/RCP JSON (byte budgets, break-glass, SAR drift) and scaffold @poly/dsl TypeScript
poly import legacy-scps/ --out migrated.ts --format markdown

# Launch the interactive browser WASM playground (12 presets, 119 live conformance vectors)
make playground
```

## Repository Layout

| Path | Description |
|---|---|
| `crates/poly-ir` | Canonical Rust IR (`PolicySpec`, `PolicyBundle`, `SchemaPack`, `CoverageReport`, `Diagnostic`) & JSON Schema exporter (`poly-ir-gen`) |
| `crates/poly-schemas` | Live upstream schema fetcher (`poly-schemas-fetch` / `make schemas-live`) |
| `crates/poly-core` | Pure Sans-IO 6-pass compiler (validate, waivers, honesty matrix, AWS/Azure/GCP lowering, sticky SCP packer, live schema gate) |
| `crates/poly-sim` | Pure Sans-IO offline AWS IAM/SCP/RCP, Azure Policy, GCP Org Policy, and CEL conformance simulator |
| `crates/poly-emit-tf` | Deterministic Terraform / OpenTofu JSON (`*.tf.json`) emitter consuming `PolicyBundle` only |
| `crates/poly-wasm` | `wasm-bindgen` browser bridge for `@poly/playground` |
| `crates/poly-cli` | `poly` CLI binary (`compile`, `simulate`, `diff`, `check`, `import`, `coverage`, `schemas fetch`) + executable architecture guardrails |
| `packages/dsl` | `@poly/dsl` — strongly-typed fluent TypeScript DSL with branded `ScopeHandle<K>` and call-site `sourceSpan` |
| `packages/packs` | `@poly/packs` — composable FINOS CCC & CIS Cloud Foundations preventive baselines |
| `packages/pulumi` | `@poly/pulumi` — Pulumi `PolyGuardrails` `ComponentResource` adapter |
| `packages/alchemy` | `@poly/alchemy` — Alchemy.run v2 / Effect v4 provider adapter |
| `packages/playground` | `@poly/playground` — zero-backend interactive WASM browser playground |

## Verification

```bash
bun install
make verify          # Clippy, Rust tests + guardrails, wasm32 check, codegen drift, tsc, Bun tests, offline tofu validate
make verify-tf       # Offline OpenTofu validate across all 20 compiled AWS/Azure/GCP roots (0 errors, 0 warnings)
make schemas-live    # Refresh live upstream AWS/Azure/GCP SchemaPack & lockfile
make codegen         # Regenerate JSON Schemas & TypeScript IR types from poly-ir
```

See [SPEC.md](SPEC.md), [CONTEXT.md](CONTEXT.md), and [docs/adr/](docs/adr/) for full architecture and design decisions.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
