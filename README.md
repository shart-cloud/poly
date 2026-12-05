# Poly

[![CI](https://github.com/shart-cloud/poly/actions/workflows/ci.yml/badge.svg)](https://github.com/shart-cloud/poly/actions/workflows/ci.yml)
[![Playground](https://img.shields.io/badge/playground-shart.cloud%2Fpoly-0ea5e9)](https://shart.cloud/poly)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Cloud-agnostic preventive policy compiler for AWS, Azure, and GCP.**

Write organizational guardrails once in strongly-typed TypeScript (`@poly/dsl` & `@poly/packs`), compile them deterministically through a pure Sans-IO Rust + WebAssembly core against live-fetched upstream cloud schemas, simulate behavioral conformance offline, and emit native IaC for **Terraform/OpenTofu**, **Pulumi**, or **Alchemy.run**.

> **Live workbench:** Try all 13 controls, `@poly/packs` baselines (`startup`, `soc2`, `pciDss`, `hipaa`, `nist80053`, `cis`, `finosCcc`), Terraform emission, balanced SCP packing, live Check / Diff / Import workbench tabs, and 186 live-simulated vectors across 17 presets right in your browser at **[shart.cloud/poly](https://shart.cloud/poly)** — no install, no backend.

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
- **Live Upstream Schema Gate ([ADR 0003](docs/adr/0003-live-upstream-schema-gate.md)):** Every emitted AWS action and per-service condition key, Azure built-in GUID/alias, and GCP constraint is validated against a lockfile-pinned snapshot fetched from live AWS Service Authorization Reference, `Azure/azure-policy`, and GCP Org Policy catalogs (`make schemas-live`). GCP custom-constraint and `condition_cel` expressions are parsed and statically typechecked by a real Sans-IO CEL front end (`poly-ir::cel`: identifiers, methods/arity, types, resource fields). Any mismatch fails compilation with `E_SCHEMA_DRIFT`.
- **Break-Glass & Time-Bound Waivers:** Every AWS SCP `Deny` statement is statically asserted to exclude `org.breakGlass.awsPrincipalArns` (anti-lockout). A wildcard break-glass ARN such as `arn:aws:iam::*:role/OrgBreakGlass*` is only as strong as control over who can create matching roles, so set `breakGlass.protectAwsRoleCreation: true` to emit a `ProtectBreakGlassRoles` SCP denying `iam:*Role*` and permissions-boundary mutations on break-glass ARNs by everyone else. Time-bound waivers evaluate deterministically against an injected UTC clock (`--now`) and fail closed with `E_WAIVER_EXPIRED`; waivers a cloud cannot natively enforce (AWS RCPs, Azure principal-only, GCP principal/list-constraint/ancestor waivers) surface `W_WAIVER_NOT_ENFORCEABLE` instead of being silently dropped.
- **Sticky (or Balanced) AWS SCP Packing & Azure Initiatives:** Automatically coalesces AWS SCP statements into deterministic `<= 5,120`-byte slots pinned in `policy.lock.json` (`poly compile --balance` / `poly check --balance` spread dense baselines least-loaded-first for even headroom), bundles co-scoped Azure policies into Initiatives assigned at `management_group` or `subscription` scope (member-level `policyDefinitionReferenceIds` exemptions), and enforces GCP hierarchy region-widening & constraint conflict merging.
- **Pure Sans-IO Core + Browser Playground ([ADR 0001](docs/adr/0001-sans-io-rust-wasm-core.md)):** The exact same Rust compiler and simulator run natively in the `poly` CLI and in-browser via `poly-wasm` (`@poly/playground`).

## Preventive Control Catalog (13 Controls)

| Control | AWS (`poly-core`) | Azure (`poly-core`) | GCP (`poly-core`) |
|---|---|---|---|
| `restrict_regions` | SCP `aws:RequestedRegion` (global service carveout) | Built-in `Allowed locations` | Managed `gcp.resourceLocations` (hierarchy clamping) |
| `block_public_storage` | SCP S3 Block Public Access + `x-amz-grant-*` + optional org-perimeter RCP | Built-in `Storage accounts should disable public network access` | Managed `storage.publicAccessPrevention` |
| `require_tags_on_create` | SCP `aws:RequestTag` | Built-in `Require a tag` / type-scoped custom `Indexed` Deny | `unsupported` (fail-closed / explicit skip) |
| `require_cmk_encryption` | SCP KMS encryption enforcement on creation/write APIs | Custom Deny (`encryption.keySource == Microsoft.Keyvault`) | Custom Org Policy CEL (GCS Bucket, Cloud SQL) |
| `protect_audit_logging` | SCP `cloudtrail:*` + `logs:Delete{LogGroup,RetentionPolicy}` | Custom Deny (`diagnosticSettings` / `ActivityLogAlerts`) | Custom Org Policy CEL (`logging/LogSink`) |
| `require_tls_in_transit` | SCP `aws:SecureTransport` + `s3:TlsVersion` + optional RCP | Custom Deny (`supportsHttpsTrafficOnly` + `minimumTlsVersion`) | Custom Org Policy CEL (`sqladmin/Instance` `requireSsl`) |
| `block_public_network` | SCP `ec2:{Create,Attach}InternetGateway` + `{Allocate,Associate}Address` | Built-in `Network interfaces should not have public IPs` | Managed `compute.vmExternalIpAccess` (`denyAll`) + `sql.restrictPublicIp` |
| `restrict_static_credentials` | SCP root `ArnLike` (`arn:aws:iam::*:root`) + `iam:CreateAccessKey` | Custom Deny (`allowSharedKeyAccess`) | Managed `iam.disableServiceAccountKeyCreation` |
| `restrict_services` | SCP `Action` (deny-list) or `NotAction` (allow-list), SAR-gated | Custom Deny on `type` (`Indexed` allow-list / `All` deny-list) | Managed `gcp.restrictServiceUsage` |
| `enforce_data_perimeter` | RCP `aws:PrincipalOrgID` (`PrincipalIsAWSService` safe) + TLS RCP | Custom Deny (`publicNetworkAccess` + `allowBlobPublicAccess`) | Managed `iam.allowedPolicyMemberDomains` |
| `protect_kms_keys` | SCP `kms:{ScheduleKeyDeletion,DisableKey,DisableKeyRotation}` (+ `PutKeyPolicy`) | Built-in `Key vaults should have deletion protection enabled` (`Deny`) | Managed `cloudkms.disableBeforeDestroy` |
| `require_imdsv2` | SCP `ec2:MetadataHttpTokens == required` + `MetadataHttpPutResponseHopLimit` | `unsupported` (IMDS header-gated natively) | `unsupported` (metadata header-gated natively) |
| `harden_compute_runtime` | SCP `CreateDefaultVpc` + `Disable{SnapshotBlockPublicAccess,EbsEncryptionByDefault}` | Built-in `Managed disks should disable public network access` (`Deny`) | Managed `compute.{skipDefaultNetworkCreation,requireShieldedVm,disableSerialPortAccess}` |

## Installation

```bash
# Prebuilt `poly` CLI (Linux x86_64, macOS arm64), SHA-256 verified against SHA256SUMS.txt
curl -fsSL https://raw.githubusercontent.com/shart-cloud/poly/main/scripts/install.sh | sh
# Pin a version / install dir, or preview first:  ... | sh -s -- --version v0.6.0 --dir /usr/local/bin --dry-run

# TypeScript DSL, baselines, and IaC adapters
bun add @poly/dsl @poly/packs        # + @poly/pulumi or @poly/alchemy
```

- **GitHub Releases:** every [release](https://github.com/shart-cloud/poly/releases) ships `poly-linux-x86_64.tar.gz`, `poly-darwin-aarch64.tar.gz`, the static playground, and `SHA256SUMS.txt`.
- **Homebrew:** `scripts/render-homebrew-formula.sh --version vX.Y.Z --checksums SHA256SUMS.txt` renders a `poly.rb` formula from [`packaging/homebrew/poly.rb.tmpl`](packaging/homebrew/poly.rb.tmpl) for your tap.
- **From source:** `cargo run -p poly-cli -- --help` (or `cargo install --path crates/poly-cli`).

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

Azure targets may be `management_group` or `subscription` scopes (`{ kind: "subscription", id: "00000000-0000-0000-0000-000000000000" }`); add `protectAwsRoleCreation: true` to `breakGlass` to lock down creation of roles matching your break-glass ARNs.

Compile, simulate, diff, check, import existing AWS/Azure/GCP guardrails, detect live drift, and emit Terraform via the `poly` CLI:

```bash
# Compile TypeScript policies -> PolicyBundle + CoverageReport + Terraform JSON (--balance: even SCP headroom)
poly compile policies.ts --now 2026-12-02T00:00:00Z --emit tf --out ./dist --balance

# Run offline behavioral conformance vectors or TypeScript @poly/dsl unit tests (`definePolicyTests`)
poly simulate ./dist/policy-bundle.v1.json conformance/block_public_storage.json
poly test policies.ts policies.test.ts --now 2026-12-02T00:00:00Z --format markdown

# Step-by-step evaluation trace explaining why a specific AWS/Azure/GCP action was ALLOWED or DENIED
poly explain ./dist/policy-bundle.v1.json conformance/block_public_storage.json --vector aws-s3-public-acl-denied

# Auditor evidence & GitHub Code Scanning reports (markdown | csv | oscal | sarif | json)
poly report policies.ts --suite conformance --format oscal > assessment-results.oscal.json
poly report policies.ts --check --drift live-snapshot.json --format sarif > poly.sarif

# Semantic PolicyBundle diff (SCP/RCP statements + byte budgets, Azure Initiatives, GCP org policies)
# plus behavioral ALLOW <-> DENY flips across the conformance suites (text | markdown | json)
poly diff old/policy-bundle.v1.json new/policy-bundle.v1.json --suite conformance --format markdown

# Day-2 health check: waivers expiring within 30 days + AWS SCP/RCP byte-budget headroom (--strict to fail CI)
poly check policies.ts --now 2026-12-02T00:00:00Z --warn-expiring-days 30 --balance

# Audit legacy AWS SCP/RCP JSON (byte budgets, break-glass, SAR drift) and scaffold @poly/dsl TypeScript
poly import legacy-scps/ --out migrated.ts --format markdown

# Import exported Azure Policy assignments/definitions (`az policy assignment list`, ARM JSON)
poly import --cloud azure azure-export/ --target /providers/Microsoft.Management/managementGroups/mg-corp \
  --break-glass 11111111-2222-3333-4444-555555555555 --out migrated-az.ts --format markdown

# Import exported GCP Org Policies + custom constraints (`gcloud org-policies list --format=json`)
poly import --cloud gcp gcp-export/ --target organizations/123456789012 --out migrated-gcp.ts --format json

# Drift: compare a compiled bundle against a live-snapshot.v1 export of AWS/Azure/GCP state
# (missing, weakened, detached, re-exempted, and unmanaged shadow policies; --fail-on critical|warning|info)
poly drift ./dist/policy-bundle.v1.json live-snapshot.json --format markdown --fail-on warning

# Launch the interactive browser WASM workbench (17 presets, 186 vectors, Check / Diff / Import tabs)
make playground
```

## CI/CD (GitHub Action)

Compile, health-check, and post a sticky behavioral policy diff on every pull request ([docs/github-action.md](docs/github-action.md)):

```yaml
permissions:
  contents: read
  pull-requests: write
steps:
  - uses: actions/checkout@v4
  - uses: shart-cloud/poly@v0.6.0
    with:
      spec: policies.ts
      version: v0.6.0
      base-bundle: baseline/policy-bundle.v1.json   # optional: sticky `poly diff` PR comment
      conformance-suite: conformance                # optional: ALLOW <-> DENY flips
      balance: "true"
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
| `crates/poly-cli` | `poly` CLI binary (`compile`, `simulate`, `test`, `explain`, `report`, `diff`, `check`, `import --cloud aws\|azure\|gcp`, `drift`, `coverage`, `schemas fetch`) + executable architecture guardrails |
| `packages/dsl` | `@poly/dsl` — strongly-typed fluent TypeScript DSL with branded `ScopeHandle<K>`, call-site `sourceSpan`, and `definePolicyTests` unit-test builders |
| `packages/packs` | `@poly/packs` — composable preventive baselines: `startupBaseline`, `soc2Baseline`, `pciDssBaseline`, `hipaaBaseline`, `nist80053Baseline`, `cisFoundationsBaseline`, and `finosCccBaseline` |
| `packages/pulumi` | `@poly/pulumi` — Pulumi `PolyGuardrails` `ComponentResource` adapter |
| `packages/alchemy` | `@poly/alchemy` — Alchemy.run v2 / Effect v4 provider adapter |
| `packages/playground` | `@poly/playground` — zero-backend interactive WASM Browser Guardrail Workbench (Compile, Simulate, Terraform, Check, Diff, Import) |

## Verification

```bash
bun install
make verify          # Clippy, Rust tests + guardrails, wasm32 check, codegen drift, tsc, Bun tests, offline tofu validate
make verify-tf       # Offline OpenTofu validate across all 23 compiled AWS/Azure/GCP roots (0 errors, 0 warnings)
make schemas-live    # Refresh live upstream AWS/Azure/GCP SchemaPack & lockfile
make codegen         # Regenerate JSON Schemas & TypeScript IR types from poly-ir
```

See [SPEC.md](SPEC.md), [CONTEXT.md](CONTEXT.md), [docs/github-action.md](docs/github-action.md), [docs/import-and-drift.md](docs/import-and-drift.md), and [docs/adr/](docs/adr/) for full architecture, CI/CD, and Day-2 guides.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
