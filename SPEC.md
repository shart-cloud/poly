# Polyscript Master Technical Specification (`v0.1`)

Status: **Draft for v0.1 Foundation**
Target clouds: **AWS (SCP / RCP)**, **Azure (Azure Policy / Initiatives / Exemptions)**, **GCP (Managed Org Policy / Custom Org Policy CEL)**
Target IaC drivers: **Terraform / OpenTofu (`*.tf.json`)**, **Pulumi (`@polyscript/pulumi`)**, **Alchemy.run (`@polyscript/alchemy`)**
Scope: **Preventive organizational guardrails first** (no detective/Config/CSPM engines in v0.1).

---

## 1. Core Thesis & Non-Goals

### Thesis
Cloud preventive policy engines do **not** share a common execution model:
- **Azure Policy** evaluates declarative ARM resource state JSON at admission time (`Deny`, `Modify`, `Audit`).
- **AWS SCP / RCP** intercepts IAM API actions and request/resource context keys (`Condition`), has **no audit/dry-run mode**, and enforces hard quotas (**5,120 bytes/policy**, **≤ 5 policies/target**).
- **GCP Organization Policy** mixes a closed catalog of managed boolean/list constraints with CEL-based Custom Org Policies on a subset of resource types.

Therefore, Polyscript does **not** attempt to translate arbitrary generic resource predicates across clouds. Instead:
1. Authors write **ControlIntents** (high-level semantic guardrails) plus optional **EscapeHatches** (provider-native blocks) in a **TypeScript fluent DSL** (`@polyscript/dsl`).
2. A **Sans-IO Rust/WASM compiler core** (`polyscript-core`) lowers intents into cloud-native Target IRs, runs cloud-specific optimization & safety passes, validates every emitted primitive against **live-fetched upstream cloud schemas** (`SchemaPack`), and emits a versioned, IaC-agnostic **`PolicyBundle`**.
3. Thin, dumb **IaC drivers** (Terraform emitter, Pulumi ComponentResource, Alchemy.run Effect module) map `PolicyBundle` objects 1:1 into infrastructure resources with zero policy logic.

### Explicit v0.1 Non-Goals
- No detective/runtime scanners (AWS Config, Azure Audit-only drift remediation, GCP SCC).
- No custom hand-rolled lexer/parser syntax; `@polyscript/dsl` (TypeScript) is the canonical frontend.
- No live cloud deployment inside the compiler CLI (`polyscript` compiles, validates, and simulates; Terraform/Pulumi/Alchemy deploy).
- No silent best-effort degradation. Unsupported preventive controls fail closed unless explicitly opted in.

---

## 2. System Architecture ($M + N$ Split)

```text
  policies.ts (@polyscript/dsl, executed via Bun)
       │
       ▼  emits JSON
  PolicySpec (policy-spec.v1.json)
       │
       │  + SchemaPack (schema-pack.v1.json, live-fetched & hash-pinned)
       │  + Lockfile   (policy.lock.json, optional sticky packing hints)
       │  + now_utc    (RFC3339 timestamp injected by CLI / test harness)
       ▼
  polyscript-core::compile(spec, schemas, lock, now_utc)   [Pure Rust / WASM]
       │
       ▼  returns CompileOutput
  ├── PolicyBundle   (policy-bundle.v1.json)
  ├── CoverageReport (coverage.json)
  ├── Diagnostics[]  (errors / warnings / info)
  └── Lockfile       (updated policy.lock.json)
       │
       ├──► polyscript-emit-tf   ──► dist/tf/{aws,azure,gcp}/*.tf.json
       ├──► @polyscript/pulumi   ──► new PolyscriptGuardrails("org", bundle)
       ├──► @polyscript/alchemy  ──► PolyscriptGuardrails("org", bundle) (Effect)
       └──► polyscript-sim       ──► offline behavioral evaluation against ConformanceVectors
```

### Module Ownership & Dependency DAG
1. `crates/policy-ir` (`polyscript-ir`): Pure data structures + JSON Schema (`schemars`) export. Zero cloud or IaC logic.
2. `crates/polyscript-schemas`: Live HTTP fetching, caching, normalization, and validation of upstream schemas into `SchemaPack`.
3. `crates/polyscript-core`: Pure Sans-IO compiler. Depends **only** on `polyscript-ir` (plus pure-Rust helpers like CEL parsing). Must compile for `wasm32-unknown-unknown`.
4. `crates/polyscript-sim`: Pure offline policy evaluators for AWS IAM/SCP/RCP, Azure ARM Policy, and GCP Org Policy + CEL. Depends **only** on `polyscript-ir`. Must compile for `wasm32-unknown-unknown`.
5. `crates/polyscript-emit-tf`: Pure `PolicyBundle` → `*.tf.json` emitter. Depends **only** on `polyscript-ir`.
6. `crates/polyscript-cli`: Imperative shell owning CLI args, Bun DSL invocation, live schema HTTP fetch/cache, file IO, and system clock.
7. `crates/polyscript-wasm`: `wasm-bindgen` wrapper exposing `compile()` and `simulate()` over `polyscript-core` + `polyscript-sim`.
8. `packages/dsl`: TypeScript fluent builder whose schema types are generated from `polyscript-ir` JSON Schema.
9. `packages/pulumi`: Thin Pulumi TypeScript `ComponentResource` consuming `PolicyBundle`.
10. `packages/alchemy`: Thin Alchemy.run Effect Stack/Module consuming `PolicyBundle`, with typed custom Effect handlers where Alchemy lacks native org-governance resources.

---

## 3. Canonical Data Contracts

All contracts are defined in `crates/polyscript-ir` and exported to JSON Schema + generated TypeScript types (`make codegen`).

### 3.1 `PolicySpec` (`policy-spec.v1`)
```jsonc
{
  "schemaVersion": "policy-spec.v1",
  "org": {
    // AWS Organizations ID; required when AWS policies use the org-perimeter RCP or scope waivers.
    "awsOrgId": "o-a1b2c3d4e5",
    "breakGlass": {
      "awsPrincipalArns": ["arn:aws:iam::*:role/OrgBreakGlass*"],
      "azurePrincipalIds": [],
      "gcpPrincipals": []
    },
    "scopes": {
      "root": {
        "parent": null,
        "targets": {
          "aws": [{ "kind": "root", "id": "r-ab12" }],
          "azure": [{ "kind": "management_group", "id": "mg-root" }],
          "gcp": [{ "kind": "organization", "id": "organizations/123456789" }]
        }
      },
      "prod": {
        "parent": "root",
        "targets": {
          "aws": [{ "kind": "ou", "id": "ou-ab12-prod0001" }],
          "azure": [{ "kind": "management_group", "id": "mg-prod" }],
          "gcp": [{ "kind": "folder", "id": "folders/987654321" }]
        }
      }
    }
  },
  "policies": [
    {
      "id": "block-public-storage",
      "description": "Prevent public object storage access",
      "metadata": { "frameworks": ["FINOS-CCC-OBJ-01", "CIS-2.1.5"] },
      "scopes": ["prod"],
      "clouds": ["aws", "azure", "gcp"],
      "mode": "enforce",
      "onPartial": "allow_with_warning",
      "onUnsupported": "error",
      "intent": {
        "kind": "block_public_storage",
        "storageTypes": ["object"]
      },
      "waivers": [
        {
          "id": "wv-sandbox-demo",
          "scope": "sandbox",
          "owner": "platform-sec@example.com",
          "reason": "Public static demo assets",
          "expiresAt": "2026-09-01T00:00:00Z"
        }
      ],
      "sourceSpan": { "file": "policies.ts", "line": 14, "col": 3 }
    }
  ]
}
```

### 3.2 `PolicyBundle` (`policy-bundle.v1`)
Contains finalized, deterministic, ready-to-deploy cloud objects:
- `aws`:
  - `scps[]`: `{ logicalId, name, description, documentJson (minified, <= 5120 bytes), byteLen, sourcePolicyIds[] }`
  - `rcps[]`: `{ logicalId, name, description, documentJson (minified, <= 5120 bytes), byteLen, sourcePolicyIds[] }`
  - `attachments[]`: `{ logicalId, policyLogicalId, targetId, policyType }`
- `azure`:
  - `customDefinitions[]`: `{ logicalId, name, displayName, description, mode, policyRuleJson, parametersJson, managementGroupId }`
  - `initiatives[]`: `{ logicalId, name, displayName, managementGroupId, policyDefinitionReferences[] }`
  - `assignments[]`: `{ logicalId, name, scopeId, policyDefinitionIdOrRef, enforcementMode, parametersJson }`
  - `exemptions[]`: `{ logicalId, name, scopeId, assignmentLogicalId, category, expiresOn, description }`
- `gcp`:
  - `customConstraints[]`: `{ logicalId, name, parentOrg, resourceTypes[], methodTypes[], conditionCel, actionType, displayName }`
  - `orgPolicies[]`: `{ logicalId, parentTarget, constraintName, spec: { reset?, inheritFromParent?, rules[] } }`
- `coverage`: `CoverageReport`
- `schemaLock`: exact `SchemaPack` digest & upstream timestamps used to verify this bundle.

---

## 4. Golden 5 v0.1 Control Intents

v0.1 implements these 5 preventive controls end-to-end across AWS, Azure, and GCP (plus native `EscapeHatch` blocks):

| # | `ControlIntent` | AWS Lowering | Azure Lowering | GCP Lowering | Key Edge Case Exercised |
|---|---|---|---|---|---|
| 1 | `restrict_regions` | SCP denying actions with `StringNotEquals` on `aws:RequestedRegion` (excluding global services list from SchemaPack + break-glass) | Built-in Azure Policy (`Allowed locations`) referenced by live-verified GUID + parameter list | Managed constraint `constraints/gcp.resourceLocations` (`allowed_values`) | Clean 1:1 baseline; GCP conflict merging when two policies target same folder |
| 2 | `block_public_storage` | SCP denying disabling S3 Account/Bucket BPA & public canned ACLs (`preventive_partial`: does not mutate pre-existing buckets) + optional RCP for `PrincipalOrgID` | Live-verified built-in Azure Policy (`Storage accounts should prevent shared key / public blob access`) with `Deny` | Managed constraint `constraints/storage.publicAccessPrevention` (`enforce: true`) | Completely different native primitives per cloud + `preventive_partial` honesty |
| 3 | `require_tags_on_create` | SCP denying `Create*`/`RunInstances` when `aws:RequestTag/<k>` is null (`preventive_partial`: creation-time only) | Custom or built-in Azure Policy (`Deny` when `tags['<k>']` missing on specified resource types) | Custom Org Policy CEL / Tag enforcement (or `unsupported` on resource types lacking CEL support → exercises fail-closed gate!) | Partial & unsupported fidelity behavior; fail-closed error vs explicit `onUnsupported` |
| 4 | `require_cmk_encryption` | SCP denying unencrypted storage/DB/EBS creation or non-KMS SSE (`s3:x-amz-server-side-encryption != aws:kms`, `ec2:Encrypted != true`) | Built-in/custom Azure Policy requiring customer-managed key encryption properties (`Deny`) | **Custom Org Policy (CEL)** checking `kmsKeyName` / encryption on supported resource types (`storage.googleapis.com/Bucket`, etc.) | Exercises live GCP Custom CEL schema validation & `cel` typechecking |
| 5 | `protect_audit_logging` | SCP denying `cloudtrail:StopLogging`, `cloudtrail:DeleteTrail`, `cloudtrail:UpdateTrail`, `organizations:LeaveOrganization` (with break-glass exclusion) | Azure Policy denying deletion/modification of Activity Log diagnostic settings | Managed/Custom Org Policy protecting audit log sink / IAM log exclusion changes | Break-glass anti-lockout invariant & cross-cutting org protection |

### 4.1 Canonical Region Table (`restrict_regions`)

`restrict_regions` takes canonical AWS-style region codes. Pass 1 rejects empty lists and unknown codes with `E_INVALID_SPEC`. Each code maps deterministically per cloud (`crates/polyscript-core/src/regions.rs`); GCP uses the region whose name mirrors the AWS code where one exists, otherwise the co-located region. Lowered lists are sorted and de-duplicated.

| Canonical | AWS (`aws:RequestedRegion`) | Azure (`Allowed locations`) | GCP (`gcp.resourceLocations`) |
|---|---|---|---|
| `ap-northeast-1` | `ap-northeast-1` | `japaneast` | `in:asia-northeast1-locations` |
| `ap-southeast-1` | `ap-southeast-1` | `southeastasia` | `in:asia-southeast1-locations` |
| `ca-central-1` | `ca-central-1` | `canadacentral` | `in:northamerica-northeast1-locations` |
| `eu-central-1` | `eu-central-1` | `germanywestcentral` | `in:europe-west3-locations` |
| `eu-west-1` | `eu-west-1` | `westeurope` | `in:europe-west1-locations` |
| `eu-west-2` | `eu-west-2` | `uksouth` | `in:europe-west2-locations` |
| `us-east-1` | `us-east-1` | `eastus` | `in:us-east1-locations` |
| `us-east-2` | `us-east-2` | `eastus2` | `in:us-east5-locations` |
| `us-west-1` | `us-west-1` | `westus` | `in:us-west1-locations` |
| `us-west-2` | `us-west-2` | `westus2` | `in:us-west2-locations` |

---

## 5. Compiler Passes & Hard Invariants

1. **Pass 1 — Spec & OrgGraph Validation:** Detect duplicate policy IDs, dangling scope references, cycles in `OrgGraph`, malformed RFC3339 waiver timestamps, empty break-glass config when deny policies target root, `(scope, cloud)` pairs a policy targets where the scope binds no targets for that cloud, unknown/empty `restrict_regions` region codes (§4.1), and a missing or malformed `org.awsOrgId` when AWS policies use the org-perimeter RCP or scope waivers.
2. **Pass 2 — Waiver Clock Evaluation:** Compare every waiver's `expiresAt` against injected `now_utc`. Active waivers generate native exclusions (AWS `ArnNotLike`/OU exclusion, Azure `PolicyExemption`, GCP folder override/condition); expired waivers emit `E_WAIVER_EXPIRED` (or strip exemption per config).
3. **Pass 3 — Capability & Honesty Pass (ADR 0004):** Evaluate every `(policy, cloud)` against the static capability matrix.
   - `mode = "audit"` is rejected in v0.1 (`E_PREVENTIVE_ONLY`).
   - `Fidelity::Unsupported` emits `E_UNSUPPORTED_CONTROL` unless `onUnsupported = "skip"` (recorded in `coverage.json`).
   - `Fidelity::PreventivePartial` emits `W_PARTIAL_ENFORCEMENT` (or errors if `onPartial = "error"`).
4. **Pass 4 — Cloud Lowering:** Exhaustive `match` over `ControlIntent` per cloud module (`lowering/aws.rs`, `lowering/azure.rs`, `lowering/gcp.rs`).
5. **Pass 5 — Target Optimizations & Safety Passes:**
   - **AWS:**
     - Inject `BreakGlassConfig` exclusion into **every** generated `Deny` statement (verified by post-condition `assert!`).
     - Coalesce statements with identical `Effect`, `Resource`, and `Condition` (deduplicating sorted `Action` lists).
     - Minify JSON canonically (sorted keys, zero extraneous whitespace).
     - **Sticky Bin-Packing (ADR 0005):** Using `policy.lock.json`, keep previously packed statements in their existing SCP slot IDs if they still fit `≤ 5,120` bytes; pack new statements into existing headroom or new slots; fail with `E_AWS_SCP_BUDGET_EXCEEDED` (including exact per-statement byte breakdown) if a target exceeds `max_scps` (default 4, reserving 1 slot for `FullAWSAccess`).
   - **Azure:**
     - Prefer live-verified built-in Policy Definition GUIDs over custom ARM JSON.
     - Bundle assignments per `(management_group, enforcement_mode)` into a single Initiative (`PolicySetDefinition`) when count > 1 to avoid Azure's 200-assignment scope limit.
   - **GCP:**
     - Detect multiple policies targeting the same managed constraint on the same target: for list allowlists (e.g., `gcp.resourceLocations`), compute deterministic **set intersection** (or error `E_GCP_CONSTRAINT_CONFLICT` if intersection is empty or booleans contradict).
6. **Pass 6 — Live-Schema Conformance Gate (ADR 0003):**
   - Validate every emitted AWS action & condition key against `SchemaPack.aws.sar` and every RCP action/service against `SchemaPack.aws.rcp`.
   - Validate every Azure built-in GUID, parameter name, and ARM `field` alias against `SchemaPack.azure`.
   - Validate every GCP managed constraint name, custom resource type, and **parse + typecheck every CEL expression** against `SchemaPack.gcp`.
   - Any mismatch fails compilation with `E_SCHEMA_DRIFT`.

---

## 6. Six-Layer Verification Pyramid

| Layer | What it proves | Runs in `make verify`? | Latency |
|---|---|---|---|
| **1. Invariants & Schema Lint** | SCP `≤ 5120B`, `≤ 4` SCPs/OU, break-glass present on all denies, determinism, lockfile stability, live-schema conformance, executable ADRs (`arch_guardrails.rs`) | **Yes** | < 1s |
| **2. Behavioral Simulation (`polyscript-sim`)** | Emitted cloud-native policies in `PolicyBundle` actually **DENY** bad calls/resources and **ALLOW** compliant & waived ones (including clock-driven expiry!) | **Yes** | < 1s |
| **3. Offline IaC Toolchain Verification** | `tofu`/`terraform validate` (cached provider schemas), Pulumi `tsc --strict` + `pulumi.runtime.setMocks`, Alchemy `tsc --strict` + Effect mock `Layer` | **Yes** | 2–5s |
| **4. Golden Snapshots & Diagnostics** | Deterministic `PolicyBundle`, `coverage.json`, error codes/spans, and emitted IaC files | **Yes** | < 1s |
| **5. Live Upstream Schema Drift Watchdog** | Fetches live AWS SAR, Azure catalog, GCP constraints, and latest IaC provider schemas; runs Layers 1–3 (`make schemas-live`) | On-demand / Scheduled CI | 10–30s |
| **6. Ephemeral Sandbox Canary** | Optional `plan`/`preview` + isolated sandbox OU/MG/Folder apply & probe; discrepancies become permanent Layer 2 tests | Nightly / Release only | Minutes |

---

## 7. TypeScript Fluent DSL Preview (`@polyscript/dsl`)

```ts
import { defineOrg, definePolicySet, policy, controls } from "@polyscript/dsl";

export const org = defineOrg({
  breakGlass: {
    awsPrincipalArns: ["arn:aws:iam::*:role/OrgBreakGlass*"],
  },
  scopes: {
    root: {
      aws: [{ kind: "root", id: "r-ab12" }],
      azure: [{ kind: "management_group", id: "mg-root" }],
      gcp: [{ kind: "organization", id: "organizations/123456789" }],
    },
    prod: {
      parent: "root",
      aws: [{ kind: "ou", id: "ou-ab12-prod0001" }],
      azure: [{ kind: "management_group", id: "mg-prod" }],
      gcp: [{ kind: "folder", id: "folders/987654321" }],
    },
  },
});

export default definePolicySet({
  org,
  policies: [
    policy("restrict-regions")
      .description("Restrict deployments to approved US/EU regions")
      .in(org.scopes.root)
      .clouds("aws", "azure", "gcp")
      .prevent(controls.restrictRegions({ regions: ["us-east-1", "us-west-2", "eu-west-1"] })),

    policy("block-public-storage")
      .in(org.scopes.prod)
      .clouds("aws", "azure", "gcp")
      .onPartial("allow_with_warning")
      .prevent(controls.blockPublicStorage({ storageTypes: ["object"] })),
  ],
});
```
