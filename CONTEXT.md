# Polyscript Domain Context

Polyscript compiles cloud-agnostic preventive governance policies written in a TypeScript fluent DSL into verified, cloud-native policy artifacts (`PolicyBundle`) that can be deployed via Terraform/OpenTofu, Pulumi, or Alchemy.run.

Use the terms below consistently across code, docs, diagnostics, and tickets. Do not introduce synonyms.

## Ubiquitous Language

### PolicySpec (`policy-spec.v1`)
The pure, deterministic JSON document produced by evaluating a user's TypeScript fluent DSL program (`@polyscript/dsl`). Contains the logical **OrgGraph**, **BreakGlassConfig**, **Policy** definitions, **ControlIntents**, **EscapeHatches**, and **Waivers**. It is the sole input frontend format accepted by `polyscript-core`.

### OrgGraph
The cloud-agnostic organizational hierarchy (`root`, `prod`, `nonprod`, `sandbox`, custom scopes) paired with concrete cloud target bindings:
- **AWS:** Organization Root ID (`r-xxxx`), OU IDs (`ou-xxxx-xxxxxxxx`), or Account IDs.
- **Azure:** Management Group IDs or Subscription IDs.
- **GCP:** Organization ID (`organizations/...`), Folder IDs (`folders/...`), or Project IDs (`projects/...`).

### ControlIntent
A strongly typed, cloud-agnostic semantic guardrail primitive (e.g., `restrict_regions`, `block_public_storage`, `require_tags_on_create`, `require_cmk_encryption`, `protect_audit_logging`). Polyscript compiles *ControlIntents*, not arbitrary universal field predicates.

### EscapeHatch
An explicit, provider-native rule block (`aws_scp`, `aws_rcp`, `azure_policy`, `gcp_org_policy`, `gcp_cel`) embedded inside a `Policy`. EscapeHatches bypass portable lowering while still participating in OrgGraph scoping, Waiver handling, break-glass injection, AWS SCP packing, SchemaPack validation, and IaC emission.

### Waiver
A time-bound exemption of a specific scope or principal from a Policy, carrying a mandatory `reason`, `owner`, and UTC `expires_at` timestamp. Evaluated deterministically against the injected compiler `clock`. Expired waivers fail compilation (or emit a configured expired-waiver diagnostic) and stop granting exemption.

### BreakGlassConfig
The organization-wide list of emergency / IaC-deployer principal ARNs/IDs that MUST be structurally excluded from generated preventive deny statements (e.g., AWS SCP `ArnNotLike`) so a compiled policy can never brick management access.

### SchemaPack (`schema-pack.v1`)
The normalized, content-addressed snapshot of live upstream cloud and IaC truth documents fetched by `polyscript-schemas`:
- AWS Service Authorization Reference (SAR) actions, resource types, condition keys, and RCP service support.
- Azure Policy built-in definition catalog (GUIDs + parameters) and ARM property aliases.
- GCP Org Policy managed constraints and Custom Org Policy supported resource schemas.
- IaC provider resource schemas (Terraform/OpenTofu, Pulumi, Alchemy).

Compilation validates all lowered cloud objects against the active `SchemaPack` and hard-fails with `E_SCHEMA_DRIFT` if any referenced action, key, alias, GUID, constraint, or CEL path does not line up.

### Fidelity
The compiler's honest classification of how faithfully a target cloud enforces a `ControlIntent`:
- `preventive_full` — Fully enforced preventively at control-plane admission/API time.
- `preventive_partial` — Enforced preventively with known semantic gaps (must carry a structured rationale, e.g., AWS SCP blocks disabling S3 Block Public Access or untagged creates, but cannot remediate pre-existing resources).
- `unsupported` — Cannot be enforced preventively on this cloud engine.

### CoverageReport
A mandatory machine-readable artifact (`coverage.json`) emitted on every compile that accounts for every `(policy_id, cloud, scope)` tuple with its `Fidelity`, generated artifact IDs, and any degradation notes. Nothing is silently dropped.

### PolicyBundle (`policy-bundle.v1`)
The versioned, IaC-agnostic compiled artifact produced by `polyscript-core`. It contains the finalized, optimized, schema-verified cloud-native policy documents and attachment edges (e.g., already minified and bin-packed `≤ 5,120`-byte AWS SCPs, Azure Policy Initiatives & Exemptions, merged GCP Org Policies & validated CEL constraints) with **StableLogicalIds**. It is the sole contract between the compiler core and all IaC adapters.

### StableLogicalId
A deterministic, human-readable resource identifier derived from policy/target identity (and stabilized via `Lockfile` for packed AWS SCP slots) so IaC tools (`terraform`, `pulumi`, `alchemy`) do not destroy and recreate live org policies when unrelated policies are added or reordered.

### Lockfile (`policy.lock.json`)
A checked-in state-stability hint file owned by `polyscript-core` / `polyscript-cli`. It records sticky AWS SCP bin-packing slot assignments (`slot_id -> statement_ids`) so adding new rules appends to free capacity or new slots rather than churning existing deployed SCPs.

### Diagnostic
A structured operating error or warning (`code`, `severity`, `policy_id`, `cloud`, `source_span`, `message`, `remediation`) returned by the compiler. Operating errors are always `Diagnostic`s and never Rust panics.

### ConformanceVector
A cloud-agnostic behavioral test case (`allow` or `deny`, with request/resource payload and simulated UTC clock) executed by `polyscript-sim` against the actual cloud-native policies inside a compiled `PolicyBundle`.
