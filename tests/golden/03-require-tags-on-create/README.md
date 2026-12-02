# Golden 03: `require_tags_on_create`

## Scenario
Enforces mandatory `owner` (any non-empty value) and `env=prod` tags at resource creation time in `prod`. Exercises partial enforcement on AWS, native Initiative bundling on Azure, and fail-closed `unsupported` honesty on GCP (ADR 0004).

## Files
- `spec-fail-closed.json`: Sets `onUnsupported: "error"` across AWS, Azure, and GCP. Compilation MUST fail with `E_UNSUPPORTED_CONTROL` on GCP.
- `spec.json`: Explicitly opts into `onUnsupported: "skip"`. Compilation succeeds with `W_PARTIAL_ENFORCEMENT` on AWS and records `(require-tags-on-create, gcp, prod)` as `fidelity: "unsupported"`, `status: "skipped"` in `coverage.entries`.
- `expected-bundle.json`: Expected compiled `PolicyBundle` for `spec.json`.

## What Is Exercised
- **AWS (`preventive_partial`)**: SCP denying `ec2:RunInstances`, `ec2:CreateVolume`, and `s3:CreateBucket` when `aws:RequestTag/owner` is null or `aws:RequestTag/env` != `"prod"`, with `ArnNotLike` break-glass exclusion.
- **Azure (`preventive_full`)**: Bundles two verified built-in `Deny` definitions into an `AzureInitiative` (`az_init_mg_prod_default`) assigned to `mg-prod`:
  - `871b6d14-10aa-478d-b590-94f262ecfa99` (`Require a tag on resources`, `tagName: "owner"`)
  - `1e30110a-5ceb-460c-a204-c1c3969c6d62` (`Require a tag and its value on resources`, `tagName: "env"`, `tagValue: "prod"`)
- **GCP (`unsupported`)**: Explicitly recorded as `status: "skipped"` in `coverage.entries` when `onUnsupported: "skip"`, or hard-errors with `E_UNSUPPORTED_CONTROL` in `spec-fail-closed.json`.

## Reference Clock
`2026-12-02T00:00:00Z`
