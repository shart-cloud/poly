# Brownfield import and drift detection

This guide covers the two Day-2 workflows for an estate that already has cloud guardrails:

1. **Brownfield import** (`poly import --cloud aws|azure|gcp`): audit the policies you already run and turn them into a `@poly/dsl` starter file.
2. **Drift detection** (`poly drift`): compare a compiled `PolicyBundle` (desired state) against what is actually deployed (observed state). You capture the observed state with `scripts/capture-snapshot.sh`, which is read-only.

Both commands are offline and deterministic. `poly` never calls a cloud API. You export the JSON with the cloud CLIs you already use, then hand the files to `poly`.

---

## 1. Brownfield import

```text
poly import <file-or-dir>... [--cloud aws|azure|gcp] [--out <file.ts>] [--format text|markdown|json]
                             [--scope <name>] [--target-id <id>] [--target-kind <kind>]
                             [--break-glass <principal>]... [--rcp] [--org-id <o-...>]
                             [--schemas <file> | --no-schemas] [--strict]
```

A directory input contributes every `*.json` file it contains, sorted by filename. `--cloud` defaults to `aws`.

### 1.1 Export from AWS Organizations

`poly import --cloud aws` takes raw policy **documents**, one per file, and names each policy after its file. The commands below are read-only.

```bash
mkdir -p legacy-scps legacy-rcps
for id in $(aws organizations list-policies --filter SERVICE_CONTROL_POLICY \
              --query 'Policies[?AwsManaged==`false`].Id' --output text); do
  name=$(aws organizations describe-policy --policy-id "$id" --query 'Policy.PolicySummary.Name' --output text)
  aws organizations describe-policy --policy-id "$id" --query 'Policy.Content' --output text > "legacy-scps/$name.json"
done
# Same loop with --filter RESOURCE_CONTROL_POLICY into legacy-rcps/ for RCPs.
```

```bash
poly import legacy-scps/ --org-id o-abc1234567 --target-id r-ab12 \
  --break-glass 'arn:aws:iam::*:role/OrgBreakGlass*' \
  --out migrated.ts --format markdown
poly import legacy-rcps/ --rcp --out migrated-rcps.ts --format markdown
```

The audit checks raw and minified byte budgets against the 5,120-byte quota, every SCP `Deny` for a break-glass exclusion, and every action and condition key against the SchemaPack (SAR drift).

### 1.2 Export from Azure Policy

```bash
MG=/providers/Microsoft.Management/managementGroups/mg-corp
mkdir -p azure-export
az policy assignment list --scope "$MG" --output json > azure-export/assignments.json
az policy definition list --management-group mg-corp \
  --query "[?policyType=='Custom']" --output json > azure-export/definitions.json

poly import --cloud azure azure-export/ --target-id "$MG" \
  --break-glass 11111111-2222-3333-4444-555555555555 \
  --out migrated-az.ts --format markdown
```

The importer also accepts `az policy definition show` output, ARM `Microsoft.Authorization/*` resources, and REST `{ "value": [...] }` pages. It joins each assignment with the custom definition it references when both are in the same batch. The audit flags `DoNotEnforce` assignments, non-`deny` effects, resource-group or resource scopes, `notScopes`, unknown built-in GUIDs, unknown parameters, and unknown `policyRule` field aliases. Only `deny` effects under `Default` enforcement are lifted into controls, because Poly is preventive-only.

### 1.3 Export from GCP Org Policy

```bash
mkdir -p gcp-export
gcloud org-policies list --organization=123456789012 --format=json > gcp-export/policies-org.json
gcloud org-policies list --folder=111222333 --format=json > gcp-export/policies-folder.json
gcloud org-policies list-custom-constraints --organization=123456789012 --format=json \
  > gcp-export/custom-constraints.json

poly import --cloud gcp gcp-export/ --target-id organizations/123456789012 \
  --out migrated-gcp.ts --format markdown
```

The audit flags dry-run-only and unenforced policies, managed constraints missing from the SchemaPack, unsupported custom-constraint resource types, methods, and fields, and CEL errors. A policy with conditional rules (tag exemptions, `request.time` windows) is never lifted. Its unconditional rule is kept as an escape hatch, and every dropped conditional rule is reported as `ConditionalRule`.

### 1.4 Read the audit, then compile

- Pass `--format markdown` for PR comments, `--format json` for tooling, or omit it for terminal text.
- **Exit status:** `1` when the audit finds errors, for example a legacy wildcard `Deny` with no break-glass exclusion, or malformed JSON. With `--strict`, warnings also exit `1`. Usage errors exit `2`. `--out` is still written whenever at least one policy was imported.
- Recognized patterns become portable `controls.*` intents. Everything else is kept verbatim behind `escapeHatch.awsScp(...)`, `escapeHatch.awsRcp(...)`, `escapeHatch.azurePolicy(...)`, `escapeHatch.gcpOrgPolicy(...)`, or `escapeHatch.gcpCel(...)`. Lifting is conservative: no legacy exception is silently widened, and no region or location is silently dropped.

```bash
bun add @poly/dsl @poly/packs
poly compile migrated.ts --out dist --emit bundle   # -> dist/policy-bundle.v1.json
poly check migrated.ts --warn-expiring-days 30      # waiver expiry + SCP byte budgets
```

Review the generated scopes, break-glass principals, and escape hatches. Commit `migrated.ts` as your new source of truth, then use drift detection (below) to confirm that the cloud still matches it.

---

## 2. Drift detection

```text
poly drift <bundle.json> <snapshot.json> [--format text|markdown|json]
                                         [--fail-on-drift | --fail-on critical|warning|info]
                                         [--no-unmanaged | --include-unmanaged]
```

`<bundle.json>` is a compiled `policy-bundle.v1.json`. `<snapshot.json>` is a `live-snapshot.v1` document describing what is actually deployed.

### 2.1 The `live-snapshot.v1` format

Every section defaults to empty, so single-cloud snapshots are valid. Field names are camelCase:

```json
{
  "schemaVersion": "live-snapshot.v1",
  "capturedAtUtc": "2026-12-04T00:00:00Z",
  "capturedClouds": ["aws", "azure", "gcp"],
  "aws": {
    "policies": [
      { "name": "poly-r-ab12-0", "policyType": "SERVICE_CONTROL_POLICY",
        "documentJson": "{\"Version\":\"2012-10-17\",\"Statement\":[...]}",
        "attachedTargetIds": ["r-ab12"] }
    ]
  },
  "azure": {
    "customDefinitions": [
      { "name": "ps-protect-activity-log-diagnostics-deny",
        "scope": "/providers/Microsoft.Management/managementGroups/mg-root",
        "scopeKind": "management_group", "mode": "All", "policyRule": { "if": {}, "then": {} }, "parameters": {} }
    ],
    "initiatives": [
      { "name": "ps-init-mg-prod-default", "scope": "/providers/Microsoft.Management/managementGroups/mg-prod",
        "members": [ { "referenceId": "require_tags_on_create_env",
                       "policyDefinitionId": "/providers/Microsoft.Authorization/policyDefinitions/1e30110a-...",
                       "parameterValues": { "tagName": { "value": "env" } } } ] }
    ],
    "assignments": [
      { "name": "ps-protect-audit-logging", "scope": "/providers/Microsoft.Management/managementGroups/mg-root",
        "scopeKind": "management_group",
        "policyDefinitionId": "/providers/Microsoft.Management/managementGroups/mg-root/providers/Microsoft.Authorization/policyDefinitions/ps-protect-activity-log-diagnostics-deny",
        "enforcementMode": "Default", "parameterValues": {} }
    ],
    "exemptions": [
      { "name": "ps-exempt-wv-sandbox-audit-test", "scope": "/providers/Microsoft.Management/managementGroups/mg-sandbox",
        "policyAssignmentId": "/providers/.../policyAssignments/ps-protect-audit-logging",
        "category": "Waiver", "expiresOn": "2027-03-01T00:00:00+00:00", "policyDefinitionReferenceIds": [] }
    ]
  },
  "gcp": {
    "customConstraints": [
      { "name": "organizations/123456789/customConstraints/custom.protectAuditLogSink",
        "resourceTypes": ["logging.googleapis.com/LogSink"], "methodTypes": ["UPDATE", "DELETE"],
        "conditionCel": "resource.disabled == true", "actionType": "DENY" }
    ],
    "orgPolicies": [
      { "parentTarget": "folders/111222333", "constraintName": "custom.protectAuditLogSink",
        "inheritFromParent": false, "reset": false,
        "rules": [ { "enforce": true, "allowedValues": [], "deniedValues": [] },
                   { "enforce": false, "allowedValues": [], "deniedValues": [],
                     "conditionCel": "request.time < timestamp('2027-03-01T00:00:00Z')" } ] }
    ]
  }
}
```

**Declared coverage (`capturedClouds`).** The optional `capturedClouds` array (`aws`, `azure`, `gcp`) says which clouds the snapshot actually covers:

- **Absent:** every cloud is evaluated. An empty section means nothing is deployed there, so every desired resource of that cloud is reported `missing_in_cloud`. Snapshots written before this field existed, and `LiveOrgSnapshot::from_bundle`, behave this way.
- **Present:** only the listed clouds are evaluated. For any other cloud, desired resources are left out of `desiredTotal` and never reported missing, and observed policies there are ignored. Clouds that the bundle manages but the snapshot skipped are listed in the report's `skippedClouds`. An empty array skips every cloud.

`scripts/capture-snapshot.sh` fills in `capturedClouds` for you (see 2.2).

| Enum field | Values |
|---|---|
| `policyType` | `SERVICE_CONTROL_POLICY`, `RESOURCE_CONTROL_POLICY` |
| `scopeKind` | `management_group` (default), `subscription`. Only consulted when `scope` is a bare ID instead of a full ARM path. |
| `enforcementMode` | `Default` (default), `DoNotEnforce` |
| `actionType` | `ALLOW`, `DENY` |
| GCP rule | `enforce`, `allowAll`, `denyAll` (optional booleans), `allowedValues`, `deniedValues`, `conditionCel` |

**How resources are matched:**

| Cloud | Resource | Key |
|---|---|---|
| AWS | SCPs and RCPs | `(policyType, name)`, with attachments taken from `attachedTargetIds` |
| Azure | definitions, initiatives, assignments, exemptions | `(normalized ARM scope, name)`, case-insensitive |
| GCP | custom constraints | the full constraint `name` |
| GCP | org policies | `(parentTarget, constraintName)`, ignoring any `constraints/` prefix |

The comparison is semantic, so a cloud reformatting a policy never produces a false positive:

- AWS documents are canonicalized (key order, `Sid`-keyed statements, string-vs-array values).
- Azure JSON is compared case-insensitively on property names and `effect`.
- GCP CEL is whitespace-normalized. Rule order, value order, and the `is:` prefix are ignored.
- `displayName` and `description` are never compared.

### 2.2 Capture a snapshot with `scripts/capture-snapshot.sh`

`scripts/capture-snapshot.sh` builds a `live-snapshot.v1` document and **never mutates cloud resources**. It reads local JSON files and, in live mode, calls only the `list` and `describe` subcommands of `aws`, `az`, and `gcloud`. It needs bash 3.2+ (including the macOS default) and `jq` 1.6+.

```text
scripts/capture-snapshot.sh [sources...] [--all-clouds] [--out <file>] [--now <rfc3339>]
```

**Offline transform.** Convert JSON you already exported. No network is needed. Every flag is repeatable, and flags can be combined into one multi-cloud snapshot.

| Flag | Input | Mapped to |
|---|---|---|
| `--aws-policies <file>` | Array or single object. Either normalized `{name, policyType?, documentJson \| content, attachedTargetIds?}`, or wrapped `describe-policy` output `{Policy: {PolicySummary: {Name, Type}, Content}, Targets: [{TargetId}]}` (the `Targets` value may be the raw `list-targets-for-policy` output) | `aws.policies`. Types other than SCP/RCP are skipped. `policyType` defaults to SCP (`SCP`/`RCP` shorthands are accepted). |
| `--azure-assignments <file>` | `az policy assignment list -o json` | `azure.assignments`: `name`, `scope`, `scopeKind` (inferred from `/providers/Microsoft.Management/managementGroups/` vs `/subscriptions/`), `policyDefinitionId`, `enforcementMode`, `parameters` → `parameterValues` |
| `--azure-definitions <file>` | `az policy definition list -o json` | `azure.customDefinitions`. Custom definitions only. `scope` is derived from `id`; `mode`, `policyRule`, and `parameters` are copied. |
| `--azure-initiatives <file>` | `az policy set-definition list -o json` | `azure.initiatives` (custom only). `policyDefinitions[]` → `members` (`referenceId`, `policyDefinitionId`, `parameterValues`). |
| `--azure-exemptions <file>` | `az policy exemption list -o json` | `azure.exemptions`: `name`, `scope`, `scopeKind`, `policyAssignmentId`, `exemptionCategory` → `category`, `expiresOn` (omitted when the exemption never expires), `policyDefinitionReferenceIds` |
| `--gcp-policies <file>` | `gcloud org-policies list --format=json` | `gcp.orgPolicies`. `<parent>/policies/<c>` is split into `parentTarget` and `constraintName` (`constraints/<c>`, or `custom.<x>` as-is). `spec.inheritFromParent`, `spec.reset`, and `spec.rules` are copied (`enforce`, `allowAll`, `denyAll`, `values.allowedValues`/`deniedValues`, `condition.expression` → `conditionCel`). `dryRunSpec` is ignored. |
| `--gcp-custom-constraints <file>` | `gcloud org-policies list-custom-constraints --format=json` | `gcp.customConstraints`: `name`, `resourceTypes`, `methodTypes`, `condition` → `conditionCel`, `actionType` |

Azure inputs may also be ARM REST shapes (`{ "value": [...] }` pages, or resources whose fields sit under `properties`). GCP inputs may be wrapped as `{ "policies": [...] }` or `{ "customConstraints": [...] }`. Duplicate resources from overlapping exports are de-duplicated.

```bash
scripts/capture-snapshot.sh \
  --aws-policies aws-policies.json \
  --azure-assignments az-assignments.json --azure-definitions az-definitions.json \
  --azure-initiatives az-set-definitions.json --azure-exemptions az-exemptions.json \
  --gcp-policies gcp-org.json --gcp-policies gcp-folder.json \
  --gcp-custom-constraints gcp-custom-constraints.json \
  --out live-snapshot.json
```

To build `aws-policies.json` by hand with the same read-only calls the live mode makes:

```bash
for id in $(aws organizations list-policies --filter SERVICE_CONTROL_POLICY --query 'Policies[].Id' --output text); do
  jq -n --argjson d "$(aws organizations describe-policy --policy-id "$id")" \
        --argjson t "$(aws organizations list-targets-for-policy --policy-id "$id")" \
        '{Policy: $d.Policy, Targets: $t.Targets}'
done | jq -s . > aws-policies.json
```

**Live read-only capture.** The script calls the cloud CLIs itself and pipes their output through the same normalizers:

| Flag (repeatable) | Read-only calls | Minimum permission |
|---|---|---|
| `--live-aws` (`--live-aws-types scp,rcp`, the default) | `aws organizations list-policies`, `describe-policy`, `list-targets-for-policy` | `organizations:ListPolicies`, `DescribePolicy`, `ListTargetsForPolicy` from the management account or a delegated administrator |
| `--live-azure-mg <id>`, `--live-azure-sub <id>`, `--live-azure-scope <arm-scope>` | `az policy assignment list --scope`, `az policy definition list`, `az policy set-definition list`, `az policy exemption list --scope` | `Reader` (or `Resource Policy Reader`) on each scope |
| `--live-gcp-parent <parent>` (alias `--live-gcp`) | `gcloud org-policies list`, plus `list-custom-constraints` for `organizations/<id>` | `roles/orgpolicy.policyViewer` |

```bash
scripts/capture-snapshot.sh --live-aws \
  --live-azure-mg mg-root --live-azure-mg mg-prod --live-azure-mg mg-sandbox \
  --live-gcp-parent organizations/123456789 --live-gcp-parent folders/111222333 \
  --out live-snapshot.json
```

If a CLI is not installed, the script fails with a clear message. If a CLI call fails, the script exits `1` and quotes the CLI's error. Usage errors exit `2`.

**Things to know:**

- **Capture every scope your bundle targets.** `az policy assignment list --scope` and `gcloud org-policies list` return only what is set *at* that scope. Pass one `--live-azure-*` flag for every management group or subscription that holds an assignment, definition, or exemption in the bundle, and one `--live-gcp-parent` for every org, folder, or project with an org policy.
- **Uncaptured clouds are skipped, not missing.** The script sets `capturedClouds` to the sorted set of clouds that had at least one offline or live source. A GCP-only capture yields `"capturedClouds": ["gcp"]`, so `poly drift` evaluates GCP and lists AWS and Azure under `skippedClouds` instead of reporting their guardrails missing. The text report adds `(skipped uncaptured clouds: aws, azure)`.
- **`--all-clouds` treats empty clouds as deployed-nothing.** It sets `"capturedClouds": ["aws", "azure", "gcp"]` even when some clouds had no source. Use it when an empty cloud genuinely means its guardrails are gone and every desired resource there should be reported `missing_in_cloud`. `--all-clouds` is not a source by itself.
- **GCP project identifiers.** Org policies are keyed by `parentTarget` exactly as the API reports it in the policy `name`. Declare projects in your OrgGraph in the same form, `projects/<number>` or `projects/<id>`, that `gcloud org-policies list` returns for them.
- Use `--now <rfc3339>` to pin `capturedAtUtc` for reproducible snapshots. The default is the current UTC time.

### 2.3 Drift classes and severities

| Kind | Severity | Meaning |
|---|---|---|
| `missing_in_cloud` | critical | A desired guardrail is absent from the cloud. |
| `content_drifted` | critical | The guardrail exists but was weakened or altered: a policy document or rule changed, `DoNotEnforce`, changed parameters, `inheritFromParent`/`reset` flipped. Notes read `field: desired -> observed`. |
| `attachment_drifted` | critical when a desired AWS attachment was detached; warning when only extra attachments exist | The AWS policy's targets differ from the bundle. |
| `exemption_drifted` | critical when an exemption was **widened** (later or no expiry, broader member scope, re-targeted, or an unmanaged exemption on a managed assignment); warning otherwise (narrowed, re-categorized, or a desired exemption is absent) | An Azure exemption differs from the bundle. |
| `unmanaged_in_cloud` | info | A shadow or click-ops policy that this bundle does not manage. Omitted with `--no-unmanaged`. AWS-managed `FullAWSAccess` and `RCPFullAWSAccess` are never reported. |

Example text output (Golden 05 with a tampered estate):

```text
Drift detected: 2 critical, 0 warning, 1 info (5/7 resources in sync)
  1 missing, 1 content drifted, 0 attachment drifted, 0 exemption drifted, 1 unmanaged
  observed at 2026-12-04T00:00:00Z

AWS
  [INFO] unmanaged_in_cloud  SCP legacy-deny-ec2
      SCP exists in cloud but is not managed by this bundle
      - attached to [ou-ab12-prod0001]

Azure
  [CRITICAL] content_drifted  Assignment az_assign_mg_root_protect_audit_logging (ps-protect-audit-logging @ mg-root)
      enforcementMode: Default -> DoNotEnforce (enforcement downgraded to audit-only)

GCP
  [CRITICAL] missing_in_cloud  Org policy gcp_orgpol_folders_111222333_custom_protect_audit_log_sink (custom.protectAuditLogSink @ folders/111222333)
      Org policy not found in cloud
```

`--format markdown` renders the same report as per-cloud tables for job summaries and issues. `--format json` emits `{hasDrift, hasCriticalDrift, capturedAtUtc, skippedClouds?, summary, findings[]}` (`skippedClouds` appears only when the snapshot's `capturedClouds` skipped a cloud the bundle manages), where each finding carries `cloud`, `resourceKind`, `logicalId`, `name`, `kind`, `severity`, `summary`, and `details`.

### 2.4 Exit codes

| Code | `poly drift` | `scripts/capture-snapshot.sh` |
|---|---|---|
| `0` | Report written. Without `--fail-on-drift` or `--fail-on` this is the result even when drift exists. With `--fail-on-drift`, nothing was reported; with `--fail-on <severity>`, nothing at or above that severity was reported. | Snapshot written |
| `1` | `--fail-on-drift` and at least one finding was reported, or `--fail-on <severity>` and at least one finding at or above that severity was reported, or an operating error such as an unreadable file or a wrong `schemaVersion` | Missing CLI, failed CLI call, or unreadable or invalid input |
| `2` | Usage error, including `--fail-on-drift` combined with `--fail-on` | Usage error |

**Severity thresholds.** `--fail-on <critical|warning|info>` fails the gate only on findings at or above that severity, ranked `critical` > `warning` > `info`:

| Flag | Fails on |
|---|---|
| `--fail-on critical` | critical findings only |
| `--fail-on warning` | warning or critical findings |
| `--fail-on info` | any finding (same as `--fail-on-drift`) |

Both gates see only reported findings. With `--no-unmanaged`, shadow policies alone never fail the gate. Skipped clouds (see `capturedClouds`) produce no findings and never fail it either.

### 2.5 Scheduled drift monitor (GitHub Actions)

The workflow below authenticates to all three clouds with OIDC (no long-lived secrets), captures a read-only snapshot, writes the Markdown report to the job summary, uploads the snapshot and report as artifacts, and fails the run when drift is found. Remove the clouds you don't use.

```yaml
name: poly-drift
on:
  schedule:
    - cron: "17 6 * * *"   # daily, 06:17 UTC
  workflow_dispatch:

permissions:
  contents: read
  id-token: write          # OIDC federation to AWS / Azure / GCP

concurrency:
  group: poly-drift
  cancel-in-progress: false

env:
  POLY_VERSION: v0.5.0

jobs:
  drift:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install poly (SHA-256 verified)
        run: |
          curl -fsSL "https://raw.githubusercontent.com/shart-cloud/poly/${POLY_VERSION}/scripts/install.sh" \
            | sh -s -- --version "$POLY_VERSION" --dir "$HOME/.local/bin"
          echo "$HOME/.local/bin" >> "$GITHUB_PATH"
          curl -fsSL -o capture-snapshot.sh \
            "https://raw.githubusercontent.com/shart-cloud/poly/${POLY_VERSION}/scripts/capture-snapshot.sh"
          chmod +x capture-snapshot.sh

      # Desired state: compile the committed policies (or use a committed dist/policy-bundle.v1.json).
      - uses: oven-sh/setup-bun@v2
      - name: Compile desired bundle
        run: |
          bun install --frozen-lockfile
          poly compile policies.ts --emit bundle --out dist

      - name: AWS credentials (read-only Organizations role)
        uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::111122223333:role/poly-drift-readonly
          aws-region: us-east-1

      - name: Azure login (Reader on the management groups)
        uses: azure/login@v2
        with:
          client-id: ${{ vars.AZURE_CLIENT_ID }}
          tenant-id: ${{ vars.AZURE_TENANT_ID }}
          allow-no-subscriptions: true

      - name: GCP auth (roles/orgpolicy.policyViewer)
        uses: google-github-actions/auth@v2
        with:
          workload_identity_provider: ${{ vars.GCP_WIF_PROVIDER }}
          service_account: poly-drift@my-project.iam.gserviceaccount.com
      - uses: google-github-actions/setup-gcloud@v2

      - name: Capture live snapshot (read-only)
        run: |
          ./capture-snapshot.sh --live-aws \
            --live-azure-mg mg-root --live-azure-mg mg-prod --live-azure-mg mg-sandbox \
            --live-gcp-parent organizations/123456789 --live-gcp-parent folders/111222333 \
            --out live-snapshot.json

      - name: poly drift
        run: |
          set +e
          poly drift dist/policy-bundle.v1.json live-snapshot.json --format markdown --fail-on-drift > drift.md
          status=$?
          set -e
          cat drift.md >> "$GITHUB_STEP_SUMMARY"
          exit "$status"

      - name: Upload snapshot and report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: poly-drift-${{ github.run_id }}
          path: |
            live-snapshot.json
            drift.md
          if-no-files-found: ignore
```

Tips:

- **Alert only on critical drift.** Replace `--fail-on-drift` with `--fail-on critical`. Use `--fail-on warning` to also alert on extra AWS attachments and narrowed or missing exemptions.
- **Single-cloud monitors** need no extra flags. A job that captures only one cloud writes `capturedClouds` for that cloud, so the other clouds in a multi-cloud bundle are skipped rather than reported missing. Pass `--all-clouds` to the capture step if an empty cloud should fail the job.
- **Ignore click-ops noise** with `--no-unmanaged` while you migrate shadow policies into the bundle.
- **Pin `POLY_VERSION`** so the snapshot schema and the drift engine always match the CLI that compiled the bundle.
