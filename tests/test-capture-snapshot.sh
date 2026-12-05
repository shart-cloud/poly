#!/usr/bin/env bash
# Offline end-to-end tests for scripts/capture-snapshot.sh (ticket v0.8-02).
#
# Builds raw `aws organizations`, `az policy`, and `gcloud org-policies` CLI JSON exports that
# match compiled Golden bundles, converts them with scripts/capture-snapshot.sh, and feeds the
# resulting live-snapshot.v1 documents to `poly drift`. No network access and no cloud
# credentials are needed: the live-capture path is exercised with stub `aws`/`az`/`gcloud`
# executables on PATH that serve the same fixtures and record every invocation.
#
# Usage: tests/test-capture-snapshot.sh   (POLY_BIN=/path/to/poly to skip the cargo build)

# shellcheck disable=SC2016 # `sh -c` snippets below expand their own positional args.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="$ROOT/scripts/capture-snapshot.sh"
GOLDEN05="$ROOT/tests/golden/05-org-edge-cases/expected-bundle.json"
GOLDEN03="$ROOT/tests/golden/03-require-tags-on-create/expected-bundle.json"
NOW="2026-12-04T00:00:00Z"

PASS=0
FAIL=0
# Results go to fd 3 so commands whose stdout is redirected to a file never capture them.
exec 3>&1
pass() {
  PASS=$((PASS + 1))
  printf '  ok   %s\n' "$1" >&3
}
fail() {
  FAIL=$((FAIL + 1))
  printf '  FAIL %s\n' "$1" >&3
}
check() { # check <description> <command...>
  local desc="$1"
  shift
  if "$@"; then pass "$desc"; else fail "$desc"; fi
}
# expect_exit <description> <expected-code> <command...>
expect_exit() {
  local desc="$1" want="$2" got=0
  shift 2
  "$@" || got=$?
  if [ "$got" -eq "$want" ]; then
    pass "$desc (exit $got)"
  else
    fail "$desc (expected exit $want, got $got)"
  fi
}
contains() { grep -qF -- "$2" "$1"; }
jq_true() { jq -e "$2" "$1" >/dev/null; }

command -v jq >/dev/null 2>&1 || { echo "jq is required" >&2; exit 1; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/test-capture-snapshot.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

echo "== syntax"
check "bash -n scripts/capture-snapshot.sh" bash -n "$SCRIPT"
check "capture-snapshot.sh is executable" test -x "$SCRIPT"

if [ -n "${POLY_BIN:-}" ]; then
  POLY="$POLY_BIN"
else
  echo "== cargo build -p poly-cli --bin poly"
  (cd "$ROOT" && cargo build --quiet -p poly-cli --bin poly)
  POLY="$ROOT/target/debug/poly"
fi
[ -x "$POLY" ] || { echo "poly binary not found at $POLY" >&2; exit 1; }

# ---------------------------------------------------------------------------
# Raw CLI fixtures matching Golden 05 (org edge cases)
# ---------------------------------------------------------------------------
FX="$WORK/fixtures"
mkdir -p "$FX"

# The SCP as an operator would author it: pretty-printed, keys in a different order, and
# single-string Resource values — semantically identical to the compiled bundle document.
cat >"$FX/scp-protect-audit.json" <<'EOF'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ProtectAuditLoggingAndOrg",
      "Effect": "Deny",
      "Action": [
        "organizations:LeaveOrganization",
        "cloudtrail:StopLogging",
        "cloudtrail:DeleteTrail",
        "cloudtrail:UpdateTrail",
        "cloudtrail:PutEventSelectors",
        "logs:DeleteLogGroup",
        "logs:DeleteRetentionPolicy"
      ],
      "Resource": "*",
      "Condition": {
        "StringNotLike": { "aws:PrincipalOrgPaths": "o-org1234567/r-ab12/ou-ab12-sand0002/*" },
        "ArnNotLike": { "aws:PrincipalArn": "arn:aws:iam::*:role/OrgBreakGlass*" }
      }
    },
    {
      "Sid": "ProtectAuditLoggingAndOrgAfterWaiver",
      "Effect": "Deny",
      "Action": [
        "cloudtrail:DeleteTrail",
        "cloudtrail:PutEventSelectors",
        "cloudtrail:StopLogging",
        "cloudtrail:UpdateTrail",
        "logs:DeleteLogGroup",
        "logs:DeleteRetentionPolicy",
        "organizations:LeaveOrganization"
      ],
      "Resource": "*",
      "Condition": {
        "ArnNotLike": { "aws:PrincipalArn": ["arn:aws:iam::*:role/OrgBreakGlass*"] },
        "DateGreaterThan": { "aws:CurrentTime": "2027-03-01T00:00:00Z" },
        "StringLike": { "aws:PrincipalOrgPaths": ["o-org1234567/r-ab12/ou-ab12-sand0002/*"] }
      }
    }
  ]
}
EOF

cat >"$FX/scp-full-access.json" <<'EOF'
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}
EOF

cat >"$FX/scp-shadow.json" <<'EOF'
{"Version":"2012-10-17","Statement":[{"Sid":"ClickOpsDenyEc2","Effect":"Deny","Action":"ec2:*","Resource":"*"}]}
EOF

# describe_policy <id> <name> <type> <doc-file> <target-id>...: emulate the wrapper produced by
# `aws organizations describe-policy` + `aws organizations list-targets-for-policy`.
describe_policy() {
  local id="$1" name="$2" ptype="$3" doc="$4"
  shift 4
  local targets="[]" t
  for t in "$@"; do
    targets="$(jq -c --arg t "$t" '. + [{TargetId: $t, Arn: ("arn:aws:organizations::111122223333:" + $t), Name: $t, Type: (if ($t | startswith("r-")) then "ROOT" elif ($t | startswith("ou-")) then "ORGANIZATIONAL_UNIT" else "ACCOUNT" end)}]' <<<"$targets")"
  done
  jq -n --arg id "$id" --arg name "$name" --arg type "$ptype" --rawfile content "$doc" --argjson targets "$targets" '{
    Policy: {
      PolicySummary: {
        Id: $id,
        Arn: ("arn:aws:organizations::111122223333:policy/o-org1234567/service_control_policy/" + $id),
        Name: $name,
        Description: "",
        Type: $type,
        AwsManaged: ($name == "FullAWSAccess")
      },
      Content: $content
    },
    Targets: $targets
  }'
}

{
  describe_policy p-protect0001 poly-r-ab12-0 SERVICE_CONTROL_POLICY "$FX/scp-protect-audit.json" r-ab12
  describe_policy p-FullAWSAccess FullAWSAccess SERVICE_CONTROL_POLICY "$FX/scp-full-access.json" r-ab12 ou-ab12-prod0001
} | jq -s . >"$FX/aws-policies.json"

{
  describe_policy p-protect0001 poly-r-ab12-0 SERVICE_CONTROL_POLICY "$FX/scp-protect-audit.json" r-ab12
  describe_policy p-FullAWSAccess FullAWSAccess SERVICE_CONTROL_POLICY "$FX/scp-full-access.json" r-ab12 ou-ab12-prod0001
  describe_policy p-shadow0042 legacy-deny-ec2 SERVICE_CONTROL_POLICY "$FX/scp-shadow.json" ou-ab12-prod0001
} | jq -s . >"$FX/aws-policies-tampered.json"

# `az policy assignment list --scope /providers/Microsoft.Management/managementGroups/mg-root -o json`
cat >"$FX/az-assignments.json" <<'EOF'
[
  {
    "description": "Deny disabling Activity Log diagnostic settings",
    "displayName": "Deny disabling Activity Log diagnostic settings",
    "enforcementMode": "Default",
    "id": "/providers/Microsoft.Management/managementGroups/mg-root/providers/Microsoft.Authorization/policyAssignments/ps-protect-audit-logging",
    "identity": null,
    "location": null,
    "metadata": { "assignedBy": "poly", "createdOn": "2026-11-01T00:00:00Z" },
    "name": "ps-protect-audit-logging",
    "nonComplianceMessages": null,
    "notScopes": [],
    "parameters": {},
    "policyDefinitionId": "/providers/Microsoft.Management/managementGroups/mg-root/providers/Microsoft.Authorization/policyDefinitions/ps-protect-activity-log-diagnostics-deny",
    "scope": "/providers/Microsoft.Management/managementGroups/mg-root",
    "systemData": null,
    "type": "Microsoft.Authorization/policyAssignments"
  }
]
EOF
jq '.[0].enforcementMode = "DoNotEnforce"' "$FX/az-assignments.json" >"$FX/az-assignments-tampered.json"

# `az policy definition list --management-group mg-root -o json` (built-ins are filtered out).
cat >"$FX/az-definitions.json" <<'EOF'
[
  {
    "description": "Audit built-in that must be ignored by the capture helper.",
    "displayName": "Allowed locations",
    "id": "/providers/Microsoft.Authorization/policyDefinitions/e56962a6-4747-49cd-b67b-bf8b01975c4c",
    "metadata": { "category": "General", "version": "1.0.0" },
    "mode": "Indexed",
    "name": "e56962a6-4747-49cd-b67b-bf8b01975c4c",
    "parameters": {},
    "policyRule": { "if": { "field": "location", "notIn": "[parameters('listOfAllowedLocations')]" }, "then": { "effect": "deny" } },
    "policyType": "BuiltIn",
    "type": "Microsoft.Authorization/policyDefinitions"
  },
  {
    "description": "Custom preventive Deny policy preventing diagnostic settings from disabling log categories.",
    "displayName": "Deny disabling Activity Log diagnostic settings",
    "id": "/providers/Microsoft.Management/managementGroups/mg-root/providers/Microsoft.Authorization/policyDefinitions/ps-protect-activity-log-diagnostics-deny",
    "metadata": { "createdBy": "poly" },
    "mode": "All",
    "name": "ps-protect-activity-log-diagnostics-deny",
    "parameters": {},
    "policyRule": {
      "If": {
        "allOf": [
          { "field": "type", "equals": "Microsoft.Insights/diagnosticSettings" },
          { "field": "Microsoft.Insights/diagnosticSettings/logs[*].enabled", "equals": false }
        ]
      },
      "Then": { "effect": "deny" }
    },
    "policyType": "Custom",
    "type": "Microsoft.Authorization/policyDefinitions"
  }
]
EOF

# `az policy exemption list --scope /providers/Microsoft.Management/managementGroups/mg-sandbox -o json`
cat >"$FX/az-exemptions.json" <<'EOF'
[
  {
    "assignmentScopeValidation": "Default",
    "description": "Temporary sandbox log-sink rotation testing (owner: secops@example.com)",
    "displayName": "ps-exempt-wv-sandbox-audit-test",
    "exemptionCategory": "Waiver",
    "expiresOn": "2027-03-01T00:00:00+00:00",
    "id": "/providers/Microsoft.Management/managementGroups/mg-sandbox/providers/Microsoft.Authorization/policyExemptions/ps-exempt-wv-sandbox-audit-test",
    "metadata": null,
    "name": "ps-exempt-wv-sandbox-audit-test",
    "policyAssignmentId": "/providers/Microsoft.Management/managementGroups/mg-root/providers/Microsoft.Authorization/policyAssignments/ps-protect-audit-logging",
    "policyDefinitionReferenceIds": [],
    "resourceSelectors": [],
    "systemData": null,
    "type": "Microsoft.Authorization/policyExemptions"
  }
]
EOF

# `gcloud org-policies list --organization=123456789 --format=json`
cat >"$FX/gcp-policies-org.json" <<'EOF'
[
  {
    "etag": "CJ3t2qkGEJCb9u0C",
    "name": "organizations/123456789/policies/custom.protectAuditLogSink",
    "spec": {
      "etag": "CJ3t2qkGEJCb9u0C",
      "rules": [ { "enforce": true } ],
      "updateTime": "2026-11-01T00:00:00.000000Z"
    }
  }
]
EOF

# `gcloud org-policies list --folder=111222333 --format=json` (rules in reverse order, CEL
# reformatted: both are semantically irrelevant to drift).
cat >"$FX/gcp-policies-folder.json" <<'EOF'
[
  {
    "etag": "CKa12qkGEPCw8v0B",
    "name": "folders/111222333/policies/custom.protectAuditLogSink",
    "spec": {
      "etag": "CKa12qkGEPCw8v0B",
      "rules": [
        { "enforce": true },
        {
          "condition": {
            "expression": "request.time <  timestamp('2027-03-01T00:00:00Z')",
            "title": "wv-sandbox-audit-test"
          },
          "enforce": false
        }
      ],
      "updateTime": "2026-11-01T00:00:00.000000Z"
    }
  }
]
EOF

# `gcloud org-policies list-custom-constraints --organization=123456789 --format=json`
cat >"$FX/gcp-custom-constraints.json" <<'EOF'
[
  {
    "actionType": "DENY",
    "condition": "resource.disabled == true || resource.name.startsWith('org-audit-') || resource.name.contains('/sinks/org-audit-')",
    "description": "Deny disabling Cloud Logging sinks or deleting/mutating org-audit-* log sinks.",
    "displayName": "Protect Organization Audit Log Sinks",
    "methodTypes": [ "UPDATE", "DELETE" ],
    "name": "organizations/123456789/customConstraints/custom.protectAuditLogSink",
    "resourceTypes": [ "logging.googleapis.com/LogSink" ],
    "updateTime": "2026-11-01T00:00:00.000000Z"
  }
]
EOF

ALL_GCP_ARGS=(--gcp-policies "$FX/gcp-policies-org.json" --gcp-policies "$FX/gcp-policies-folder.json"
  --gcp-custom-constraints "$FX/gcp-custom-constraints.json")
ALL_AZURE_ARGS=(--azure-definitions "$FX/az-definitions.json" --azure-exemptions "$FX/az-exemptions.json")

# ---------------------------------------------------------------------------
# Case 1: in-sync multi-cloud snapshot
# ---------------------------------------------------------------------------
echo "== case 1: in-sync multi-cloud snapshot (Golden 05)"
S1="$WORK/snapshot-in-sync.json"
expect_exit "capture offline multi-cloud snapshot" 0 \
  "$SCRIPT" --now "$NOW" --out "$S1" \
  --aws-policies "$FX/aws-policies.json" \
  --azure-assignments "$FX/az-assignments.json" "${ALL_AZURE_ARGS[@]}" "${ALL_GCP_ARGS[@]}"
check "schemaVersion is live-snapshot.v1" jq_true "$S1" '.schemaVersion == "live-snapshot.v1"'
check "capturedAtUtc honours --now" jq_true "$S1" ".capturedAtUtc == \"$NOW\""
check "capturedClouds lists every cloud with a source (sorted)" jq_true "$S1" \
  '.capturedClouds == ["aws", "azure", "gcp"]'
check "AWS policies normalized (name, policyType, documentJson string, targets)" jq_true "$S1" '
  (.aws.policies | length) == 2
  and (.aws.policies | map(.name) | sort) == ["FullAWSAccess", "poly-r-ab12-0"]
  and all(.aws.policies[]; .policyType == "SERVICE_CONTROL_POLICY" and (.documentJson | type) == "string")
  and (.aws.policies[] | select(.name == "poly-r-ab12-0") | .attachedTargetIds) == ["r-ab12"]'
check "Azure built-in definitions filtered, custom kept with scope + scopeKind" jq_true "$S1" '
  (.azure.customDefinitions | length) == 1
  and .azure.customDefinitions[0].scope == "/providers/Microsoft.Management/managementGroups/mg-root"
  and .azure.customDefinitions[0].scopeKind == "management_group"
  and .azure.customDefinitions[0].mode == "All"'
check "Azure assignment fields (policyDefinitionId, enforcementMode, parameterValues)" jq_true "$S1" '
  .azure.assignments[0] | .name == "ps-protect-audit-logging" and .enforcementMode == "Default"
  and (.policyDefinitionId | endswith("/policyDefinitions/ps-protect-activity-log-diagnostics-deny"))
  and .parameterValues == {}'
check "Azure exemption mapped (category, expiresOn, scope from id)" jq_true "$S1" '
  .azure.exemptions[0] | .category == "Waiver" and .expiresOn == "2027-03-01T00:00:00+00:00"
  and .scope == "/providers/Microsoft.Management/managementGroups/mg-sandbox"
  and .policyDefinitionReferenceIds == []'
check "GCP org policies split into parentTarget + constraintName with rules" jq_true "$S1" '
  (.gcp.orgPolicies | map(.parentTarget) | sort) == ["folders/111222333", "organizations/123456789"]
  and all(.gcp.orgPolicies[]; .constraintName == "custom.protectAuditLogSink" and .inheritFromParent == false and .reset == false)
  and (.gcp.orgPolicies[] | select(.parentTarget == "folders/111222333") | .rules
       | map(select(.conditionCel != null)) | .[0].enforce) == false'
check "GCP custom constraint mapped (conditionCel, actionType)" jq_true "$S1" '
  .gcp.customConstraints[0] | .actionType == "DENY" and (.conditionCel | startswith("resource.disabled"))
  and .methodTypes == ["UPDATE", "DELETE"]'

expect_exit "poly drift --fail-on-drift (in sync)" 0 \
  "$POLY" drift "$GOLDEN05" "$S1" --fail-on-drift >"$WORK/c1.txt"
check "text report says 'No drift detected'" contains "$WORK/c1.txt" "No drift detected"
"$POLY" drift "$GOLDEN05" "$S1" --format json >"$WORK/c1.json"
check "JSON report: hasDrift=false, all 7 desired resources in sync" jq_true "$WORK/c1.json" '
  .hasDrift == false and .summary.desiredTotal == 7 and .summary.inSync == 7 and .findings == []
  and .capturedAtUtc == "2026-12-04T00:00:00Z"'

S1B="$WORK/snapshot-in-sync-stdout.json"
"$SCRIPT" --now "$NOW" --aws-policies "$FX/aws-policies.json" \
  --azure-assignments "$FX/az-assignments.json" "${ALL_AZURE_ARGS[@]}" "${ALL_GCP_ARGS[@]}" \
  >"$S1B" 2>"$WORK/c1b.err"
check "stdout output is byte-identical to --out output" cmp -s "$S1" "$S1B"

# ARM REST shapes (`az rest` / `{ value: [...] }` pages with nested `properties`) normalize identically.
jq '{value: map({id, name, type, properties: (del(.id, .name, .type))})}' "$FX/az-assignments.json" >"$FX/az-assignments-rest.json"
S1C="$WORK/snapshot-in-sync-rest.json"
"$SCRIPT" --now "$NOW" --out "$S1C" --aws-policies "$FX/aws-policies.json" \
  --azure-assignments "$FX/az-assignments-rest.json" "${ALL_AZURE_ARGS[@]}" "${ALL_GCP_ARGS[@]}" 2>/dev/null
check "ARM REST {value:[{properties}]} assignments normalize identically" cmp -s "$S1" "$S1C"

# Normalized AWS input form ({name, policyType, content, attachedTargetIds}).
jq '[.[] | {name: .Policy.PolicySummary.Name, policyType: "SCP", content: (.Policy.Content | fromjson), attachedTargetIds: [.Targets[].TargetId]}]' \
  "$FX/aws-policies.json" >"$FX/aws-policies-normalized.json"
S1D="$WORK/snapshot-aws-normalized.json"
"$SCRIPT" --now "$NOW" --out "$S1D" --aws-policies "$FX/aws-policies-normalized.json" 2>/dev/null
expect_exit "normalized AWS input form: no AWS drift" 0 \
  sh -c '"$1" drift "$2" "$3" --format json | jq -e "[.findings[] | select(.cloud == \"aws\")] == []" >/dev/null' _ "$POLY" "$GOLDEN05" "$S1D"

# ---------------------------------------------------------------------------
# Case 2: tampered estate (DoNotEnforce + dropped GCP policy + shadow SCP)
# ---------------------------------------------------------------------------
echo "== case 2: tampered Azure enforcement, dropped GCP policy, shadow AWS SCP"
S2="$WORK/snapshot-tampered.json"
expect_exit "capture tampered snapshot" 0 \
  "$SCRIPT" --now "$NOW" --out "$S2" \
  --aws-policies "$FX/aws-policies-tampered.json" \
  --azure-assignments "$FX/az-assignments-tampered.json" "${ALL_AZURE_ARGS[@]}" \
  --gcp-policies "$FX/gcp-policies-org.json" --gcp-custom-constraints "$FX/gcp-custom-constraints.json"

expect_exit "poly drift --fail-on-drift (tampered)" 1 \
  "$POLY" drift "$GOLDEN05" "$S2" --fail-on-drift --format json >"$WORK/c2.json"
check "JSON: hasDrift and hasCriticalDrift" jq_true "$WORK/c2.json" '.hasDrift and .hasCriticalDrift'
check "JSON: exactly 3 findings (1 missing, 1 content, 1 unmanaged)" jq_true "$WORK/c2.json" '
  (.findings | length) == 3 and .summary.missing == 1 and .summary.contentDrifted == 1
  and .summary.unmanaged == 1 and .summary.attachmentDrifted == 0 and .summary.exemptionDrifted == 0'
check "JSON: Azure assignment DoNotEnforce -> content_drifted/critical" jq_true "$WORK/c2.json" '
  any(.findings[]; .cloud == "azure" and .resourceKind == "azure_assignment" and .kind == "content_drifted"
      and .severity == "critical" and .logicalId == "az_assign_mg_root_protect_audit_logging"
      and any(.details[]; test("enforcementMode: Default -> DoNotEnforce")))'
check "JSON: dropped folder GCP policy -> missing_in_cloud/critical" jq_true "$WORK/c2.json" '
  any(.findings[]; .cloud == "gcp" and .resourceKind == "gcp_org_policy" and .kind == "missing_in_cloud"
      and .severity == "critical" and .logicalId == "gcp_orgpol_folders_111222333_custom_protect_audit_log_sink")'
check "JSON: shadow SCP -> unmanaged_in_cloud/info (FullAWSAccess not reported)" jq_true "$WORK/c2.json" '
  any(.findings[]; .cloud == "aws" and .kind == "unmanaged_in_cloud" and .severity == "info"
      and .name == "legacy-deny-ec2" and .logicalId == null)
  and ([.findings[] | select(.name == "FullAWSAccess")] == [])'

expect_exit "poly drift --format markdown --fail-on-drift (tampered)" 1 \
  "$POLY" drift "$GOLDEN05" "$S2" --fail-on-drift --format markdown >"$WORK/c2.md"
check "Markdown mentions DoNotEnforce" contains "$WORK/c2.md" "DoNotEnforce"
check "Markdown mentions missing_in_cloud" contains "$WORK/c2.md" "missing_in_cloud"
check "Markdown mentions shadow SCP legacy-deny-ec2" contains "$WORK/c2.md" "legacy-deny-ec2"

expect_exit "report-only mode (no --fail-on-drift) exits 0 despite drift" 0 \
  "$POLY" drift "$GOLDEN05" "$S2" --format text >/dev/null
"$POLY" drift "$GOLDEN05" "$S2" --no-unmanaged --format json >"$WORK/c2-nounmanaged.json"
check "--no-unmanaged drops the shadow SCP only" jq_true "$WORK/c2-nounmanaged.json" '
  (.findings | length) == 2 and .summary.unmanaged == 0'

# ---------------------------------------------------------------------------
# Case 2b: hollowed-out Azure assignment and GCP child-scope override
# ---------------------------------------------------------------------------
echo "== case 2b: hollowed-out Azure assignment (notScopes/overrides/resourceSelectors), GCP child override"
check "in-sync snapshot omits empty notScopes/overrides/resourceSelectors" jq_true "$S1" '
  .azure.assignments[0] | (has("notScopes") or has("overrides") or has("resourceSelectors")) | not'

# Each modifier alone keeps the assignment "assigned and enforced" while hollowing it out.
jq '.[0].notScopes = ["/subscriptions/00000000-0000-0000-0000-00000000beef"]' \
  "$FX/az-assignments.json" >"$FX/az-assignments-notscopes.json"
jq '.[0].overrides = [{kind: "policyEffect", value: "Audit"}]' \
  "$FX/az-assignments.json" >"$FX/az-assignments-overrides.json"
jq '.[0].resourceSelectors = [{name: "only-westus", selectors: [{kind: "resourceLocation", in: ["westus"]}]}]' \
  "$FX/az-assignments.json" >"$FX/az-assignments-selectors.json"
# ARM REST shape with the modifiers nested under `properties`.
jq '{value: map({id, name, type, properties: (del(.id, .name, .type))})}' \
  "$FX/az-assignments-overrides.json" >"$FX/az-assignments-overrides-rest.json"

for variant in notscopes:notScopes overrides:overrides selectors:resourceSelectors overrides-rest:overrides; do
  file="${variant%%:*}"
  field="${variant#*:}"
  SV="$WORK/snapshot-$file.json"
  expect_exit "capture assignment with $field ($file)" 0 \
    "$SCRIPT" --now "$NOW" --out "$SV" \
    --aws-policies "$FX/aws-policies.json" \
    --azure-assignments "$FX/az-assignments-$file.json" "${ALL_AZURE_ARGS[@]}" "${ALL_GCP_ARGS[@]}" 2>/dev/null
  check "snapshot preserves $field ($file)" jq_true "$SV" \
    ".azure.assignments[0].$field | type == \"array\" and length == 1"
  expect_exit "poly drift --no-unmanaged --fail-on-drift catches $field ($file)" 1 \
    "$POLY" drift "$GOLDEN05" "$SV" --no-unmanaged --fail-on-drift --format json >"$WORK/c2b-$file.json"
  check "$field -> content_drifted/critical on the managed assignment ($file)" jq_true "$WORK/c2b-$file.json" "
    (.findings | length) == 1 and .summary.inSync == 6
    and (.findings[0] | .kind == \"content_drifted\" and .severity == \"critical\"
         and .logicalId == \"az_assign_mg_root_protect_audit_logging\"
         and any(.details[]; startswith(\"$field: [] -> \")))"
done

# `gcloud org-policies list --project=prod-1`: a project-level override switching off a
# constraint the bundle enforces at the organization (and folder) level.
cat >"$FX/gcp-policies-project.json" <<'EOF'
[
  {
    "etag": "CPr0d1",
    "name": "projects/prod-1/policies/custom.protectAuditLogSink",
    "spec": { "rules": [ { "enforce": false } ] }
  }
]
EOF
S2B="$WORK/snapshot-gcp-child-override.json"
expect_exit "capture snapshot with a GCP project-level override" 0 \
  "$SCRIPT" --now "$NOW" --out "$S2B" \
  --aws-policies "$FX/aws-policies.json" \
  --azure-assignments "$FX/az-assignments.json" "${ALL_AZURE_ARGS[@]}" "${ALL_GCP_ARGS[@]}" \
  --gcp-policies "$FX/gcp-policies-project.json" 2>/dev/null
expect_exit "poly drift --no-unmanaged --fail-on-drift catches the GCP child override" 1 \
  "$POLY" drift "$GOLDEN05" "$S2B" --no-unmanaged --fail-on-drift --format json >"$WORK/c2b-gcp.json"
check "GCP child override -> content_drifted/critical attributed to the org policy" jq_true "$WORK/c2b-gcp.json" '
  (.findings | length) == 1 and .summary.unmanaged == 0
  and (.findings[0] | .kind == "content_drifted" and .severity == "critical"
       and .name == "custom.protectAuditLogSink @ projects/prod-1"
       and .logicalId == "gcp_orgpol_organizations_123456789_custom_protect_audit_log_sink")'

# ---------------------------------------------------------------------------
# Case 3: partial single-cloud snapshots, live capture via stubs, and CLI hygiene
# ---------------------------------------------------------------------------
echo "== case 3: partial snapshots, live read-only capture (stubbed CLIs), argument validation"
S3="$WORK/snapshot-gcp-only.json"
expect_exit "capture GCP-only snapshot" 0 "$SCRIPT" --now "$NOW" --out "$S3" "${ALL_GCP_ARGS[@]}"
check "GCP-only snapshot has empty AWS/Azure sections" jq_true "$S3" '
  .aws.policies == [] and .azure == {customDefinitions: [], initiatives: [], assignments: [], exemptions: []}
  and (.gcp.orgPolicies | length) == 2 and (.gcp.customConstraints | length) == 1'
check "GCP-only snapshot declares capturedClouds [gcp]" jq_true "$S3" '.capturedClouds == ["gcp"]'
expect_exit "poly drift on GCP-only snapshot with --fail-on-drift (AWS/Azure skipped)" 0 \
  "$POLY" drift "$GOLDEN05" "$S3" --fail-on-drift --format json >"$WORK/c3.json"
check "GCP resources in sync; uncaptured AWS/Azure skipped, not reported missing" jq_true "$WORK/c3.json" '
  .hasDrift == false and .findings == [] and .skippedClouds == ["aws", "azure"]
  and .summary.desiredTotal == 3 and .summary.inSync == 3'
"$POLY" drift "$GOLDEN05" "$S3" >"$WORK/c3.txt"
check "text report notes the skipped clouds" contains "$WORK/c3.txt" "(skipped uncaptured clouds: aws, azure)"

S3A="$WORK/snapshot-gcp-only-all-clouds.json"
expect_exit "capture GCP-only snapshot with --all-clouds" 0 \
  "$SCRIPT" --now "$NOW" --out "$S3A" --all-clouds "${ALL_GCP_ARGS[@]}"
check "--all-clouds declares every cloud captured" jq_true "$S3A" '.capturedClouds == ["aws", "azure", "gcp"]'
expect_exit "poly drift on --all-clouds GCP-only snapshot with --fail-on-drift (AWS/Azure missing)" 1 \
  "$POLY" drift "$GOLDEN05" "$S3A" --fail-on-drift --format json >"$WORK/c3a.json"
check "--all-clouds: GCP in sync; empty AWS/Azure reported missing, never content-drifted" jq_true "$WORK/c3a.json" '
  ([.findings[] | select(.cloud == "gcp")] == [])
  and ([.findings[] | .cloud] | unique) == ["aws", "azure"]
  and all(.findings[]; .kind == "missing_in_cloud" or .kind == "exemption_drifted")
  and .summary.inSync == 3 and has("skippedClouds") == false'
expect_exit "--fail-on warning fails on the --all-clouds missing guardrails" 1 \
  "$POLY" drift "$GOLDEN05" "$S3A" --fail-on warning >/dev/null
expect_exit "--fail-on-drift together with --fail-on is a usage error" 2 \
  "$POLY" drift "$GOLDEN05" "$S3A" --fail-on-drift --fail-on critical 2>/dev/null

# Golden 03: Azure-only snapshot with a custom Initiative assigned at a management group.
cat >"$FX/az-set-definitions.json" <<'EOF'
[
  {
    "description": "Bundled Azure Policy Initiative for mg-prod",
    "displayName": "Poly Preventive Guardrails (mg-prod)",
    "id": "/providers/Microsoft.Management/managementGroups/mg-prod/providers/Microsoft.Authorization/policySetDefinitions/ps-init-mg-prod-default",
    "metadata": {},
    "name": "ps-init-mg-prod-default",
    "parameters": {},
    "policyDefinitionGroups": null,
    "policyDefinitions": [
      {
        "groupNames": null,
        "parameters": { "tagName": { "value": "owner" } },
        "policyDefinitionId": "/providers/Microsoft.Authorization/policyDefinitions/871b6d14-10aa-478d-b590-94f262ecfa99",
        "policyDefinitionReferenceId": "require_tags_on_create_owner"
      },
      {
        "groupNames": null,
        "parameters": { "tagName": { "value": "env" }, "tagValue": { "value": "prod" } },
        "policyDefinitionId": "/providers/Microsoft.Authorization/policyDefinitions/1e30110a-5ceb-460c-a204-c1c3969c6d62",
        "policyDefinitionReferenceId": "require_tags_on_create_env"
      }
    ],
    "policyType": "Custom",
    "type": "Microsoft.Authorization/policySetDefinitions"
  }
]
EOF
cat >"$FX/az-assignments-03.json" <<'EOF'
[
  {
    "displayName": "Poly Preventive Guardrails (mg-prod)",
    "enforcementMode": "Default",
    "id": "/providers/Microsoft.Management/managementGroups/mg-prod/providers/Microsoft.Authorization/policyAssignments/ps-tags-mg-prod",
    "name": "ps-tags-mg-prod",
    "notScopes": [],
    "parameters": null,
    "policyDefinitionId": "/providers/Microsoft.Management/managementGroups/mg-prod/providers/Microsoft.Authorization/policySetDefinitions/ps-init-mg-prod-default",
    "scope": "/providers/Microsoft.Management/managementGroups/mg-prod",
    "type": "Microsoft.Authorization/policyAssignments"
  }
]
EOF
S3B="$WORK/snapshot-azure-only.json"
expect_exit "capture Azure-only snapshot with an Initiative (Golden 03)" 0 \
  "$SCRIPT" --now "$NOW" --out "$S3B" \
  --azure-initiatives "$FX/az-set-definitions.json" --azure-assignments "$FX/az-assignments-03.json"
check "Initiative members mapped (referenceId, policyDefinitionId, parameterValues)" jq_true "$S3B" '
  .azure.initiatives[0] | .name == "ps-init-mg-prod-default" and (.members | length) == 2
  and (.members | map(.referenceId) | sort) == ["require_tags_on_create_env", "require_tags_on_create_owner"]'
"$POLY" drift "$GOLDEN03" "$S3B" --format json >"$WORK/c3b.json"
check "Golden 03: Azure-only capture is in sync and skips the uncaptured AWS SCP" jq_true "$WORK/c3b.json" '
  .findings == [] and .skippedClouds == ["aws"] and .capturedAtUtc == "2026-12-04T00:00:00Z"'
S3BA="$WORK/snapshot-azure-only-all-clouds.json"
"$SCRIPT" --now "$NOW" --out "$S3BA" --all-clouds \
  --azure-initiatives "$FX/az-set-definitions.json" --azure-assignments "$FX/az-assignments-03.json" 2>/dev/null
"$POLY" drift "$GOLDEN03" "$S3BA" --format json >"$WORK/c3ba.json"
check "Golden 03 --all-clouds: no Azure drift; only the uncaptured AWS SCP is missing" jq_true "$WORK/c3ba.json" '
  ([.findings[] | select(.cloud == "azure")] == [])
  and ([.findings[] | select(.cloud == "aws") | .kind] == ["missing_in_cloud"])'

# Live read-only capture through stub CLIs serving the same fixtures.
STUB="$WORK/stub-bin"
mkdir -p "$STUB"
CALLS="$WORK/cli-calls.log"
: >"$CALLS"
cat >"$STUB/aws" <<EOF
#!/usr/bin/env bash
set -euo pipefail
echo "aws \$*" >>"$CALLS"
case "\$1 \$2" in
  "organizations list-policies")
    case "\$*" in
      *SERVICE_CONTROL_POLICY*) jq '{Policies: [.[] | .Policy.PolicySummary]}' "$FX/aws-policies.json" ;;
      *) echo '{"Policies": []}' ;;
    esac ;;
  "organizations describe-policy")
    jq --arg id "\$4" '.[] | select(.Policy.PolicySummary.Id == \$id) | {Policy}' "$FX/aws-policies.json" ;;
  "organizations list-targets-for-policy")
    jq --arg id "\$4" '.[] | select(.Policy.PolicySummary.Id == \$id) | {Targets}' "$FX/aws-policies.json" ;;
  *) echo "unexpected aws call: \$*" >&2; exit 99 ;;
esac
EOF
cat >"$STUB/az" <<EOF
#!/usr/bin/env bash
set -euo pipefail
echo "az \$*" >>"$CALLS"
case "\$1 \$2 \$3" in
  "policy assignment list")
    case "\$*" in *managementGroups/mg-root*) cat "$FX/az-assignments.json" ;; *) echo '[]' ;; esac ;;
  "policy definition list")
    case "\$*" in *"--management-group mg-root"*) cat "$FX/az-definitions.json" ;; *) echo '[]' ;; esac ;;
  "policy set-definition list") echo '[]' ;;
  "policy exemption list")
    case "\$*" in *managementGroups/mg-sandbox*) cat "$FX/az-exemptions.json" ;; *) echo '[]' ;; esac ;;
  *) echo "unexpected az call: \$*" >&2; exit 99 ;;
esac
EOF
cat >"$STUB/gcloud" <<EOF
#!/usr/bin/env bash
set -euo pipefail
echo "gcloud \$*" >>"$CALLS"
case "\$1 \$2 \$3" in
  "org-policies list --organization=123456789") cat "$FX/gcp-policies-org.json" ;;
  "org-policies list --folder=111222333") cat "$FX/gcp-policies-folder.json" ;;
  "org-policies list-custom-constraints --organization=123456789") cat "$FX/gcp-custom-constraints.json" ;;
  *) echo "unexpected gcloud call: \$*" >&2; exit 99 ;;
esac
EOF
chmod +x "$STUB/aws" "$STUB/az" "$STUB/gcloud"

S3L="$WORK/snapshot-live.json"
expect_exit "live capture (--live-aws, --live-azure-mg x2, --live-gcp-parent/--live-gcp)" 0 \
  env PATH="$STUB:$PATH" "$SCRIPT" --now "$NOW" --out "$S3L" \
  --live-aws --live-azure-mg mg-root --live-azure-scope /providers/Microsoft.Management/managementGroups/mg-sandbox \
  --live-gcp-parent organizations/123456789 --live-gcp folders/111222333
check "live capture output is identical to the offline transform" cmp -s "$S1" "$S3L"
expect_exit "poly drift on live snapshot --fail-on-drift" 0 \
  "$POLY" drift "$GOLDEN05" "$S3L" --fail-on-drift >/dev/null
check "live capture issued only read-only list/describe calls" \
  sh -c '! grep -Ev "^(aws organizations (list-policies|describe-policy|list-targets-for-policy)|az policy (assignment|definition|set-definition|exemption) list|gcloud org-policies (list|list-custom-constraints)) " "$1"' _ "$CALLS"
check "live AWS capture listed both SCPs and RCPs" \
  sh -c 'grep -q "SERVICE_CONTROL_POLICY" "$1" && grep -q "RESOURCE_CONTROL_POLICY" "$1"' _ "$CALLS"

# Missing CLI on PATH fails with a clear message (exit 1).
NOCLI="$WORK/no-cli-bin"
mkdir -p "$NOCLI"
ln -s "$(command -v jq)" "$NOCLI/jq"
for tool in bash env mktemp rm cp mv cat date dirname head tr cut sed chmod; do
  p="$(command -v "$tool" 2>/dev/null || true)"
  [ -n "$p" ] && ln -sf "$p" "$NOCLI/$tool"
done
expect_exit "--live-gcp-parent without gcloud installed" 1 \
  env PATH="$NOCLI" "$SCRIPT" --live-gcp-parent organizations/1 2>"$WORK/nocli.err"
check "missing-CLI error names gcloud" contains "$WORK/nocli.err" "gcloud is not installed"

# Help and argument validation (usage errors exit 2, input errors exit 1).
expect_exit "--help" 0 "$SCRIPT" --help >"$WORK/help.txt"
check "--help documents offline and live flags" sh -c \
  'grep -q -- "--aws-policies" "$1" && grep -q -- "--live-azure-mg" "$1" && grep -q -- "--gcp-custom-constraints" "$1"' _ "$WORK/help.txt"
check "--help documents --all-clouds and capturedClouds" sh -c \
  'grep -q -- "--all-clouds" "$1" && grep -q "capturedClouds" "$1"' _ "$WORK/help.txt"
expect_exit "--all-clouds alone is not a source" 2 "$SCRIPT" --all-clouds 2>/dev/null
expect_exit "no sources" 2 "$SCRIPT" 2>/dev/null
expect_exit "unknown option" 2 "$SCRIPT" --bogus 2>/dev/null
expect_exit "positional argument" 2 "$SCRIPT" snapshot.json 2>/dev/null
expect_exit "flag missing its value" 2 "$SCRIPT" --gcp-policies 2>/dev/null
expect_exit "flag followed by another flag" 2 "$SCRIPT" --out --gcp-policies "$FX/gcp-policies-org.json" 2>/dev/null
expect_exit "--opt=value form rejected" 2 "$SCRIPT" --gcp-policies="$FX/gcp-policies-org.json" 2>/dev/null
expect_exit "invalid --now" 2 "$SCRIPT" --now yesterday "${ALL_GCP_ARGS[@]}" 2>/dev/null
expect_exit "invalid GCP parent" 2 "$SCRIPT" --live-gcp-parent billingAccounts/1 2>/dev/null
expect_exit "invalid Azure scope" 2 "$SCRIPT" --live-azure-scope /subscriptions/s/resourceGroups/rg 2>/dev/null
expect_exit "invalid --live-aws-types" 2 "$SCRIPT" --live-aws --live-aws-types tag 2>/dev/null
expect_exit "missing input file" 1 "$SCRIPT" --gcp-policies "$WORK/nope.json" 2>/dev/null
printf '{not json' >"$WORK/bad.json"
expect_exit "malformed JSON input" 1 "$SCRIPT" --azure-assignments "$WORK/bad.json" 2>"$WORK/bad.err"
check "malformed JSON error names the flag" contains "$WORK/bad.err" "azure-assignments"
echo '[{"name": "not-a-policy-name"}]' >"$WORK/bad-gcp.json"
expect_exit "unrecognized GCP policy name" 1 "$SCRIPT" --gcp-policies "$WORK/bad-gcp.json" 2>"$WORK/bad-gcp.err"
check "GCP name error is explained" contains "$WORK/bad-gcp.err" "unrecognized GCP policy name"
expect_exit "--out into a missing directory" 1 \
  "$SCRIPT" --out "$WORK/missing-dir/s.json" "${ALL_GCP_ARGS[@]}" 2>/dev/null
check "no temp files left beside --out" sh -c '! ls -a "$1" | grep -q "^\.capture-snapshot\."' _ "$WORK"

echo
printf 'capture-snapshot: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
