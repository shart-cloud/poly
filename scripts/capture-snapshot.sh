#!/usr/bin/env bash
# capture-snapshot.sh — build a `live-snapshot.v1` JSON document for `poly drift`.
#
# Strictly READ-ONLY: this script only reads local JSON files and, in live mode, invokes
# `list` / `describe` subcommands of the `aws`, `az`, and `gcloud` CLIs. It never creates,
# updates, attaches, or deletes any cloud resource.
#
# Compatible with bash 3.2+ (macOS default) and jq 1.6+.

set -euo pipefail

PROG="capture-snapshot.sh"
SNAPSHOT_VERSION="live-snapshot.v1"

usage() {
  cat <<'EOF'
Usage: scripts/capture-snapshot.sh [sources...] [--all-clouds] [--out <file>] [--now <rfc3339>]

Normalize AWS Organizations, Azure Policy, and GCP Org Policy state into a
`live-snapshot.v1` JSON document for `poly drift <bundle.json> <snapshot.json>`.
Read-only: only local files are read and only `list`/`describe` cloud CLI calls are made.

Offline transform sources (no network; every flag is repeatable and may be combined):
  --aws-policies <file>            JSON array (or single object) of AWS SCPs/RCPs, either
                                     normalized: {name, policyType?, documentJson|content,
                                                  attachedTargetIds?}
                                     or wrapped `describe-policy` output:
                                       {Policy: {PolicySummary: {Name, Type}, Content},
                                        Targets: [{TargetId}]}
  --azure-assignments <file>       `az policy assignment list --output json`
  --azure-definitions <file>       `az policy definition list --output json` (Custom only)
  --azure-initiatives <file>       `az policy set-definition list --output json` (Custom only)
  --azure-exemptions <file>        `az policy exemption list --output json`
  --gcp-policies <file>            `gcloud org-policies list --format=json`
  --gcp-custom-constraints <file>  `gcloud org-policies list-custom-constraints --format=json`

Live read-only capture sources (repeatable; output goes through the same normalizers):
  --live-aws                       aws organizations list-policies / describe-policy /
                                   list-targets-for-policy (SCPs and RCPs)
  --live-aws-types <list>          Comma-separated AWS policy types for --live-aws:
                                   scp, rcp (default: scp,rcp)
  --live-azure-mg <id>             Management group: az policy {assignment,definition,
                                   set-definition,exemption} list at that scope
  --live-azure-sub <id>            Subscription (same commands, subscription scope)
  --live-azure-scope <arm-scope>   Full ARM scope: /providers/Microsoft.Management/
                                   managementGroups/<id> or /subscriptions/<id>
  --live-gcp-parent <parent>       organizations/<id>, folders/<id>, or projects/<id>:
  --live-gcp <parent>                gcloud org-policies list (+ list-custom-constraints
                                     for organizations)

Coverage:
  --all-clouds                     Declare every cloud captured (capturedClouds:
                                   ["aws","azure","gcp"]) even when some had no source, so
                                   `poly drift` reports their desired resources as missing

Output:
  --out <file>                     Write the snapshot to <file> (default: stdout)
  --now <rfc3339>                  capturedAtUtc value (default: current UTC time)
  -h, --help                       Show this help

The snapshot declares `capturedClouds`: the sorted set of clouds that had at least one
source (e.g. ["gcp"] for a GCP-only capture). Clouds with no source are emitted as empty
sections and `poly drift` skips them (reported as `skippedClouds`) instead of flagging
every desired resource there as missing. Pass --all-clouds to treat an empty cloud as
"nothing deployed" and get those resources reported missing.

Exit status: 0 success, 1 capture/normalization error, 2 usage error.
EOF
}

die() {
  printf '%s: error: %s\n' "$PROG" "$1" >&2
  exit 1
}

usage_error() {
  printf '%s: %s\n' "$PROG" "$1" >&2
  printf "Run '%s --help' for usage.\n" "$PROG" >&2
  exit 2
}

warn() {
  printf '%s: warning: %s\n' "$PROG" "$1" >&2
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "$1 is not installed or not on PATH ($2)"
}

# ---------------------------------------------------------------------------
# jq normalizers (shared by offline and live modes)
# ---------------------------------------------------------------------------

# Accepts an array, a single object, an `az rest`-style {value: [...]} page, or a
# gcloud-style {policies|customConstraints: [...]} wrapper and yields a flat array.
# shellcheck disable=SC2016
JQ_LIB='
def as_list(key):
  if type == "array" then .
  elif type == "object" and (.value | type) == "array" then .value
  elif type == "object" and key != null and (.[key] | type) == "array" then .[key]
  elif type == "object" then [.]
  elif . == null then []
  else error("expected a JSON array or object, got \(type)")
  end;

def props: (.properties // {}) as $p | . + $p;

def arm_scope_of(id):
  (id // "") | sub("/providers/microsoft\\.authorization/.*$"; ""; "i");

def scope_kind(scope):
  if (scope | ascii_downcase | test("/providers/microsoft\\.management/managementgroups/"))
  then "management_group"
  elif (scope | ascii_downcase | startswith("/subscriptions/")) then "subscription"
  else error("unsupported Azure scope `\(scope)` (expected a management group or subscription)")
  end;

def obj_or_empty: if type == "object" then . else {} end;

def aws_type:
  (. // "SERVICE_CONTROL_POLICY") | ascii_upcase
  | if . == "SCP" then "SERVICE_CONTROL_POLICY"
    elif . == "RCP" then "RESOURCE_CONTROL_POLICY"
    else . end;

def doc_string:
  if . == null then null
  elif type == "string" then .
  else tojson end;

def target_ids:
  (if type == "object" and has("Targets") then .Targets else . end) // []
  | map(if type == "string" then . else (.TargetId // .targetId // error("AWS target without TargetId")) end);

def norm_aws:
  as_list("Policies")
  | map(
      if has("Policy") then
        (.Policy.PolicySummary // {}) as $s
        | { name: ($s.Name // error("AWS describe-policy output without PolicySummary.Name")),
            policyType: ($s.Type | aws_type),
            documentJson: (.Policy.Content | doc_string),
            attachedTargetIds: (.Targets | target_ids) }
      else
        { name: (.name // .Name // error("AWS policy without name")),
          policyType: ((.policyType // .PolicyType // .type // .Type) | aws_type),
          documentJson: ((.documentJson // .content // .Content) | doc_string),
          attachedTargetIds: ((.attachedTargetIds // .Targets // .targets) | target_ids) }
      end
      | if .documentJson == null then error("AWS policy `\(.name)` has no documentJson/content (use describe-policy output)") else . end
    )
  | map(select(.policyType == "SERVICE_CONTROL_POLICY" or .policyType == "RESOURCE_CONTROL_POLICY"))
  | map(.attachedTargetIds |= unique)
  | unique_by([.policyType, .name]);

def norm_az_assignments:
  as_list(null) | map(props)
  | map((.scope // arm_scope_of(.id)) as $scope
      | { name: (.name // error("Azure assignment without name")),
          scope: $scope,
          scopeKind: scope_kind($scope),
          policyDefinitionId: (.policyDefinitionId // error("Azure assignment `\(.name)` without policyDefinitionId")),
          enforcementMode: (if ((.enforcementMode // "Default") | ascii_downcase) == "donotenforce"
                            then "DoNotEnforce" else "Default" end),
          parameterValues: (.parameters | obj_or_empty) }
        # Scope exclusions, effect overrides, and resource selectors hollow out an
        # assignment in place; keep them so `poly drift` flags the narrowing.
        + (if ((.notScopes // []) | length) > 0 then {notScopes: .notScopes} else {} end)
        + (if ((.overrides // []) | length) > 0 then {overrides: .overrides} else {} end)
        + (if ((.resourceSelectors // []) | length) > 0 then {resourceSelectors: .resourceSelectors} else {} end))
  | unique_by([(.scope | ascii_downcase), (.name | ascii_downcase)]);

def is_custom: ((.policyType // "Custom") | ascii_downcase) == "custom";

def norm_az_definitions:
  as_list(null) | map(props) | map(select(is_custom))
  | map(arm_scope_of(.id) as $scope
      | if $scope == "" then error("Azure definition `\(.name)` has no ARM id to derive its scope") else . end
      | { name: (.name // error("Azure definition without name")),
          scope: $scope,
          scopeKind: scope_kind($scope),
          mode: (.mode // ""),
          policyRule: (.policyRule // error("Azure definition `\(.name)` without policyRule")),
          parameters: (.parameters | obj_or_empty) })
  | unique_by([(.scope | ascii_downcase), (.name | ascii_downcase)]);

def norm_az_initiatives:
  as_list(null) | map(props) | map(select(is_custom))
  | map(arm_scope_of(.id) as $scope
      | if $scope == "" then error("Azure initiative `\(.name)` has no ARM id to derive its scope") else . end
      | { name: (.name // error("Azure initiative without name")),
          scope: $scope,
          scopeKind: scope_kind($scope),
          members: ((.policyDefinitions // []) | map(
            { referenceId: (.policyDefinitionReferenceId // .referenceId // ""),
              policyDefinitionId: (.policyDefinitionId // error("Azure initiative member without policyDefinitionId")),
              parameterValues: (.parameters | obj_or_empty) })) })
  | unique_by([(.scope | ascii_downcase), (.name | ascii_downcase)]);

def norm_az_exemptions:
  as_list(null) | map(props)
  | map((.scope // arm_scope_of(.id)) as $scope
      | { name: (.name // error("Azure exemption without name")),
          scope: $scope,
          scopeKind: scope_kind($scope),
          policyAssignmentId: (.policyAssignmentId // error("Azure exemption `\(.name)` without policyAssignmentId")),
          category: (.exemptionCategory // .category // ""),
          policyDefinitionReferenceIds: (.policyDefinitionReferenceIds // []) }
        + (if (.expiresOn // null) == null then {} else {expiresOn: .expiresOn} end))
  | unique_by([(.scope | ascii_downcase), (.name | ascii_downcase)]);

def gcp_rule:
  ({}
   + (if .enforce != null then {enforce: (.enforce == true or .enforce == "true")} else {} end)
   + (if .allowAll != null then {allowAll: (.allowAll == true or .allowAll == "true")} else {} end)
   + (if .denyAll != null then {denyAll: (.denyAll == true or .denyAll == "true")} else {} end)
   + {allowedValues: (.values.allowedValues // .allowedValues // []),
      deniedValues: (.values.deniedValues // .deniedValues // [])}
   + (if (.condition.expression // null) != null then {conditionCel: .condition.expression}
      elif (.conditionCel // null) != null then {conditionCel: .conditionCel}
      else {} end));

def norm_gcp_policies:
  as_list("policies")
  | map((.name // error("GCP policy without name")) as $n
      | ($n | capture("^(?<parent>(organizations|folders|projects)/[^/]+)/policies/(?<c>.+)$")
          // error("unrecognized GCP policy name `\($n)` (expected <parent>/policies/<constraint>)")) as $m
      | (.spec // {}) as $spec
      | { parentTarget: $m.parent,
          constraintName: (if ($m.c | startswith("custom.")) then $m.c else "constraints/\($m.c)" end),
          inheritFromParent: ($spec.inheritFromParent == true),
          reset: ($spec.reset == true),
          rules: (($spec.rules // []) | map(gcp_rule)) })
  | unique_by([.parentTarget, .constraintName]);

def norm_gcp_constraints:
  as_list("customConstraints")
  | map({ name: (.name // error("GCP custom constraint without name")),
          resourceTypes: (.resourceTypes // []),
          methodTypes: (.methodTypes // []),
          conditionCel: (.condition // .conditionCel // ""),
          actionType: ((.actionType // error("GCP custom constraint `\(.name)` without actionType")) | ascii_upcase) })
  | unique_by(.name);
'

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

OUT=""
NOW=""
LIVE_AWS=0
LIVE_AWS_TYPES="scp,rcp"
# Newline-separated lists (bash 3.2 has no associative arrays and `set -u` rejects
# expanding empty arrays before bash 4.4).
OFFLINE_INPUTS=""   # lines of "<source>\t<path>"
LIVE_AZURE_SCOPES=""
LIVE_GCP_PARENTS=""
ALL_CLOUDS=0

add_offline() {
  [ -n "$2" ] || usage_error "option '$1' requires a value"
  OFFLINE_INPUTS="${OFFLINE_INPUTS}$1	$2
"
}

require_value() {
  if [ "$#" -lt 2 ] || [ -z "$2" ]; then
    usage_error "option '$1' requires a value"
  fi
  case "$2" in
    --*) usage_error "option '$1' requires a value (got '$2')" ;;
  esac
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    -h | --help)
      usage
      exit 0
      ;;
    --out | --now | --aws-policies | --azure-assignments | --azure-definitions | \
      --azure-initiatives | --azure-exemptions | --gcp-policies | --gcp-custom-constraints | \
      --live-aws-types | --live-azure-mg | --live-azure-sub | --live-azure-scope | \
      --live-gcp-parent | --live-gcp)
      require_value "$@"
      opt="$1"
      val="$2"
      shift 2
      case "$opt" in
        --out) OUT="$val" ;;
        --now) NOW="$val" ;;
        --live-aws-types) LIVE_AWS_TYPES="$val" ;;
        --live-azure-mg)
          case "$val" in /*) usage_error "--live-azure-mg takes a bare management group id (use --live-azure-scope for ARM paths)" ;; esac
          LIVE_AZURE_SCOPES="${LIVE_AZURE_SCOPES}/providers/Microsoft.Management/managementGroups/${val}
"
          ;;
        --live-azure-sub)
          case "$val" in /*) usage_error "--live-azure-sub takes a bare subscription id (use --live-azure-scope for ARM paths)" ;; esac
          LIVE_AZURE_SCOPES="${LIVE_AZURE_SCOPES}/subscriptions/${val}
"
          ;;
        --live-azure-scope)
          LIVE_AZURE_SCOPES="${LIVE_AZURE_SCOPES}${val%/}
"
          ;;
        --live-gcp-parent | --live-gcp)
          LIVE_GCP_PARENTS="${LIVE_GCP_PARENTS}${val%/}
"
          ;;
        *) add_offline "${opt#--}" "$val" ;;
      esac
      ;;
    --out=* | --now=* | --aws-policies=* | --azure-*=* | --gcp-*=* | --live-*=*)
      usage_error "use '${1%%=*} <value>' (separate argument), not '$1'"
      ;;
    --live-aws)
      LIVE_AWS=1
      shift
      ;;
    --all-clouds)
      ALL_CLOUDS=1
      shift
      ;;
    -*)
      usage_error "unknown option '$1'"
      ;;
    *)
      usage_error "unexpected argument '$1'"
      ;;
  esac
done

if [ -z "$OFFLINE_INPUTS" ] && [ "$LIVE_AWS" -eq 0 ] && [ -z "$LIVE_AZURE_SCOPES" ] && [ -z "$LIVE_GCP_PARENTS" ]; then
  usage_error "no sources given (pass at least one --aws-*/--azure-*/--gcp-* file or --live-* flag)"
fi

RFC3339_RE='^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$'
if [ -n "$NOW" ]; then
  [[ "$NOW" =~ $RFC3339_RE ]] || usage_error "--now '$NOW' is not an RFC 3339 timestamp (e.g. 2026-12-02T00:00:00Z)"
else
  NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
fi

AWS_TYPE_FILTERS=""
if [ "$LIVE_AWS" -eq 1 ]; then
  old_ifs="$IFS"
  IFS=','
  for t in $LIVE_AWS_TYPES; do
    case "$t" in
      scp | SCP) AWS_TYPE_FILTERS="${AWS_TYPE_FILTERS} SERVICE_CONTROL_POLICY" ;;
      rcp | RCP) AWS_TYPE_FILTERS="${AWS_TYPE_FILTERS} RESOURCE_CONTROL_POLICY" ;;
      *) IFS="$old_ifs"; usage_error "unknown --live-aws-types entry '$t' (expected scp, rcp)" ;;
    esac
  done
  IFS="$old_ifs"
  [ -n "$AWS_TYPE_FILTERS" ] || usage_error "--live-aws-types must name at least one of scp, rcp"
fi

if [ -n "$LIVE_AZURE_SCOPES" ]; then
  while IFS= read -r scope; do
    [ -n "$scope" ] || continue
    case "$scope" in
      /providers/Microsoft.Management/managementGroups/?* | /subscriptions/?*) ;;
      *) usage_error "unsupported Azure scope '$scope' (expected /providers/Microsoft.Management/managementGroups/<id> or /subscriptions/<id>)" ;;
    esac
    rest="${scope#/providers/Microsoft.Management/managementGroups/}"
    rest="${rest#/subscriptions/}"
    case "$rest" in */*) usage_error "Azure scope '$scope' must be a management group or subscription, not a child scope" ;; esac
  done <<EOF
$LIVE_AZURE_SCOPES
EOF
fi

if [ -n "$LIVE_GCP_PARENTS" ]; then
  while IFS= read -r parent; do
    [ -n "$parent" ] || continue
    case "$parent" in
      organizations/?* | folders/?* | projects/?*)
        case "${parent#*/}" in */*) usage_error "GCP parent '$parent' must be organizations/<id>, folders/<id>, or projects/<id>" ;; esac
        ;;
      *) usage_error "GCP parent '$parent' must be organizations/<id>, folders/<id>, or projects/<id>" ;;
    esac
  done <<EOF
$LIVE_GCP_PARENTS
EOF
fi

# Declared coverage: every cloud with at least one offline or live source (or all three with
# --all-clouds), in sorted order.
CAPTURED_AWS="$LIVE_AWS"
CAPTURED_AZURE=0
CAPTURED_GCP=0
if [ -n "$LIVE_AZURE_SCOPES" ]; then CAPTURED_AZURE=1; fi
if [ -n "$LIVE_GCP_PARENTS" ]; then CAPTURED_GCP=1; fi
if [ -n "$OFFLINE_INPUTS" ]; then
  while IFS='	' read -r src _; do
    case "$src" in
      aws-*) CAPTURED_AWS=1 ;;
      azure-*) CAPTURED_AZURE=1 ;;
      gcp-*) CAPTURED_GCP=1 ;;
    esac
  done <<EOF
$OFFLINE_INPUTS
EOF
fi
if [ "$ALL_CLOUDS" -eq 1 ]; then
  CAPTURED_AWS=1
  CAPTURED_AZURE=1
  CAPTURED_GCP=1
fi
CAPTURED_CLOUDS=""
if [ "$CAPTURED_AWS" -eq 1 ]; then CAPTURED_CLOUDS="${CAPTURED_CLOUDS},\"aws\""; fi
if [ "$CAPTURED_AZURE" -eq 1 ]; then CAPTURED_CLOUDS="${CAPTURED_CLOUDS},\"azure\""; fi
if [ "$CAPTURED_GCP" -eq 1 ]; then CAPTURED_CLOUDS="${CAPTURED_CLOUDS},\"gcp\""; fi
CAPTURED_CLOUDS="[${CAPTURED_CLOUDS#,}]"

need_cmd jq "https://jqlang.github.io/jq/"

# ---------------------------------------------------------------------------
# Workspace
# ---------------------------------------------------------------------------

WORK="$(mktemp -d "${TMPDIR:-/tmp}/capture-snapshot.XXXXXX")"
cleanup() {
  rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

SEQ=0
# stage <source> <file>: validate JSON and stage it for <source>.
stage() {
  SEQ=$((SEQ + 1))
  if ! jq empty "$2" 2>"$WORK/jq.err"; then
    die "$1: '$2' is not valid JSON: $(head -n 1 "$WORK/jq.err")"
  fi
  cp "$2" "$WORK/raw.$1.$SEQ.json"
}

# ---------------------------------------------------------------------------
# Offline inputs
# ---------------------------------------------------------------------------

if [ -n "$OFFLINE_INPUTS" ]; then
  while IFS='	' read -r src path; do
    [ -n "$src" ] || continue
    [ -f "$path" ] || die "--$src: no such file '$path'"
    [ -r "$path" ] || die "--$src: cannot read '$path'"
    stage "$src" "$path"
  done <<EOF
$OFFLINE_INPUTS
EOF
fi

# ---------------------------------------------------------------------------
# Live read-only capture
# ---------------------------------------------------------------------------

# run_ro <description> <out-file> <cmd...>: run a read-only CLI call, failing with context.
run_ro() {
  local what="$1" outfile="$2"
  shift 2
  if ! "$@" >"$outfile" 2>"$WORK/cli.err"; then
    die "$what failed: $(tr '\n' ' ' <"$WORK/cli.err" | cut -c1-400)"
  fi
}

if [ "$LIVE_AWS" -eq 1 ]; then
  need_cmd aws "install the AWS CLI v2 and authenticate to the Organizations management (or delegated admin) account"
  printf '[]' >"$WORK/live-aws.json"
  for ptype in $AWS_TYPE_FILTERS; do
    run_ro "aws organizations list-policies --filter $ptype" "$WORK/aws-list.json" \
      aws organizations list-policies --filter "$ptype" --output json
    jq -r '.Policies[]?.Id' "$WORK/aws-list.json" >"$WORK/aws-ids.txt"
    while IFS= read -r pid; do
      [ -n "$pid" ] || continue
      run_ro "aws organizations describe-policy --policy-id $pid" "$WORK/aws-desc.json" \
        aws organizations describe-policy --policy-id "$pid" --output json
      run_ro "aws organizations list-targets-for-policy --policy-id $pid" "$WORK/aws-targets.json" \
        aws organizations list-targets-for-policy --policy-id "$pid" --output json
      jq --slurpfile d "$WORK/aws-desc.json" --slurpfile t "$WORK/aws-targets.json" \
        '. + [{Policy: $d[0].Policy, Targets: ($t[0].Targets // [])}]' \
        "$WORK/live-aws.json" >"$WORK/live-aws.next.json"
      mv "$WORK/live-aws.next.json" "$WORK/live-aws.json"
    done <"$WORK/aws-ids.txt"
  done
  stage aws-policies "$WORK/live-aws.json"
fi

if [ -n "$LIVE_AZURE_SCOPES" ]; then
  need_cmd az "install the Azure CLI and run 'az login' with Reader (or Resource Policy Reader) access"
  while IFS= read -r scope; do
    [ -n "$scope" ] || continue
    case "$scope" in
      /subscriptions/*) def_scope=(--subscription "${scope#/subscriptions/}") ;;
      *) def_scope=(--management-group "${scope#/providers/Microsoft.Management/managementGroups/}") ;;
    esac
    run_ro "az policy assignment list --scope $scope" "$WORK/az.json" \
      az policy assignment list --scope "$scope" --output json
    stage azure-assignments "$WORK/az.json"
    run_ro "az policy definition list ${def_scope[*]}" "$WORK/az.json" \
      az policy definition list "${def_scope[@]}" --output json
    stage azure-definitions "$WORK/az.json"
    run_ro "az policy set-definition list ${def_scope[*]}" "$WORK/az.json" \
      az policy set-definition list "${def_scope[@]}" --output json
    stage azure-initiatives "$WORK/az.json"
    run_ro "az policy exemption list --scope $scope" "$WORK/az.json" \
      az policy exemption list --scope "$scope" --output json
    stage azure-exemptions "$WORK/az.json"
  done <<EOF
$LIVE_AZURE_SCOPES
EOF
fi

if [ -n "$LIVE_GCP_PARENTS" ]; then
  need_cmd gcloud "install the Google Cloud CLI and authenticate with roles/orgpolicy.policyViewer"
  while IFS= read -r parent; do
    [ -n "$parent" ] || continue
    kind="${parent%%/*}"
    id="${parent#*/}"
    case "$kind" in
      organizations) flag="--organization=$id" ;;
      folders) flag="--folder=$id" ;;
      projects) flag="--project=$id" ;;
    esac
    run_ro "gcloud org-policies list $flag" "$WORK/gcp.json" \
      gcloud org-policies list "$flag" --format=json
    stage gcp-policies "$WORK/gcp.json"
    if [ "$kind" = "organizations" ]; then
      run_ro "gcloud org-policies list-custom-constraints $flag" "$WORK/gcp.json" \
        gcloud org-policies list-custom-constraints "$flag" --format=json
      stage gcp-custom-constraints "$WORK/gcp.json"
    fi
  done <<EOF
$LIVE_GCP_PARENTS
EOF
fi

# ---------------------------------------------------------------------------
# Normalize
# ---------------------------------------------------------------------------

# normalize <source> <jq-function> <out>: merge every staged file for <source> and normalize.
normalize() {
  local src="$1" fn="$2" out="$3" files=""
  for f in "$WORK"/raw."$src".*.json; do
    [ -e "$f" ] && files="yes"
  done
  if [ -z "$files" ]; then
    printf '[]' >"$out"
    return 0
  fi
  if ! jq -s "$JQ_LIB"' map('"$fn"') | add // []' "$WORK"/raw."$src".*.json >"$out" 2>"$WORK/jq.err"; then
    die "--$src: cannot normalize input: $(sed 's/^jq: error ([^)]*): //' "$WORK/jq.err" | head -n 1)"
  fi
}

normalize aws-policies norm_aws "$WORK/n.aws.json"
normalize azure-assignments norm_az_assignments "$WORK/n.azasg.json"
normalize azure-definitions norm_az_definitions "$WORK/n.azdef.json"
normalize azure-initiatives norm_az_initiatives "$WORK/n.azini.json"
normalize azure-exemptions norm_az_exemptions "$WORK/n.azex.json"
normalize gcp-policies norm_gcp_policies "$WORK/n.gcppol.json"
normalize gcp-custom-constraints norm_gcp_constraints "$WORK/n.gcpcc.json"

# Inputs merged from several files/scopes may repeat a resource; keep the first occurrence.
jq -n \
  --arg version "$SNAPSHOT_VERSION" \
  --arg now "$NOW" \
  --argjson captured "$CAPTURED_CLOUDS" \
  --slurpfile aws "$WORK/n.aws.json" \
  --slurpfile asg "$WORK/n.azasg.json" \
  --slurpfile def "$WORK/n.azdef.json" \
  --slurpfile ini "$WORK/n.azini.json" \
  --slurpfile ex "$WORK/n.azex.json" \
  --slurpfile pol "$WORK/n.gcppol.json" \
  --slurpfile cc "$WORK/n.gcpcc.json" \
  '{
    schemaVersion: $version,
    capturedAtUtc: $now,
    capturedClouds: $captured,
    aws: { policies: ($aws[0] | unique_by([.policyType, .name])) },
    azure: {
      customDefinitions: ($def[0] | unique_by([(.scope | ascii_downcase), (.name | ascii_downcase)])),
      initiatives: ($ini[0] | unique_by([(.scope | ascii_downcase), (.name | ascii_downcase)])),
      assignments: ($asg[0] | unique_by([(.scope | ascii_downcase), (.name | ascii_downcase)])),
      exemptions: ($ex[0] | unique_by([(.scope | ascii_downcase), (.name | ascii_downcase)]))
    },
    gcp: {
      customConstraints: ($cc[0] | unique_by(.name)),
      orgPolicies: ($pol[0] | unique_by([.parentTarget, .constraintName]))
    }
  }' >"$WORK/snapshot.json"

COUNTS="$(jq -r '"capturedClouds=\(.capturedClouds|join(",")) aws.policies=\(.aws.policies|length) azure.customDefinitions=\(.azure.customDefinitions|length) azure.initiatives=\(.azure.initiatives|length) azure.assignments=\(.azure.assignments|length) azure.exemptions=\(.azure.exemptions|length) gcp.customConstraints=\(.gcp.customConstraints|length) gcp.orgPolicies=\(.gcp.orgPolicies|length)"' "$WORK/snapshot.json")"

if [ -n "$OUT" ]; then
  out_dir="$(dirname "$OUT")"
  [ -d "$out_dir" ] || die "--out: directory '$out_dir' does not exist"
  tmp_out="$(mktemp "$out_dir/.capture-snapshot.XXXXXX")"
  if ! cp "$WORK/snapshot.json" "$tmp_out"; then
    rm -f "$tmp_out"
    die "--out: cannot write '$OUT'"
  fi
  chmod 0644 "$tmp_out"
  mv "$tmp_out" "$OUT"
  printf '%s: wrote %s (%s)\n' "$PROG" "$OUT" "$COUNTS" >&2
else
  cat "$WORK/snapshot.json"
  printf '%s: %s\n' "$PROG" "$COUNTS" >&2
fi
