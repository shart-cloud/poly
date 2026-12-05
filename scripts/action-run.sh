#!/usr/bin/env bash
# Runner for the composite GitHub Action in action.yml (`uses: shart-cloud/poly@<tag>`).
#
#   compile -> check -> (optional) diff vs a base bundle -> Markdown report -> sticky PR comment
#
# Every action input arrives as an INPUT_* environment variable (never interpolated into shell
# source). The script is also runnable locally and offline:
#
#   POLY_BIN=target/debug/poly INPUT_SPEC=tests/golden/01-restrict-regions/spec.json \
#     scripts/action-run.sh
#
# Environment (beyond INPUT_*):
#   POLY_BIN                Pre-installed `poly` binary; skips the release download entirely.
#   POLY_RELEASE_BASE_URL   Release base URL (default: https://github.com/shart-cloud/poly/releases).
#                           Only https:// (or file:// for offline tests) is accepted.
#   POLY_ACTION_HTTP        PR comment transport: auto (default; gh if installed, else curl), gh, curl.
#   GITHUB_*                Standard Actions runtime variables (OUTPUT, STEP_SUMMARY, EVENT_*, ...).
#
# poly itself always runs with GITHUB_TOKEN / INPUT_GITHUB_TOKEN / GH_TOKEN (and other runner
# credentials) removed from its environment, because `.ts` specs are executed by Bun.
#
# Exit status: 0 on success; 1 if inputs are invalid (including fail-on-regression without an
# existing base-bundle, unless allow-missing-base), `out`, `spec`, `lock`, `schemas`,
# `base-bundle`, or `conformance-suite` involve a symlink, the binary cannot be verified, compile
# fails,
# `poly check` fails (errors, or warnings under strict), `poly diff` errors, or the regression gate
# trips. The report, outputs, and PR comment are always written before a policy failure exits.
set -euo pipefail

readonly MARKER='<!-- poly-policy-diff -->'
readonly DEFAULT_RELEASE_BASE_URL='https://github.com/shart-cloud/poly/releases'
# Keep in sync with the `version` input default in action.yml (an immutable release, not `latest`).
readonly DEFAULT_VERSION='v0.5.0'
readonly COMMENT_MAX_CHARS=65000

# --- logging ---------------------------------------------------------------------------------

in_actions() { [ "${GITHUB_ACTIONS:-}" = "true" ]; }

log() { printf '%s\n' "$*"; }

warn() {
  if in_actions; then printf '::warning title=poly::%s\n' "$*"; else printf 'warning: %s\n' "$*" >&2; fi
}

err() {
  if in_actions; then printf '::error title=poly::%s\n' "$*"; else printf 'error: %s\n' "$*" >&2; fi
}

die() {
  err "$*"
  exit 1
}

# Print an untrusted file (poly output can echo spec text from the PR) without letting any of its
# lines be interpreted as workflow commands (`::set-output`, `::add-mask::`, ...).
print_untrusted() {
  local title="$1" file="$2"
  [ -s "$file" ] || return 0
  if in_actions; then
    local token
    token="poly-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
    printf '::group::%s\n' "$title"
    printf '::stop-commands::%s\n' "$token"
    cat "$file"
    printf '\n::%s::\n' "$token"
    printf '::endgroup::\n'
  else
    printf -- '--- %s ---\n' "$title"
    cat "$file"
    printf '\n'
  fi
}

# --- temp dir --------------------------------------------------------------------------------

TMP_ROOT="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/poly-action.XXXXXX")"
cleanup() { rm -rf "$TMP_ROOT"; }
trap cleanup EXIT

# --- input validation ------------------------------------------------------------------------

has_newline() { case "$1" in *$'\n'* | *$'\r'*) return 0 ;; *) return 1 ;; esac; }

# Normalise a boolean input; dies on anything other than true/false (case-insensitive).
bool_input() {
  local name="$1" value="$2"
  case "$value" in
    true | True | TRUE) printf 'true' ;;
    false | False | FALSE | '') printf 'false' ;;
    *) die "input \`$name\` must be \`true\` or \`false\` (got \`$value\`)" ;;
  esac
}

uint_input() {
  local name="$1" value="$2" max="${3:-}"
  case "$value" in
    '' | *[!0-9]*) die "input \`$name\` must be a non-negative integer (got \`$value\`)" ;;
  esac
  if [ "${#value}" -gt 6 ]; then die "input \`$name\` is out of range (got \`$value\`)"; fi
  if [ -n "$max" ] && [ "$value" -gt "$max" ]; then
    die "input \`$name\` must be between 0 and $max (got \`$value\`)"
  fi
  printf '%s' "$((10#$value))"
}

# A path argument that cannot be mistaken for a poly flag.
safe_path() {
  case "$1" in
    -*) printf './%s' "$1" ;;
    *) printf '%s' "$1" ;;
  esac
}

# --- symlink guards --------------------------------------------------------------------------
#
# A repository (and so a pull request) can commit symlinks. Following one would let a PR point
# `spec: policy.json -> /etc/passwd` (or at a runner credential file) and leak its contents into
# compile errors, the job summary, and the PR comment, or redirect the report and emitted IaC into
# another file. Every path input is therefore refused, not followed, if it involves a symlink.

# assert_path_has_no_symlinks <input-name> <path> <read|write>
# Checks every component of <path> that lies inside the workspace (relative paths, or absolute
# paths under $PWD); parents outside the workspace (e.g. /tmp -> /private/tmp) belong to the
# runner, so only the final component of such a path is checked.
assert_path_has_no_symlinks() {
  local name="$1" path="$2" verb="$3" rel prefix part
  # `[ -L dir/ ]` follows the link: drop trailing slashes so `suite-link/` is still caught.
  while [ "${#path}" -gt 1 ] && [ "${path%/}" != "$path" ]; do path="${path%/}"; done
  case "$path" in
    /*)
      case "$path" in
        "$PWD"/*) rel="${path#"$PWD"/}" prefix="$PWD" ;;
        *) rel="" prefix="$path" ;;
      esac
      ;;
    *) rel="$path" prefix="" ;;
  esac
  if [ -z "$rel" ]; then
    if [ -L "$prefix" ]; then
      die "$name \`$2\` is a symlink; refusing to $verb through it"
    fi
    return 0
  fi
  while [ -n "$rel" ]; do
    part="${rel%%/*}"
    case "$rel" in */*) rel="${rel#*/}" ;; *) rel="" ;; esac
    [ -n "$part" ] || continue
    if [ -z "$prefix" ]; then prefix="$part"; else prefix="$prefix/$part"; fi
    if [ -L "$prefix" ]; then
      if [ -z "$rel" ]; then
        die "$name \`$2\` is a symlink; refusing to $verb through it"
      fi
      die "$name \`$2\` contains a symlink (\`$prefix\`); refusing to $verb through it"
    fi
  done
}

# assert_tree_has_no_symlinks <input-name> <dir> <read|write> [hint]: no symlink anywhere under it.
assert_tree_has_no_symlinks() {
  local name="$1" dir="$2" verb="$3" hint="${4:-Remove them.}" links nl=$'\n'
  links="$(find "$(safe_path "$dir")" -type l -print 2>/dev/null)" ||
    die "could not scan $name \`$dir\` for symlinks"
  if [ -n "$links" ]; then
    die "$name \`$dir\` contains symlinks (first: \`${links%%"$nl"*}\`); refusing to $verb through them. $hint"
  fi
}

# Read-side inputs. Runs before poly (so nothing is ever read through a link) and again before
# `poly diff`, after a `.ts` spec has had a chance to run.
assert_inputs_have_no_symlinks() {
  assert_path_has_no_symlinks spec "$SPEC" read
  if [ -n "$LOCK" ]; then assert_path_has_no_symlinks lock "$LOCK" read; fi
  if [ -n "$SCHEMAS" ]; then assert_path_has_no_symlinks schemas "$SCHEMAS" read; fi
  if [ -n "$BASE_BUNDLE" ]; then assert_path_has_no_symlinks base-bundle "$BASE_BUNDLE" read; fi
  if [ -n "$SUITE" ]; then
    assert_path_has_no_symlinks conformance-suite "$SUITE" read
    if [ -d "$SUITE" ]; then assert_tree_has_no_symlinks conformance-suite "$SUITE" read; fi
  fi
}

SPEC="${INPUT_SPEC:-}"
VERSION="${INPUT_VERSION:-$DEFAULT_VERSION}"
BASE_BUNDLE="${INPUT_BASE_BUNDLE:-}"
SUITE="${INPUT_CONFORMANCE_SUITE:-}"
SCHEMAS="${INPUT_SCHEMAS:-}"
LOCK="${INPUT_LOCK:-}"
NOW="${INPUT_NOW:-}"
EMIT="${INPUT_EMIT:-tf}"
OUT="${INPUT_OUT:-.poly-out}"
TOKEN="${INPUT_GITHUB_TOKEN:-${GITHUB_TOKEN:-}}"

for pair in "spec:$SPEC" "version:$VERSION" "base-bundle:$BASE_BUNDLE" \
  "conformance-suite:$SUITE" "schemas:$SCHEMAS" "lock:$LOCK" "now:$NOW" "emit:$EMIT" "out:$OUT"; do
  if has_newline "${pair#*:}"; then die "input \`${pair%%:*}\` must not contain newlines"; fi
done

BALANCE="$(bool_input balance "${INPUT_BALANCE:-false}")"
STRICT="$(bool_input strict "${INPUT_STRICT:-false}")"
FAIL_ON_REGRESSION="$(bool_input fail-on-regression "${INPUT_FAIL_ON_REGRESSION:-false}")"
ALLOW_MISSING_BASE="$(bool_input allow-missing-base "${INPUT_ALLOW_MISSING_BASE:-false}")"
COMMENT="$(bool_input comment "${INPUT_COMMENT:-true}")"
WARN_EXPIRING_DAYS="$(uint_input warn-expiring-days "${INPUT_WARN_EXPIRING_DAYS:-30}")"
WARN_BUDGET_PCT="$(uint_input warn-budget-pct "${INPUT_WARN_BUDGET_PCT:-85}" 100)"

[ -n "$SPEC" ] || die "input \`spec\` is required (path to a .ts or .json PolicySpec)"
# Before any existence check, so a dangling link is reported as a symlink, not as "not found".
assert_inputs_have_no_symlinks
[ -f "$SPEC" ] || die "spec \`$SPEC\` not found (paths are relative to the workspace: $(pwd))"
[ -n "$OUT" ] || die "input \`out\` must not be empty"

case "$EMIT" in
  none | bundle) EMIT_FLAG=bundle ;; # the bundle is always written: diff and outputs need it
  tf | all) EMIT_FLAG=all ;;
  *) die "input \`emit\` must be one of none, tf, all (got \`$EMIT\`)" ;;
esac

case "$VERSION" in
  latest) ;;
  v[0-9]*.[0-9]*.[0-9]* | [0-9]*.[0-9]*.[0-9]*)
    case "$VERSION" in
      *[!0-9A-Za-z.+-]*) die "input \`version\` must look like v1.2.3 or latest (got \`$VERSION\`)" ;;
    esac
    case "$VERSION" in v*) ;; *) VERSION="v$VERSION" ;; esac
    ;;
  *) die "input \`version\` must look like v1.2.3 or latest (got \`$VERSION\`)" ;;
esac

if [ "$FAIL_ON_REGRESSION" = "true" ] && [ -z "$SUITE" ]; then
  die "fail-on-regression: true needs conformance-suite: <file|dir>. Behavioral regressions are only detected by simulating a ConformanceSuite against both bundles (e.g. conformance-suite: conformance/)."
fi
# The regression gate fails closed: a PR must not be able to disable it by deleting, renaming,
# or emptying the baseline. Skipping it needs an explicit opt-in (initial bootstrap only).
if [ "$FAIL_ON_REGRESSION" = "true" ] && [ "$ALLOW_MISSING_BASE" != "true" ]; then
  if [ -z "$BASE_BUNDLE" ]; then
    die "fail-on-regression: true requires base-bundle: <policy-bundle.v1.json>, but base-bundle is empty. The regression gate fails closed so a pull request cannot bypass it by removing the baseline. Point base-bundle at a bundle compiled from the base branch, or set allow-missing-base: \"true\" only to bootstrap a repo that has no baseline yet."
  fi
  if [ ! -f "$BASE_BUNDLE" ]; then
    die "fail-on-regression: true requires an existing base-bundle, but \`$BASE_BUNDLE\` was not found. The regression gate fails closed so a pull request cannot bypass it by deleting or renaming the baseline. Make sure the baseline step produced it, or set allow-missing-base: \"true\" only to bootstrap a repo that has no baseline yet."
  fi
fi
if [ -n "$SUITE" ] && [ ! -e "$SUITE" ]; then
  die "conformance-suite \`$SUITE\` not found"
fi
if [ -n "$SCHEMAS" ] && [ ! -f "$SCHEMAS" ]; then die "schemas \`$SCHEMAS\` not found"; fi
if [ -n "$LOCK" ] && [ ! -f "$LOCK" ]; then die "lock \`$LOCK\` not found"; fi

command -v jq >/dev/null 2>&1 || die "jq is required (preinstalled on GitHub-hosted runners)"

# --- poly binary -----------------------------------------------------------------------------

sha256_check() { # <sums-file> (run inside the directory holding the asset)
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "$1"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -c "$1"
  else
    err "neither sha256sum nor shasum is installed; cannot verify the poly release"
    return 1
  fi
}

download_poly() {
  local os arch asset base url_prefix proto dl
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os/$arch" in
    Linux/x86_64 | Linux/amd64) asset=poly-linux-x86_64 ;;
    Darwin/arm64 | Darwin/aarch64) asset=poly-darwin-aarch64 ;;
    *) die "no prebuilt poly release for $os/$arch; install poly yourself and set POLY_BIN" ;;
  esac

  base="${POLY_RELEASE_BASE_URL:-$DEFAULT_RELEASE_BASE_URL}"
  base="${base%/}"
  case "$base" in
    https://*) proto='=https' ;;
    file://*) proto='=file' ;;
    *) die "POLY_RELEASE_BASE_URL must be an https:// URL (got \`$base\`)" ;;
  esac
  if [ "$VERSION" = "latest" ]; then
    url_prefix="$base/latest/download"
  else
    url_prefix="$base/download/$VERSION"
  fi

  dl="$TMP_ROOT/download"
  mkdir -p "$dl" "$TMP_ROOT/bin"
  log "Downloading $asset.tar.gz ($VERSION) from $url_prefix"
  local f
  for f in "$asset.tar.gz" SHA256SUMS.txt; do
    curl -fsSL --proto "$proto" --tlsv1.2 --retry 3 --retry-delay 2 \
      -o "$dl/$f" "$url_prefix/$f" || die "failed to download $url_prefix/$f"
  done

  # Verify against exactly one SHA256SUMS line for this asset; fail closed on anything else.
  awk -v f="$asset.tar.gz" '$2 == f || $2 == "*" f { print $1 "  " f }' "$dl/SHA256SUMS.txt" \
    >"$dl/asset.sha256"
  if [ "$(wc -l <"$dl/asset.sha256" | tr -d ' ')" != "1" ]; then
    die "SHA256SUMS.txt has no unique entry for $asset.tar.gz; refusing to run an unverified binary"
  fi
  if ! grep -Eq '^[0-9a-f]{64}  ' "$dl/asset.sha256"; then
    die "SHA256SUMS.txt entry for $asset.tar.gz is malformed; refusing to run an unverified binary"
  fi
  if ! (cd "$dl" && sha256_check asset.sha256); then
    die "SHA-256 checksum mismatch for $asset.tar.gz; refusing to run an unverified binary"
  fi

  # Only extract the expected member; reject absolute or parent-relative paths outright. The
  # listing is captured first: `tar | grep -q` under pipefail would let grep's early exit SIGPIPE
  # tar, turning a match into a pipeline failure and the check into a silent pass.
  local listing
  listing="$(tar -tzf "$dl/$asset.tar.gz")" || die "$asset.tar.gz is not a readable gzip tarball"
  if grep -Eq '(^/|(^|/)\.\.(/|$))' <<<"$listing"; then
    die "$asset.tar.gz contains unsafe paths; refusing to extract"
  fi
  tar -xzf "$dl/$asset.tar.gz" -C "$TMP_ROOT/bin" "$asset/poly" ||
    die "$asset.tar.gz does not contain $asset/poly"
  POLY="$TMP_ROOT/bin/$asset/poly"
  [ -f "$POLY" ] && [ ! -L "$POLY" ] || die "extracted poly is not a regular file"
  chmod 0755 "$POLY"
}

# Run poly without any GitHub credential in its environment: `.ts` specs are evaluated by Bun as
# code from the (possibly untrusted) PR, so they must never be able to read the comment token.
# The token stays in the unexported shell variable TOKEN for the comment step only.
run_poly() {
  env -u GITHUB_TOKEN -u INPUT_GITHUB_TOKEN -u GH_TOKEN -u GH_ENTERPRISE_TOKEN \
    -u ACTIONS_RUNTIME_TOKEN -u ACTIONS_ID_TOKEN_REQUEST_TOKEN "$POLY" "$@"
}

if [ -n "${POLY_BIN:-}" ]; then
  [ -x "$POLY_BIN" ] && [ -f "$POLY_BIN" ] || die "POLY_BIN=\`$POLY_BIN\` is not an executable file"
  POLY="$POLY_BIN"
  log "Using POLY_BIN=$POLY"
else
  command -v curl >/dev/null 2>&1 || die "curl is required to download poly (or set POLY_BIN)"
  download_poly
fi

POLY_VERSION="$(run_poly --version 2>/dev/null)" || die "\`$POLY --version\` failed"
log "$POLY_VERSION"

# --- prepare the output directory ------------------------------------------------------------

# `out` must not be, or sit under, a symlink inside the workspace, and nothing in it (stale or
# committed) may be a symlink: the report, lockfile copy, and emitted IaC would be written
# wherever the link points.
assert_out_path_has_no_symlinks() { assert_path_has_no_symlinks out "$OUT" write; }
assert_out_tree_has_no_symlinks() {
  assert_tree_has_no_symlinks out "$OUT" write "Remove them or use a fresh out directory."
}

assert_out_path_has_no_symlinks
mkdir -p "$OUT"
[ -d "$OUT" ] && [ ! -L "$OUT" ] || die "out \`$OUT\` is not a directory"
assert_out_tree_has_no_symlinks
BUNDLE_PATH="$OUT/policy-bundle.v1.json"
COVERAGE_PATH="$OUT/coverage.json"
LOCK_PATH="$OUT/policy.lock.json"
SUMMARY_PATH="$OUT/poly-summary.md"
# Drop stale artifacts from an earlier run so a failed compile can never report an old bundle.
rm -f "$BUNDLE_PATH" "$COVERAGE_PATH" "$SUMMARY_PATH" \
  "$OUT/compile.log" "$OUT/check.json" "$OUT/check.md" "$OUT/check.err" \
  "$OUT/diff.json" "$OUT/diff.md" "$OUT/diff.err" "$OUT/coverage.md"

# Never mutate the caller's lockfile: honour it from a copy inside OUT (no symlinks either side).
if [ -n "$LOCK" ]; then
  if ! [ "$LOCK" -ef "$LOCK_PATH" ] 2>/dev/null; then
    rm -f "$LOCK_PATH"
    cp "$(safe_path "$LOCK")" "$LOCK_PATH"
  fi
fi

# One clock for compile and check so both see identical waiver/budget state.
if [ -z "$NOW" ]; then NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"; fi

SPEC_ARG="$(safe_path "$SPEC")"
OUT_ARG="$(safe_path "$OUT")"
COMMON_ARGS=(--now "$NOW")
if [ -n "$SCHEMAS" ]; then COMMON_ARGS+=(--schemas "$(safe_path "$SCHEMAS")"); fi
if [ "$BALANCE" = "true" ]; then COMMON_ARGS+=(--balance); fi
LOCK_ARGS=()
if [ -f "$LOCK_PATH" ]; then LOCK_ARGS=(--lock "$(safe_path "$LOCK_PATH")"); fi

# --- check (before compile: compile rewrites the lockfile check must also honour) ------------

CHECK_ARGS=(check "$SPEC_ARG" "${COMMON_ARGS[@]}" ${LOCK_ARGS[@]+"${LOCK_ARGS[@]}"}
  --warn-expiring-days "$WARN_EXPIRING_DAYS" --warn-budget-pct "$WARN_BUDGET_PCT")
if [ "$STRICT" = "true" ]; then CHECK_ARGS+=(--strict); fi

check_rc=0
run_poly "${CHECK_ARGS[@]}" --format json >"$OUT/check.json" 2>"$OUT/check.err" || check_rc=$?
run_poly "${CHECK_ARGS[@]}" --format markdown >"$OUT/check.md" 2>>"$OUT/check.err" || true

# --- compile ---------------------------------------------------------------------------------

compile_rc=0
run_poly compile "$SPEC_ARG" --out "$OUT_ARG" --emit "$EMIT_FLAG" \
  "${COMMON_ARGS[@]}" ${LOCK_ARGS[@]+"${LOCK_ARGS[@]}"} >"$OUT/compile.log" 2>&1 || compile_rc=$?
print_untrusted "poly compile" "$OUT/compile.log"
if [ "$compile_rc" -ne 0 ] || [ ! -f "$BUNDLE_PATH" ]; then
  [ "$compile_rc" -ne 0 ] || compile_rc=1
  err "poly compile failed for $SPEC (exit $compile_rc); see the report for diagnostics"
fi

# --- check status ----------------------------------------------------------------------------

check_errors=0
check_warnings=0
if jq -e 'has("hasErrors")' "$OUT/check.json" >/dev/null 2>&1; then
  check_errors="$(jq '[.diagnostics[]? | select(.severity == "error")] | length' "$OUT/check.json")"
  check_warnings="$(jq '[.diagnostics[]? | select(.severity == "warning")] | length' "$OUT/check.json")"
  if [ "$(jq -r '.hasErrors' "$OUT/check.json")" = "true" ]; then
    CHECK_STATUS=fail
  elif [ "$(jq -r '.hasWarnings' "$OUT/check.json")" = "true" ]; then
    if [ "$STRICT" = "true" ]; then CHECK_STATUS=fail; else CHECK_STATUS=warn; fi
  else
    CHECK_STATUS=pass
  fi
else
  CHECK_STATUS=fail # check could not produce a report (usage/IO/internal error)
fi
if [ "$check_rc" -ne 0 ] || [ "$compile_rc" -ne 0 ]; then CHECK_STATUS=fail; fi
print_untrusted "poly check" "$OUT/check.md"
if [ "$check_rc" -ne 0 ]; then
  print_untrusted "poly check (stderr)" "$OUT/check.err"
  err "poly check failed (exit $check_rc; strict=$STRICT)"
fi

# --- diff ------------------------------------------------------------------------------------

HAS_CHANGES=false
REGRESSIONS=0
FLIPS=0
DIFF_STATE=skipped # skipped | missing-base | no-bundle | ran | error
diff_rc=0
regression_gate_tripped=false

# poly has run (and a `.ts` spec with it); re-check the inputs `poly diff` is about to read.
if [ -n "$BASE_BUNDLE" ]; then assert_inputs_have_no_symlinks; fi

if [ -n "$BASE_BUNDLE" ]; then
  if [ ! -f "$BASE_BUNDLE" ]; then
    DIFF_STATE=missing-base
    if [ "$FAIL_ON_REGRESSION" = "true" ]; then
      warn "base-bundle \`$BASE_BUNDLE\` not found and allow-missing-base is set: skipping poly diff, the regression gate is INACTIVE"
    else
      warn "base-bundle \`$BASE_BUNDLE\` not found; skipping poly diff"
    fi
  elif [ ! -f "$BUNDLE_PATH" ]; then
    DIFF_STATE=no-bundle
  else
    DIFF_ARGS=(diff "$(safe_path "$BASE_BUNDLE")" "$(safe_path "$BUNDLE_PATH")")
    if [ -n "$SUITE" ]; then DIFF_ARGS+=(--suite "$(safe_path "$SUITE")"); fi
    run_poly "${DIFF_ARGS[@]}" --format json >"$OUT/diff.json" 2>"$OUT/diff.err" || diff_rc=$?
    if [ "$diff_rc" -eq 0 ]; then
      run_poly "${DIFF_ARGS[@]}" --format markdown >"$OUT/diff.md" 2>>"$OUT/diff.err" || diff_rc=$?
    fi
    if [ "$diff_rc" -eq 0 ] && jq -e 'has("hasChanges")' "$OUT/diff.json" >/dev/null 2>&1; then
      DIFF_STATE=ran
      HAS_CHANGES="$(jq -r 'if .hasChanges then "true" else "false" end' "$OUT/diff.json")"
      REGRESSIONS="$(jq '[.behaviorFlips[]? | select(.regression)] | length' "$OUT/diff.json")"
      FLIPS="$(jq '[.behaviorFlips[]?] | length' "$OUT/diff.json")"
      print_untrusted "poly diff" "$OUT/diff.md"
      if [ "$FAIL_ON_REGRESSION" = "true" ] && [ "$REGRESSIONS" -gt 0 ]; then
        regression_gate_tripped=true
        err "poly diff found $REGRESSIONS behavioral regression(s) (DENY -> ALLOW) and fail-on-regression is set"
      fi
    else
      DIFF_STATE=error
      [ "$diff_rc" -ne 0 ] || diff_rc=1
      print_untrusted "poly diff (stderr)" "$OUT/diff.err"
      err "poly diff failed (exit $diff_rc)"
    fi
  fi
elif [ "$FAIL_ON_REGRESSION" = "true" ]; then
  warn "fail-on-regression is set but base-bundle is empty and allow-missing-base is set: nothing to compare, the regression gate is INACTIVE"
fi

# --- coverage --------------------------------------------------------------------------------

coverage_entries=0
if [ -f "$COVERAGE_PATH" ]; then
  run_poly coverage "$(safe_path "$COVERAGE_PATH")" --format markdown >"$OUT/coverage.md" 2>/dev/null ||
    rm -f "$OUT/coverage.md"
  coverage_entries="$(jq 'if type == "array" then length elif (.entries? | type) == "array" then (.entries | length) else 0 end' "$COVERAGE_PATH" 2>/dev/null || printf 0)"
fi

# --- overall result --------------------------------------------------------------------------

FAILED=false
if [ "$compile_rc" -ne 0 ] || [ "$check_rc" -ne 0 ] || [ "$DIFF_STATE" = "error" ] ||
  [ "$regression_gate_tripped" = "true" ]; then
  FAILED=true
fi

if [ "$FAILED" = "true" ]; then
  HEADLINE='❌ Failed'
elif [ "$CHECK_STATUS" = "warn" ] || [ "$REGRESSIONS" -gt 0 ]; then
  HEADLINE='⚠️ Warnings'
else
  HEADLINE='✅ Passed'
fi

# --- report ----------------------------------------------------------------------------------

# md_fence <file>: a `~` code fence longer than any `~` run in the file (minimum 4), so untrusted
# text (compile/check/diff stderr can echo spec content) can never close the fence early.
md_fence() {
  local longest fence='~~~~'
  longest="$(awk '{ while (match($0, /~+/)) { if (RLENGTH > m) m = RLENGTH; $0 = substr($0, RSTART + RLENGTH) } } END { print m + 0 }' "$1" 2>/dev/null || printf 0)"
  case "$longest" in '' | *[!0-9]*) longest=0 ;; esac
  while [ "${#fence}" -le "$longest" ]; do fence="$fence~"; done
  printf '%s' "$fence"
}

# md_code_block <file>: the file's text inside a fenced `text` block.
md_code_block() {
  local fence
  fence="$(md_fence "$1")"
  printf '%stext\n' "$fence"
  cat "$1"
  printf '\n%s\n' "$fence"
}

md_code() { # inline code span that survives backticks in the value
  case "$1" in *'`'*) printf '`` %s ``' "$1" ;; *) printf '`%s`' "$1" ;; esac
}

# poly has run (and a `.ts` spec with it); re-check before this script writes the report.
assert_out_path_has_no_symlinks
assert_out_tree_has_no_symlinks

{
  printf '%s\n' "$MARKER"
  printf '## Poly policy check: %s\n\n' "$HEADLINE"
  printf '| | |\n|---|---|\n'
  printf '| Spec | %s |\n' "$(md_code "$SPEC")"
  printf '| Poly | %s |\n' "$(md_code "$POLY_VERSION")"
  printf '| Evaluated at | %s |\n' "$(md_code "$NOW")"
  if [ "$compile_rc" -eq 0 ]; then
    printf '| Compile | ✅ ok (`--emit %s`%s) |\n' "$EMIT_FLAG" "$([ "$BALANCE" = "true" ] && printf ', `--balance`')"
  else
    printf '| Compile | ❌ failed (exit %s) |\n' "$compile_rc"
  fi
  case "$CHECK_STATUS" in
    pass) check_icon='✅' ;;
    warn) check_icon='⚠️' ;;
    *) check_icon='❌' ;;
  esac
  printf '| Check | %s %s: %s error(s), %s warning(s)%s |\n' "$check_icon" "$CHECK_STATUS" \
    "$check_errors" "$check_warnings" "$([ "$STRICT" = "true" ] && printf ' (`--strict`)')"
  case "$DIFF_STATE" in
    ran)
      printf '| Diff | vs %s: %s |\n' "$(md_code "$BASE_BUNDLE")" \
        "$([ "$HAS_CHANGES" = "true" ] && printf 'changes detected' || printf 'no changes')"
      if [ -n "$SUITE" ]; then
        printf '| Behavior | %s flip(s), %s regression(s) against %s%s |\n' "$FLIPS" "$REGRESSIONS" \
          "$(md_code "$SUITE")" "$([ "$FAIL_ON_REGRESSION" = "true" ] && printf ' (gated)')"
      fi
      ;;
    missing-base) printf '| Diff | ⚠️ skipped: base bundle %s not found |\n' "$(md_code "$BASE_BUNDLE")" ;;
    no-bundle) printf '| Diff | skipped: compile produced no bundle |\n' ;;
    error) printf '| Diff | ❌ `poly diff` failed (exit %s) |\n' "$diff_rc" ;;
    *) printf '| Diff | skipped (no `base-bundle`) |\n' ;;
  esac
  printf '\n'

  if [ "$compile_rc" -ne 0 ] && [ -s "$OUT/compile.log" ]; then
    printf '<details open>\n<summary><b>Compile diagnostics</b></summary>\n\n'
    md_code_block "$OUT/compile.log"
    printf '\n</details>\n\n'
  fi

  if [ -s "$OUT/check.md" ]; then
    cat "$OUT/check.md"
    printf '\n'
  elif [ -s "$OUT/check.err" ]; then
    printf '### poly check\n\n'
    md_code_block "$OUT/check.err"
    printf '\n'
  fi

  if [ "$DIFF_STATE" = "ran" ] && [ -s "$OUT/diff.md" ]; then
    cat "$OUT/diff.md"
    printf '\n'
  elif [ "$DIFF_STATE" = "error" ] && [ -s "$OUT/diff.err" ]; then
    printf '### poly diff\n\n'
    md_code_block "$OUT/diff.err"
    printf '\n'
  fi

  if [ -s "$OUT/coverage.md" ]; then
    printf '<details>\n<summary><b>Coverage</b> (%s entries)</summary>\n\n' "$coverage_entries"
    cat "$OUT/coverage.md"
    printf '\n</details>\n'
  fi
} >"$SUMMARY_PATH"

# --- outputs ---------------------------------------------------------------------------------

set_output() {
  [ -n "${GITHUB_OUTPUT:-}" ] || return 0
  local delim
  delim="POLY_EOF_$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
  printf '%s<<%s\n%s\n%s\n' "$1" "$delim" "$2" "$delim" >>"$GITHUB_OUTPUT"
}

set_output bundle-path "$([ -f "$BUNDLE_PATH" ] && printf '%s' "$BUNDLE_PATH")"
set_output coverage-path "$([ -f "$COVERAGE_PATH" ] && printf '%s' "$COVERAGE_PATH")"
set_output check-status "$CHECK_STATUS"
set_output has-changes "$HAS_CHANGES"
set_output regressions "$REGRESSIONS"
set_output comment-path "$SUMMARY_PATH"

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  cat "$SUMMARY_PATH" >>"$GITHUB_STEP_SUMMARY"
fi

# --- sticky PR comment -----------------------------------------------------------------------

API_BODY="$TMP_ROOT/api-body.json"
API_ERR="$TMP_ROOT/api-err.txt"
HDR_FILE="$TMP_ROOT/api-headers"

# http_api <METHOD> <path> [payload-file]: response body in $API_BODY; 0 on HTTP 2xx.
http_api() {
  local method="$1" path="$2" payload="${3:-}"
  if [ "$HTTP_BACKEND" = "gh" ]; then
    local args=(api --method "$method" -H 'Accept: application/vnd.github+json' "$path")
    if [ -n "$payload" ]; then args+=(--input "$payload"); fi
    GH_TOKEN="$TOKEN" GH_ENTERPRISE_TOKEN="$TOKEN" gh "${args[@]}" >"$API_BODY" 2>"$API_ERR"
  else
    local code
    local args=(-sS --proto '=https' --tlsv1.2 -H "@$HDR_FILE" -X "$method"
      -o "$API_BODY" -w '%{http_code}')
    # Retry only idempotent requests: a POST that timed out after the server accepted it would
    # otherwise create a duplicate comment.
    if [ "$method" != "POST" ]; then args+=(--retry 2); fi
    if [ -n "$payload" ]; then args+=(--data-binary "@$payload"); fi
    code="$(curl "${args[@]}" "${API_URL%/}/${path#/}" 2>"$API_ERR")" || return 1
    case "$code" in 2??) return 0 ;; *)
      printf 'HTTP %s\n' "$code" >>"$API_ERR"
      return 1
      ;;
    esac
  fi
}

# All PR comments as a stream of JSON arrays, written to $1.
list_comments() {
  local dest="$1" path="repos/$REPO/issues/$PR_NUMBER/comments?per_page=100"
  : >"$dest"
  if [ "$HTTP_BACKEND" = "gh" ]; then
    GH_TOKEN="$TOKEN" GH_ENTERPRISE_TOKEN="$TOKEN" gh api --paginate "$path" >"$dest" 2>"$API_ERR"
    return
  fi
  local page=1
  while [ "$page" -le 50 ]; do
    http_api GET "$path&page=$page" || return 1
    cat "$API_BODY" >>"$dest"
    [ "$(jq 'length' "$API_BODY")" -ge 100 ] || return 0
    page=$((page + 1))
  done
}

api_failure_detail() { tr '\n' ' ' <"$API_ERR" 2>/dev/null | cut -c1-300; }

upsert_comment() {
  local login="" comments="$TMP_ROOT/comments.json" payload="$TMP_ROOT/payload.json" body existing
  # Identify the token's user (PATs); installation tokens (GITHUB_TOKEN) cannot call /user and
  # fall back to matching bot-authored comments, so a human-posted marker is never overwritten.
  if http_api GET user; then login="$(jq -r '.login // empty' "$API_BODY" 2>/dev/null || true)"; fi

  if ! list_comments "$comments"; then
    warn "could not list PR #$PR_NUMBER comments ($(api_failure_detail)); skipping sticky comment"
    return 0
  fi
  existing="$(jq -rn --arg m "$MARKER" --arg login "$login" '
      first(inputs | .[]? | select((.body // "") | startswith($m))
      | select(if $login != "" then .user.login == $login else .user.type == "Bot" end)
      | .id) // empty' "$comments" 2>/dev/null || true)"
  case "$existing" in '' | *[!0-9]*) existing="" ;; esac

  body="$TMP_ROOT/comment.md"
  if [ "$(wc -c <"$SUMMARY_PATH" | tr -d ' ')" -gt "$COMMENT_MAX_CHARS" ]; then
    head -c "$COMMENT_MAX_CHARS" "$SUMMARY_PATH" >"$body"
    printf '\n\n> [!NOTE]\n> Report truncated to fit a PR comment; the full report is in the job summary and `%s`.\n' \
      "$SUMMARY_PATH" >>"$body"
  else
    cp "$SUMMARY_PATH" "$body"
  fi
  jq -Rs '{body: .}' "$body" >"$payload"

  if [ -n "$existing" ]; then
    if http_api PATCH "repos/$REPO/issues/comments/$existing" "$payload"; then
      log "Updated sticky poly comment $existing on PR #$PR_NUMBER"
      return 0
    fi
    warn "could not update poly comment $existing on PR #$PR_NUMBER ($(api_failure_detail)); the token needs pull-requests: write"
    return 0
  fi
  if http_api POST "repos/$REPO/issues/$PR_NUMBER/comments" "$payload"; then
    log "Created sticky poly comment on PR #$PR_NUMBER"
  else
    warn "could not comment on PR #$PR_NUMBER ($(api_failure_detail)); the token needs pull-requests: write (fork PRs get a read-only GITHUB_TOKEN)"
  fi
}

maybe_comment() {
  [ "$COMMENT" = "true" ] || return 0
  case "${GITHUB_EVENT_NAME:-}" in
    pull_request | pull_request_target) ;;
    *)
      log "Not a pull_request event (${GITHUB_EVENT_NAME:-none}); skipping PR comment"
      return 0
      ;;
  esac
  if [ -z "$TOKEN" ]; then
    warn "no github-token available; skipping PR comment"
    return 0
  fi
  PR_NUMBER=""
  if [ -n "${GITHUB_EVENT_PATH:-}" ] && [ -f "$GITHUB_EVENT_PATH" ]; then
    PR_NUMBER="$(jq -r '.pull_request.number // .number // empty' "$GITHUB_EVENT_PATH" 2>/dev/null || true)"
  fi
  case "$PR_NUMBER" in '' | *[!0-9]*)
    warn "could not determine the pull request number from GITHUB_EVENT_PATH; skipping PR comment"
    return 0
    ;;
  esac
  REPO="${GITHUB_REPOSITORY:-}"
  case "$REPO" in
    */*) ;;
    *)
      warn "GITHUB_REPOSITORY is not set; skipping PR comment"
      return 0
      ;;
  esac
  case "$REPO" in *[!A-Za-z0-9._/-]*)
    warn "unexpected GITHUB_REPOSITORY \`$REPO\`; skipping PR comment"
    return 0
    ;;
  esac
  API_URL="${GITHUB_API_URL:-https://api.github.com}"

  case "${POLY_ACTION_HTTP:-auto}" in
    gh) HTTP_BACKEND=gh ;;
    curl) HTTP_BACKEND=curl ;;
    auto) if command -v gh >/dev/null 2>&1; then HTTP_BACKEND=gh; else HTTP_BACKEND=curl; fi ;;
    *)
      warn "POLY_ACTION_HTTP must be auto, gh, or curl; skipping PR comment"
      return 0
      ;;
  esac
  if [ "$HTTP_BACKEND" = "gh" ]; then
    local server_host
    server_host="${GITHUB_SERVER_URL:-https://github.com}"
    server_host="${server_host#*://}"
    server_host="${server_host%%/*}"
    if [ "$server_host" != "github.com" ]; then export GH_HOST="$server_host"; fi
  else
    command -v curl >/dev/null 2>&1 || {
      warn "neither gh nor curl is installed; skipping PR comment"
      return 0
    }
    (
      umask 077
      printf 'Authorization: Bearer %s\nAccept: application/vnd.github+json\nX-GitHub-Api-Version: 2022-11-28\nUser-Agent: poly-action\nContent-Type: application/json\n' \
        "$TOKEN" >"$HDR_FILE"
    )
  fi
  upsert_comment
}

maybe_comment || warn "PR comment step failed unexpectedly; continuing"

log ""
log "poly: $HEADLINE (check-status=$CHECK_STATUS, has-changes=$HAS_CHANGES, regressions=$REGRESSIONS)"
log "report: $SUMMARY_PATH"

if [ "$FAILED" = "true" ]; then exit 1; fi
exit 0
