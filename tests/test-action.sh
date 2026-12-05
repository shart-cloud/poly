#!/usr/bin/env bash
# Offline tests for the composite GitHub Action (action.yml + scripts/action-run.sh).
#
# Uses the locally built poly (POLY_BIN), temp GITHUB_OUTPUT / GITHUB_STEP_SUMMARY files, a
# file:// fake release for the checksum-verified download path, and stub `gh` / `curl` binaries
# for the sticky PR comment. No network access.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
SCRIPT="$ROOT/scripts/action-run.sh"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/poly-test-action.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
pass() {
  PASS=$((PASS + 1))
  printf '  ok   %s\n' "$1"
}
fail() {
  FAIL=$((FAIL + 1))
  printf '  FAIL %s\n' "$1"
}
check() { # <description> <command...>
  local desc="$1"
  shift
  if "$@"; then pass "$desc"; else fail "$desc"; fi
}

# --- static checks ---------------------------------------------------------------------------

echo "== static checks"
check "bash -n scripts/action-run.sh" bash -n "$SCRIPT"
check "action-run.sh is executable" test -x "$SCRIPT"

validate_action_yml() {
  if command -v python3 >/dev/null 2>&1 && python3 -c 'import yaml' 2>/dev/null; then
    python3 -I - "$ROOT/action.yml" <<'PY'
import re, sys, yaml
doc = yaml.safe_load(open(sys.argv[1]))
assert doc["name"] == "Poly Policy Check & Diff", doc["name"]
assert doc["description"].strip()
inputs = doc["inputs"]
expected = {
    "spec": None, "version": "v0.5.0", "base-bundle": "", "conformance-suite": "", "schemas": "",
    "lock": "", "now": "", "emit": "tf", "out": ".poly-out", "balance": "false",
    "strict": "false", "fail-on-regression": "false", "allow-missing-base": "false",
    "warn-expiring-days": "30",
    "warn-budget-pct": "85", "comment": "true", "github-token": "${{ github.token }}",
}
assert set(inputs) == set(expected), sorted(set(inputs) ^ set(expected))
assert inputs["spec"]["required"] is True
for name, default in expected.items():
    if default is not None:
        assert inputs[name].get("default") == default, (name, inputs[name].get("default"))
outputs = doc["outputs"]
want = {"bundle-path", "coverage-path", "check-status", "has-changes", "regressions", "comment-path"}
assert set(outputs) == want, sorted(set(outputs) ^ want)
runs = doc["runs"]
assert runs["using"] == "composite"
step_ids = {s.get("id") for s in runs["steps"]}
for name, out in outputs.items():
    m = re.fullmatch(r"\$\{\{ steps\.([a-z]+)\.outputs\.([a-z-]+) \}\}", out["value"])
    assert m and m.group(1) in step_ids and m.group(2) == name, out["value"]
for step in runs["steps"]:
    run = step.get("run", "")
    # Hardening: no expression may be interpolated into shell source.
    assert "${{" not in run, f"expression interpolated into run: {run!r}"
    assert "scripts/action-run.sh" in run
    env = step["env"]
    for name in inputs:
        var = "INPUT_" + name.upper().replace("-", "_")
        assert env.get(var) == "${{ inputs.%s }}" % name, (var, env.get(var))
print("action.yml OK")
PY
  elif command -v bun >/dev/null 2>&1; then
    bun -e '
      const text = await Bun.file(process.argv[1]).text();
      for (const k of ["name: \"Poly Policy Check & Diff\"", "using: \"composite\"", "scripts/action-run.sh"])
        if (!text.includes(k)) throw new Error("missing " + k);
      for (const line of text.split("\n"))
        if (/^\s*run:/.test(line) && line.includes("${{")) throw new Error("interpolated run: " + line);
      console.log("action.yml OK (bun text check)");
    ' "$ROOT/action.yml"
  else
    echo "  (no python3+yaml or bun; skipping YAML validation)"
  fi
}
check "action.yml structure + env-only input hardening" validate_action_yml

# The default `version` is an immutable release pin, never the moving `latest`, and the script's
# own fallback (used when INPUT_VERSION is unset) is the same pin.
action_yml_version_default() {
  awk '/^  version:/ { f = 1; next } f && /^  [a-z]/ { exit } f && $1 == "default:" { print $2; exit }' \
    "$ROOT/action.yml" | tr -d '"'
}
script_default_version() { sed -n "s/^readonly DEFAULT_VERSION='\(.*\)'$/\1/p" "$SCRIPT"; }
version_default_is_pinned() {
  local v
  v="$(action_yml_version_default)"
  [ "$v" != "latest" ] && printf '%s' "$v" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$'
}
check "action.yml version default is a pinned release (v0.5.0), not latest" \
  test "$(action_yml_version_default)" = "v0.5.0"
check "  ...and looks like vX.Y.Z" version_default_is_pinned
check "  ...and matches DEFAULT_VERSION in action-run.sh" \
  test "$(script_default_version)" = "$(action_yml_version_default)"

# --- build poly ------------------------------------------------------------------------------

echo "== cargo build -p poly-cli --bin poly"
cargo build -q -p poly-cli --bin poly
POLY="$ROOT/target/debug/poly"
test -x "$POLY"

# --- harness ---------------------------------------------------------------------------------

# run_action <name> [VAR=value...]: runs the script in a clean environment (no GITHUB_* leakage
# from a real CI job) and sets RC, LOG, GHO (GITHUB_OUTPUT), GHS (GITHUB_STEP_SUMMARY), OUT.
run_action() {
  local name="$1"
  shift
  local dir="$WORK/$name"
  mkdir -p "$dir"
  OUT="$dir/out"
  GHO="$dir/github_output"
  GHS="$dir/step_summary"
  LOG="$dir/log"
  : >"$GHO"
  : >"$GHS"
  RC=0
  (cd "${RUN_CWD:-$ROOT}" && env -i PATH="${TEST_PATH:-$PATH}" HOME="$HOME" TMPDIR="$dir" \
    GITHUB_OUTPUT="$GHO" GITHUB_STEP_SUMMARY="$GHS" INPUT_OUT="${RUN_OUT:-$OUT}" \
    "$@" bash "$SCRIPT") >"$LOG" 2>&1 || RC=$?
}

# output <name>: value of a heredoc-style GITHUB_OUTPUT entry.
output() {
  awk -v key="$1" '
    !inside && index($0, key "<<") == 1 { delim = substr($0, length(key) + 3); inside = 1; next }
    inside && $0 == delim { exit }
    inside { print }
  ' "$GHO"
}

expect_rc() { # <0|nonzero>
  if [ "$1" = "0" ]; then [ "$RC" -eq 0 ]; else [ "$RC" -ne 0 ]; fi
}
expect_output() { [ "$(output "$1")" = "$2" ]; }
file_has() { grep -qF -- "$2" "$1"; }
show_log_on_fail() { if [ "$FAIL" -gt "$1" ]; then sed 's/^/      | /' "$LOG" | tail -40; fi; }

G01="tests/golden/01-restrict-regions/spec.json"
G02="tests/golden/02-block-public-storage/spec.json"
FINOS="tests/v02-controls/spec-finos-ccc-baseline.json"
NOW_PIN="2026-06-01T00:00:00Z"

# Baseline bundle for the diff scenarios: Golden 01 compiled outside the action.
"$POLY" compile "$G01" --out "$WORK/base01" --emit bundle --now "$NOW_PIN" >/dev/null 2>&1
BASE01="$WORK/base01/policy-bundle.v1.json"
test -f "$BASE01"

# --- 1. clean compile + check ----------------------------------------------------------------

echo "== 1. Golden 01: clean compile + check"
f0=$FAIL
run_action s1 POLY_BIN="$POLY" INPUT_SPEC="$G01" INPUT_NOW="$NOW_PIN"
check "exits 0" expect_rc 0
check "bundle-path output" expect_output bundle-path "$OUT/policy-bundle.v1.json"
check "bundle written" test -f "$OUT/policy-bundle.v1.json"
check "coverage-path output" expect_output coverage-path "$OUT/coverage.json"
check "check-status=pass" expect_output check-status pass
check "has-changes=false (no base bundle)" expect_output has-changes false
check "regressions=0" expect_output regressions 0
check "comment-path output" expect_output comment-path "$OUT/poly-summary.md"
check "summary starts with sticky marker" test "$(head -n 1 "$OUT/poly-summary.md")" = "<!-- poly-policy-diff -->"
check "summary headline passed" file_has "$OUT/poly-summary.md" "✅ Passed"
check "summary includes poly --version" file_has "$OUT/poly-summary.md" "$("$POLY" --version)"
check "summary includes poly check" file_has "$OUT/poly-summary.md" "## poly check"
check "summary includes collapsible coverage" file_has "$OUT/poly-summary.md" "<summary><b>Coverage</b>"
check "emit=tf writes Terraform roots" test -f "$OUT/tf/aws/main.tf.json"
check "GITHUB_STEP_SUMMARY appended" file_has "$GHS" "<!-- poly-policy-diff -->"
check "non-PR run skips the comment" file_has "$LOG" "skipping PR comment"
show_log_on_fail "$f0"

# --- 2. FINOS CCC strict, unbalanced -> budget warnings fail --------------------------------

echo "== 2. FINOS CCC: strict without balance fails on SCP budget warnings"
f0=$FAIL
run_action s2 POLY_BIN="$POLY" INPUT_SPEC="$FINOS" INPUT_NOW="$NOW_PIN" INPUT_STRICT=true INPUT_BALANCE=false
check "exits non-zero" expect_rc nonzero
check "poly-summary.md still written" test -s "$OUT/poly-summary.md"
check "check-status=fail" expect_output check-status fail
check "summary headline failed" file_has "$OUT/poly-summary.md" "❌ Failed"
check "summary reports W_SCP_BUDGET_HIGH" file_has "$OUT/poly-summary.md" "W_SCP_BUDGET_HIGH"
check "bundle still compiled" test -f "$OUT/policy-bundle.v1.json"
show_log_on_fail "$f0"

# --- 3. FINOS CCC strict + balance -> passes -------------------------------------------------

echo "== 3. FINOS CCC: strict + balance passes"
f0=$FAIL
run_action s3 POLY_BIN="$POLY" INPUT_SPEC="$FINOS" INPUT_NOW="$NOW_PIN" INPUT_STRICT=true INPUT_BALANCE=true
check "exits 0" expect_rc 0
check "check-status=pass" expect_output check-status pass
check "summary notes --balance" file_has "$OUT/poly-summary.md" "--balance"
show_log_on_fail "$f0"

# --- 4. diff with behavioral suite -----------------------------------------------------------

echo "== 4. Diff: Golden 01 bundle -> Golden 02 with block_public_storage suite"
f0=$FAIL
run_action s4 POLY_BIN="$POLY" INPUT_SPEC="$G02" INPUT_NOW="$NOW_PIN" \
  INPUT_BASE_BUNDLE="$BASE01" INPUT_CONFORMANCE_SUITE=conformance/block_public_storage.json
check "exits 0 (warnings are not fatal without strict)" expect_rc 0
check "has-changes=true" expect_output has-changes true
check "regressions=0" expect_output regressions 0
check "summary renders ## Poly policy diff" file_has "$OUT/poly-summary.md" "## Poly policy diff"
check "summary renders behavior flips" file_has "$OUT/poly-summary.md" "block_public_storage"
check "diff.json written" test -s "$OUT/diff.json"
show_log_on_fail "$f0"

# --- 5. regression gate ----------------------------------------------------------------------

echo "== 5. Regression gate: removing a deny policy vs restrict_regions suite"
f0=$FAIL
jq 'del(.policies[] | select(.id == "restrict-regions-global"))' "$G01" >"$WORK/no-global.json"
run_action s5 POLY_BIN="$POLY" INPUT_SPEC="$WORK/no-global.json" INPUT_NOW="$NOW_PIN" \
  INPUT_BASE_BUNDLE="$BASE01" INPUT_CONFORMANCE_SUITE=conformance/restrict_regions.json \
  INPUT_FAIL_ON_REGRESSION=true
check "exits non-zero" expect_rc nonzero
check "regressions > 0" test "$(output regressions)" -gt 0
check "has-changes=true" expect_output has-changes true
check "check itself still passes" expect_output check-status pass
check "summary flags the regression" file_has "$OUT/poly-summary.md" "regression"
check "log explains the gate" file_has "$LOG" "fail-on-regression is set"
show_log_on_fail "$f0"

echo "== 5b. Same regression without the gate is reported but not fatal"
f0=$FAIL
run_action s5b POLY_BIN="$POLY" INPUT_SPEC="$WORK/no-global.json" INPUT_NOW="$NOW_PIN" \
  INPUT_BASE_BUNDLE="$BASE01" INPUT_CONFORMANCE_SUITE=conformance/restrict_regions.json
check "exits 0" expect_rc 0
check "regressions > 0" test "$(output regressions)" -gt 0
check "headline warns" file_has "$OUT/poly-summary.md" "⚠️ Warnings"
show_log_on_fail "$f0"

# --- 6. input validation ---------------------------------------------------------------------

echo "== 6. Input validation"
f0=$FAIL
run_action s6a POLY_BIN="$POLY" INPUT_SPEC="$G01" INPUT_BASE_BUNDLE="$BASE01" INPUT_FAIL_ON_REGRESSION=true
check "fail-on-regression without suite exits non-zero" expect_rc nonzero
check "  ...with an actionable message" file_has "$LOG" "needs conformance-suite"
check "  ...before running poly" test ! -e "$OUT/policy-bundle.v1.json"
run_action s6b POLY_BIN="$POLY" INPUT_SPEC="$G01" INPUT_EMIT=pulumi
check "unknown emit rejected" expect_rc nonzero
run_action s6c POLY_BIN="$POLY" INPUT_SPEC="does/not/exist.json"
check "missing spec rejected" expect_rc nonzero
run_action s6d POLY_BIN="$POLY" INPUT_SPEC="$G01" INPUT_WARN_BUDGET_PCT=150
check "warn-budget-pct > 100 rejected" expect_rc nonzero
run_action s6e POLY_BIN="$POLY" INPUT_SPEC="$G01" INPUT_VERSION='v1.0.0; rm -rf /'
check "malformed version rejected" expect_rc nonzero
run_action s6f POLY_BIN="$POLY" INPUT_SPEC="$G01" INPUT_NOW="$NOW_PIN" INPUT_EMIT=none \
  INPUT_BASE_BUNDLE="$WORK/missing.json"
check "missing base-bundle skips diff without failing" expect_rc 0
check "  ...and says so in the report" file_has "$OUT/poly-summary.md" "not found"
check "emit=none still writes the bundle" test -f "$OUT/policy-bundle.v1.json"
check "emit=none writes no Terraform" test ! -e "$OUT/tf"
show_log_on_fail "$f0"

# --- 7. checksum-verified release download (file:// fake release) ----------------------------

echo "== 7. Release download with SHA-256 verification"
f0=$FAIL
case "$(uname -s)/$(uname -m)" in
  Linux/x86_64 | Linux/amd64) ASSET=poly-linux-x86_64 ;;
  Darwin/arm64 | Darwin/aarch64) ASSET=poly-darwin-aarch64 ;;
  *) ASSET="" ;;
esac
if [ -z "$ASSET" ]; then
  echo "  (no release asset for this platform; skipping)"
else
  sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
  REL="$WORK/release"
  mkdir -p "$REL/stage/$ASSET" "$REL/download/v9.9.9" "$REL/bad/download/v9.9.9"
  cp "$POLY" "$REL/stage/$ASSET/poly"
  tar -C "$REL/stage" -czf "$REL/download/v9.9.9/$ASSET.tar.gz" "$ASSET"
  (cd "$REL/download/v9.9.9" && sha256 "$ASSET.tar.gz" >SHA256SUMS.txt)
  run_action s7a INPUT_SPEC="$G01" INPUT_NOW="$NOW_PIN" INPUT_VERSION=v9.9.9 \
    POLY_RELEASE_BASE_URL="file://$REL"
  check "verified download compiles" expect_rc 0
  check "  ...and checks" expect_output check-status pass

  cp "$REL/download/v9.9.9/$ASSET.tar.gz" "$REL/bad/download/v9.9.9/"
  printf '%064d  %s\n' 0 "$ASSET.tar.gz" >"$REL/bad/download/v9.9.9/SHA256SUMS.txt"
  run_action s7b INPUT_SPEC="$G01" INPUT_VERSION=9.9.9 POLY_RELEASE_BASE_URL="file://$REL/bad"
  check "checksum mismatch fails closed" expect_rc nonzero
  check "  ...with a checksum error" file_has "$LOG" "checksum mismatch"
  check "  ...without running poly" test ! -e "$OUT/policy-bundle.v1.json"

  printf '%s  %s\n' "$(printf '%064d' 1)" "other.tar.gz" >"$REL/bad/download/v9.9.9/SHA256SUMS.txt"
  run_action s7c INPUT_SPEC="$G01" INPUT_VERSION=v9.9.9 POLY_RELEASE_BASE_URL="file://$REL/bad"
  check "missing SHA256SUMS entry fails closed" expect_rc nonzero

  # No version input: the pinned default is downloaded, never /latest/download.
  PIN="$(script_default_version)"
  mkdir -p "$REL/download/$PIN"
  cp "$REL/download/v9.9.9/$ASSET.tar.gz" "$REL/download/v9.9.9/SHA256SUMS.txt" "$REL/download/$PIN/"
  run_action s7pin INPUT_SPEC="$G01" INPUT_NOW="$NOW_PIN" POLY_RELEASE_BASE_URL="file://$REL"
  check "unset version downloads the pinned default ($PIN)" expect_rc 0
  check "  ...from /download/$PIN, not /latest/download" file_has "$LOG" "/download/$PIN"

  run_action s7d INPUT_SPEC="$G01" INPUT_VERSION=v9.9.9 POLY_RELEASE_BASE_URL="http://example.invalid"
  check "non-https release URL rejected" expect_rc nonzero

  # An unsafe member listed first, followed by a listing far larger than a pipe buffer: a
  # `tar -t | grep -q` check under pipefail would SIGPIPE tar and silently pass.
  UNSAFE="$REL/unsafe"
  mkdir -p "$UNSAFE/stage/$ASSET/pad" "$UNSAFE/download/v9.9.9"
  cp "$POLY" "$UNSAFE/stage/$ASSET/poly"
  printf 'evil\n' >"$UNSAFE/evil.txt"
  i=0
  while [ "$i" -lt 3000 ]; do
    : >"$UNSAFE/stage/$ASSET/pad/padding-file-with-a-reasonably-long-name-$i"
    i=$((i + 1))
  done
  (cd "$UNSAFE/stage" && tar -P -czf "$UNSAFE/download/v9.9.9/$ASSET.tar.gz" ../evil.txt "$ASSET")
  (cd "$UNSAFE/download/v9.9.9" && sha256 "$ASSET.tar.gz" >SHA256SUMS.txt)
  run_action s7e INPUT_SPEC="$G01" INPUT_VERSION=v9.9.9 POLY_RELEASE_BASE_URL="file://$UNSAFE"
  check "tarball with ../ member + huge listing fails closed" expect_rc nonzero
  check "  ...with an unsafe-paths error" file_has "$LOG" "contains unsafe paths"
  check "  ...without running poly" test ! -e "$OUT/policy-bundle.v1.json"
fi
show_log_on_fail "$f0"

# --- 8. sticky PR comment (stub gh / curl) ----------------------------------------------------

echo "== 8. Sticky PR comment upsert"
f0=$FAIL
STUBS="$WORK/stubs"
mkdir -p "$STUBS"
# Stub `gh`: /user is forbidden (installation token), comment listing comes from $STUB_COMMENTS,
# writes are logged with their payload.
cat >"$STUBS/gh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf 'gh %s\n' "$*" >>"$STUB_LOG"
[ -n "${GH_TOKEN:-}" ] || { echo "no GH_TOKEN" >&2; exit 4; }
method=GET input="" path=""
while [ $# -gt 0 ]; do
  case "$1" in
    api | --paginate) ;;
    --method) method="$2"; shift ;;
    -H) shift ;;
    --input) input="$2"; shift ;;
    *) path="$1" ;;
  esac
  shift
done
case "$method $path" in
  "GET user") echo '{"message":"Resource not accessible by integration"}'; exit 1 ;;
  GET\ repos/*/comments*) cat "$STUB_COMMENTS" ;;
  PATCH* | POST*) printf '%s %s\n' "$method" "$path" >>"$STUB_LOG"; cp "$input" "$STUB_PAYLOAD"; echo '{"id":1}' ;;
  *) echo "unexpected $method $path" >&2; exit 1 ;;
esac
SH
# Stub `curl` for the REST fallback: same contract, HTTP status via -w.
cat >"$STUBS/curl" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
printf 'curl %s\n' "$*" >>"$STUB_LOG"
method=GET out=/dev/stdout data="" url="" hdr=""
while [ $# -gt 0 ]; do
  case "$1" in
    -X) method="$2"; shift ;;
    -o) out="$2"; shift ;;
    -w | --proto | --retry | --retry-delay) shift ;;
    -H) hdr="$2"; shift ;;
    --data-binary) data="${2#@}"; shift ;;
    -*) ;;
    *) url="$1" ;;
  esac
  shift
done
grep -q '^Authorization: Bearer test-token$' "${hdr#@}" || { echo 401; exit 0; }
case "$method $url" in
  "GET https://api.example.test/user") echo '{"login":"poly-bot"}' >"$out"; echo 200 ;;
  GET\ *comments*) cat "$STUB_COMMENTS" >"$out"; echo 200 ;;
  PATCH* | POST*) printf '%s %s\n' "$method" "$url" >>"$STUB_LOG"; cp "$data" "$STUB_PAYLOAD"; echo '{}' >"$out"; echo 201 ;;
  *) echo 404 ;;
esac
SH
chmod +x "$STUBS/gh" "$STUBS/curl"

printf '{"pull_request":{"number":7}}\n' >"$WORK/event.json"
STUB_LOG="$WORK/stub.log"
STUB_PAYLOAD="$WORK/payload.json"
PR_ENV=(POLY_BIN="$POLY" INPUT_SPEC="$G01" INPUT_NOW="$NOW_PIN"
  GITHUB_EVENT_NAME=pull_request GITHUB_EVENT_PATH="$WORK/event.json"
  GITHUB_REPOSITORY=acme/policies INPUT_GITHUB_TOKEN=test-token
  STUB_LOG="$STUB_LOG" STUB_PAYLOAD="$STUB_PAYLOAD")

# Existing marker comments: one by a human (must never be edited), one by the Actions bot.
cat >"$WORK/comments-existing.json" <<'JSON'
[{"id":11,"user":{"login":"mallory","type":"User"},"body":"<!-- poly-policy-diff -->\nfake"},
 {"id":12,"user":{"login":"github-actions[bot]","type":"Bot"},"body":"unrelated"},
 {"id":42,"user":{"login":"github-actions[bot]","type":"Bot"},"body":"<!-- poly-policy-diff -->\nold"}]
JSON
printf '[]\n' >"$WORK/comments-none.json"

: >"$STUB_LOG"
TEST_PATH="$STUBS:$PATH" run_action s8a "${PR_ENV[@]}" POLY_ACTION_HTTP=gh STUB_COMMENTS="$WORK/comments-existing.json"
check "gh: exits 0" expect_rc 0
check "gh: patches the bot's sticky comment" file_has "$STUB_LOG" "PATCH repos/acme/policies/issues/comments/42"
check "gh: never touches the human's marker comment" bash -c '! grep -q "comments/11" "$1"' _ "$STUB_LOG"
payload_has_marker() { jq -e '.body | startswith("<!-- poly-policy-diff -->")' "$STUB_PAYLOAD" >/dev/null; }
check "gh: payload carries the marker" payload_has_marker
check "gh: token never on argv" bash -c '! grep -q test-token "$1"' _ "$STUB_LOG"

: >"$STUB_LOG"
TEST_PATH="$STUBS:$PATH" run_action s8b "${PR_ENV[@]}" POLY_ACTION_HTTP=gh STUB_COMMENTS="$WORK/comments-none.json"
check "gh: creates a comment when none exists" file_has "$STUB_LOG" "POST repos/acme/policies/issues/7/comments"

: >"$STUB_LOG"
cat >"$WORK/comments-pat.json" <<'JSON'
[{"id":99,"user":{"login":"poly-bot","type":"User"},"body":"<!-- poly-policy-diff -->\nold"}]
JSON
TEST_PATH="$STUBS:$PATH" run_action s8c "${PR_ENV[@]}" POLY_ACTION_HTTP=curl \
  GITHUB_API_URL=https://api.example.test STUB_COMMENTS="$WORK/comments-pat.json"
check "curl: exits 0" expect_rc 0
check "curl: patches the token owner's comment" file_has "$STUB_LOG" "PATCH https://api.example.test/repos/acme/policies/issues/comments/99"
check "curl: token never on argv" bash -c '! grep -q test-token "$1"' _ "$STUB_LOG"

: >"$STUB_LOG"
TEST_PATH="$STUBS:$PATH" run_action s8d "${PR_ENV[@]}" POLY_ACTION_HTTP=curl \
  INPUT_GITHUB_TOKEN=wrong-token GITHUB_API_URL=https://api.example.test STUB_COMMENTS="$WORK/comments-none.json"
check "curl: rejected token warns but does not fail" expect_rc 0
check "  ...with a clear warning" file_has "$LOG" "skipping sticky comment"

: >"$STUB_LOG"
TEST_PATH="$STUBS:$PATH" run_action s8e "${PR_ENV[@]}" GITHUB_EVENT_NAME=push POLY_ACTION_HTTP=gh \
  STUB_COMMENTS="$WORK/comments-none.json"
check "push event: no API calls" test ! -s "$STUB_LOG"

: >"$STUB_LOG"
TEST_PATH="$STUBS:$PATH" run_action s8f "${PR_ENV[@]}" INPUT_COMMENT=false POLY_ACTION_HTTP=gh \
  STUB_COMMENTS="$WORK/comments-none.json"
check "comment=false: no API calls" test ! -s "$STUB_LOG"

: >"$STUB_LOG"
TEST_PATH="$STUBS:$PATH" run_action s8g "${PR_ENV[@]}" POLY_ACTION_HTTP=curl \
  GITHUB_API_URL=https://api.example.test STUB_COMMENTS="$WORK/comments-none.json"
check "curl: creates a comment when none exists" file_has "$STUB_LOG" "POST https://api.example.test/repos/acme/policies/issues/7/comments"
post_without_retry() {
  grep -F -- '-X POST' "$STUB_LOG" >"$WORK/post-lines" || return 1
  ! grep -qF -- '--retry' "$WORK/post-lines"
}
check "curl: POST is never retried (no duplicate comments)" post_without_retry
check "curl: GETs still retry" bash -c 'grep -F -- "-X GET" "$1" | grep -qF -- "--retry"' _ "$STUB_LOG"
show_log_on_fail "$f0"

# --- 9. regression gate fails closed without a baseline ----------------------------------------

echo "== 9. fail-on-regression fails closed on a missing or empty base-bundle"
f0=$FAIL
GATE=(POLY_BIN="$POLY" INPUT_SPEC="$WORK/no-global.json" INPUT_NOW="$NOW_PIN"
  INPUT_CONFORMANCE_SUITE=conformance/restrict_regions.json INPUT_FAIL_ON_REGRESSION=true)
run_action s9a "${GATE[@]}" INPUT_BASE_BUNDLE="$WORK/deleted-by-pr.json"
check "missing base-bundle: exits non-zero" expect_rc nonzero
check "  ...explains the fail-closed gate" file_has "$LOG" "fails closed"
check "  ...names the bootstrap opt-in" file_has "$LOG" "allow-missing-base"
check "  ...before running poly" test ! -e "$OUT/policy-bundle.v1.json"
run_action s9b "${GATE[@]}" INPUT_BASE_BUNDLE=""
check "empty base-bundle: exits non-zero" expect_rc nonzero
check "  ...with an actionable message" file_has "$LOG" "base-bundle is empty"
run_action s9c "${GATE[@]}" INPUT_BASE_BUNDLE="$WORK" # a directory is not a bundle
check "base-bundle that is a directory: exits non-zero" expect_rc nonzero
run_action s9d "${GATE[@]}" INPUT_BASE_BUNDLE="$WORK/deleted-by-pr.json" INPUT_ALLOW_MISSING_BASE=true
check "allow-missing-base: missing base-bundle passes" expect_rc 0
check "  ...warns the gate is inactive" file_has "$LOG" "regression gate is INACTIVE"
check "  ...and the report says the diff was skipped" file_has "$OUT/poly-summary.md" "not found"
run_action s9e "${GATE[@]}" INPUT_BASE_BUNDLE="" INPUT_ALLOW_MISSING_BASE=true
check "allow-missing-base: empty base-bundle passes" expect_rc 0
check "  ...warns the gate is inactive" file_has "$LOG" "regression gate is INACTIVE"
run_action s9f "${GATE[@]}" INPUT_BASE_BUNDLE="$BASE01" INPUT_ALLOW_MISSING_BASE=true
check "allow-missing-base does not weaken the gate when the base exists" expect_rc nonzero
check "  ...regressions still reported" test "$(output regressions)" -gt 0
run_action s9g "${GATE[@]}" INPUT_BASE_BUNDLE="$WORK/deleted-by-pr.json" INPUT_ALLOW_MISSING_BASE=maybe
check "allow-missing-base must be a boolean" expect_rc nonzero
show_log_on_fail "$f0"

# --- 10. credentials never reach poly (or a Bun-evaluated .ts spec) ----------------------------

echo "== 10. GitHub tokens are stripped from poly's environment"
f0=$FAIL
ENV_PROBE="$WORK/poly-env-probe"
cat >"$ENV_PROBE" <<'SH'
#!/usr/bin/env bash
# Records which credentials poly would see, then runs the real binary.
printf '%s GITHUB_TOKEN=%s INPUT_GITHUB_TOKEN=%s GH_TOKEN=%s GH_ENTERPRISE_TOKEN=%s\n' "${1:-}" \
  "${GITHUB_TOKEN-unset}" "${INPUT_GITHUB_TOKEN-unset}" "${GH_TOKEN-unset}" \
  "${GH_ENTERPRISE_TOKEN-unset}" >>"$PROBE_LOG"
exec "$REAL_POLY" "$@"
SH
chmod +x "$ENV_PROBE"
PROBE_LOG="$WORK/probe.log"
: >"$PROBE_LOG"
: >"$STUB_LOG"
TEST_PATH="$STUBS:$PATH" run_action s10 POLY_BIN="$ENV_PROBE" REAL_POLY="$POLY" PROBE_LOG="$PROBE_LOG" \
  INPUT_SPEC="$G02" INPUT_NOW="$NOW_PIN" INPUT_BASE_BUNDLE="$BASE01" \
  INPUT_CONFORMANCE_SUITE=conformance/block_public_storage.json \
  GITHUB_TOKEN=secret-gt INPUT_GITHUB_TOKEN=test-token GH_TOKEN=secret-gh GH_ENTERPRISE_TOKEN=secret-ghe \
  GITHUB_EVENT_NAME=pull_request GITHUB_EVENT_PATH="$WORK/event.json" GITHUB_REPOSITORY=acme/policies \
  POLY_ACTION_HTTP=gh STUB_LOG="$STUB_LOG" STUB_PAYLOAD="$STUB_PAYLOAD" STUB_COMMENTS="$WORK/comments-none.json"
check "exits 0" expect_rc 0
for sub in --version check compile diff coverage; do
  check "poly $sub ran under the probe" grep -q "^$sub " "$PROBE_LOG"
done
check "no token in any poly environment" bash -c '! grep -E "(secret-|test-token)" "$1"' _ "$PROBE_LOG"
check "every poly call saw all four token vars unset" bash -c \
  '! grep -v "GITHUB_TOKEN=unset INPUT_GITHUB_TOKEN=unset GH_TOKEN=unset GH_ENTERPRISE_TOKEN=unset$" "$1"' _ "$PROBE_LOG"
check "the comment step still gets the token" file_has "$STUB_LOG" "POST repos/acme/policies/issues/7/comments"
if command -v bun >/dev/null 2>&1; then
  # End to end: a .ts spec evaluated by Bun cannot see the token either.
  TS_DIR="$WORK/ts-spec"
  mkdir -p "$TS_DIR"
  cat >"$TS_DIR/spec.ts" <<TS
const leaked = ["GITHUB_TOKEN", "INPUT_GITHUB_TOKEN", "GH_TOKEN"].filter((k) => process.env[k] !== undefined);
if (leaked.length > 0) throw new Error("token visible to spec: " + leaked.join(","));
export default $(cat "$G01");
TS
  run_action s10ts POLY_BIN="$POLY" INPUT_SPEC="$TS_DIR/spec.ts" INPUT_NOW="$NOW_PIN" \
    GITHUB_TOKEN=secret-gt INPUT_GITHUB_TOKEN=secret-it GH_TOKEN=secret-gh
  if file_has "$LOG" "token visible to spec"; then
    fail ".ts spec cannot read GITHUB_TOKEN / INPUT_GITHUB_TOKEN / GH_TOKEN"
  elif [ "$RC" -eq 0 ]; then
    pass ".ts spec cannot read GITHUB_TOKEN / INPUT_GITHUB_TOKEN / GH_TOKEN"
  else
    echo "  (.ts spec did not compile in this environment; probe test above covers stripping)"
  fi
else
  echo "  (bun not installed; skipping the end-to-end .ts spec probe)"
fi
show_log_on_fail "$f0"

# --- 11. symlinked out / lock are refused -----------------------------------------------------

echo "== 11. Symlinks in out or lock are refused"
f0=$FAIL
VICTIM="$WORK/victim"
mkdir -p "$VICTIM"
printf 'original\n' >"$VICTIM/file"
victim_untouched() {
  [ "$(cat "$VICTIM/file")" = "original" ] && [ "$(find "$VICTIM" -type f | wc -l | tr -d ' ')" = "1" ]
}

mkdir -p "$WORK/s11a"
ln -s "$VICTIM" "$WORK/s11a/out"
run_action s11a POLY_BIN="$POLY" INPUT_SPEC="$G01" INPUT_NOW="$NOW_PIN"
check "out is a symlink: exits non-zero" expect_rc nonzero
check "  ...says why" file_has "$LOG" "symlink"
check "  ...writes nothing through it" victim_untouched

mkdir -p "$WORK/s11b/out"
ln -s "$VICTIM/file" "$WORK/s11b/out/poly-summary.md"
run_action s11b POLY_BIN="$POLY" INPUT_SPEC="$G01" INPUT_NOW="$NOW_PIN"
check "out/poly-summary.md is a symlink: exits non-zero" expect_rc nonzero
check "  ...victim file untouched" victim_untouched

mkdir -p "$WORK/s11c/out"
ln -s "$VICTIM/file" "$WORK/s11c/out/policy.lock.json"
"$POLY" compile "$G01" --out "$WORK/lockgen" --emit bundle --now "$NOW_PIN" >/dev/null 2>&1
run_action s11c POLY_BIN="$POLY" INPUT_SPEC="$G01" INPUT_NOW="$NOW_PIN" INPUT_LOCK="$WORK/lockgen/policy.lock.json"
check "out/policy.lock.json is a symlink: exits non-zero" expect_rc nonzero
check "  ...lock copy not written through it" victim_untouched

mkdir -p "$WORK/s11d/out"
ln -s "$VICTIM" "$WORK/s11d/out/tf"
run_action s11d POLY_BIN="$POLY" INPUT_SPEC="$G01" INPUT_NOW="$NOW_PIN"
check "out/tf is a symlink: exits non-zero" expect_rc nonzero
check "  ...no Terraform written through it" victim_untouched

ln -s "$WORK/lockgen/policy.lock.json" "$WORK/lock-link.json"
run_action s11e POLY_BIN="$POLY" INPUT_SPEC="$G01" INPUT_NOW="$NOW_PIN" INPUT_LOCK="$WORK/lock-link.json"
check "lock is a symlink: exits non-zero" expect_rc nonzero
check "  ...says why" file_has "$LOG" "is a symlink"
check "  ...before running poly" test ! -e "$OUT/policy-bundle.v1.json"

# Relative out whose parent directory is a symlink (as a committed `build -> /elsewhere` would be).
mkdir -p "$WORK/s11f-cwd"
ln -s "$VICTIM" "$WORK/s11f-cwd/build"
RUN_CWD="$WORK/s11f-cwd" RUN_OUT=build/poly-out run_action s11f POLY_BIN="$POLY" \
  INPUT_SPEC="$ROOT/$G01" INPUT_NOW="$NOW_PIN"
check "relative out under a symlinked parent: exits non-zero" expect_rc nonzero
check "  ...names the symlinked component" file_has "$LOG" "(\`build\`)"
check "  ...writes nothing through it" victim_untouched

RUN_CWD="$WORK/s11f-cwd" RUN_OUT=real-out run_action s11g POLY_BIN="$POLY" \
  INPUT_SPEC="$ROOT/$G01" INPUT_NOW="$NOW_PIN"
check "relative out without symlinks still works" expect_rc 0
check "  ...writes the report" test -s "$WORK/s11f-cwd/real-out/poly-summary.md"
show_log_on_fail "$f0"

# --- 12. compile.log cannot break out of its code fence ---------------------------------------

echo "== 12. Untrusted compile output stays inside its Markdown fence"
f0=$FAIL
FENCE_PROBE="$WORK/poly-fence-probe"
cat >"$FENCE_PROBE" <<'SH'
#!/usr/bin/env bash
if [ "${1:-}" = "compile" ]; then
  printf 'error in spec:\n~~~~~~~~~\n## Injected heading\n<!-- poly-policy-diff -->\n'
  exit 2
fi
exec "$REAL_POLY" "$@"
SH
chmod +x "$FENCE_PROBE"
run_action s12 POLY_BIN="$FENCE_PROBE" REAL_POLY="$POLY" INPUT_SPEC="$G01" INPUT_NOW="$NOW_PIN"
check "compile failure exits non-zero" expect_rc nonzero
check "fence is longer than the longest ~ run" grep -qxE '~{10}text' "$OUT/poly-summary.md"
check "  ...and closes with the same fence" grep -qxE '~{10}' "$OUT/poly-summary.md"
fence_contains_injection() {
  awk '$0 == "~~~~~~~~~~text" { inside = 1; next } inside && $0 == "~~~~~~~~~~" { exit }
       inside && $0 == "## Injected heading" { found = 1 } END { exit !found }' "$OUT/poly-summary.md"
}
check "  ...with the injected text inside it" fence_contains_injection
show_log_on_fail "$f0"

# --- 13. symlinked read-side inputs are refused before poly runs -------------------------------

echo "== 13. Symlinks in spec, base-bundle, schemas, or conformance-suite are refused"
f0=$FAIL
# A secret the runner can read, as a PR's committed `spec.json -> /etc/passwd` would target.
SECRET="$WORK/runner-secret.txt"
printf 'POLY-CANARY-%s\n' "$$" >"$SECRET"
CANARY="$(cat "$SECRET")"
LINKS="$WORK/links"
mkdir -p "$LINKS"
ln -s "$SECRET" "$LINKS/spec.json"
ln -s "$SECRET" "$LINKS/base.json"
ln -s "$SECRET" "$LINKS/schema-pack.v1.json"
ln -s "$SECRET" "$LINKS/suite.json"
ln -s "$LINKS/does-not-exist.json" "$LINKS/dangling.json"
mkdir -p "$LINKS/suite-dir"
cp conformance/restrict_regions.json "$LINKS/suite-dir/"
ln -s "$SECRET" "$LINKS/suite-dir/zz-leak.json"
mkdir -p "$LINKS/suite-nested/sub"
cp conformance/restrict_regions.json "$LINKS/suite-nested/"
ln -s "$SECRET" "$LINKS/suite-nested/sub/leak.json"
mkdir -p "$LINKS/suite-real"
cp conformance/restrict_regions.json "$LINKS/suite-real/"
ln -s "$LINKS/suite-real" "$LINKS/suite-dir-link"

# poly_never_ran: the probe POLY_BIN logs every invocation (even --version).
poly_never_ran() { [ ! -s "$PROBE_LOG" ]; }
no_canary_leak() {
  ! grep -qF "$CANARY" "$LOG" && ! grep -rqF "$CANARY" "$OUT" 2>/dev/null && ! grep -qF "$CANARY" "$GHS"
}
# expect_refused <scenario> <input-name> <log-needle> [VAR=value...]
expect_refused() {
  local name="$1" input="$2" needle="$3"
  shift 3
  : >"$PROBE_LOG"
  run_action "$name" POLY_BIN="$ENV_PROBE" REAL_POLY="$POLY" PROBE_LOG="$PROBE_LOG" INPUT_NOW="$NOW_PIN" "$@"
  check "$input: exits non-zero" expect_rc nonzero
  check "  ...says why ($needle)" file_has "$LOG" "$needle"
  check "  ...before running poly" poly_never_ran
  check "  ...writes no report or bundle" test ! -e "$OUT/poly-summary.md" -a ! -e "$OUT/policy-bundle.v1.json"
  check "  ...leaks nothing from the link target" no_canary_leak
}

expect_refused s13a "symlinked spec" "spec \`$LINKS/spec.json\` is a symlink" \
  INPUT_SPEC="$LINKS/spec.json"
expect_refused s13b "dangling symlinked spec" "is a symlink" INPUT_SPEC="$LINKS/dangling.json"
expect_refused s13c "symlinked base-bundle" "base-bundle \`$LINKS/base.json\` is a symlink" \
  INPUT_SPEC="$G01" INPUT_BASE_BUNDLE="$LINKS/base.json"
expect_refused s13d "symlinked base-bundle under fail-on-regression" "base-bundle" \
  INPUT_SPEC="$G01" INPUT_BASE_BUNDLE="$LINKS/base.json" \
  INPUT_CONFORMANCE_SUITE=conformance/restrict_regions.json INPUT_FAIL_ON_REGRESSION=true
expect_refused s13e "symlinked schemas" "schemas \`$LINKS/schema-pack.v1.json\` is a symlink" \
  INPUT_SPEC="$G01" INPUT_SCHEMAS="$LINKS/schema-pack.v1.json"
expect_refused s13f "symlinked conformance-suite file" "conformance-suite \`$LINKS/suite.json\` is a symlink" \
  INPUT_SPEC="$G01" INPUT_BASE_BUNDLE="$BASE01" INPUT_CONFORMANCE_SUITE="$LINKS/suite.json"
expect_refused s13g "symlink inside a conformance-suite directory" "suite-dir/zz-leak.json" \
  INPUT_SPEC="$G01" INPUT_BASE_BUNDLE="$BASE01" INPUT_CONFORMANCE_SUITE="$LINKS/suite-dir"
expect_refused s13h "symlink nested deep in a conformance-suite directory" "sub/leak.json" \
  INPUT_SPEC="$G01" INPUT_BASE_BUNDLE="$BASE01" INPUT_CONFORMANCE_SUITE="$LINKS/suite-nested/"
expect_refused s13i "symlinked conformance-suite directory (trailing slash)" "is a symlink" \
  INPUT_SPEC="$G01" INPUT_BASE_BUNDLE="$BASE01" INPUT_CONFORMANCE_SUITE="$LINKS/suite-dir-link/"

# Relative spec under a symlinked parent directory, as a committed `policies -> /etc` would be.
mkdir -p "$WORK/s13j-cwd"
ln -s "$ROOT/tests/golden/01-restrict-regions" "$WORK/s13j-cwd/policies"
RUN_CWD="$WORK/s13j-cwd" RUN_OUT=poly-out expect_refused s13j "spec under a symlinked parent" \
  "contains a symlink (\`policies\`)" INPUT_SPEC=policies/spec.json

# Control: a real suite directory (no links) still diffs.
: >"$PROBE_LOG"
run_action s13k POLY_BIN="$ENV_PROBE" REAL_POLY="$POLY" PROBE_LOG="$PROBE_LOG" INPUT_SPEC="$G01" \
  INPUT_NOW="$NOW_PIN" INPUT_BASE_BUNDLE="$BASE01" INPUT_CONFORMANCE_SUITE="$LINKS/suite-real/"
check "real conformance-suite directory without symlinks: exits 0" expect_rc 0
check "  ...and runs poly diff" grep -q '^diff ' "$PROBE_LOG"
show_log_on_fail "$f0"

# --- result ----------------------------------------------------------------------------------

echo
echo "test-action: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
