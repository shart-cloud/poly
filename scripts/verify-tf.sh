#!/usr/bin/env bash
# Offline `tofu validate` gate (ticket v0.2-01).
#
# Compiles every Golden 5 / v0.2 / v0.7 spec with the `poly` CLI, then runs
# `tofu init -backend=false -plugin-dir=<mirror>` + `tofu validate -json` on every emitted
# aws/, azure/, and gcp/ Terraform root, requiring 0 errors AND 0 warnings (deprecations
# included) in each.
#
# Provider plugins come from a persistent local mirror (default `.cache/tf-plugins`, gitignored).
# The mirror is hydrated from the registry only when it is incomplete or when
# POLY_TF_HYDRATE=1; every later run is fully offline.
#
# Environment:
#   TOFU                        OpenTofu executable (default: tofu)
#   POLY_TF_PLUGIN_DIR    Plugin mirror directory (default: .cache/tf-plugins)
#   POLY_TF_HYDRATE=1     Force re-hydrating the mirror (network)
#   POLY_TF_KEEP=1        Keep the temporary work directory for inspection
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

TOFU="${TOFU:-tofu}"
PLUGIN_DIR="${POLY_TF_PLUGIN_DIR:-$ROOT_DIR/.cache/tf-plugins}"
NOW="2026-12-02T00:00:00Z"
PROVIDERS=(aws azurerm google)
SPECS=(
  tests/golden/01-restrict-regions/spec.json
  tests/golden/02-block-public-storage/spec.json
  tests/golden/03-require-tags-on-create/spec.json
  tests/golden/04-require-cmk-encryption/spec.json
  tests/golden/05-org-edge-cases/spec-break-glass-and-waivers.json
  tests/v02-controls/spec-all-five.json
  tests/v02-controls/spec-finos-ccc-baseline.json
  tests/v07-controls/spec-soc2-and-v07.json
)

if ! command -v "$TOFU" >/dev/null 2>&1; then
  echo "error: OpenTofu (\`$TOFU\`) not found on PATH." >&2
  echo "       Install it (https://opentofu.org/docs/intro/install/) or set TOFU=/path/to/tofu," >&2
  echo "       then re-run \`make verify-tf\`." >&2
  exit 127
fi

if ! command -v jq >/dev/null 2>&1; then
  echo "error: \`jq\` is required to check \`tofu validate -json\` output." >&2
  exit 127
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/poly-verify-tf.XXXXXX")"
cleanup() {
  if [[ "${POLY_TF_KEEP:-0}" == "1" ]]; then
    echo "    (kept work dir: $WORK_DIR)"
  else
    rm -rf "$WORK_DIR"
  fi
}
trap cleanup EXIT

# Isolate tofu from the user's CLI config (dev_overrides, plugin caches, credentials helpers):
# those inject warnings or network access that are not properties of the emitted roots.
: >"$WORK_DIR/tofurc"
export TF_CLI_CONFIG_FILE="$WORK_DIR/tofurc"
export TF_IN_AUTOMATION=1 CHECKPOINT_DISABLE=1
unset TF_PLUGIN_CACHE_DIR TF_CLI_ARGS TF_CLI_ARGS_init TF_CLI_ARGS_validate

echo "==> Building poly CLI"
cargo build --quiet -p poly-cli --bin poly
POLY="${CARGO_TARGET_DIR:-$ROOT_DIR/target}/debug/poly"

echo "==> Compiling ${#SPECS[@]} specs (--now $NOW --emit tf)"
for spec in "${SPECS[@]}"; do
  # One output dir per spec: `<dir>` for `<dir>/spec.json`, else `<dir>--<name>` (several specs
  # share tests/v02-controls/, and must not overwrite each other's roots).
  golden="$(basename "$(dirname "$spec")")"
  name="$(basename "$spec" .json)"
  if [[ "$name" != "spec" ]]; then
    golden="$golden--$name"
  fi
  if ! "$POLY" compile "$spec" --now "$NOW" --emit tf --out "$WORK_DIR/out/$golden" \
    >"$WORK_DIR/compile-$golden.log" 2>&1; then
    echo "error: poly compile failed for $spec" >&2
    cat "$WORK_DIR/compile-$golden.log" >&2
    exit 1
  fi
done

ROOTS=()
while IFS= read -r file; do
  ROOTS+=("$(dirname "$file")")
done < <(find "$WORK_DIR/out" -mindepth 4 -maxdepth 4 -name main.tf.json \
  \( -path '*/aws/*' -o -path '*/azure/*' -o -path '*/gcp/*' \) | sort)
if [[ ${#ROOTS[@]} -eq 0 ]]; then
  echo "error: no Terraform roots were emitted under $WORK_DIR/out" >&2
  exit 1
fi

mirror_complete() {
  local provider
  for provider in "${PROVIDERS[@]}"; do
    compgen -G "$PLUGIN_DIR/*/hashicorp/$provider/*/*/terraform-provider-${provider}*" >/dev/null || return 1
  done
}

if [[ "${POLY_TF_HYDRATE:-0}" == "1" ]] || ! mirror_complete; then
  echo "==> Hydrating provider mirror $PLUGIN_DIR (network; one-time)"
  if ! command -v unzip >/dev/null 2>&1; then
    echo "error: \`unzip\` is required to hydrate the provider mirror" >&2
    exit 127
  fi
  packed="$WORK_DIR/packed"
  # Mirror from the emitted roots themselves so version constraints never drift from the emitter.
  for cloud in aws azure gcp; do
    for root in "${ROOTS[@]}"; do
      if [[ "$(basename "$root")" == "$cloud" ]]; then
        "$TOFU" -chdir="$root" providers mirror "$packed" >/dev/null
        break
      fi
    done
  done
  # Unpack (`<host>/<ns>/<type>/<version>/<os_arch>/terraform-provider-*`) so `tofu init`
  # symlinks providers instead of extracting multi-hundred-MB archives into every root.
  staged="$WORK_DIR/unpacked"
  while IFS= read -r zip; do
    rel="${zip#"$packed"/}"
    dir="$(dirname "$rel")"
    base="$(basename "$zip" .zip)" # terraform-provider-<type>_<version>_<os>_<arch>
    rest="${base#terraform-provider-*_}"
    version="${rest%%_*}"
    os_arch="${rest#*_}"
    mkdir -p "$staged/$dir/$version/$os_arch"
    unzip -q -o "$zip" -d "$staged/$dir/$version/$os_arch"
  done < <(find "$packed" -name 'terraform-provider-*.zip')
  rm -rf "$PLUGIN_DIR"
  mkdir -p "$(dirname "$PLUGIN_DIR")"
  mv "$staged" "$PLUGIN_DIR"
  if ! mirror_complete; then
    echo "error: provider mirror $PLUGIN_DIR is incomplete after hydration" >&2
    exit 1
  fi
fi

echo "==> tofu validate (offline, -plugin-dir=$PLUGIN_DIR) across ${#ROOTS[@]} roots"

validate_root() {
  local root="$1" label
  label="${root#"$WORK_DIR/out/"}"
  label="${label/\/tf\//\/}"
  if ! "$TOFU" -chdir="$root" init -backend=false -input=false -no-color \
    -plugin-dir="$PLUGIN_DIR" >"$root/init.log" 2>&1; then
    echo "FAIL $label: tofu init" >&2
    cat "$root/init.log" >&2
    return 1
  fi
  "$TOFU" -chdir="$root" validate -json -no-color >"$root/validate.json" 2>"$root/validate.err" || true
  local summary
  if ! summary="$(jq -r '"valid=\(.valid) errors=\(.error_count) warnings=\(.warning_count)"' \
    "$root/validate.json" 2>/dev/null)"; then
    echo "FAIL $label: unparseable tofu validate output"
    cat "$root/validate.err"
    return 1
  fi
  if jq -e '.valid == true and .error_count == 0 and .warning_count == 0' \
    "$root/validate.json" >/dev/null; then
    echo "ok   $label: $summary"
    return 0
  fi
  echo "FAIL $label: $summary"
  jq -r '.diagnostics[]? | "     \(.severity): \(.summary)"
    + (if .range then " (\(.range.filename):\(.range.start.line))" else "" end)
    + (if .detail then "\n       \(.detail)" else "" end)' "$root/validate.json"
  return 1
}

# Roots are independent: validate them concurrently (bounded), then report in stable order.
JOBS="${POLY_TF_JOBS:-$(nproc 2>/dev/null || echo 4)}"
PIDS=()
for root in "${ROOTS[@]}"; do
  while [[ "$(jobs -rp | wc -l)" -ge "$JOBS" ]]; do
    wait -n || true
  done
  validate_root "$root" >"$root/result.log" 2>&1 &
  PIDS+=("$!")
done
failed=0
for i in "${!ROOTS[@]}"; do
  if ! wait "${PIDS[$i]}"; then
    failed=1
  fi
  cat "${ROOTS[$i]}/result.log"
done

if [[ "$failed" -ne 0 ]]; then
  echo "==> tofu validate gate FAILED" >&2
  exit 1
fi
echo "==> tofu validate PASSED: ${#ROOTS[@]} roots, 0 errors, 0 warnings."
