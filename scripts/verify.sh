#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> [1/7] Rust workspace clippy"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> [2/7] Rust workspace tests + executable architecture guardrails"
cargo test --workspace

echo "==> [3/7] WASM target compilation check (ADR 0001)"
cargo check -p polyscript-core -p polyscript-sim -p polyscript-wasm --target wasm32-unknown-unknown

echo "==> [4/7] Rust IR -> JSON Schema -> TypeScript codegen drift check (ADR 0002)"
POLYSCRIPT_CODEGEN_CHECK=1 ./scripts/codegen.sh

echo "==> [5/7] Strict TypeScript typecheck (tsc --noEmit, incl. types.test-d.ts @ts-expect-error)"
if [[ ! -x node_modules/.bin/tsc ]]; then
  bun install --frozen-lockfile
fi
bun run typecheck

echo "==> [6/7] Bun / TypeScript package tests"
bun test packages

echo "==> [7/7] Offline tofu validate of compiled Golden 5 Terraform roots"
tf_mirror_hydrated() {
  local provider
  for provider in aws azurerm google; do
    compgen -G "${POLYSCRIPT_TF_PLUGIN_DIR:-.cache/tf-plugins}/*/hashicorp/$provider/*/*/terraform-provider-$provider*" \
      >/dev/null || return 1
  done
}
# Only when already hydrated, so `make verify` never touches the network.
if command -v "${TOFU:-tofu}" >/dev/null 2>&1 && tf_mirror_hydrated; then
  POLYSCRIPT_TF_HYDRATE=0 ./scripts/verify-tf.sh
else
  echo "    skipping offline tofu validate (run make verify-tf once to hydrate .cache/tf-plugins)"
fi

echo "==> All Polyscript offline verification gates PASSED."
