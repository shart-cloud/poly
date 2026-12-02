#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> [1/6] Rust workspace clippy"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> [2/6] Rust workspace tests + executable architecture guardrails"
cargo test --workspace

echo "==> [3/6] WASM target compilation check (ADR 0001)"
cargo check -p polyscript-core -p polyscript-sim -p polyscript-wasm --target wasm32-unknown-unknown

echo "==> [4/6] Rust IR -> JSON Schema -> TypeScript codegen drift check (ADR 0002)"
POLYSCRIPT_CODEGEN_CHECK=1 ./scripts/codegen.sh

echo "==> [5/6] Strict TypeScript typecheck (tsc --noEmit, incl. types.test-d.ts @ts-expect-error)"
if [[ ! -x node_modules/.bin/tsc ]]; then
  bun install --frozen-lockfile
fi
bun run typecheck

echo "==> [6/6] Bun / TypeScript package tests"
bun test packages

echo "==> All Polyscript offline verification gates PASSED."
