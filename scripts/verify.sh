#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> [1/4] Rust workspace clippy"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> [2/4] Rust workspace tests + executable architecture guardrails"
cargo test --workspace

echo "==> [3/4] WASM target compilation check (ADR 0001)"
cargo check -p polyscript-core -p polyscript-sim -p polyscript-wasm --target wasm32-unknown-unknown

echo "==> [4/4] Bun / TypeScript package tests"
bun test packages

echo "==> All Polyscript offline verification gates PASSED."
