#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

OUT_SCHEMAS="${1:-schemas/generated}"
CHECK_ONLY="${POLYSCRIPT_CODEGEN_CHECK:-0}"

if [[ "$CHECK_ONLY" == "1" ]]; then
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT

  cargo run --quiet -p polyscript-ir --bin polyscript-ir-gen -- "$TMP_DIR/schemas"
  bun scripts/json-schema-to-ts.ts "$TMP_DIR/schemas/policy-spec.v1.schema.json" "$TMP_DIR/dsl-policy-spec.ts"
  bun scripts/json-schema-to-ts.ts "$TMP_DIR/schemas/policy-bundle.v1.schema.json" "$TMP_DIR/pulumi-policy-bundle.ts"
  bun scripts/json-schema-to-ts.ts "$TMP_DIR/schemas/policy-bundle.v1.schema.json" "$TMP_DIR/alchemy-policy-bundle.ts"

  diff -ruN "$OUT_SCHEMAS" "$TMP_DIR/schemas"
  diff -u packages/dsl/src/generated/policy-spec.ts "$TMP_DIR/dsl-policy-spec.ts"
  diff -u packages/pulumi/src/generated/policy-bundle.ts "$TMP_DIR/pulumi-policy-bundle.ts"
  diff -u packages/alchemy/src/generated/policy-bundle.ts "$TMP_DIR/alchemy-policy-bundle.ts"
  echo "Codegen drift check PASSED (Rust IR == JSON Schemas == TypeScript types)."
  exit 0
fi

cargo run --quiet -p polyscript-ir --bin polyscript-ir-gen -- "$OUT_SCHEMAS"
bun scripts/json-schema-to-ts.ts "$OUT_SCHEMAS/policy-spec.v1.schema.json" packages/dsl/src/generated/policy-spec.ts
bun scripts/json-schema-to-ts.ts "$OUT_SCHEMAS/policy-bundle.v1.schema.json" packages/pulumi/src/generated/policy-bundle.ts
bun scripts/json-schema-to-ts.ts "$OUT_SCHEMAS/policy-bundle.v1.schema.json" packages/alchemy/src/generated/policy-bundle.ts

echo "Generated JSON Schemas in $OUT_SCHEMAS and TypeScript IR types in packages/{dsl,pulumi,alchemy}."
