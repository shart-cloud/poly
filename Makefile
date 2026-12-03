.PHONY: verify verify-tf test test-rust test-ts typecheck check-wasm clippy arch-check codegen schemas-live fmt \
	wasm-build playground-build playground-export playground

PLAYGROUND_WASM := packages/playground/public/wasm/poly_wasm_bg.wasm

# Single <10s offline verification gate for agents and humans.
verify:
	@./scripts/verify.sh

# Offline `tofu validate` of every compiled Golden 5 Terraform root (0 errors, 0 warnings).
# First run hydrates the provider mirror in .cache/tf-plugins (network); later runs are offline.
verify-tf:
	@./scripts/verify-tf.sh

test-rust:
	cargo test --workspace

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

check-wasm:
	cargo check -p poly-core -p poly-sim -p poly-wasm --target wasm32-unknown-unknown

arch-check:
	cargo test -p poly-cli --test arch_guardrails

typecheck:
	bun run typecheck

test-ts:
	bun test packages

fmt:
	cargo fmt --all

codegen:
	@./scripts/codegen.sh

codegen-check:
	@POLY_CODEGEN_CHECK=1 ./scripts/codegen.sh

schemas-live:
	cargo run -p poly-schemas --bin poly-schemas-fetch -- fetch schemas/sources.toml schemas/snapshots

# Compile crates/poly-wasm with wasm-pack into the (gitignored) playground public dir.
wasm-build:
	wasm-pack build crates/poly-wasm --target web --no-pack --out-dir ../../packages/playground/public/wasm

# Bundle the browser playground (TS DSL evaluator + UI) and copy schema pack + conformance data.
playground-build:
	bun run --cwd packages/playground build

# Export a minified, self-contained static bundle (including WASM) into OUT=<dir>.
playground-export:
	@if [ -z "$(OUT)" ]; then echo "usage: make playground-export OUT=/path/to/dir" >&2; exit 2; fi
	@if [ ! -f $(PLAYGROUND_WASM) ]; then $(MAKE) --no-print-directory wasm-build; fi
	bun packages/playground/scripts/build.ts --minify --out "$(OUT)"

# Build (running wasm-build first if the .wasm is missing), then serve http://127.0.0.1:4173
# (override with POLY_PLAYGROUND_PORT).
playground:
	@if [ ! -f $(PLAYGROUND_WASM) ]; then $(MAKE) --no-print-directory wasm-build; fi
	@$(MAKE) --no-print-directory playground-build
	bun packages/playground/src/server.ts
