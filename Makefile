.PHONY: verify test test-rust test-ts check-wasm clippy arch-check codegen schemas-live fmt

# Single <10s offline verification gate for agents and humans.
verify:
	@./scripts/verify.sh

test-rust:
	cargo test --workspace

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

check-wasm:
	cargo check -p polyscript-core -p polyscript-sim -p polyscript-wasm --target wasm32-unknown-unknown

arch-check:
	cargo test -p polyscript-cli --test arch_guardrails

test-ts:
	bun test packages

fmt:
	cargo fmt --all

codegen:
	@./scripts/codegen.sh

codegen-check:
	@POLYSCRIPT_CODEGEN_CHECK=1 ./scripts/codegen.sh

# Implemented in ticket 03-live-schema-fetcher
schemas-live:
	@echo "live schema drift check hook ready (wired in ticket 03-live-schema-fetcher)"
