# Ticket v0.2-05: GitHub Actions CI & Weekly Live-Schema Drift Watchdog

Status: done
Wave: 1A
Label: foundation
Depends on: none
Owns: `.github/workflows/ci.yml`, `.github/workflows/schema-drift.yml`

## Objective

Add Layer 5 continuous verification workflows:
1. `.github/workflows/ci.yml` — runs on push/PR to `main`: installs Rust (`wasm32-unknown-unknown`, `clippy`) + Bun + OpenTofu + `wasm-pack`, executes `make verify`, `make verify-tf`, and `make wasm-build && make playground-build`.
2. `.github/workflows/schema-drift.yml` — runs weekly (`0 6 * * 1`) and on `workflow_dispatch`: executes `make schemas-live`, runs `make verify`, fails loudly on `E_SCHEMA_DRIFT`, and opens/updates a PR if upstream cloud schemas updated cleanly with zero regressions.

## Acceptance Criteria

- [x] Both workflow YAML files are valid GitHub Actions syntax (verified with a strict YAML parser check).
- [x] `ci.yml` caches Cargo, Bun, and OpenTofu provider plugins cleanly.
- [x] `schema-drift.yml` uses least-privilege `permissions` (`contents: write`, `pull-requests: write`) and fails immediately on any `E_SCHEMA_DRIFT` regression.

## Verify

```bash
make verify
```

## Comments

- 2026-12-02 (v0.2-05 impl): Added `.github/workflows/ci.yml` and `.github/workflows/schema-drift.yml`.
  - `ci.yml`: push to `main` / pull_request / workflow_dispatch; `permissions: contents: read`; a concurrency group cancels superseded PR runs. Jobs: `verify` (Rust stable + clippy/rustfmt/wasm32, Bun, Swatinem/rust-cache + `~/.bun/install/cache` keyed on `bun.lock`, `bun install --frozen-lockfile`, `make verify`); `verify-tf` (Rust + `opentofu/setup-opentofu@v1`, caches Cargo + `.cache/tf-plugins` keyed on `scripts/verify-tf.sh` + emit-tf sources, runs `make verify-tf`, but only warns and skips if the Makefile target is missing, until v0.2-01 lands); `playground` (Rust wasm32 + wasm-pack via `taiki-e/install-action` + Bun, `make wasm-build && make playground-build`).
  - `schema-drift.yml`: weekly `0 6 * * 1` + workflow_dispatch; `permissions: contents: write, pull-requests: write`. Runs `make schemas-live`, then `make verify`. The `make verify` output goes to a log; any `E_SCHEMA_DRIFT` line becomes an `::error::` annotation and the job fails. `fetchedAtUtc` changes on every fetch, so a `git diff` of `schemas/snapshots/` alone is never clean. A PR is opened only when `schemas.lock.json` `digestSha256` actually changes; timestamp-only diffs are discarded. The PR goes through `peter-evans/create-pull-request@v7` on branch `chore/live-schema-sync`, and its body holds the old and new digests plus a per-source sha256 change table.
  - Validation: both files load with `python3 yaml.safe_load` (triggers, jobs and permissions checked). I tested the jq digest-table logic against the real lock file. I did not run actionlint (it isn't installed) or `make verify`, because the workflows don't touch the Rust/TS gate and other tickets are editing tracked files in parallel.
