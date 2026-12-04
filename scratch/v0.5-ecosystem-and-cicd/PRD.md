# PRD: Poly v0.5 — Ecosystem, CI/CD Adoption & Playground Sync

Status: **Done**
Milestone: `v0.5-ecosystem-and-cicd`

## Goal

Make Poly effortless to adopt in real engineering workflows and bring the browser WASM playground to full `v0.4` feature parity:

1. **`v0.5-01` — Playground v0.4 Feature Parity & WASM Balance API:**
   - Export `compile_json_with_options` (adding `balance: bool` while keeping `compile_json` backwards-compatible) in `crates/poly-wasm`.
   - Wire a "Balance SCPs" toggle into `@poly/playground` (`engine.ts`, `app.ts`, `index.html`, `styles.css`).
   - Add Preset 13 showcasing Azure `kind: "subscription"` targets, `breakGlass.protectAwsRoleCreation: true`, and `W_WAIVER_NOT_ENFORCEABLE` honesty, with automated tests in `dsl-runner.test.ts`.
2. **`v0.5-02` — Reusable GitHub Action (`action.yml`):**
   - Composite GitHub Action (`uses: shart-cloud/poly@v0.5.0`) that downloads a SHA256-verified `poly` release binary, runs `poly compile`, `poly check`, and optional `poly diff --format markdown` (with `--suite` / `--fail-on-regression`), and posts/updates a sticky PR comment (`<!-- poly-policy-diff -->`).
   - Backed by `scripts/action-run.sh`, documentation in `docs/github-action.md`, and offline tests in `tests/test-action.sh`.
3. **`v0.5-03` — Standalone Installer, Homebrew Formula, npm Publish Workflow & Docs:**
   - `scripts/install.sh` with SHA256 verification for Linux x86_64 and macOS arm64.
   - `packaging/homebrew/poly.rb.tmpl` + `scripts/render-homebrew-formula.sh` + `tests/test-packaging.sh`.
   - Least-privilege `.github/workflows/publish-npm.yml` for `@poly/{dsl,packs,pulumi,alchemy}` with tarball hygiene checks and dry-run support.
   - Updated `README.md` reflecting `v0.4` & `v0.5` capabilities.

## Tickets
- [x] `v0.5-01`: WASM `compile_json_with_options`, Playground `--balance` toggle & Preset 13 (Azure Subscription + Break-Glass Protection)
- [x] `v0.5-02`: Reusable GitHub Action (`action.yml`, `scripts/action-run.sh`, `tests/test-action.sh`, `docs/github-action.md`)
- [x] `v0.5-03`: `scripts/install.sh`, Homebrew formula generator, `.github/workflows/publish-npm.yml`, and `README.md` update
