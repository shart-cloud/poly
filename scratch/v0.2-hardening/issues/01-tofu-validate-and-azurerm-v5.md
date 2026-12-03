# Ticket v0.2-01: Offline `tofu validate` Gate & `azurerm_management_group_policy_set_definition` Migration

Status: done
Wave: 1B
Label: adapter
Depends on: v0.2-04
Owns: `crates/polyscript-emit-tf/**`, `scripts/verify-tf.sh`, `scripts/verify.sh`, `Makefile` (`verify-tf`)

## Objective

Migrate Azure Initiatives in `polyscript-emit-tf` from the deprecated `azurerm_policy_set_definition` (`management_group_id`) resource to `azurerm_management_group_policy_set_definition`, and wire a repeatable offline `tofu validate` gate (`scripts/verify-tf.sh`, `make verify-tf`) validating every compiled Golden 5 AWS/Azure/GCP Terraform root with 0 errors and 0 deprecation warnings.

## Acceptance Criteria

- [x] `crates/polyscript-emit-tf/src/azure.rs` emits `azurerm_management_group_policy_set_definition` and updates Initiative references accordingly.
- [x] `scripts/verify-tf.sh` compiles all 5 Golden specs via `polyscript`, caches provider plugins in `.cache/tf-plugins` (offline `-plugin-dir` when cached), and runs `tofu validate` on all AWS/Azure/GCP roots with 0 errors and 0 deprecation warnings.
- [x] `make verify-tf` runs `scripts/verify-tf.sh`, and `scripts/verify.sh` invokes it automatically when the local plugin mirror is present.

## Verify

```bash
make verify-tf && make verify
```

## Comments

- 2026-12-02 (Phase 1B): Done.
  - `polyscript-emit-tf` emits `azurerm_management_group_policy_set_definition` (schema checked against azurerm 4.81.0 via `tofu providers schema`: `name`, `display_name`, `description`, `policy_type`, `management_group_id` (required), `policy_definition_reference`); assignments interpolate `${azurerm_management_group_policy_set_definition.<id>.id}`. Confirmed the old `azurerm_policy_set_definition` + `management_group_id` yields 1 "Argument is deprecated" warning, which the gate rejects.
  - `scripts/verify-tf.sh` builds the CLI, compiles the 5 Golden specs (`--now 2026-12-02T00:00:00Z --emit tf`), and runs `tofu init -backend=false -plugin-dir=.cache/tf-plugins` + `tofu validate -json` concurrently on every emitted root. It requires `valid && error_count == 0 && warning_count == 0`. 14 roots (Golden 03 emits no GCP root). tofu runs under an empty `TF_CLI_CONFIG_FILE` so user `dev_overrides`/plugin caches cannot inject warnings or network access.
  - Mirror: hydrated by running `tofu providers mirror` on the emitted roots, so version constraints never drift from the emitter. It runs only when the mirror is incomplete or `POLYSCRIPT_TF_HYDRATE=1`, then unpacks to the unpacked layout so `init` symlinks instead of extracting about 1 GB per root. Current mirror: aws 5.100.0, azurerm 4.81.0, google 6.50.0 (linux_amd64). Requires `jq` (and `unzip` to hydrate). No Bun needed, which matters because the CI `verify-tf` job has no Bun.
  - `make verify-tf` target added. `scripts/verify.sh` gate `[7/7]` runs it only when `tofu` is installed and all 3 providers are already mirrored; otherwise it prints the skip notice. Warm run of the gate takes about 7s, so `make verify` now runs about 26s here (above the 10s budget in AGENTS.md once gate 7 is active).

