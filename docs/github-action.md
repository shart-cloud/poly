# GitHub Action: `poly check` + `poly diff` on pull requests

`shart-cloud/poly` ships a composite action ([`action.yml`](../action.yml)) that:

1. downloads a SHA-256-verified `poly` release binary (`SHA256SUMS.txt` from the same release; fails closed),
2. runs `poly compile` (bundle, coverage, lockfile, Terraform roots),
3. runs `poly check` (waiver expiry forecast, AWS SCP/RCP byte budgets),
4. optionally runs `poly diff` against a base bundle, simulating a ConformanceSuite to find ALLOW↔DENY flips,
5. writes one Markdown report to the job summary and to a sticky PR comment marked `<!-- poly-policy-diff -->`. Later runs update that comment instead of adding new ones.

The report, outputs, and comment are always written before the step fails, so a red check still shows why.

## Permissions

```yaml
permissions:
  contents: read        # checkout
  pull-requests: write  # create/update the sticky comment (omit with `comment: false`)
```

Pull requests from forks get a read-only `GITHUB_TOKEN`. The action logs a warning, skips the comment, and still writes the job summary.

## Minimal PR check

```yaml
name: poly
on: pull_request

permissions:
  contents: read
  pull-requests: write

jobs:
  poly:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: shart-cloud/poly@v0.5.0
        with:
          spec: policies/spec.json
          version: v0.5.0
```

## Full PR check: semantic and behavioral diff with a sticky comment

Compile the base branch's spec into a baseline bundle, then diff the PR against it. Any vector that flips from DENY to ALLOW is a regression, and the job fails on it.

```yaml
name: poly
on: pull_request

permissions:
  contents: read
  pull-requests: write

jobs:
  poly:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Checkout base branch
        uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          path: .poly-base-src

      - name: Baseline bundle (base branch)
        id: base
        uses: shart-cloud/poly@v0.5.0
        with:
          spec: .poly-base-src/policies/spec.json
          version: v0.5.0
          out: .poly-base
          emit: none
          comment: false

      - name: PR check + diff
        id: poly
        uses: shart-cloud/poly@v0.5.0
        with:
          spec: policies/spec.json
          version: v0.5.0
          lock: policies/policy.lock.json
          base-bundle: .poly-base/policy-bundle.v1.json
          conformance-suite: conformance/
          fail-on-regression: true
          warn-expiring-days: 14

      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: poly-out
          path: .poly-out/
```

If the base branch has no spec yet, the baseline step fails. Add `continue-on-error: true` to that step. The PR step then notes the missing base bundle in its report and skips the diff instead of failing.

## FINOS CCC baseline: balanced SCPs, strict mode

Ten FINOS CCC controls fill three AWS SCP slots to 96–99% of the 5,120-byte limit. With `strict: true`, that `W_SCP_BUDGET_HIGH` warning fails the job. `balance: true` spreads statements evenly across slots and keeps each one under the threshold.

```yaml
      - uses: shart-cloud/poly@v0.5.0
        with:
          spec: policies/finos-ccc.json
          version: v0.5.0
          balance: true
          strict: true
          emit: all
```

## Inputs

| Input | Default | Description |
|---|---|---|
| `spec` | **required** | `.ts` or `.json` PolicySpec, relative to the workspace. `.ts` specs need [Bun](https://bun.sh) on the runner (`oven-sh/setup-bun`). |
| `version` | `latest` | Release tag to download (`v0.5.0`, `0.5.0`, or `latest`). Pin a tag for reproducible CI. |
| `base-bundle` | `""` | Baseline `policy-bundle.v1.json` for `poly diff`. A path that does not exist is reported and skipped. |
| `conformance-suite` | `""` | ConformanceSuite file or directory, simulated against both bundles to find behavior flips. |
| `schemas` | `""` | Custom `schema-pack.v1.json`. The default is the SchemaPack embedded in poly. |
| `lock` | `""` | `policy.lock.json` to honour. It is copied to `<out>/policy.lock.json`, and the updated copy is written there. Your file is never modified. |
| `now` | `""` | RFC 3339 UTC clock. The default is the current UTC time, and `check` and `compile` use the same instant. |
| `emit` | `tf` | `none` (bundle only), `tf`, or `all`. The bundle is always written. |
| `out` | `.poly-out` | Output directory for the bundle, coverage, lockfile, `tf/`, and reports. |
| `balance` | `false` | Balanced AWS SCP/RCP packing (`--balance`) for both `compile` and `check`. |
| `strict` | `false` | Treat `poly check` warnings as failures (`--strict`). |
| `fail-on-regression` | `false` | Fail on any DENY → ALLOW behavioral regression. Requires `conformance-suite`; the action errors if it is missing. |
| `warn-expiring-days` | `30` | `W_WAIVER_EXPIRING_SOON` window, in days. |
| `warn-budget-pct` | `85` | `W_SCP_BUDGET_HIGH` threshold (0–100). |
| `comment` | `true` | Create or update the sticky PR comment on `pull_request` / `pull_request_target` events. |
| `github-token` | `${{ github.token }}` | Token for the comment; needs `pull-requests: write`. |

## Outputs

| Output | Description |
|---|---|
| `bundle-path` | `<out>/policy-bundle.v1.json`, or empty if compile failed. |
| `coverage-path` | `<out>/coverage.json`, which is written even when compile fails. |
| `check-status` | `pass`, `warn`, or `fail`. `fail` covers check errors, warnings under `strict`, and compile failure. |
| `has-changes` | `true` if `poly diff` found semantic changes; otherwise `false`, including when the diff did not run. |
| `regressions` | Count of DENY → ALLOW regressions; `0` when the diff did not run. |
| `comment-path` | `<out>/poly-summary.md`, the full Markdown report. |

```yaml
      - if: steps.poly.outputs.regressions != '0'
        run: echo "::notice::poly found ${{ steps.poly.outputs.regressions }} regression(s)"
```

## The step fails when

- an input is invalid, or the release download or checksum verification fails,
- `poly compile` fails,
- `poly check` reports errors, or reports warnings with `strict: true`,
- `poly diff` errors, or finds regressions with `fail-on-regression: true`.

Comment failures never fail the step. They log a warning instead.

## Security notes

- Every input reaches the shell only through `env:` and is never interpolated into `run:`. The runner script rejects inputs that contain newlines, malformed versions, and out-of-range numbers.
- The release tarball is checked against its `SHA256SUMS.txt` entry before extraction. A missing, duplicate, or mismatched entry fails the step. Only `<asset>/poly` is extracted.
- poly's output is printed between `::stop-commands::` markers, so text from the spec cannot inject workflow commands.
- The sticky comment is matched by the `<!-- poly-policy-diff -->` marker, and only on comments written by the token's own identity: the Actions bot for `GITHUB_TOKEN`, or the token's user for a PAT. A human comment that copies the marker is never edited.
- **`pull_request_target`:** `.ts` specs are run by Bun. Never check out and compile an untrusted PR head in a `pull_request_target` workflow, because that runs fork code with a write token. Use `pull_request` for untrusted contributions.

## Self-hosted runners and local runs

Set `POLY_BIN` to use an installed `poly` and skip the download. The script also runs outside Actions:

```bash
cargo build -p poly-cli --bin poly
POLY_BIN=target/debug/poly INPUT_SPEC=tests/golden/01-restrict-regions/spec.json \
  scripts/action-run.sh
```

Prebuilt releases cover Linux x86_64 and macOS arm64. On other platforms, set `POLY_BIN`. The script needs `bash`, `jq`, and `curl` (for the download) and uses `gh` for the PR comment when it is installed.

The offline test suite is `tests/test-action.sh`.
