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

`version` defaults to a pinned release (`v0.6.0` for this release of the action). Keep it equal to the `@<tag>` in `uses:`, so the runner script and the binary come from the same release. `version: latest` still works if you want every new release automatically.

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
      - uses: shart-cloud/poly@v0.6.0
        with:
          spec: policies/spec.json
          version: v0.6.0
```

## Full PR check: semantic and behavioral diff with a sticky comment

Compile the base branch's spec into a baseline bundle, then diff the PR against it. Any vector that flips from DENY to ALLOW is a regression, and the job fails on it.

Take the baseline **and the ConformanceSuite** from the base branch, not from the PR head. A suite read from the PR is controlled by the PR author, who could delete or weaken the vectors that would catch their own regression.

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
        with:
          persist-credentials: false   # keep the token out of .git/config, where a .ts spec could read it

      - name: Checkout base branch
        uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.base.sha }}
          path: .poly-base-src
          persist-credentials: false

      - name: Baseline bundle (base branch)
        id: base
        uses: shart-cloud/poly@v0.6.0
        with:
          spec: .poly-base-src/policies/spec.json
          version: v0.6.0
          out: .poly-base
          emit: none
          comment: false

      - name: PR check + diff
        id: poly
        uses: shart-cloud/poly@v0.6.0
        with:
          spec: policies/spec.json
          version: v0.6.0
          lock: policies/policy.lock.json
          base-bundle: .poly-base/policy-bundle.v1.json
          conformance-suite: .poly-base-src/conformance/   # trusted: from the base branch
          fail-on-regression: true
          warn-expiring-days: 14

      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: poly-out
          path: .poly-out/
```

With `fail-on-regression: true`, the regression gate **fails closed**: if `base-bundle` is empty or the file does not exist, the PR step fails before running poly. Otherwise a pull request could switch the gate off by deleting, renaming, or breaking the baseline.

If the base branch has no spec yet (the very first PR that adds one), bootstrap once: add `continue-on-error: true` to the baseline step and `allow-missing-base: "true"` to the PR step. The PR step then warns that the gate is inactive, notes the missing base bundle in its report, and skips the diff. Remove `allow-missing-base` as soon as the base branch has a spec. Without `fail-on-regression`, a missing `base-bundle` is always reported and skipped, never fatal.

## FINOS CCC baseline: balanced SCPs, strict mode

Ten FINOS CCC controls fill three AWS SCP slots to 96–99% of the 5,120-byte limit. With `strict: true`, that `W_SCP_BUDGET_HIGH` warning fails the job. `balance: true` spreads statements evenly across slots and keeps each one under the threshold.

```yaml
      - uses: shart-cloud/poly@v0.6.0
        with:
          spec: policies/finos-ccc.json
          version: v0.6.0
          balance: true
          strict: true
          emit: all
```

## Inputs

| Input | Default | Description |
|---|---|---|
| `spec` | **required** | `.ts` or `.json` PolicySpec, relative to the workspace. `.ts` specs need [Bun](https://bun.sh) on the runner (`oven-sh/setup-bun`). A symlink is refused. |
| `version` | `v0.6.0` | Release tag to download (`v0.6.0`, `0.6.0`, or `latest`). The default is an immutable release pin, bumped with each action release, so a new poly release never changes what an existing workflow runs. Set it to the same tag as `uses: shart-cloud/poly@<tag>`. `latest` still works, but only as an explicit opt-in. |
| `base-bundle` | `""` | Baseline `policy-bundle.v1.json` for `poly diff`. A path that does not exist is reported and skipped, unless `fail-on-regression` is `true` (then it fails; see `allow-missing-base`). A symlink is refused. |
| `conformance-suite` | `""` | ConformanceSuite file or directory, simulated against both bundles to find behavior flips. Check it out from the base branch, not the PR head. A symlink, or any symlink inside the directory, is refused. |
| `schemas` | `""` | Custom `schema-pack.v1.json`. The default is the SchemaPack embedded in poly. A symlink is refused. |
| `lock` | `""` | `policy.lock.json` to honour. It is copied to `<out>/policy.lock.json`, and the updated copy is written there. Your file is never modified. A symlink is refused. |
| `now` | `""` | RFC 3339 UTC clock. The default is the current UTC time, and `check` and `compile` use the same instant. |
| `emit` | `tf` | `none` (bundle only), `tf`, or `all`. The bundle is always written. |
| `out` | `.poly-out` | Output directory for the bundle, coverage, lockfile, `tf/`, and reports. The step fails if `out`, a directory on its path inside the workspace, or anything inside it is a symlink. |
| `balance` | `false` | Balanced AWS SCP/RCP packing (`--balance`) for both `compile` and `check`. |
| `strict` | `false` | Treat `poly check` warnings as failures (`--strict`). |
| `fail-on-regression` | `false` | Fail on any DENY → ALLOW behavioral regression. Requires `conformance-suite` and an existing `base-bundle`; the action fails closed if either is missing. |
| `allow-missing-base` | `false` | With `fail-on-regression: true`, warn and skip the gate instead of failing when `base-bundle` is empty or missing. Use only to bootstrap a repo with no baseline yet. |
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
- `fail-on-regression: true` is set and `base-bundle` is empty or missing (unless `allow-missing-base: true`),
- `out`, `spec`, `lock`, `schemas`, `base-bundle`, or `conformance-suite` is a symlink, sits under a symlinked directory inside the workspace, or (for `out` and a `conformance-suite` directory) contains one. This is checked before poly runs,
- `poly compile` fails,
- `poly check` reports errors, or reports warnings with `strict: true`,
- `poly diff` errors, or finds regressions with `fail-on-regression: true`.

Comment failures never fail the step. They log a warning instead.

## Security notes

- Every input reaches the shell only through `env:` and is never interpolated into `run:`. The runner script rejects inputs that contain newlines, malformed versions, and out-of-range numbers.
- The release tarball is checked against its `SHA256SUMS.txt` entry before extraction. A missing, duplicate, or mismatched entry fails the step. Only `<asset>/poly` is extracted.
- poly's output is printed between `::stop-commands::` markers, so text from the spec cannot inject workflow commands.
- The sticky comment is matched by the `<!-- poly-policy-diff -->` marker, and only on comments written by the token's own identity: the Actions bot for `GITHUB_TOKEN`, or the token's user for a PAT. A human comment that copies the marker is never edited.
- poly runs with `GITHUB_TOKEN`, `INPUT_GITHUB_TOKEN`, `GH_TOKEN`, `GH_ENTERPRISE_TOKEN`, `ACTIONS_RUNTIME_TOKEN`, and `ACTIONS_ID_TOKEN_REQUEST_TOKEN` removed from its environment, so a `.ts` spec evaluated by Bun cannot read the comment token from its environment. A `.ts` spec is still arbitrary code running as the runner user. Check out with `persist-credentials: false` so the token is not left in `.git/config` either.
- The action refuses to follow symlinks in `out` (the directory, its in-workspace parents, and every file inside it), so a committed symlink cannot redirect the report, the lockfile copy, or emitted IaC to another file.
- It also refuses symlinks in every input it reads: `spec`, `lock`, `schemas`, `base-bundle`, and `conformance-suite` (the path, its in-workspace parents, and, for a suite directory, every entry inside it). Otherwise a pull request could commit `spec.json -> /etc/passwd`, or a link to a runner credential file, and leak its contents through compile errors into the job summary and PR comment. The check runs before poly is downloaded or started, and again before `poly diff`.
- The default `version` is a pinned release tag, not `latest`, so the binary a workflow runs only changes when the workflow changes.
- The `fail-on-regression` gate fails closed when the baseline is missing (see `allow-missing-base`). Build the baseline and take the ConformanceSuite from the base branch, so the PR under test cannot edit what it is checked against.
- Untrusted text in the report (compile, check, and diff stderr) is put in a code fence longer than any `~` run in it, so it cannot close the fence and inject Markdown into the PR comment.
- The PR comment is created with a single, non-retried `POST`, so a timeout cannot create duplicate comments. With the curl transport, reads and updates (`GET`, `PATCH`) are retried.
- **`pull_request_target`:** never check out and run the action on an untrusted PR head in a `pull_request_target` workflow, with **either** `.ts` or `.json` specs. `.ts` specs are code that Bun executes. With `.json` specs the PR head still controls every file the action reads (spec, lockfile, suite, schemas, symlinks), and the job holds a write token. Use `pull_request` for untrusted contributions. Fork PRs then get a read-only token, and the comment is skipped.

## Self-hosted runners and local runs

Set `POLY_BIN` to use an installed `poly` and skip the download. The script also runs outside Actions:

```bash
cargo build -p poly-cli --bin poly
POLY_BIN=target/debug/poly INPUT_SPEC=tests/golden/01-restrict-regions/spec.json \
  scripts/action-run.sh
```

Prebuilt releases cover Linux x86_64 and macOS arm64. On other platforms, set `POLY_BIN`. The script needs `bash`, `jq`, and `curl` (for the download) and uses `gh` for the PR comment when it is installed.

The offline test suite is `tests/test-action.sh`.
