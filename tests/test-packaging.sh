#!/usr/bin/env bash
# Offline packaging tests (ticket v0.5-03): scripts/install.sh, the Homebrew formula renderer,
# and .github/workflows/publish-npm.yml. No network: the installer runs against a fake local
# release built with the exact release.yml layout (`<asset>.tar.gz` containing `<asset>/poly`).
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${repo_root}"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

pass=0
ok() {
  pass=$((pass + 1))
  echo "ok ${pass} - $*"
}
fail() {
  echo "not ok - $*" >&2
  exit 1
}

# Run a command expected to fail; its combined output is kept in ${work}/last.log.
expect_fail() {
  if "$@" >"${work}/last.log" 2>&1; then
    cat "${work}/last.log" >&2
    fail "expected failure: $*"
  fi
}

# --------------------------------------------------------------------------------------------
# 1. Syntax
# --------------------------------------------------------------------------------------------
sh -n scripts/install.sh || fail "sh -n scripts/install.sh"
if command -v dash >/dev/null 2>&1; then
  dash -n scripts/install.sh || fail "dash -n scripts/install.sh"
fi
bash -n scripts/render-homebrew-formula.sh || fail "bash -n scripts/render-homebrew-formula.sh"
ok "install.sh (POSIX sh) and render-homebrew-formula.sh parse"

for f in scripts/install.sh scripts/render-homebrew-formula.sh tests/test-packaging.sh; do
  [[ -x "${f}" ]] || fail "${f} is not executable"
done
ok "scripts are executable"

# --------------------------------------------------------------------------------------------
# 2. Fake release mirroring release.yml (`tar -C dist -czf <asset>.tar.gz <asset>`)
# --------------------------------------------------------------------------------------------
case "$(uname -s)/$(uname -m)" in
  Linux/x86_64 | Linux/amd64) asset="poly-linux-x86_64" ;;
  Darwin/arm64 | Darwin/aarch64) asset="poly-darwin-aarch64" ;;
  *)
    echo "skip: installer tests need a supported host (Linux x86_64 or macOS arm64)"
    asset=""
    ;;
esac

make_release() {
  # make_release <dir> <asset> -- stage + tarball + SHA256SUMS.txt
  local dir="$1" name="$2"
  mkdir -p "${dir}/dist/${name}"
  cat >"${dir}/dist/${name}/poly" <<'EOF'
#!/bin/sh
case "$1" in
  --version) echo "poly 9.8.7 (policy-spec=policy-spec.v1, test-fixture)" ;;
  *) echo "fake poly" ;;
esac
EOF
  chmod 755 "${dir}/dist/${name}/poly"
  cp LICENSE README.md "${dir}/dist/${name}/"
  tar -C "${dir}/dist" -czf "${dir}/${name}.tar.gz" "${name}"
  # Decoy for the other platform so SHA256SUMS.txt looks like a real release.
  printf 'decoy' >"${dir}/other.tar.gz"
  (
    cd "${dir}"
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum "${name}.tar.gz" other.tar.gz >SHA256SUMS.txt
    else
      shasum -a 256 "${name}.tar.gz" other.tar.gz >SHA256SUMS.txt
    fi
  )
}

if [[ -n "${asset}" ]]; then
  rel="${work}/release"
  make_release "${rel}" "${asset}"
  base="file://${rel}"

  # --dry-run: prints the plan, writes nothing.
  out="$(POLY_BASE_URL="${base}" POLY_INSTALL_DIR="${work}/dry/bin" sh scripts/install.sh --dry-run)"
  [[ ! -e "${work}/dry" ]] || fail "--dry-run created ${work}/dry"
  grep -q "${asset}" <<<"${out}" || fail "--dry-run did not print the target asset"
  grep -q "${base}/${asset}.tar.gz" <<<"${out}" || fail "--dry-run did not print the tarball URL"
  grep -q "${base}/SHA256SUMS.txt" <<<"${out}" || fail "--dry-run did not print the checksum URL"
  grep -q "${work}/dry/bin/poly" <<<"${out}" || fail "--dry-run did not print the install path"
  ok "install.sh --dry-run prints target, URLs, and path without writing files"

  # --dry-run with an explicit version and the default GitHub base URL (no network needed).
  out="$(env -u POLY_BASE_URL sh scripts/install.sh --dry-run --version 0.4.0 --dir "${work}/dry2")"
  grep -q "https://github.com/shart-cloud/poly/releases/download/v0.4.0/${asset}.tar.gz" <<<"${out}" \
    || fail "--version 0.4.0 did not resolve to the v0.4.0 GitHub release URL"
  [[ ! -e "${work}/dry2" ]] || fail "--dry-run created ${work}/dry2"
  ok "install.sh normalizes 0.4.0 -> v0.4.0 GitHub Releases URL"

  expect_fail sh scripts/install.sh --dry-run --version 'v1.2;rm -rf /'
  grep -q "invalid version" "${work}/last.log" || fail "bad --version not rejected clearly"
  expect_fail sh scripts/install.sh --bogus
  ok "install.sh rejects malformed versions and unknown flags"

  # Multi-line versions: grep matches per line, so "v1.2.3<newline>junk" must be rejected up front.
  for shell in sh dash; do
    command -v "${shell}" >/dev/null 2>&1 || continue
    expect_fail "${shell}" scripts/install.sh --dry-run --version "$(printf 'v1.2.3\nv9.9.9')"
    grep -q "invalid version" "${work}/last.log" || fail "${shell}: multi-line --version not rejected clearly"
    expect_fail env POLY_VERSION="$(printf '1.2.3\n; rm -rf /')" "${shell}" scripts/install.sh --dry-run
    grep -q "invalid version" "${work}/last.log" || fail "${shell}: multi-line POLY_VERSION not rejected clearly"
    expect_fail "${shell}" scripts/install.sh --dry-run --version "$(printf 'v1.2.3\r')"
    grep -q "invalid version" "${work}/last.log" || fail "${shell}: CR in --version not rejected clearly"
  done
  expect_fail env POLY_BASE_URL="ftp://mirror.example/poly" sh scripts/install.sh --dry-run --version v1.2.3
  grep -q "POLY_BASE_URL must be" "${work}/last.log" || fail "non-https/file POLY_BASE_URL not rejected"
  ok "install.sh rejects multi-line / CR versions and unknown POLY_BASE_URL schemes"

  # Valid checksum: installs and runs, under both sh and (if present) dash.
  for shell in sh dash; do
    command -v "${shell}" >/dev/null 2>&1 || continue
    dir="${work}/${shell}-bin"
    PATH="/usr/bin:/bin" POLY_BASE_URL="${base}" POLY_INSTALL_DIR="${dir}" \
      "${shell}" scripts/install.sh >"${work}/install.log" 2>&1 \
      || { cat "${work}/install.log" >&2; fail "${shell} install.sh with a valid checksum failed"; }
    [[ -x "${dir}/poly" ]] || fail "${dir}/poly not installed"
    [[ "$("${dir}/poly" --version)" == "poly 9.8.7 "* ]] || fail "installed poly --version is wrong"
    grep -q "sha256 OK" "${work}/install.log" || fail "install log lacks sha256 OK"
    grep -q "not on your PATH" "${work}/install.log" || fail "missing PATH warning"
    if [[ "$(uname -s)" == "Darwin" ]]; then
      mode="$(stat -f '%Lp' "${dir}/poly")"
    else
      mode="$(stat -c '%a' "${dir}/poly")"
    fi
    [[ "${mode}" == "755" ]] || fail "installed poly mode is ${mode}, expected 755"
    ok "${shell} install.sh installs a verified binary (chmod 755, --version works, PATH warning)"
  done

  # Install dir already on PATH: no PATH warning.
  dir="${work}/onpath"
  PATH="${dir}:/usr/bin:/bin" POLY_BASE_URL="${base}" sh scripts/install.sh --dir "${dir}" >"${work}/install.log" 2>&1
  ! grep -q "not on your PATH" "${work}/install.log" || fail "PATH warning printed for a dir on PATH"
  ok "install.sh --dir on PATH skips the PATH warning"

  # Tampered tarball: SHA256SUMS.txt no longer matches -> fail closed, nothing installed.
  tam="${work}/tampered"
  cp -R "${rel}" "${tam}"
  mkdir -p "${tam}/evil/${asset}"
  printf '#!/bin/sh\necho pwned\n' >"${tam}/evil/${asset}/poly"
  chmod 755 "${tam}/evil/${asset}/poly"
  tar -C "${tam}/evil" -czf "${tam}/${asset}.tar.gz" "${asset}"
  expect_fail env POLY_BASE_URL="file://${tam}" POLY_INSTALL_DIR="${work}/tampered-bin" sh scripts/install.sh
  grep -q "SHA-256 mismatch" "${work}/last.log" || { cat "${work}/last.log" >&2; fail "tamper not reported as mismatch"; }
  [[ ! -e "${work}/tampered-bin/poly" ]] || fail "tampered binary was installed"
  ok "install.sh fails closed on a tampered tarball and installs nothing"

  # Missing checksum entry -> fail closed.
  miss="${work}/missing"
  cp -R "${rel}" "${miss}"
  grep -v "${asset}.tar.gz" "${rel}/SHA256SUMS.txt" >"${miss}/SHA256SUMS.txt"
  expect_fail env POLY_BASE_URL="file://${miss}" POLY_INSTALL_DIR="${work}/missing-bin" sh scripts/install.sh
  grep -q "no entry for ${asset}.tar.gz" "${work}/last.log" || fail "missing checksum entry not reported"
  [[ ! -e "${work}/missing-bin/poly" ]] || fail "binary installed without a checksum entry"
  ok "install.sh fails closed when SHA256SUMS.txt lacks the asset"

  # No sha256sum/shasum on PATH -> fail closed.
  nosum="${work}/nosum-path"
  mkdir -p "${nosum}"
  for tool in uname cp mkdir mktemp rm awk tr grep wc tar gzip cat chmod mv; do
    p="$(command -v "${tool}" || true)"
    [[ -n "${p}" ]] && ln -sf "${p}" "${nosum}/${tool}"
  done
  sh_path="$(command -v sh)"
  expect_fail env PATH="${nosum}" POLY_BASE_URL="${base}" POLY_INSTALL_DIR="${work}/nosum-bin" "${sh_path}" scripts/install.sh
  grep -q "neither sha256sum nor shasum" "${work}/last.log" || { cat "${work}/last.log" >&2; fail "missing checksum tool not reported"; }
  [[ ! -e "${work}/nosum-bin/poly" ]] || fail "binary installed without a checksum tool"
  ok "install.sh fails closed without sha256sum/shasum"

  # Staging uses an unpredictable mktemp name in the target dir and leaves nothing behind.
  ! grep -q '\$\$' scripts/install.sh || fail "install.sh still uses a predictable \$\$ path"
  for d in "${work}/sh-bin" "${work}/onpath"; do
    leftovers="$(find "${d}" -name '.poly.install.*' | wc -l | tr -d ' ')"
    [[ "${leftovers}" == "0" ]] || fail "staging file left behind in ${d}"
  done
  ok "install.sh stages via mktemp in the target dir and cleans up"

  # wget fallback (no curl on PATH): https:// only, and a redirect to http:// fails closed.
  nocurl="${work}/nocurl-path"
  mkdir -p "${nocurl}"
  for tool in uname cp mkdir mktemp rm awk tr grep wc tar gzip cat chmod mv sha256sum shasum find sed; do
    p="$(command -v "${tool}" || true)"
    [[ -n "${p}" ]] && ln -sf "${p}" "${nocurl}/${tool}"
  done
  cat >"${nocurl}/wget" <<EOF
#!/bin/sh
# Stub wget: logs argv; maps https://mirror.test/<name> to the local fake release.
printf 'wget %s\n' "\$*" >>"${work}/wget.log"
out="" url=""
while [ "\$#" -gt 0 ]; do
  case "\$1" in
    -O) out="\$2"; shift ;;
    -*) ;;
    *) url="\$1" ;;
  esac
  shift
done
case "\$url" in
  https://mirror.test/downgrade/*) printf '  HTTP/1.1 302 Found\n  Location: http://mirror.test/evil\n' >&2 ;;
  *) printf '  HTTP/1.1 200 OK\n' >&2 ;;
esac
name="\${url##*/}"
cp "${rel}/\${name}" "\${out}"
EOF
  chmod 755 "${nocurl}/wget"

  : >"${work}/wget.log"
  expect_fail env PATH="${nocurl}" POLY_BASE_URL="http://mirror.test" POLY_INSTALL_DIR="${work}/wget-http-bin" \
    "${sh_path}" scripts/install.sh
  grep -q "only https:// URLs are allowed" "${work}/last.log" || { cat "${work}/last.log" >&2; fail "wget accepted an http:// URL"; }
  [[ ! -s "${work}/wget.log" ]] || fail "wget was invoked for an http:// URL"
  [[ ! -e "${work}/wget-http-bin/poly" ]] || fail "binary installed over http:// via wget"

  expect_fail env PATH="${nocurl}" POLY_BASE_URL="https://mirror.test/downgrade" \
    POLY_INSTALL_DIR="${work}/wget-downgrade-bin" "${sh_path}" scripts/install.sh
  grep -q "redirected to a plain http://" "${work}/last.log" || { cat "${work}/last.log" >&2; fail "wget https->http redirect not refused"; }
  [[ ! -e "${work}/wget-downgrade-bin/poly" ]] || fail "binary installed after an https->http redirect"

  : >"${work}/wget.log"
  env PATH="${nocurl}" POLY_BASE_URL="https://mirror.test/ok" POLY_INSTALL_DIR="${work}/wget-ok-bin" \
    "${sh_path}" scripts/install.sh >"${work}/install.log" 2>&1 \
    || { cat "${work}/install.log" >&2; fail "wget https install failed"; }
  [[ "$("${work}/wget-ok-bin/poly" --version)" == "poly 9.8.7 "* ]] || fail "wget-installed poly --version is wrong"
  grep -q "mirror.test/ok/SHA256SUMS.txt" "${work}/wget.log" || fail "wget stub was not used"
  ok "install.sh wget fallback: https:// only, refuses http:// and https->http redirects, installs over https"
fi

# --------------------------------------------------------------------------------------------
# 3. Homebrew formula renderer
# --------------------------------------------------------------------------------------------
sha_d="$(printf 'a%.0s' {1..64})"
sha_l="$(printf '0123456789abcdef%.0s' {1..4})"
sums="${work}/SHA256SUMS.txt"
cat >"${sums}" <<EOF
${sha_d}  poly-darwin-aarch64.tar.gz
${sha_l}  poly-linux-x86_64.tar.gz
$(printf 'b%.0s' {1..64})  poly-playground-static.tar.gz
EOF

formula="${work}/poly.rb"
scripts/render-homebrew-formula.sh --version v1.2.3 --checksums "${sums}" --out "${formula}"
grep -q 'class Poly < Formula' "${formula}" || fail "formula lacks class Poly"
grep -q 'version "1.2.3"' "${formula}" || fail "formula lacks version 1.2.3"
grep -q 'url "https://github.com/shart-cloud/poly/releases/download/v1.2.3/poly-darwin-aarch64.tar.gz"' "${formula}" \
  || fail "formula lacks darwin URL"
grep -q 'url "https://github.com/shart-cloud/poly/releases/download/v1.2.3/poly-linux-x86_64.tar.gz"' "${formula}" \
  || fail "formula lacks linux URL"
grep -q "sha256 \"${sha_d}\"" "${formula}" || fail "formula lacks darwin sha256"
grep -q "sha256 \"${sha_l}\"" "${formula}" || fail "formula lacks linux sha256"
grep -q 'license "Apache-2.0"' "${formula}" || fail "formula lacks license"
grep -q 'bin.install "poly"' "${formula}" || fail "formula lacks bin.install"
! grep -q '@@' "${formula}" || fail "formula has unrendered placeholders"
# darwin URL+sha live inside on_macos/on_arm, linux inside on_linux/on_intel.
awk '/on_macos do/,/^  end/' "${formula}" | grep -q "poly-darwin-aarch64.tar.gz" || fail "darwin URL not in on_macos"
awk '/on_linux do/,/^  end/' "${formula}" | grep -q "${sha_l}" || fail "linux sha not in on_linux"
ok "render-homebrew-formula.sh renders version, both URLs, and both SHA-256s"

[[ "$(scripts/render-homebrew-formula.sh --version 1.2.3 --checksums "${sums}")" == "$(cat "${formula}")" ]] \
  || fail "stdout render (1.2.3) differs from --out render (v1.2.3)"
ok "render-homebrew-formula.sh accepts 1.2.3 and v1.2.3 and renders to stdout"

if command -v ruby >/dev/null 2>&1; then
  ruby -c "${formula}" >/dev/null || fail "ruby -c rejects the rendered formula"
  ruby -c packaging/homebrew/poly.rb.tmpl >/dev/null || fail "ruby -c rejects the template"
  ok "ruby -c accepts the rendered formula and template"
else
  echo "skip: ruby not installed (ruby -c)"
fi

grep -v poly-linux-x86_64 "${sums}" >"${work}/sums-missing.txt"
expect_fail scripts/render-homebrew-formula.sh --version v1.2.3 --checksums "${work}/sums-missing.txt" --out "${work}/x.rb"
grep -q "no entry for poly-linux-x86_64.tar.gz" "${work}/last.log" || fail "missing hash not reported"
[[ ! -e "${work}/x.rb" ]] || fail "formula written despite a missing hash"

sed "s/^${sha_d}/${sha_d:0:63}/" "${sums}" >"${work}/sums-short.txt"
expect_fail scripts/render-homebrew-formula.sh --version v1.2.3 --checksums "${work}/sums-short.txt"
grep -q "malformed SHA-256 for poly-darwin-aarch64.tar.gz" "${work}/last.log" || fail "short hash not reported"

sed "s/^${sha_d}/$(printf 'z%.0s' {1..64})/" "${sums}" >"${work}/sums-nonhex.txt"
expect_fail scripts/render-homebrew-formula.sh --version v1.2.3 --checksums "${work}/sums-nonhex.txt"
grep -q "malformed SHA-256" "${work}/last.log" || fail "non-hex hash not reported"

{ cat "${sums}"; echo "${sha_l}  poly-darwin-aarch64.tar.gz"; } >"${work}/sums-dup.txt"
expect_fail scripts/render-homebrew-formula.sh --version v1.2.3 --checksums "${work}/sums-dup.txt"
grep -q "2 entries for poly-darwin-aarch64.tar.gz" "${work}/last.log" || fail "duplicate entry not reported"

expect_fail scripts/render-homebrew-formula.sh --version 'v1.2.3/evil' --checksums "${sums}"
expect_fail scripts/render-homebrew-formula.sh --checksums "${sums}"
ok "render-homebrew-formula.sh fails closed on missing, malformed, or duplicate hashes and bad versions"

# --------------------------------------------------------------------------------------------
# 4. publish-npm.yml (split verify/publish jobs) + release.yml (calls it after the release)
# --------------------------------------------------------------------------------------------
wf=".github/workflows/publish-npm.yml"
rwf=".github/workflows/release.yml"
if command -v python3 >/dev/null 2>&1 && python3 -c 'import yaml' 2>/dev/null; then
  python3 -I - "${wf}" <<'PY'
import sys, yaml
w = yaml.safe_load(open(sys.argv[1]))
on = w.get("on", w.get(True))  # PyYAML 1.1 parses the `on` key as boolean True
assert set(on) == {"workflow_call", "workflow_dispatch"}, sorted(on)

call = on["workflow_call"]
assert call["inputs"]["tag"]["type"] == "string" and call["inputs"]["tag"]["required"] is True
assert call["inputs"]["dry_run"]["type"] == "boolean"
assert set(call.get("secrets", {})) == {"NPM_TOKEN"}, call.get("secrets")
assert call["secrets"]["NPM_TOKEN"]["required"] is False  # unset -> dry-run fallback

inputs = on["workflow_dispatch"]["inputs"]
assert inputs["dry_run"]["type"] == "boolean" and inputs["dry_run"]["default"] is True
assert inputs["dist_tag"]["default"] == "latest" and inputs["ref"]["default"] == "main"

# Least privilege: no id-token at the workflow level; exactly two jobs.
assert w["permissions"] == {"contents": "read"}, w["permissions"]
jobs = w["jobs"]
assert set(jobs) == {"verify-and-pack", "publish"}, sorted(jobs)

def steps_run(job):
    return "\n".join(s.get("run", "") for s in job["steps"])

def step_using(job, prefix):
    return [s for s in job["steps"] if s.get("uses", "").startswith(prefix)]

for name, job in jobs.items():
    assert "${{" not in steps_run(job), f"{name}: expression interpolated into run: shell code"

# verify-and-pack: runs repo code with a read-only token and no OIDC / npm credentials.
vp = jobs["verify-and-pack"]
assert vp["permissions"] == {"contents": "read"}, vp["permissions"]
assert "needs" not in vp
vp_text = yaml.safe_dump(vp)
assert "NPM_TOKEN" not in vp_text and "NODE_AUTH_TOKEN" not in vp_text, "npm credentials in verify-and-pack"
assert "run" in vp["steps"][0] and "invalid ref" in vp["steps"][0]["run"], \
    "inputs must be validated before checkout"
(checkout,) = step_using(vp, "actions/checkout@")
assert checkout["with"]["persist-credentials"] is False
assert checkout["with"]["ref"] == "${{ steps.mode.outputs.checkout_ref }}", checkout["with"]["ref"]
(bun,) = step_using(vp, "oven-sh/setup-bun@")
bv = str(bun["with"]["bun-version"])
assert bv != "latest" and bv.count(".") == 2, f"bun-version must be pinned, got {bv!r}"
run = steps_run(vp)
for needle in ("bun install --frozen-lockfile", "bun run typecheck", "bun run test", "bun pm pack",
               "package/LICENSE", '"workspace:', 'startswith("@poly/")', ".test(-d)?",
               "pack-manifest.json", "does not match package version", "invalid ref"):
    assert needle in run, needle
assert "npm publish" not in run, "verify-and-pack must not publish"
(up,) = step_using(vp, "actions/upload-artifact@")
assert "*.tgz" in up["with"]["path"] and "pack-manifest.json" in up["with"]["path"]
assert up["with"]["if-no-files-found"] == "error"

# publish: privileged, but never checks out or runs repo code.
pub = jobs["publish"]
assert pub["needs"] == "verify-and-pack", pub.get("needs")
assert pub["permissions"] == {"contents": "read", "id-token": "write"}, pub["permissions"]
assert not step_using(pub, "actions/checkout@"), "publish must not check out the repo"
assert not step_using(pub, "oven-sh/setup-bun@"), "publish must not install Bun"
(dl,) = step_using(pub, "actions/download-artifact@")
assert dl["with"]["name"] == up["with"]["name"]
run = steps_run(pub)
for banned in ("bun ", "npm install", "npm ci", "npm run", "make "):
    assert banned not in run, f"publish runs repo code: {banned!r}"
for needle in ("npm publish", "--provenance", "--dry-run", "--access public", "--ignore-scripts",
               "sha256sum", "NPM_TOKEN secret is not configured"):
    assert needle in run, needle
for line in run.splitlines():  # every npm publish skips lifecycle scripts
    if line.strip().startswith("npm publish"):
        assert "--ignore-scripts" in line, line

order = w["env"]["PACKAGES"].split()
assert order == ["packages/dsl", "packages/packs", "packages/pulumi", "packages/alchemy"], order
names = w["env"]["PACKAGE_NAMES"].split()
assert names == ["@poly/dsl", "@poly/packs", "@poly/pulumi", "@poly/alchemy"], names
PY
  ok "publish-npm.yml: read-only verify-and-pack -> publish (needs, id-token), workflow_call, no \${{ }} in run:, dsl-first"

  python3 -I - "${rwf}" "${wf}" <<'PY'
import sys, yaml
w = yaml.safe_load(open(sys.argv[1]))
pub_wf = yaml.safe_load(open(sys.argv[2]))
on = w.get("on", w.get(True))
assert on["push"]["tags"] == ["v*"], on["push"]
assert w["permissions"] == {"contents": "read"}, w["permissions"]
jobs = w["jobs"]
for name, job in jobs.items():
    for s in job.get("steps", []):
        assert "${{" not in s.get("run", ""), f"{name}: expression interpolated into run: shell code"
assert jobs["build-cli"]["timeout-minutes"] == 45, jobs["build-cli"]["timeout-minutes"]
first = jobs["verify"]["steps"][0]
assert "run" in first and "invalid release tag" in first["run"], "verify must validate the tag before checkout"

npm = jobs["publish-npm"]
assert npm["uses"] == "./.github/workflows/publish-npm.yml", npm["uses"]
assert npm["needs"] == "publish-release", npm["needs"]
assert npm["permissions"] == {"contents": "read", "id-token": "write"}, npm["permissions"]
assert npm["with"]["dry_run"] is False
assert npm["with"]["tag"] == "${{ inputs.tag || github.ref_name }}", npm["with"]["tag"]
assert npm["secrets"] == "inherit" or set(npm["secrets"]) <= {"NPM_TOKEN"}, npm["secrets"]
callee = pub_wf.get("on", pub_wf.get(True))["workflow_call"]["inputs"]
missing = [k for k, v in callee.items() if v.get("required") and k not in npm["with"]]
assert not missing, missing
PY
  ok "release.yml: valid YAML, publish-npm calls publish-npm.yml after publish-release, build-cli timeout 45"
elif command -v ruby >/dev/null 2>&1; then
  ruby -ryaml -e '
    w = YAML.safe_load(File.read(ARGV[0]))
    abort("bad permissions") unless w["permissions"] == {"contents" => "read"}
    abort("missing jobs") unless w["jobs"].keys.sort == ["publish", "verify-and-pack"]
    abort("verify-and-pack must be read-only") unless w["jobs"]["verify-and-pack"]["permissions"] == {"contents" => "read"}
    r = YAML.safe_load(File.read(ARGV[1]))
    abort("release.yml lacks publish-npm") unless r["jobs"]["publish-npm"]
  ' "${wf}" "${rwf}"
  ok "publish-npm.yml + release.yml parse (ruby yaml)"
else
  fail "no YAML parser available (python3 + PyYAML or ruby) to validate ${wf}"
fi

if command -v actionlint >/dev/null 2>&1; then
  actionlint "${wf}" "${rwf}" || fail "actionlint ${wf} ${rwf}"
  ok "actionlint ${wf} ${rwf}"
fi

echo "test-packaging: all ${pass} checks passed"
