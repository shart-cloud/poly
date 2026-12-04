#!/usr/bin/env bash
# Render packaging/homebrew/poly.rb.tmpl into a Homebrew formula for one release (ticket v0.5-03).
#
#   scripts/render-homebrew-formula.sh --version v0.4.0 --checksums SHA256SUMS.txt [--out poly.rb]
#
# Fails closed if either platform tarball is missing from SHA256SUMS.txt, listed twice, or its
# hash is not exactly 64 hex characters. Writes to stdout unless --out is given.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
template="${repo_root}/packaging/homebrew/poly.rb.tmpl"
version=""
checksums=""
out=""

usage() {
  echo "usage: $0 --version <vX.Y.Z> --checksums <SHA256SUMS.txt> [--out <poly.rb>] [--template <poly.rb.tmpl>]"
}

die() {
  echo "render-homebrew-formula: error: $*" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) [[ $# -ge 2 ]] || die "--version requires a value"; version="$2"; shift 2 ;;
    --checksums) [[ $# -ge 2 ]] || die "--checksums requires a path"; checksums="$2"; shift 2 ;;
    --out) [[ $# -ge 2 ]] || die "--out requires a path"; out="$2"; shift 2 ;;
    --template) [[ $# -ge 2 ]] || die "--template requires a path"; template="$2"; shift 2 ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
done

[[ -n "${version}" ]] || { usage >&2; die "--version is required"; }
[[ -n "${checksums}" ]] || { usage >&2; die "--checksums is required"; }
[[ -f "${checksums}" ]] || die "checksums file not found: ${checksums}"
[[ -f "${template}" ]] || die "template not found: ${template}"

tag="v${version#v}"
[[ "${tag}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]] \
  || die "invalid version '${version}' (expected vX.Y.Z or X.Y.Z)"
bare_version="${tag#v}"

# sha_for <asset file name>: exactly one well-formed lowercase SHA-256 or die.
sha_for() {
  local name="$1" hashes count
  hashes="$(awk -v f="${name}" '{ n = $2; sub(/^\*/, "", n) } n == f { print tolower($1) }' "${checksums}")"
  count="$(grep -c . <<<"${hashes}" || true)"
  [[ "${count}" -ge 1 ]] || die "${checksums} has no entry for ${name}"
  [[ "${count}" -eq 1 ]] || die "${checksums} has ${count} entries for ${name}"
  [[ "${hashes}" =~ ^[0-9a-f]{64}$ ]] || die "malformed SHA-256 for ${name}: '${hashes}'"
  printf '%s' "${hashes}"
}

sha_darwin="$(sha_for poly-darwin-aarch64.tar.gz)"
sha_linux="$(sha_for poly-linux-x86_64.tar.gz)"

# Every substituted value was validated above against a strict charset, so sed is injection-safe.
rendered="$(sed \
  -e "s/@@VERSION@@/${bare_version}/g" \
  -e "s/@@TAG@@/${tag}/g" \
  -e "s/@@SHA256_DARWIN_AARCH64@@/${sha_darwin}/g" \
  -e "s/@@SHA256_LINUX_X86_64@@/${sha_linux}/g" \
  "${template}")"

if grep -q '@@' <<<"${rendered}"; then
  die "unrendered placeholder(s) remain in ${template}: $(grep -o '@@[A-Z0-9_]*@@' <<<"${rendered}" | sort -u | tr '\n' ' ')"
fi

if [[ -z "${out}" ]]; then
  printf '%s\n' "${rendered}"
else
  tmp="$(mktemp "${out}.XXXXXX")"
  printf '%s\n' "${rendered}" >"${tmp}"
  mv -f "${tmp}" "${out}"
  echo "render-homebrew-formula: wrote ${out} (poly ${bare_version})" >&2
fi
