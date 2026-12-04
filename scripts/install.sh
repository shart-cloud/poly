#!/bin/sh
# Standalone installer for the `poly` CLI (ticket v0.5-03).
#
#   curl -fsSL https://raw.githubusercontent.com/shart-cloud/poly/main/scripts/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/shart-cloud/poly/main/scripts/install.sh | sh -s -- --version v0.4.0
#
# Downloads the GitHub Release tarball for this platform plus SHA256SUMS.txt, verifies the
# SHA-256 (fail closed: no checksum tool, missing entry, or mismatch aborts the install), and
# installs the single `poly` binary. Asset names and the `<asset>/poly` tarball layout mirror
# .github/workflows/release.yml.
#
# POSIX sh only (dash, bash, zsh, busybox ash): no arrays, no `local`, no `[[ ]]`.

set -eu

POLY_REPO="shart-cloud/poly"

usage() {
  cat <<'EOF'
Install the poly CLI from GitHub Releases (SHA-256 verified).

Usage: install.sh [--version <tag>] [--dir <path>] [--dry-run] [--help]

Options:
  --version <tag>  Release to install: latest (default), v0.4.0, or 0.4.0   [env: POLY_VERSION]
  --dir <path>     Install directory (default: $HOME/.local/bin)            [env: POLY_INSTALL_DIR]
  --dry-run        Print the resolved target, URLs, and install path; download nothing
  -h, --help       Show this help

Environment:
  POLY_BASE_URL    Fetch <asset>.tar.gz and SHA256SUMS.txt from this base URL instead of
                   https://github.com/shart-cloud/poly/releases/download/<tag>
                   (https:// or file://, e.g. a mirror or a local release directory;
                   plain http:// is accepted only with curl, never with wget)

Supported platforms: Linux x86_64, macOS arm64 (Apple Silicon).
EOF
}

say() { printf 'poly-install: %s\n' "$*"; }
warn() { printf 'poly-install: warning: %s\n' "$*" >&2; }
die() {
  printf 'poly-install: error: %s\n' "$*" >&2
  exit 1
}

have() { command -v "$1" >/dev/null 2>&1; }

# ---------------------------------------------------------------------------------------------
# Download helpers (curl preferred, wget fallback; file:// handled without either)
# ---------------------------------------------------------------------------------------------
fetch() {
  # fetch <url> <dest>
  case "$1" in
    file://*)
      src="${1#file://}"
      [ -f "${src}" ] || die "not found: $1"
      cp "${src}" "$2"
      ;;
    *)
      # https URLs may only redirect to https; plain http is allowed only for an explicit
      # http:// POLY_BASE_URL (e.g. a local mirror).
      case "$1" in
        https://*) protos='=https' ;;
        *) protos='=http,https' ;;
      esac
      if have curl; then
        curl --proto "${protos}" --tlsv1.2 -fsSL --retry 3 -o "$2" "$1" || die "download failed: $1"
      elif have wget; then
        # wget cannot pin protocols for redirects, so: https:// only, and any redirect that
        # downgrades to http:// is detected from the server response headers and fails closed.
        case "$1" in
          https://*) ;;
          *) die "refusing to download $1 with wget: only https:// URLs are allowed (install curl for other mirrors)" ;;
        esac
        wget_hdrs="$2.wget-headers"
        wget -q -S -O "$2" "$1" 2>"${wget_hdrs}" || {
          rm -f "$2"
          die "download failed: $1"
        }
        if grep -Eiq '^[[:space:]]*location:[[:space:]]*http:' "${wget_hdrs}"; then
          rm -f "$2"
          die "refusing $1: the server redirected to a plain http:// URL"
        fi
        rm -f "${wget_hdrs}"
      else
        die "need curl or wget to download $1"
      fi
      ;;
  esac
}

newline='
'
valid_tag() {
  # grep matches line by line, so a value with an embedded newline must be rejected up front
  # (otherwise "v1.2.3<newline>anything" would pass on its first line).
  case "$1" in
    *"${newline}"* | *"$(printf '\r')"*) return 1 ;;
  esac
  printf '%s\n' "$1" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$'
}

resolve_latest_tag() {
  latest_url="https://github.com/${POLY_REPO}/releases/latest"
  if have curl; then
    effective="$(curl --proto '=https' --tlsv1.2 -fsSL -o /dev/null -w '%{url_effective}' "${latest_url}")" \
      || die "could not resolve the latest release from ${latest_url}"
  elif have wget; then
    effective="$(wget -q -S --spider "${latest_url}" 2>&1 | awk '/^ *[Ll]ocation: / { loc = $2 } END { print loc }' | tr -d '\r')"
  else
    die "need curl or wget to resolve the latest release"
  fi
  # .../releases/tag/v0.4.0 -> v0.4.0
  printf '%s\n' "${effective##*/}"
}

# Everything runs inside main so a truncated `curl | sh` download executes nothing.
main() {
  # ---------------------------------------------------------------------------------------------
  # Arguments (flags override environment variables)
  # ---------------------------------------------------------------------------------------------
  version="${POLY_VERSION:-latest}"
  install_dir="${POLY_INSTALL_DIR:-}"
  base_url="${POLY_BASE_URL:-}"
  dry_run=0

  while [ "$#" -gt 0 ]; do
    case "$1" in
      --version)
        [ "$#" -ge 2 ] || die "--version requires a value (e.g. v0.4.0 or latest)"
        version="$2"
        shift 2
        ;;
      --version=*)
        version="${1#--version=}"
        shift
        ;;
      --dir)
        [ "$#" -ge 2 ] || die "--dir requires a path"
        install_dir="$2"
        shift 2
        ;;
      --dir=*)
        install_dir="${1#--dir=}"
        shift
        ;;
      --dry-run)
        dry_run=1
        shift
        ;;
      -h | --help)
        usage
        exit 0
        ;;
      *)
        usage >&2
        die "unknown argument: $1"
        ;;
    esac
  done

  if [ -z "${install_dir}" ]; then
    [ -n "${HOME:-}" ] || die "HOME is not set; pass --dir <path> or POLY_INSTALL_DIR"
    install_dir="${HOME}/.local/bin"
  fi
  [ -n "${version}" ] || die "--version must not be empty"

  # ---------------------------------------------------------------------------------------------
  # Platform detection -> release asset name (see release.yml build-cli matrix)
  # ---------------------------------------------------------------------------------------------
  os="$(uname -s 2>/dev/null || echo unknown)"
  arch="$(uname -m 2>/dev/null || echo unknown)"

  # An x86_64 shell under Rosetta 2 on Apple Silicon should still get the native arm64 binary.
  if [ "${os}" = "Darwin" ] && [ "${arch}" = "x86_64" ]; then
    if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = "1" ]; then
      arch="arm64"
    fi
  fi

  case "${os}/${arch}" in
    Linux/x86_64 | Linux/amd64) asset="poly-linux-x86_64" ;;
    Darwin/arm64 | Darwin/aarch64) asset="poly-darwin-aarch64" ;;
    *)
      die "unsupported platform ${os}/${arch}. Prebuilt binaries exist for: Linux x86_64 (poly-linux-x86_64), macOS arm64 (poly-darwin-aarch64). Build from source instead: cargo install --git https://github.com/${POLY_REPO} poly-cli"
      ;;
  esac
  tarball="${asset}.tar.gz"

  # ---------------------------------------------------------------------------------------------
  # Resolve version + URLs
  # ---------------------------------------------------------------------------------------------
  tag=""
  case "${version}" in
    latest)
      if [ -z "${base_url}" ]; then
        tag="$(resolve_latest_tag)"
        valid_tag "${tag}" || die "latest release resolved to an unexpected tag '${tag}'"
      fi
      ;;
    v*) tag="${version}" ;;
    *) tag="v${version}" ;;
  esac
  if [ -n "${tag}" ]; then
    valid_tag "${tag}" || die "invalid version '${version}' (expected latest, vX.Y.Z, or X.Y.Z)"
  fi

  if [ -z "${base_url}" ]; then
    base_url="https://github.com/${POLY_REPO}/releases/download/${tag}"
  fi
  base_url="${base_url%/}"
  case "${base_url}" in
    https://* | http://* | file://*) ;;
    *) die "POLY_BASE_URL must be an https:// or file:// URL (plain http:// only with curl; got '${base_url}')" ;;
  esac
  tarball_url="${base_url}/${tarball}"
  sums_url="${base_url}/SHA256SUMS.txt"
  dest="${install_dir%/}/poly"

  say "target:    ${os}/${arch} -> ${asset}"
  say "version:   ${tag:-latest (from POLY_BASE_URL)}"
  say "tarball:   ${tarball_url}"
  say "checksums: ${sums_url}"
  say "install:   ${dest}"

  if [ "${dry_run}" -eq 1 ]; then
    say "dry run: nothing downloaded or installed"
    exit 0
  fi

  # ---------------------------------------------------------------------------------------------
  # Download + verify (fail closed)
  # ---------------------------------------------------------------------------------------------
  if have sha256sum; then
    sha256_of() { sha256sum "$1" | awk '{ print $1 }'; }
  elif have shasum; then
    sha256_of() { shasum -a 256 "$1" | awk '{ print $1 }'; }
  else
    die "neither sha256sum nor shasum is available; refusing to install an unverified binary"
  fi

  tmp="$(mktemp -d 2>/dev/null || mktemp -d -t poly-install)"
  [ -n "${tmp}" ] && [ -d "${tmp}" ] || die "mktemp -d failed"
  staged=""
  trap 'rm -rf "${tmp}"; if [ -n "${staged}" ]; then rm -f "${staged}"; fi' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  fetch "${tarball_url}" "${tmp}/${tarball}"
  fetch "${sums_url}" "${tmp}/SHA256SUMS.txt"

  # `sha256sum` lines are "<hash>  <name>" (or "<hash> *<name>" in binary mode). Exactly one entry.
  expected="$(awk -v f="${tarball}" '{ n = $2; sub(/^\*/, "", n) } n == f { print $1 }' "${tmp}/SHA256SUMS.txt" | tr 'A-F' 'a-f')"
  [ -n "${expected}" ] || die "SHA256SUMS.txt has no entry for ${tarball}"
  [ "$(printf '%s\n' "${expected}" | wc -l | tr -d ' ')" = "1" ] || die "SHA256SUMS.txt has multiple entries for ${tarball}"
  printf '%s\n' "${expected}" | grep -Eq '^[0-9a-f]{64}$' || die "malformed SHA-256 for ${tarball} in SHA256SUMS.txt"

  actual="$(sha256_of "${tmp}/${tarball}" | tr 'A-F' 'a-f')"
  if [ "${actual}" != "${expected}" ]; then
    die "SHA-256 mismatch for ${tarball}: expected ${expected}, got ${actual}. Refusing to install."
  fi
  say "sha256 OK: ${actual}"

  # release.yml packs `tar -C dist -czf <asset>.tar.gz <asset>` => the binary is at <asset>/poly.
  # Extract only that member so a hostile archive cannot write elsewhere.
  mkdir "${tmp}/x"
  tar -xzf "${tmp}/${tarball}" -C "${tmp}/x" "${asset}/poly" || die "${tarball} does not contain ${asset}/poly"
  bin="${tmp}/x/${asset}/poly"
  if [ -L "${bin}" ] || [ ! -f "${bin}" ]; then
    die "${asset}/poly in ${tarball} is not a regular file"
  fi

  # ---------------------------------------------------------------------------------------------
  # Install (atomic rename within the target directory)
  # ---------------------------------------------------------------------------------------------
  mkdir -p "${install_dir}" || die "cannot create ${install_dir}"
  # Unpredictable staging name (mktemp creates it exclusively, mode 0600) in the target directory
  # so the final rename is atomic and nobody can pre-plant a symlink at a guessable path.
  staged="$(mktemp "${install_dir%/}/.poly.install.XXXXXX" 2>/dev/null)" ||
    die "cannot write to ${install_dir} (try --dir <path> or sudo)"
  [ -n "${staged}" ] && [ -f "${staged}" ] && [ ! -L "${staged}" ] ||
    die "cannot create a staging file in ${install_dir}"
  cp "${bin}" "${staged}" || die "cannot write to ${install_dir} (try --dir <path> or sudo)"
  chmod 755 "${staged}" || die "cannot chmod ${staged}"
  mv -f "${staged}" "${dest}" || die "cannot install ${dest}"
  staged=""

  installed="$("${dest}" --version 2>/dev/null)" || die "installed ${dest} but '${dest} --version' failed"
  say "installed ${installed}"
  say "  -> ${dest}"

  if [ -n "${tag}" ]; then
    case "${installed}" in
      "poly ${tag#v}" | "poly ${tag#v} "*) ;;
      *) warn "expected poly ${tag#v} but the binary reports '${installed}'" ;;
    esac
  fi

  case ":${PATH:-}:" in
    *":${install_dir%/}:"*) ;;
    *)
      warn "${install_dir%/} is not on your PATH. Add it, e.g.:"
      # shellcheck disable=SC2016 # literal $PATH is intended
      printf '    export PATH="%s:$PATH"\n' "${install_dir%/}" >&2
      ;;
  esac
}

main "$@"
