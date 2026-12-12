#!/usr/bin/env bash
# OQS Scanner — Cross-platform install script
# Usage: curl -sSL https://raw.githubusercontent.com/jimbo111/open-quantum-secure/main/install.sh | bash
# (bash required: the script uses `set -o pipefail` and `echo -e`, which break under dash/sh)
#
# Detects OS and architecture, downloads the correct binary from GitHub Releases,
# verifies SHA-256 checksum, and installs to /usr/local/bin (or ~/bin if no root).
#
# Verification fails closed: if checksums.txt cannot be downloaded, has no
# entry for the binary, or the host has no sha256sum/shasum, nothing is
# installed. Environment:
#   OQS_VERSION=vX.Y.Z         install this release instead of the latest
#   OQS_INSTALL_DIR=/path      install here instead of /usr/local/bin
#   OQS_ALLOW_UNVERIFIED=1     install even when the checksum cannot be
#                              verified (not recommended)
#   OQS_REQUIRE_SIGNATURE=1    additionally require a valid cosign signature
#                              on checksums.txt (needs cosign on PATH)

set -euo pipefail

REPO="jimbo111/open-quantum-secure"
BINARY="oqs-scanner"
INSTALL_DIR="${OQS_INSTALL_DIR:-/usr/local/bin}"

# Colors (disabled if not a terminal)
if [ -t 1 ]; then
  GREEN='\033[0;32m'
  RED='\033[0;31m'
  YELLOW='\033[0;33m'
  NC='\033[0m'
else
  GREEN='' RED='' YELLOW='' NC=''
fi

info() { echo -e "${GREEN}==>${NC} $*"; }
warn() { echo -e "${YELLOW}WARNING:${NC} $*"; }
error() { echo -e "${RED}ERROR:${NC} $*" >&2; exit 1; }

# Detect OS
detect_os() {
  case "$(uname -s)" in
    Linux*)  echo "linux" ;;
    Darwin*) echo "darwin" ;;
    MINGW*|MSYS*|CYGWIN*) echo "windows" ;;
    *) error "Unsupported OS: $(uname -s)" ;;
  esac
}

# Detect architecture
detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "amd64" ;;
    arm64|aarch64) echo "arm64" ;;
    *) error "Unsupported architecture: $(uname -m)" ;;
  esac
}

# Get latest release version from GitHub API
get_latest_version() {
  if command -v curl >/dev/null 2>&1; then
    curl -sL "https://api.github.com/repos/${REPO}/releases/latest" | grep '"tag_name"' | sed -E 's/.*"([^"]+)".*/\1/'
  elif command -v wget >/dev/null 2>&1; then
    wget -qO- "https://api.github.com/repos/${REPO}/releases/latest" | grep '"tag_name"' | sed -E 's/.*"([^"]+)".*/\1/'
  else
    error "Either curl or wget is required"
  fi
}

# Download a file
download() {
  local url="$1" dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$dest"
  elif command -v wget >/dev/null 2>&1; then
    wget -q "$url" -O "$dest"
  else
    error "Either curl or wget is required"
  fi
}

# unverified REASON — stop, unless the user explicitly accepted an unverified
# install with OQS_ALLOW_UNVERIFIED=1.
unverified() {
  if [ "${OQS_ALLOW_UNVERIFIED:-}" = "1" ]; then
    warn "$1 — proceeding UNVERIFIED (OQS_ALLOW_UNVERIFIED=1)"
  else
    error "$1 — refusing to install an unverified binary.\n  Re-run with OQS_ALLOW_UNVERIFIED=1 to bypass verification (not recommended)."
  fi
}

# sha256_of FILE — print the SHA-256 of FILE; fail if no tool is available.
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    return 1
  fi
}

# cosign_bundle_flag — print the flag cosign needs to read the Sigstore
# (protobuf) bundle the release workflow writes: --new-bundle-format on
# v2.4 to v2.x, nothing on v3+, which reads it by default and deprecates the
# flag (hiding it from --help). Fails for cosign before v2.4, which cannot
# read the bundle, and for a cosign whose version cannot be read.
cosign_bundle_flag() {
  local v major minor
  v=$(cosign version 2>&1 | sed -n 's/^GitVersion:[[:space:]]*v\{0,1\}\([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')
  [ -n "$v" ] || return 1
  major=${v%%.*}
  minor=${v#*.}
  if [ "$major" -ge 3 ]; then
    return 0
  fi
  if [ "$major" -eq 2 ] && [ "$minor" -ge 4 ]; then
    echo "--new-bundle-format"
    return 0
  fi
  return 1
}

# verify_signature VERSION DIR — check the keyless cosign signature that the
# release workflow puts on checksums.txt. Best effort unless
# OQS_REQUIRE_SIGNATURE=1: without cosign, or for a release that predates
# signing, the SHA-256 check above is the only verification.
verify_signature() {
  local version="$1" dir="$2" bundle_url bundle_flag
  bundle_url="https://github.com/${REPO}/releases/download/${version}/checksums.txt.sigstore.json"

  if ! command -v cosign >/dev/null 2>&1; then
    if [ "${OQS_REQUIRE_SIGNATURE:-}" = "1" ]; then
      error "OQS_REQUIRE_SIGNATURE=1 but cosign is not installed"
    fi
    return 0
  fi
  if ! download "$bundle_url" "${dir}/checksums.txt.sigstore.json" 2>/dev/null; then
    if [ "${OQS_REQUIRE_SIGNATURE:-}" = "1" ]; then
      error "OQS_REQUIRE_SIGNATURE=1 but ${version} has no checksums.txt.sigstore.json"
    fi
    warn "No signature bundle published for ${version} — checksums.txt signature not checked"
    return 0
  fi
  if ! bundle_flag=$(cosign_bundle_flag); then
    if [ "${OQS_REQUIRE_SIGNATURE:-}" = "1" ]; then
      error "OQS_REQUIRE_SIGNATURE=1 but this cosign is too old to read Sigstore bundles (need v2.4 or later)"
    fi
    warn "cosign is older than v2.4 and cannot read the signature bundle — checksums.txt signature not checked"
    return 0
  fi
  cosign verify-blob ${bundle_flag:+"$bundle_flag"} \
    --bundle "${dir}/checksums.txt.sigstore.json" \
    --certificate-identity "https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/${version}" \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
    "${dir}/checksums.txt" >/dev/null 2>&1 \
    || error "Signature verification of checksums.txt failed — refusing to install."
  info "Signature on checksums.txt verified."
}

main() {
  local os arch version binary_name download_url checksum_url

  os=$(detect_os)
  arch=$(detect_arch)
  version=${OQS_VERSION:-$(get_latest_version)}

  if [ -z "$version" ]; then
    error "Could not determine latest version. Set OQS_VERSION=v1.0.0 to specify."
  fi

  binary_name="${BINARY}-${os}-${arch}"
  if [ "$os" = "windows" ]; then
    binary_name="${binary_name}.exe"
  fi

  download_url="https://github.com/${REPO}/releases/download/${version}/${binary_name}"
  checksum_url="https://github.com/${REPO}/releases/download/${version}/checksums.txt"

  info "Installing ${BINARY} ${version} (${os}/${arch})..."

  # Create temp directory. The path is expanded into the trap now: the trap
  # runs at script exit, after this function's locals are gone, and an
  # unset variable there would fail the whole install under `set -u`.
  local tmpdir
  tmpdir=$(mktemp -d)
  # shellcheck disable=SC2064
  trap "rm -rf '${tmpdir}'" EXIT

  # Download binary
  info "Downloading ${download_url}..."
  download "$download_url" "${tmpdir}/${binary_name}" || error "Download failed. Check version ${version} exists at https://github.com/${REPO}/releases"

  # Download and verify checksum. Every way of not verifying is an error
  # unless OQS_ALLOW_UNVERIFIED=1.
  info "Verifying checksum..."
  if ! download "$checksum_url" "${tmpdir}/checksums.txt" 2>/dev/null || [ ! -s "${tmpdir}/checksums.txt" ]; then
    rm -f "${tmpdir}/checksums.txt"
    unverified "checksums.txt is not available for ${version}"
  fi

  if [ -f "${tmpdir}/checksums.txt" ]; then
    verify_signature "$version" "$tmpdir"

    local expected_hash actual_hash
    # Exact filename match ("<hash>  <name>" or "<hash> *<name>").
    expected_hash=$(awk -v name="$binary_name" '$2 == name || $2 == "*" name { print $1; exit }' "${tmpdir}/checksums.txt")
    if [ -z "$expected_hash" ]; then
      unverified "checksums.txt has no entry for ${binary_name}"
    elif ! actual_hash=$(sha256_of "${tmpdir}/${binary_name}") || [ -z "$actual_hash" ]; then
      unverified "No sha256sum or shasum available to verify the checksum"
    elif [ "$expected_hash" != "$actual_hash" ]; then
      error "Checksum mismatch!\n  Expected: ${expected_hash}\n  Got:      ${actual_hash}"
    else
      info "Checksum verified."
    fi
  fi

  # Install
  chmod +x "${tmpdir}/${binary_name}"

  if [ -w "$INSTALL_DIR" ]; then
    mv "${tmpdir}/${binary_name}" "${INSTALL_DIR}/${BINARY}"
  elif command -v sudo >/dev/null 2>&1; then
    info "Installing to ${INSTALL_DIR} (requires sudo)..."
    sudo mv "${tmpdir}/${binary_name}" "${INSTALL_DIR}/${BINARY}"
  else
    INSTALL_DIR="${HOME}/bin"
    mkdir -p "$INSTALL_DIR"
    mv "${tmpdir}/${binary_name}" "${INSTALL_DIR}/${BINARY}"
    warn "Installed to ${INSTALL_DIR}/${BINARY} — ensure ${INSTALL_DIR} is in your PATH"
  fi

  info "Successfully installed ${BINARY} ${version} to ${INSTALL_DIR}/${BINARY}"
  echo ""
  echo "  Get started:"
  echo "    ${BINARY} scan --path . --format table"
  echo "    ${BINARY} version"
  echo ""
}

main "$@"
