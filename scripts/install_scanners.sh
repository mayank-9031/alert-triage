#!/usr/bin/env bash
# Download pinned versions of Trivy and Grype and verify them against pinned SHA-256 hashes.
#
# Why: Trivy's release pipeline was compromised in March 2026 (v0.69.4 was malicious,
# see GHSA-69fq-xp46-6x23). In an attack like that, the release's own checksum file is
# replaced too, so checking against it proves nothing. The expected hashes below are
# hard-coded instead: if anyone swaps a file on the release page later, it won't match.
#
# To upgrade a scanner: pick a release that is a few weeks old, check its security
# advisories, download the archives once, and update both the version and the hashes here.
#
# Usage: bash scripts/install_scanners.sh
set -euo pipefail

TRIVY_VERSION="0.76.2"
GRYPE_VERSION="0.122.1"

# Expected SHA-256 hashes, recorded on 2026-12-05.
TRIVY_SHA256_WINDOWS="691f737a7e5566a673c3a74dab9160552ec32101e953b659e5c77443d16dddb6"
TRIVY_SHA256_LINUX="bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf"
GRYPE_SHA256_WINDOWS="24e19d6378782d2da343b80c632e342bcdd3bd1bf44e415a0ff81cf85ce1043a"
GRYPE_SHA256_LINUX="f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/tools/bin"
DL="$ROOT/tools/downloads"
mkdir -p "$BIN" "$DL"

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*)
    TRIVY_FILE="trivy_${TRIVY_VERSION}_windows-64bit.zip";  TRIVY_SHA256="$TRIVY_SHA256_WINDOWS"
    GRYPE_FILE="grype_${GRYPE_VERSION}_windows_amd64.zip";  GRYPE_SHA256="$GRYPE_SHA256_WINDOWS" ;;
  Linux)
    TRIVY_FILE="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"; TRIVY_SHA256="$TRIVY_SHA256_LINUX"
    GRYPE_FILE="grype_${GRYPE_VERSION}_linux_amd64.tar.gz"; GRYPE_SHA256="$GRYPE_SHA256_LINUX" ;;
  *) echo "Unsupported OS: $(uname -s)" >&2; exit 1 ;;
esac

# Download one release file and stop unless its hash equals the pinned value.
fetch_verified() {
  local repo="$1" tag="$2" file="$3" want="$4"
  local dir="$DL/$(basename "$repo")"
  mkdir -p "$dir"
  curl -fsSL -o "$dir/$file" "https://github.com/$repo/releases/download/$tag/$file"
  local got
  got="$(sha256sum "$dir/$file" | awk '{print $1}')"
  if [ "$want" != "$got" ]; then
    rm -f "$dir/$file"
    echo "Checksum mismatch for $file (expected $want, got $got). Not installing." >&2
    exit 1
  fi
  echo "$file: checksum OK"
}

# Pull one program out of a verified archive into tools/bin.
extract() {
  local archive="$1" program="$2"
  if [[ "$archive" == *.zip ]]; then
    unzip -o -q "$archive" "$program.exe" -d "$BIN"
  else
    tar -xzf "$archive" -C "$BIN" "$program"
  fi
}

fetch_verified aquasecurity/trivy "v$TRIVY_VERSION" "$TRIVY_FILE" "$TRIVY_SHA256"
fetch_verified anchore/grype "v$GRYPE_VERSION" "$GRYPE_FILE" "$GRYPE_SHA256"

extract "$DL/trivy/$TRIVY_FILE" trivy
extract "$DL/grype/$GRYPE_FILE" grype

"$BIN/trivy" --version | head -n 1
"$BIN/grype" version | grep -E '^Version'
