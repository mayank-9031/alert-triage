#!/usr/bin/env bash
# Download pinned versions of Trivy and Grype and verify their SHA-256 checksums.
#
# Why pinned versions: Trivy's release pipeline was compromised in March 2026
# (v0.69.4 was malicious, see GHSA-69fq-xp46-6x23). We pin exact versions that are
# a few weeks old and refuse to install anything whose checksum doesn't match.
#
# Usage: bash scripts/install_scanners.sh
set -euo pipefail

TRIVY_VERSION="0.76.2"
GRYPE_VERSION="0.122.1"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/tools/bin"
DL="$ROOT/tools/downloads"
mkdir -p "$BIN" "$DL"

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) OS="windows" ;;
  Linux) OS="linux" ;;
  *) echo "Unsupported OS: $(uname -s)" >&2; exit 1 ;;
esac

if [ "$OS" = "windows" ]; then
  TRIVY_FILE="trivy_${TRIVY_VERSION}_windows-64bit.zip"
  GRYPE_FILE="grype_${GRYPE_VERSION}_windows_amd64.zip"
else
  TRIVY_FILE="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
  GRYPE_FILE="grype_${GRYPE_VERSION}_linux_amd64.tar.gz"
fi

# Download a release file plus its checksum list, and stop if the hashes differ.
fetch_verified() {
  local repo="$1" tag="$2" file="$3" sums="$4"
  local dir="$DL/$(basename "$repo")"
  mkdir -p "$dir"
  curl -fsSL -o "$dir/$file" "https://github.com/$repo/releases/download/$tag/$file"
  curl -fsSL -o "$dir/$sums" "https://github.com/$repo/releases/download/$tag/$sums"
  local want got
  want="$(awk -v f="$file" '$2 == f {print $1}' "$dir/$sums")"
  got="$(sha256sum "$dir/$file" | awk '{print $1}')"
  if [ -z "$want" ] || [ "$want" != "$got" ]; then
    echo "Checksum mismatch for $file (expected '$want', got '$got'). Not installing." >&2
    exit 1
  fi
  echo "$file: checksum OK"
}

# Pull one program out of a downloaded archive into tools/bin.
extract() {
  local archive="$1" program="$2"
  if [[ "$archive" == *.zip ]]; then
    unzip -o -q "$archive" "$program.exe" -d "$BIN"
  else
    tar -xzf "$archive" -C "$BIN" "$program"
  fi
}

fetch_verified aquasecurity/trivy "v$TRIVY_VERSION" "$TRIVY_FILE" "trivy_${TRIVY_VERSION}_checksums.txt"
fetch_verified anchore/grype "v$GRYPE_VERSION" "$GRYPE_FILE" "grype_${GRYPE_VERSION}_checksums.txt"

extract "$DL/trivy/$TRIVY_FILE" trivy
extract "$DL/grype/$GRYPE_FILE" grype

"$BIN/trivy" --version | head -n 1
"$BIN/grype" version | grep -E '^Version'
