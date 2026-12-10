#!/usr/bin/env bash
# Download pinned versions of Trivy, Grype and Gitleaks and verify them against pinned
# SHA-256 hashes.
#
# Why: Trivy's release pipeline was compromised in March 2026 (v0.69.4 was malicious,
# see GHSA-69fq-xp46-6x23). In an attack like that, the release's own checksum file is
# replaced too, so checking against it proves nothing. The expected hashes below are
# hard-coded instead: if anyone swaps a file on the release page later, it won't match.
#
# To upgrade a tool: pick a release that is a few weeks old, check its security
# advisories, download the archives once, and update both the version and the hashes here.
#
# Usage: bash scripts/install_scanners.sh                 # all tools
#        bash scripts/install_scanners.sh gitleaks        # only the ones named
set -euo pipefail

TRIVY_VERSION="0.76.2"
GRYPE_VERSION="0.122.1"
GITLEAKS_VERSION="8.30.1"

# Expected SHA-256 hashes. Trivy and Grype recorded on 2026-12-05, Gitleaks on 2026-12-11.
TRIVY_SHA256_WINDOWS="691f737a7e5566a673c3a74dab9160552ec32101e953b659e5c77443d16dddb6"
TRIVY_SHA256_LINUX="bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf"
GRYPE_SHA256_WINDOWS="24e19d6378782d2da343b80c632e342bcdd3bd1bf44e415a0ff81cf85ce1043a"
GRYPE_SHA256_LINUX="f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538"
GITLEAKS_SHA256_WINDOWS="d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e"
GITLEAKS_SHA256_LINUX="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/tools/bin"
DL="$ROOT/tools/downloads"
mkdir -p "$BIN" "$DL"

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) OS="windows" ;;
  Linux) OS="linux" ;;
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

install_trivy() {
  local file sha
  if [ "$OS" = windows ]; then
    file="trivy_${TRIVY_VERSION}_windows-64bit.zip"; sha="$TRIVY_SHA256_WINDOWS"
  else
    file="trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"; sha="$TRIVY_SHA256_LINUX"
  fi
  fetch_verified aquasecurity/trivy "v$TRIVY_VERSION" "$file" "$sha"
  extract "$DL/trivy/$file" trivy
  "$BIN/trivy" --version | head -n 1
}

install_grype() {
  local file sha
  if [ "$OS" = windows ]; then
    file="grype_${GRYPE_VERSION}_windows_amd64.zip"; sha="$GRYPE_SHA256_WINDOWS"
  else
    file="grype_${GRYPE_VERSION}_linux_amd64.tar.gz"; sha="$GRYPE_SHA256_LINUX"
  fi
  fetch_verified anchore/grype "v$GRYPE_VERSION" "$file" "$sha"
  extract "$DL/grype/$file" grype
  "$BIN/grype" version | grep -E '^Version'
}

install_gitleaks() {
  local file sha
  if [ "$OS" = windows ]; then
    file="gitleaks_${GITLEAKS_VERSION}_windows_x64.zip"; sha="$GITLEAKS_SHA256_WINDOWS"
  else
    file="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"; sha="$GITLEAKS_SHA256_LINUX"
  fi
  fetch_verified gitleaks/gitleaks "v$GITLEAKS_VERSION" "$file" "$sha"
  extract "$DL/gitleaks/$file" gitleaks
  echo "gitleaks $("$BIN/gitleaks" version)"
}

TOOLS=("$@")
[ ${#TOOLS[@]} -eq 0 ] && TOOLS=(trivy grype gitleaks)
for tool in "${TOOLS[@]}"; do
  case "$tool" in
    trivy) install_trivy ;;
    grype) install_grype ;;
    gitleaks) install_gitleaks ;;
    *) echo "Unknown tool: $tool (choose from trivy, grype, gitleaks)" >&2; exit 1 ;;
  esac
done
