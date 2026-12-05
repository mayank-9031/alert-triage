#!/usr/bin/env bash
# Run all four scanners on one practice app and save their JSON reports.
#
#   Bandit, Semgrep -> scan the app's Python code (SAST)
#   Trivy, Grype    -> scan the app's packages in requirements.txt (SCA)
#
# Usage: bash scripts/run_scanners.sh <app>     e.g. lets-be-bad-guys
set -uo pipefail

APP="${1:?usage: run_scanners.sh <app>}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
# Relative paths on purpose: on Windows, Git Bash can't convert "dir:/c/..." style paths for the scanners.
SRC="datasets/sources/$APP"
OUT="scan-reports/$APP"
BIN="tools/bin"

[ -d "$SRC" ] || { echo "No source for '$APP'. Run: python scripts/fetch_practice_apps.py $APP" >&2; exit 1; }
mkdir -p "$OUT"

# Folders that hold third-party code, not the app's own code.
SKIP_DIRS=(bin venv .venv node_modules)
BANDIT_EXCLUDE="$(printf "$SRC/%s," "${SKIP_DIRS[@]}")"
BANDIT_EXCLUDE="${BANDIT_EXCLUDE%,}"  # a trailing comma would make Bandit skip everything
SEMGREP_EXCLUDE=()
for d in "${SKIP_DIRS[@]}"; do SEMGREP_EXCLUDE+=(--exclude "$d"); done

echo "Bandit..."
# Bandit exits with 1 when it finds issues, which is the normal case here.
uv run bandit -r "$SRC" -x "$BANDIT_EXCLUDE" -f json -o "$OUT/bandit.json" -q || [ $? -eq 1 ]

echo "Semgrep..."
PYTHONUTF8=1 uv run semgrep scan --config p/python --config p/django --config p/flask \
  --metrics=off --json -o "$OUT/semgrep.json" --quiet "${SEMGREP_EXCLUDE[@]}" "$SRC"

echo "Trivy..."
"$BIN/trivy" fs "$SRC" --scanners vuln --format json -o "$OUT/trivy.json" --quiet

echo "Grype..."
"$BIN/grype" "dir:$SRC" -o json --file "$OUT/grype.json" -q

echo "Reports saved in scan-reports/$APP/"
