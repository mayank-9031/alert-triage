"""Download the RealVuln answer keys and the source code of practice apps.

RealVuln (https://github.com/kolega-ai/Real-Vuln-Benchmark) is an open benchmark of
intentionally vulnerable apps. For each app it has an answer key that lists every
real bug and every "false alarm trap", with file, line and bug type.

This script only downloads code. It never runs anything from the downloaded repos.

Usage:
    python scripts/fetch_practice_apps.py                 # the default practice apps
    python scripts/fetch_practice_apps.py lets-be-bad-guys
"""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATASETS = ROOT / "datasets"
REALVULN_DIR = DATASETS / "realvuln"
SOURCES_DIR = DATASETS / "sources"

REALVULN_URL = "https://github.com/kolega-ai/Real-Vuln-Benchmark.git"
# Pin the benchmark to one version so results stay comparable over time.
REALVULN_COMMIT = "d376b96b64337de19e01e17a51ddb2f54814f432"

DEFAULT_APPS = ["damn-vulnerable-flask-application", "lets-be-bad-guys"]


def git(*args: str, cwd: Path | None = None) -> str:
    result = subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True)
    return result.stdout.strip()


def checkout_commit(url: str, commit: str, dest: Path) -> None:
    """Get `url` at exactly `commit` into `dest`, downloading as little history as possible."""
    if (dest / ".git").exists() and git("rev-parse", "HEAD", cwd=dest) == commit:
        print(f"  already at {commit[:8]}: {dest.relative_to(ROOT)}")
        return
    dest.mkdir(parents=True, exist_ok=True)
    if not (dest / ".git").exists():
        git("init", "-q", cwd=dest)
        git("remote", "add", "origin", url, cwd=dest)
    try:
        git("fetch", "-q", "--depth", "1", "origin", commit, cwd=dest)
    except subprocess.CalledProcessError:
        git("fetch", "-q", "origin", cwd=dest)  # some servers refuse fetching a single commit
    git("checkout", "-q", "--detach", commit, cwd=dest)
    print(f"  checked out {commit[:8]}: {dest.relative_to(ROOT)}")


def load_answer_key(app: str) -> dict:
    path = REALVULN_DIR / "ground-truth" / f"realvuln-{app}" / "ground-truth.json"
    if not path.exists():
        sys.exit(f"No answer key for '{app}' (looked for {path.relative_to(ROOT)})")
    return json.loads(path.read_text(encoding="utf-8"))


def main(apps: list[str]) -> None:
    print("RealVuln answer keys:")
    checkout_commit(REALVULN_URL, REALVULN_COMMIT, REALVULN_DIR)
    print("Practice apps:")
    for app in apps:
        key = load_answer_key(app)
        checkout_commit(key["repo_url"], key["commit_sha"], SOURCES_DIR / app)


if __name__ == "__main__":
    main(sys.argv[1:] or DEFAULT_APPS)
