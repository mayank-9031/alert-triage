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
import re
import shutil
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

# Repository URLs and commit IDs come from downloaded answer keys, so they are untrusted.
# A value starting with "-" would be read by git as an option ("argument injection"),
# so only plain GitHub URLs and full commit IDs are accepted.
SAFE_URL = re.compile(r"^https://github\.com/[\w.-]+/[\w.-]+?(\.git)?$")
SAFE_COMMIT = re.compile(r"^[0-9a-f]{40}$")
SAFE_APP = re.compile(r"^[a-z0-9][a-z0-9-]*$")

GIT = shutil.which("git")


def git(*args: str, cwd: Path | None = None) -> str:
    if GIT is None:
        sys.exit("git is not installed or not on PATH")
    # No shell, full path to git, and every untrusted value is checked before it gets here.
    result = subprocess.run(  # noqa: S603
        [GIT, *args], cwd=cwd, check=True, capture_output=True, text=True
    )
    return result.stdout.strip()


def checkout_commit(url: str, commit: str, dest: Path) -> None:
    """Get `url` at exactly `commit` into `dest`, downloading as little history as possible."""
    if not SAFE_URL.match(url):
        sys.exit(f"refusing unexpected repository URL: {url!r}")
    if not SAFE_COMMIT.match(commit):
        sys.exit(f"refusing unexpected commit ID: {commit!r}")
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
    if not SAFE_APP.match(app):  # the name becomes a folder name: no "../" tricks
        sys.exit(f"invalid app name: {app!r} (lowercase letters, digits and '-' only)")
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
