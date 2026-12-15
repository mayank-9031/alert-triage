# alert-triage

[![CI](https://github.com/mayank-9031/alert-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/mayank-9031/alert-triage/actions/workflows/ci.yml)

> 🚧 Work in progress, built step by step. See the [roadmap](docs/ROADMAP.md) and the [progress log](#progress-log).

Security scanners bury teams in alerts. The same bug gets reported by several tools, most alerts are false alarms, and real problems get lost in the noise. Scanners also miss whole classes of bugs, such as broken permission checks.

**alert-triage** is a backend service that sits after the scanners:

1. **Collects** reports from four open-source scanners (Bandit, Semgrep, Trivy, Grype).
2. **Merges duplicates**, so one bug becomes one issue, even when tools use different names and line numbers.
3. **Ranks** issues by real-world danger (for example, whether a package bug is being actively exploited).
4. **Uses an LLM to label each issue** as `real`, `false alarm` or `needs a human`. The model must cite the exact code lines behind its verdict, and it can never delete an issue.
5. **Detects permission bugs in Django REST Framework views** (IDOR), a class of bug these scanners usually miss. *(planned)*

Every stage is measured against labeled data. The headline metric is **how often a real bug gets wrongly hidden**.

## How it works (planned)

```
Your code
  ├──► Bandit · Semgrep · Trivy · Grype ──┐
  └──► permission-bug detector ───────────┤
                                          ▼
                       collect → normalize → merge duplicates
                                          ▼
                           enrich with exploit data + rank
                                          ▼
                     LLM triage: real / false alarm / needs a human
                                          ▼
                         short, ranked list of real issues
```

## Test data

Accuracy is measured on [RealVuln](https://github.com/kolega-ai/Real-Vuln-Benchmark), an open benchmark of intentionally vulnerable apps. Each app comes with an answer key listing its real bugs and its "false alarm traps". The Python part alone has 66 apps and 2,182 labeled findings.

## Quick start

Requirements: Python 3.12+, [uv](https://docs.astral.sh/uv/), git, and bash (Git Bash on Windows). Full setup, daily commands and project rules are in [CONTRIBUTING.md](CONTRIBUTING.md).

```bash
uv sync                                         # dependencies, incl. Bandit and Semgrep (pinned)
uv run pre-commit install                       # run lint + secret checks before every commit
bash scripts/install_scanners.sh                # Trivy, Grype and Gitleaks, checksum-verified
python scripts/fetch_practice_apps.py           # download answer keys and practice apps
bash scripts/run_scanners.sh lets-be-bad-guys   # run all 4 scanners -> scan-reports/

# convert the 4 reports into one common format and print them
uv run python -m alert_triage show scan-reports/lets-be-bad-guys --root datasets/sources/lets-be-bad-guys

uv run pytest                                   # run the tests
```

### Database and job queue

Postgres (with pgvector) and Redis run in Docker. On Windows, Docker runs inside WSL2, so prefix the commands with `wsl`.

```bash
cp .env.example .env          # then set your own passwords in .env
docker compose up -d --wait   # start both and wait until they're healthy
docker compose ps             # status
docker compose down           # stop (data is kept)
uv run alembic upgrade head   # create or update the database tables
```

Postgres listens on `127.0.0.1:5433` (not 5432, to avoid clashing with a locally installed Postgres) and Redis on `127.0.0.1:6379`. Both are reachable from this computer only.

On Windows, add `instanceIdleTimeout=-1` under `[general]` in `%USERPROFILE%\.wslconfig`. Otherwise Windows stops WSL (and the database with it) shortly after the last terminal command, and connections start timing out. Run `wsl --shutdown` when you're done for the day.

### Run the API

```bash
uv run uvicorn alert_triage.api.main:app --reload
```

Open <http://127.0.0.1:8000> for the interactive docs (Swagger UI, pinned to an exact version), where you can upload reports from the browser. Or with curl:

```bash
curl -F project=lets-be-bad-guys \
     -F files=@scan-reports/lets-be-bad-guys/bandit.json \
     -F files=@scan-reports/lets-be-bad-guys/trivy.json \
     http://127.0.0.1:8000/api/v1/scans
```

The answer is `202 Accepted` with the new scan's ID and status `queued`. Sending the same upload again returns the existing scan (`200`, header `Idempotent-Replayed: true`); clients can also send an `Idempotency-Key` header.

### Run the worker

```bash
uv run python -m alert_triage worker          # keep running; Ctrl+C to stop
uv run python -m alert_triage worker --once   # process what is waiting, then stop
```

The worker turns queued scans into findings and marks them `done`. Then:

```bash
curl http://127.0.0.1:8000/api/v1/scans/<scan-id>                     # status, finding_count
curl "http://127.0.0.1:8000/api/v1/scans/<scan-id>/findings?limit=20"  # the alerts, paged
```

## Documentation

- [docs/ROADMAP.md](docs/ROADMAP.md): goal, status, and the detailed plan for the next steps
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): data flow, code map and data model
- [CONTRIBUTING.md](CONTRIBUTING.md): setup, commands and the rules every change follows
- [docs/decisions/](docs/decisions/): why things are built the way they are

## Project layout

| Path | What's in it |
|---|---|
| `src/alert_triage/` | The application code |
| `src/alert_triage/parsers/` | One converter per scanner: report JSON → common `Finding` format |
| `src/alert_triage/api/` | The web API (FastAPI) |
| `src/alert_triage/db/` | Database tables (SQLAlchemy) |
| `migrations/` | Database migrations (Alembic) |
| `tests/` | Tests, with small real report samples in `tests/fixtures/` |
| `scripts/` | Install scanners, download practice apps, run scans |
| `compose.yaml` | Local Postgres and Redis |
| `.github/` | CI workflow and Dependabot settings |
| `docs/` | Roadmap, architecture and decision records |
| `datasets/`, `tools/`, `scan-reports/` | Downloaded or generated locally; not committed |

## Design decisions

- [001: When are two alerts the same issue?](docs/decisions/001-when-are-two-alerts-the-same.md)
- [002: One common format for all scanner alerts](docs/decisions/002-common-finding-format.md)
- [003: Database tables](docs/decisions/003-database-tables.md)
- [004: The upload API](docs/decisions/004-upload-api.md)
- [005: The background worker](docs/decisions/005-background-worker.md)
- [006: Safe re-uploads](docs/decisions/006-safe-re-uploads.md)

## Supply-chain safety

This is a security tool, so its own dependencies are handled carefully:

- Python packages are pinned in `uv.lock` with hashes, and uv refuses any version uploaded in the last 14 days (`exclude-newer`).
- Scanner binaries are pinned to exact versions and checked against their SHA-256 checksums.
- Container images are pinned by digest, so a re-published tag can't change what runs.
- GitHub Actions and pre-commit hooks are pinned to commit SHAs; the CI token is read-only.
- Gitleaks scans every commit locally (pre-commit) and the full history in CI.
- New releases get a few weeks' "cooldown" before adoption. Trivy's release pipeline was compromised in March 2026 ([GHSA-69fq-xp46-6x23](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)).

## Progress log

- **Week 1:** Picked the four scanners and the test data. Scripts to install pinned scanners, download practice apps and run scans. First finding: on two small practice apps, the scanners raised 35 code alerts, many of them duplicates or noise, while missing most of the bugs in the answer key. Package scanners Trivy and Grype reported the same 24 bugs under different ID systems (CVE vs GHSA). Decision 001 written.
- **Week 2:** A common `Finding` format and converters for all four scanners. Bug families fix tools disagreeing on CWE numbers, and alias IDs connect Trivy's CVEs to Grype's GHSA IDs: 49 package alerts turn out to be 24 different bugs. Decision 002 written. Postgres and Redis in Docker; tables `scans`, `reports` and `findings` with Alembic migrations (Decision 003); an upload API that validates reports, stores them and answers `202` with a scan ID (Decision 004). Project hygiene: Ruff, pre-commit hooks, GitHub Actions CI with a real Postgres, Dependabot with a 14-day cooldown. A background worker that uses Postgres itself as the job queue (`FOR UPDATE SKIP LOCKED`) turns uploads into findings, plus a paged findings endpoint (Decision 005). Repeat uploads return the existing scan via an upload fingerprint and an optional `Idempotency-Key`, with a unique index settling races (Decision 006).

## License

[MIT](LICENSE)
