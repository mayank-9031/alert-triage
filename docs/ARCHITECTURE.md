# Architecture

How alert-triage is put together today, and where the planned parts will go. For the reasons behind each choice, see [docs/decisions/](decisions/).

## Data flow

```
 scanners (run outside this service)          alert-triage
 ───────────────────────────────────          ─────────────────────────────────────────────
 Bandit, Semgrep  ─┐                           POST /api/v1/scans  (FastAPI)          ✅
 Trivy, Grype     ─┴─► JSON reports  ────────►   validate each file, detect the tool
                                                 same upload again? → return existing scan
                                                 save scans + reports rows, status=queued
                                                 answer 202 + scan ID
                                                         │
                                                         ▼  the queued row is the job  ✅
                                                 worker: claim (SKIP LOCKED), parse_report()
                                                 save findings rows, status=done
                                                 GET /api/v1/scans/{id}/findings       ✅
                                                         │
                                                         ▼
                                                 merge duplicates → issues       (week 3)
                                                 enrich + rank (KEV, EPSS)       (week 5)
                                                 LLM triage via model router     (weeks 4–5)
                                                         │
                                                         ▼
                                                 ranked list of real issues
```

## Runtime

| Piece | Where it runs | Address |
|---|---|---|
| Python code (API, worker, CLI, tests) | Host machine, via `uv` | API on `127.0.0.1:8000` |
| PostgreSQL 18 + pgvector 0.8.7 | Docker (`compose.yaml`) | `127.0.0.1:5433` |
| Redis 8.8.5 (reserved for rate limits and caches, week 4) | Docker (`compose.yaml`) | `127.0.0.1:6379` |
| Scanners | Host: Bandit and Semgrep in the venv, Trivy and Grype in `tools/bin/` | n/a |

On Windows, Docker runs inside WSL2 (Ubuntu). Ports are published to `127.0.0.1` only. Port 5433 is used because many machines already run a Postgres on 5432.

## Code map

| Path | Responsibility |
|---|---|
| `src/alert_triage/findings.py` | The `Finding` model (Pydantic, immutable) plus normalisation helpers: CWE, path, package name, ecosystem, severity |
| `src/alert_triage/families.py` | CWE → bug family table and per-rule overrides (Bandit's `exec`/`eval` → `code_injection`) |
| `src/alert_triage/parsers/` | One converter per scanner (`bandit.py`, `semgrep.py`, `trivy.py`, `grype.py`); `detect_tool()` recognises a report by its shape; `parse_report()` |
| `src/alert_triage/__main__.py` | CLI: `show` (convert a folder of reports) and `worker` (`--once` to stop when the queue is empty) |
| `src/alert_triage/dedup.py` | Merges duplicate findings into issues (Decision 001): blocking, line-gap rule, wide-finding guard, union-find, issue summaries |
| `src/alert_triage/worker.py` | Background worker: claims queued scans, converts reports, saves findings atomically, recovers stale scans |
| `src/alert_triage/config.py` | Settings from environment / `.env` (passwords as `SecretStr`) |
| `src/alert_triage/db/models.py` | SQLAlchemy tables `scans`, `reports`, `findings`, with CHECK and UNIQUE constraints; `FindingRow.from_finding()` / `.to_finding()` |
| `src/alert_triage/db/session.py` | `make_engine()`: connection pool, 10 s connect timeout, pre-ping |
| `src/alert_triage/api/main.py` | FastAPI app, `/health`, `/` → `/docs` |
| `src/alert_triage/api/scans.py` | Upload, status and findings endpoints; file validation and limits |
| `src/alert_triage/api/schemas.py` | Response models |
| `src/alert_triage/api/deps.py` | Per-request database session (overridable in tests) |
| `migrations/` | Alembic environment and versioned migrations (`0001` creates the three tables, `0002` adds `scans.attempts` and the queue index, `0003` adds upload fingerprints and idempotency keys) |
| `scripts/` | Install pinned scanners, fetch practice apps (validated inputs), run all scanners |
| `tests/` | Unit tests, real-Postgres tests on a throw-away database (`conftest.py`), API tests |
| `tests/fixtures/` | Small real scanner reports used by tests |
| `docs/decisions/` | Decision records (001–006 so far) |

## Data model

```
scans 1 ──< reports 1 ──< findings
```

- **scans**: one upload, and also one job in the queue. Random UUID id, `project`, `root`, `status` (queued / processing / done / failed), `error`, `finding_count`, `attempts`, `upload_fingerprint`, `idempotency_key`, `created_at`, `started_at`, `finished_at`. Partial unique indexes allow one live scan per upload fingerprint and one per idempotency key. A partial index on queued rows keeps the worker's claim query fast.
- **reports**: one uploaded file, stored byte for byte (`content`, loaded lazily), with `filename`, `tool`, `sha256`, `size_bytes`. Unique per (scan, sha256).
- **findings**: one alert in the common format, plus `fingerprint`. Unique per (scan, fingerprint), which is what makes re-processing safe. CHECK constraints repeat the model's rules: line ranges, required package fields, allowed values.

Deleting a scan cascades to its reports and findings. Schema changes go only through Alembic migrations, and a test fails if models and migrations drift apart.

## Key rules the design depends on

1. **Validate at the edge.** Every uploaded file is checked (valid JSON, a known scanner) before anything is saved; one bad file means nothing is stored.
2. **Defence in depth.** The Pydantic model validates; the database validates again.
3. **Store first, process later.** The API answers `202` immediately; slow work belongs to the worker, and the queued row itself is the job (no dual write).
4. **Safe to repeat.** Jobs may run twice; unique constraints and status checks make that harmless.
5. **Untrusted input stays data.** File names are reduced to their last part; URLs and commit IDs from downloaded data are validated before reaching `git`; later, scanned code shown to an LLM is treated as untrusted (prompt injection).
6. **The LLM never deletes.** A false-positive verdict only suppresses an issue pending review (planned).
7. **No database transaction is held open across slow work.** The worker converts with no transaction open, then saves everything in one transaction.
