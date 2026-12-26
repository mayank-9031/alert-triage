# Roadmap

What this project is, what is done, and exactly what comes next. Keep this file up to date at the end of every step.

- **Status date:** 2026-12-22
- **Current position:** Week 3, step 1 (merging logic) done. Next: **Week 3, step 2: store issues.**

## The goal

Security scanners flood teams with alerts. The same bug is reported by several tools, most alerts are false alarms, and some important bugs (broken permission checks) are missed entirely.

alert-triage is a backend service that sits after the scanners:

1. **Collects** reports from four open-source scanners: Bandit and Semgrep (code), Trivy and Grype (packages).
2. **Converts** them into one common `Finding` format.
3. **Merges duplicates**: one bug becomes one issue.
4. **Ranks** issues by real-world danger (actively exploited, exploit probability, severity).
5. **Uses an LLM to label each issue** `real`, `false_positive` or `needs_human`, citing the exact code lines as evidence. The LLM can never delete an issue; at most it marks one "suppressed, pending review".
6. **Part B, own detector:** finds permission bugs (IDOR / broken access control) in Django REST Framework views, a class of bug the scanners usually miss.

Every stage is measured against labeled data. The headline metric is the **false-negative rate**: how often a real bug gets wrongly hidden.

## Principles

- Rules first, LLM only for what rules can't decide (cheaper, faster, explainable).
- Measure everything against labeled data; write the model-swap rule before seeing results.
- Free models first (Ollama locally, OpenRouter free tier), paid models later via a router.
- Private code only ever goes to the local model.
- Real bugs found in other people's projects are reported privately to their maintainers, never published.
- Every standard engineering practice applies; see [CONTRIBUTING.md](../CONTRIBUTING.md).

## Status

| Week | Theme | Status |
|---|---|---|
| 1 | Explore scanners and test data; Decision 001 | ✅ Done |
| 2 | Collect reports: common format, database, upload API, worker, safe re-uploads | ✅ Done |
| 3 | Merge duplicates | 🔄 In progress |
| 4 | LLM connection layer (router) | Planned |
| 5 | LLM checks + ranking | Planned |
| 6 | Evaluation; **first version (v0.1)** | Planned |
| 7 | Safety: prompt-injection tests, stable issue IDs, concurrency | Planned |
| 8 | Part B detector, rules (no LLM) | Planned |
| 9 | Part B detector, LLM + measurement | Planned |
| 10 | Dashboard, deployment, write-up | Planned |

There is no hard deadline; quality over speed.

### Week 2 in detail

| Step | What | Status | Commits / docs |
|---|---|---|---|
| Part 1 | Common `Finding` model, bug families, 4 report converters, CLI | ✅ | [Decision 002](decisions/002-common-finding-format.md) |
| Step 1 | Postgres (pgvector) + Redis in Docker Compose | ✅ | `compose.yaml` |
| Step 2 | Tables `scans`, `reports`, `findings`; Alembic migration 0001 | ✅ | [Decision 003](decisions/003-database-tables.md) |
| Step 3 | Upload API: `POST /api/v1/scans`, `GET /api/v1/scans/{id}`, `/health` | ✅ | [Decision 004](decisions/004-upload-api.md) |
| Hygiene | Ruff, pre-commit hooks (incl. gitleaks), GitHub Actions CI, Dependabot, pinned Swagger UI, handover docs | ✅ | `.pre-commit-config.yaml`, `.github/workflows/ci.yml` |
| Step 4 | Background worker (Postgres as the queue) + findings endpoint | ✅ | [Decision 005](decisions/005-background-worker.md) |
| Step 5 | Safe re-uploads: upload fingerprint + optional `Idempotency-Key` | ✅ | [Decision 006](decisions/006-safe-re-uploads.md) |

## Done: Week 2, step 4, the background worker

Built as specified below, with one change: **Postgres is the queue** instead of a Redis queue library (see [Decision 005](decisions/005-background-worker.md)). The original spec is kept for reference.

### Original spec

**Goal:** an uploaded scan goes from `queued` to `done` (or `failed`) without anyone waiting, and its alerts appear in the `findings` table.

**Behaviour:**

1. `POST /api/v1/scans` stores the scan (already done) **and enqueues a job** with the scan ID on Redis.
2. A worker process picks up the job:
   - sets `status = processing`, `started_at = now()`; commits;
   - loads each report's `content`, parses it with `alert_triage.parsers.parse_report(report, root=scan.root, tool=report.tool)`;
   - inserts `FindingRow.from_finding(...)` rows in bulk with `ON CONFLICT (scan_id, fingerprint) DO NOTHING`, so a repeated job never duplicates rows;
   - sets `finding_count`, `finished_at`, `status = done`; commits.
   - On any error: `status = failed`, `error` = a short, safe message (no stack traces, no file contents), `finished_at` set.
3. **At-least-once delivery:** queues can run a job twice. The job must be safe to repeat: it skips scans already `done`, and the unique constraint stops duplicate findings.
4. **No database transaction stays open while doing slow work** (this matters later for LLM calls).
5. **Recovery:** a scan stuck in `processing` (worker crashed) can be re-queued; decide and document the rule (e.g. older than N minutes).
6. New endpoint: `GET /api/v1/scans/{id}/findings` with pagination (`limit` ≤ 500, keyset or offset) and simple filters (`tool`, `kind`, `family`).

**Library choice:** Taskiq or arq on Redis (both asyncio-based, at-least-once). Pick one, record why in Decision 005. The Redis password comes from `.env` (`REDIS_PASSWORD`, see `src/alert_triage/config.py`). Respect the 14-day cooldown.

**Tests:**

- worker turns a queued scan into the expected number of findings (use the `tests/fixtures/*.json` reports);
- running the same job twice leaves the database identical (replay test);
- a broken report marks the scan `failed` with a safe message;
- findings endpoint: pagination, filters, 404 for unknown scans;
- an end-to-end test: upload → run worker → scan is `done`.

**Done when:** all tests pass, CI is green, Decision 005 is written, the README shows how to start the worker, and a real upload of `scan-reports/lets-be-bad-guys/*.json` ends with `status: done` and `finding_count` filled.

## Next step in detail: Week 3, merging duplicates

| Step | What | Status |
|---|---|---|
| 1 | Merging logic in `src/alert_triage/dedup.py`: blocking, line-gap rule, wide-finding guard, union-find; CLI shows issues | ✅ |
| 2 | Tables `issues` + `issue_members` (migration 0004); worker merges after saving findings; `GET /api/v1/scans/{id}/issues` | ⏭️ Next |
| 3 | Answer key (~400 labeled findings), measurement vs exact matching, Decision 007, README results | Planned |

Rules added while implementing Decision 001 (to be recorded in Decision 007). Every merge is checked **group against group**, not just pair by pair, so a chain of acceptable pairs can't sneak in a bad merge: the same tool and rule at different lines are never merged; a code issue's precise findings must fit within 8 lines; package findings match only on one-to-one IDs (CVE, GHSA, ...), never on bulk advisories (RHSA, DSA, USN, ...); two different CVEs never merge; one tool reporting two IDs is two bugs unless its own entry links them as aliases. Wide findings with no precise neighbour merge only with near-identical spans.

**Goal:** turn a scan's findings into **issues**: one issue per real problem, even when several tools (or several rules) reported it. Follow [Decision 001](decisions/001-when-are-two-alerts-the-same.md) exactly.

**Build:**

1. Tables `issues` (one row per merged problem, per scan) and `issue_members` (which findings belong to it), via migration 0004.
2. **Package findings:** same ecosystem + package + version + overlapping IDs (`vuln_id` or `aliases`) → same issue.
3. **Code findings:** same file, line ranges overlapping or at most 3 lines apart, same bug family. A *wide* alert (more than 5 lines) may join only the closest issue and must never link two issues together (Decision 001, case D).
4. **Blocking:** compare only findings that share a block key (file for code, package for packages), never all pairs (O(n²)).
5. **Union-find** to group matched pairs, with the chaining guard from rule 4.
6. The worker runs merging after saving findings; `GET /api/v1/scans/{id}/issues` lists issues with their member findings.

**Measure:** hand-label about 400 findings from RealVuln practice apps into groups (the answer key). Report pairwise precision, recall and F1 for exact matching (baseline) vs our rules. Record wrong merges separately, because they can hide real bugs.

**Done when:** tests and CI green, the labeled set and measurement script are committed, the results table is in the README, and Decision 007 is written.

## Later weeks (plan)

| Week | Build | Concepts to explain | Done when |
|---|---|---|---|
| 3 | Duplicate merging: blocking, pair scores (RapidFuzz, family, line distance), union-find; hand-labeled ~400 findings as ground truth; `issues` + `issue_members` tables | O(n²) vs blocking, union-find, the chaining problem (Decision 001 case D) | Pairwise precision / recall / F1 vs exact matching, on labeled data |
| 4 | LLM router: Ollama + OpenRouter free, retries with jitter, circuit breaker, fallback, Redis token bucket + daily quota, response cache, per-call cost ledger, Langfuse tracing | Rate-limit algorithms, retry storms, cache keys | Fault-injection test: correct fallback, never pays twice for one call |
| 5 | LLM decides borderline duplicate pairs; LLM triage (real / false_positive / needs_human + evidence lines, citations validated); EPSS / CISA KEV / OSV enrichment; ranking | Thresholds, precision vs recall, EPSS vs KEV | Ranking invariant tests pass |
| 6 | Evaluation on RealVuln + OWASP Benchmark; baselines; review 100+ LLM answers by hand; CI eval gate; **v0.1** | False-negative rate, confidence intervals, never tune on test data | Results table in README |
| 7 | Prompt-injection test cases, stable issue IDs across rescans, per-repo lock | Prompt injection, least privilege, race conditions | Attack success rate measured before/after |
| 8 | DRF test app (~30 views, ~10 planted permission bugs, answer key written first); `ast` view extractor; rules | IDOR, DRF permissions internals | Scanner baseline measured on the test app |
| 9 | LLM check for unclear views; detector output feeds the same pipeline; try on open-source DRF projects | Context selection, rules + LLM | Score table: scanners vs rules vs LLM vs both |
| 10 | Grafana dashboard, deployment, GitHub Action, write-up | p50 / p95, explaining trade-offs | Live demo + write-up |

## How each part will be measured

| Part | Tested on | Main number | Also reported |
|---|---|---|---|
| Duplicate merging (week 3) | ~400 hand-labeled findings grouped into issues | Pairwise F1 vs exact matching | Wrong merges, reduction ratio, LLM calls per 1,000 findings |
| LLM triage (weeks 5–6) | RealVuln + an OWASP Benchmark sample | **False-negative rate**: real bugs wrongly suppressed | False positives removed, `needs_human` rate, citation validity, cost per finding, p50/p95 latency, fallback rate |
| Prompt-injection resistance (week 7) | 30–50 planted trick cases | How often the verdict flips | False alarms on harmless comments |
| Ranking (week 5) | Invariant tests | 100% pass (e.g. an actively exploited issue always outranks the rest) | |
| Permission-bug detector (weeks 8–9) | Own DRF test app (~10 planted bugs, ~20 safe views) + RealVuln Django apps | Bugs found / planted, vs the scanners | False alarms on safe views |

Small test sets are reported with confidence intervals, not single percentages. Tuning happens only on a dev split, never on the test split. The rule for switching LLM models is written down **before** the results are seen.

## Planned tech stack

| Purpose | Choice | Status |
|---|---|---|
| API, validation | FastAPI, Pydantic | ✅ in use |
| Database | PostgreSQL 18 + pgvector, SQLAlchemy, Alembic | ✅ in use |
| Job queue | Postgres itself (`FOR UPDATE SKIP LOCKED`), see Decision 005 | ✅ in use |
| Rate limits, quotas, caches | Redis 8 | Week 4 |
| Fuzzy matching | RapidFuzz + own union-find | Week 3 |
| LLM, local | Ollama (small 3–4B models; the dev laptop has a 4 GB GPU) | Week 4 |
| LLM, hosted | OpenRouter free tier first; small paid models later via the router | Week 4 |
| LLM tracing | OpenTelemetry → Langfuse | Week 4 |
| Exploit data | FIRST EPSS, CISA KEV, OSV | Week 5 |
| Metrics, dashboard | Prometheus + Grafana | Week 10 |
| CI | GitHub Actions, pre-commit, Ruff, gitleaks, Dependabot | ✅ in use |

LiteLLM is deliberately not used as the router: its PyPI package was compromised in March 2026. A thin own adapter layer replaces it.

## Decision records still to write

| # | Topic | When |
|---|---|---|
| 007 | How duplicates are grouped (blocking keys, thresholds, union-find, chaining guard) | Week 3 |
| 008 | LLM router: retries, fallbacks, rate limits, cache keys, cost ledger | Week 4 |
| 009 | When rules decide and when the LLM decides; ranking order | Week 5 |
| 010 | Model-swap rule, written before seeing results | Week 6 |
| 011 | Prompt-injection defences | Week 7 |
| 012 | How the permission-bug detector decides | Week 8 |

## Test data

[RealVuln](https://github.com/kolega-ai/Real-Vuln-Benchmark), pinned to commit `d376b96b` (see `scripts/fetch_practice_apps.py`). The Python subset has 66 intentionally vulnerable apps with 2,182 labeled findings (1,899 real, 283 false-positive traps). Its Django apps also label IDOR / broken access control bugs and traps, which serves as outside test data for Part B.
