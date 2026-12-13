# 005: The background worker

- **Status:** Accepted
- **Date:** 2026-12-12

## The problem

The upload API (decision 004) stores reports and answers `202` with status `queued`. Something has to turn those reports into findings afterwards, without anyone waiting, and survive crashes, restarts and running more than one copy.

## Decision: Postgres is the queue

There is no separate queue. **A scan with status `queued` is a waiting job.** The worker (`src/alert_triage/worker.py`) repeats three steps:

1. **Claim** the oldest queued scan in one atomic statement and mark it `processing`:

   ```sql
   UPDATE scans SET status = 'processing', started_at = now(), attempts = attempts + 1
   WHERE id = (SELECT id FROM scans WHERE status = 'queued'
               ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED)
   RETURNING id
   ```

   `FOR UPDATE SKIP LOCKED` means two workers never take the same scan, and neither waits for the other.
2. **Convert** each report with the parsers, **with no database transaction open**. Today this takes milliseconds; later steps here will be slow LLM calls, and holding a transaction across them would block other work.
3. **Save** all findings and mark the scan `done` **in one transaction**: after a crash there is either everything or nothing.

### Why not a Redis queue (Taskiq / arq), as first planned?

| | Redis queue library | Postgres as the queue |
|---|---|---|
| Upload writes to | the database **and** Redis | the database only |
| "Saved but never queued" / "queued but not saved" | possible (the dual-write problem) | impossible: the row *is* the job |
| Job status | in two places | one place, already shown by the API |
| Extra dependency | yes | none |
| Windows development | arq's worker relies on Unix signal handling | works |
| Throughput | very high | thousands of jobs a minute: far beyond this project's needs |

Redis stays in the stack for what it is best at: rate limits, quotas and caches for the LLM router (week 4).

## Rules the worker follows

| Rule | Why |
|---|---|
| **At-least-once delivery, made harmless** | A scan can be processed twice (e.g. a crash after saving but before the status update is confirmed). Findings are unique per (scan, fingerprint) and inserted with `ON CONFLICT DO NOTHING`, so a repeat changes nothing. A test proves it |
| **Only claimed scans are processed** | `process_scan` leaves a scan alone unless it is `processing`, and the final update only applies while it still is |
| **A broken report fails the scan, not the worker** | Status `failed`, with a safe message such as `broken.json: could not be converted (KeyError)`: file name and error type only, never file contents. Retrying wouldn't help, so it isn't retried |
| **All or nothing per scan** | One broken report means no findings are stored for that scan, matching the upload's all-or-nothing rule |
| **Crashed workers are recovered** | A scan `processing` for more than 10 minutes goes back to `queued`. After 3 attempts it is marked `failed` ("gave up after 3 attempts"), so a scan that crashes workers can't loop forever. Checked every minute |
| **Unexpected errors don't kill the worker** | e.g. the database disappears mid-save: the error is logged, the scan stays `processing`, and recovery picks it up later |
| **Data the database refuses fails the scan permanently** | A `DataError` / `IntegrityError` on save would fail the same way on every retry, so the scan is marked `failed` with `could not save findings (<error type>)` |
| **No report contents in logs or error fields** | Scanner alerts can quote secrets (`Possible hardcoded password: '…'`). The engine uses `hide_parameters=True`, so SQLAlchemy never echoes saved values. Postgres can still quote the failing row in its own error detail, so the worker stores and logs **only error types**, never database error text |
| **NUL characters are removed** | Postgres text can't hold `\x00`. The `Finding` model strips it from every string, so a booby-trapped report can't make a scan fail forever |
| **Bulk inserts** | Findings are inserted 500 per statement, not one by one |
| **Polling every second when idle** | Simple and robust. Postgres `LISTEN/NOTIFY` could wake the worker instantly; not needed yet |

The 10-minute stale limit fits today's millisecond conversions. When slow LLM work arrives (week 5), the worker will need a heartbeat (a regularly updated timestamp) instead of a fixed limit.

## Database changes (migration 0002)

- `scans.attempts` (integer, default 0, never negative).
- A partial index `ix_scans_queue` on `created_at WHERE status = 'queued'`, so finding the next job stays fast however many finished scans pile up.

## New endpoint

`GET /api/v1/scans/{id}/findings`: a scan's findings, oldest first, with `limit` (1–500, default 100), `offset`, and filters `tool`, `kind` and `family`. The answer includes `total`, so clients can page. `404` for unknown scans; `422` for bad parameters.

## Running it

```bash
uv run python -m alert_triage worker          # keep running; Ctrl+C to stop
uv run python -m alert_triage worker --once   # process everything waiting, then stop
```

## Tests

`tests/test_worker.py` (16 tests, real Postgres):

- the oldest scan is claimed first, and nothing is claimed when the queue is empty;
- two workers never take the same scan (one holds a lock, the other skips it);
- a queued scan becomes `done` with exactly the expected findings;
- processing the same scan twice changes nothing;
- a broken report fails the scan with a safe message and stores nothing;
- unclaimed scans are left alone;
- stale scans are requeued, and given up after 3 attempts;
- end to end through the API: upload → worker → `done` → findings;
- findings pagination, filters and bad requests.
- NUL characters are removed; refused data fails the scan without quoting values; SQLAlchemy never echoes saved values; unexpected errors are logged by type only.

First real run: the 4-scanner `lets-be-bad-guys` upload became 62 findings and a 2-file upload became 30, each in under 0.1 s.
