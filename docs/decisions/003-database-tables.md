# 003: Database tables

- **Status:** Accepted
- **Date:** 2026-12-10

## The tables

```
scans ──< reports ──< findings
  one upload    the original      every alert, in the common
  + its status  scanner files     Finding format (decision 002)
```

| Table | One row is | Key columns |
|---|---|---|
| `scans` | One upload of scanner results for a project | `status` (queued → processing → done / failed), timestamps, `error` |
| `reports` | One scanner file in that upload, **stored exactly as received** | `filename`, `tool`, `sha256`, `content` |
| `findings` | One alert | everything from `Finding`, plus `fingerprint` |

## Decisions and why

| Decision | Why |
|---|---|
| **Keep the original report file** | When a converter improves, old scans can be re-converted. It's also the evidence trail: "where did this alert come from?" |
| **Random UUIDs for scans and reports**, not 1, 2, 3 | An ID in a URL can't be guessed to reach someone else's scan. Sequential IDs invite exactly the IDOR bug this project's detector looks for. Trade-off: random UUIDs index slightly worse than time-ordered ones (UUIDv7), which isn't available in Python 3.12's standard library |
| **Postgres CHECK constraints repeat the model's rules** (line ranges, required package fields, allowed values) | Defence in depth. The `Finding` model validates first, but if a bug ever writes rows another way, the database still refuses broken data |
| **Text columns + CHECK instead of Postgres ENUM types** | Adding a new value (e.g. a new severity) is a simple constraint change, not an `ALTER TYPE` |
| **`UNIQUE (scan_id, fingerprint)` on findings** | The same alert can exist only once per scan. This is what will make re-processing a report safe (step 5): a repeated insert is ignored instead of duplicated |
| **`UNIQUE (scan_id, sha256)` on reports** | The same file can't be attached to one scan twice |
| **Deleting a scan deletes its reports and findings** (`ON DELETE CASCADE`) | No orphaned rows |
| **`content` is loaded only when asked for** (`deferred`) | Listing reports doesn't pull megabytes of JSON |
| **Lists (CWEs, aliases) as Postgres arrays** | Small, always read together with the finding, and searchable with array operators |
| **Schema changes only through Alembic migrations** | Every change is versioned and reversible, like Django migrations. A test fails if a model changes without a migration |
| **Passwords as `SecretStr`, URL from `.env`** | Printing settings or the database URL shows `***`, never the password. `alembic.ini` contains no URL at all |
| **10-second connection timeout** | A database that can't be reached fails fast with a clear error, instead of hanging |

## A problem we hit: the database "disappearing"

On Windows, Docker runs inside WSL2 (Ubuntu). By default Windows **stops Ubuntu a few seconds after the last Windows command that used it ends**, even with containers running. So the database answered right after `docker compose up`, then stopped answering a minute later.

Fix: `instanceIdleTimeout=-1` in `%USERPROFILE%\.wslconfig`, so Ubuntu keeps running until `wsl --shutdown`. This is a setting on the developer's machine, not part of the repository.

## Tests

`tests/test_db.py` builds a throw-away database from the migrations and checks:

- all 4 scanners' findings survive a save-and-load round trip unchanged;
- the database refuses broken rows: backwards line ranges, package findings without a version, unknown statuses, and the same alert twice in one scan;
- deleting a scan removes its reports and findings;
- the models and the migrations match;
- the password never appears when settings are printed.
