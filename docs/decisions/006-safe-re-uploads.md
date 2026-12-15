# 006: Safe re-uploads

- **Status:** Accepted
- **Date:** 2026-12-13

## The problem

The same upload can arrive twice: a retry after a network timeout, a double click, a CI job re-run. Without protection, each copy creates a new scan, the worker converts it again, and the database fills with duplicate findings.

## Decision

**An upload is identified by its fingerprint:** a SHA-256 of `[project, root, sorted report hashes]`. The same project, root and files, in any order, give the same fingerprint.

| Situation | Answer |
|---|---|
| New upload | `202 Accepted`, a new scan |
| Same upload again, and its scan is queued, processing or done | `200 OK`, **the existing scan**, header `Idempotent-Replayed: true`, `Location` pointing to it. Nothing is written |
| Same upload again, but its scan **failed** | `202`, a new scan: failed uploads can be retried |
| Optional `Idempotency-Key` header, reused with the **same** files | `200`, the scan created with that key |
| `Idempotency-Key` reused with **different** files | `422`: "this Idempotency-Key was already used for a different upload" |

**Races** (two identical uploads at the same moment): a partial unique index allows only one live scan per fingerprint (`status <> 'failed'`) and one scan per key. The request that loses the race gets a unique-violation error, rolls back, and returns the winner's scan. A test simulates exactly this.

## Why both a fingerprint and a key?

| | Content fingerprint | `Idempotency-Key` header |
|---|---|---|
| Works without the client doing anything | ✅ | ❌ the client must send it |
| Detects "same key, different request" (a client bug) | ❌ | ✅ |
| Standard | common pattern | [IETF draft](https://datatracker.ietf.org/doc/draft-ietf-httpapi-idempotency-key-header/), used by Stripe and others |

Duplicates are blocked for every client by default; clients that send keys also get mismatch detection.

## Trade-offs

- **Uploading the same files again on purpose returns the old scan.** For this tool that is what you want: the same input gives the same findings. To force a fresh scan, change something real (e.g. re-run the scanners).
- **Keys never expire yet.** Fine at this scale; a cleanup job can be added if keys pile up.
- **Scans from before migration 0003 have no fingerprint** and are never matched.

## Database changes (migration 0003)

`scans.upload_fingerprint`, `scans.idempotency_key`, and two partial unique indexes: `uq_scans_upload_fingerprint` (live scans only) and `uq_scans_idempotency_key`.

## Tests

`tests/test_reuploads.py` (10 tests):

- the same upload twice returns the same scan and leaves the database unchanged;
- file order doesn't matter;
- a different project, root or file set is a new upload;
- a repeat after processing returns the finished scan;
- a failed scan can be uploaded again;
- a key reused with the same files works, and with different files is refused;
- malformed keys are refused;
- the simulated race creates one scan.
