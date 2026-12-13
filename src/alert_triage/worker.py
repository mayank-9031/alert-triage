"""The background worker: turns queued scans into findings.

Postgres is the queue (see decision 005). A scan with status "queued" is a waiting job.
The worker repeatedly:

1. **claims** the oldest queued scan in one atomic statement (`FOR UPDATE SKIP LOCKED`,
   so several workers never take the same scan) and marks it "processing";
2. **converts** every report of that scan with the parsers, with no transaction open;
3. **saves** all findings and marks the scan "done", in one transaction, so a crash
   leaves either everything or nothing.

Delivery is at least once: a scan can be processed twice (e.g. after a crash). That is
harmless, because findings are unique per (scan, fingerprint) and inserted with
ON CONFLICT DO NOTHING.

    uv run python -m alert_triage worker          # keep running; Ctrl+C to stop
    uv run python -m alert_triage worker --once   # process what is waiting, then stop
"""

import json
import logging
import time
import uuid
from datetime import timedelta

from sqlalchemy import Engine, func, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import DataError, IntegrityError
from sqlalchemy.orm import Session

from alert_triage.db.models import FindingRow, Report, Scan, ScanStatus
from alert_triage.db.session import make_engine
from alert_triage.parsers import parse_report

log = logging.getLogger("alert_triage.worker")

MAX_ATTEMPTS = 3  # a scan that crashed the worker this often is marked failed
STALE_AFTER = timedelta(minutes=10)  # "processing" for longer means its worker died
POLL_SECONDS = 1.0  # how long to wait when nothing is queued
RECOVER_EVERY_SECONDS = 60
INSERT_BATCH = 500  # findings per INSERT statement

CLAIM_SQL = text(
    """
    UPDATE scans
    SET status = 'processing', started_at = now(), finished_at = NULL, error = NULL,
        attempts = attempts + 1
    WHERE id = (
        SELECT id FROM scans
        WHERE status = 'queued'
        ORDER BY created_at
        LIMIT 1
        FOR UPDATE SKIP LOCKED
    )
    RETURNING id
    """
)


class ConversionError(Exception):
    """A report could not be turned into findings. Retrying won't help."""


def claim_next_scan(engine: Engine) -> uuid.UUID | None:
    """Take the oldest queued scan and mark it processing. None if nothing is waiting."""
    with engine.begin() as conn:
        return conn.execute(CLAIM_SQL).scalar_one_or_none()


def process_scan(engine: Engine, scan_id: uuid.UUID) -> str:
    """Convert a claimed scan's reports into findings. Returns the scan's final status."""
    # 1. Read what we need in a short transaction.
    with Session(engine) as session:
        scan = session.get(Scan, scan_id)
        if scan is None:
            log.warning("scan %s no longer exists", scan_id)
            return "missing"
        if scan.status != ScanStatus.PROCESSING:
            return scan.status  # not claimed (or already finished): leave it alone
        root = scan.root
        reports = session.execute(
            select(Report.id, Report.filename, Report.tool, Report.content)
            .where(Report.scan_id == scan_id)
            .order_by(Report.created_at, Report.id)
        ).all()

    # 2. Convert with no transaction open (later steps here will be slow LLM calls).
    try:
        rows = _convert(reports, scan_id, root)
    except ConversionError as exc:
        _mark_failed(engine, scan_id, str(exc))
        return ScanStatus.FAILED

    # 3. Save everything and finish the scan atomically.
    try:
        _save(engine, scan_id, rows)
    except (DataError, IntegrityError) as exc:
        # The database refused the data itself: retrying would fail the same way.
        # Only the error type is recorded, never the values (they can quote secrets).
        _mark_failed(engine, scan_id, f"could not save findings ({type(exc.orig).__name__})")
        return ScanStatus.FAILED
    return ScanStatus.DONE


def _save(engine: Engine, scan_id: uuid.UUID, rows: list[dict]) -> None:
    with Session(engine) as session, session.begin():
        for start in range(0, len(rows), INSERT_BATCH):
            batch = rows[start : start + INSERT_BATCH]
            session.execute(
                insert(FindingRow)
                .values(batch)
                .on_conflict_do_nothing(index_elements=["scan_id", "fingerprint"])
            )
        count = session.scalar(
            select(func.count()).select_from(FindingRow).where(FindingRow.scan_id == scan_id)
        )
        session.execute(
            update(Scan)
            .where(Scan.id == scan_id, Scan.status == ScanStatus.PROCESSING)
            .values(status=ScanStatus.DONE, finding_count=count, finished_at=func.now())
        )


def _convert(reports, scan_id: uuid.UUID, root: str) -> list[dict]:
    rows: list[dict] = []
    for report_id, filename, tool, content in reports:
        try:
            findings = parse_report(json.loads(content), root=root, tool=tool)
        except Exception as exc:
            # Keep the message safe: file name and error type only, never file contents.
            raise ConversionError(
                f"{filename}: could not be converted ({type(exc).__name__})"
            ) from exc
        rows.extend(FindingRow.values_from(f, scan_id, report_id) for f in findings)
    return rows


def _mark_failed(engine: Engine, scan_id: uuid.UUID, message: str) -> None:
    with engine.begin() as conn:
        conn.execute(
            update(Scan)
            .where(Scan.id == scan_id, Scan.status == ScanStatus.PROCESSING)
            .values(status=ScanStatus.FAILED, error=message[:500], finished_at=func.now())
        )


GIVE_UP_SQL = text(
    """
    UPDATE scans
    SET status = 'failed', finished_at = now(),
        error = 'gave up after ' || attempts || ' attempts'
    WHERE status = 'processing'
      AND started_at < now() - make_interval(secs => :secs)
      AND attempts >= :max
    """
)

REQUEUE_SQL = text(
    """
    UPDATE scans
    SET status = 'queued'
    WHERE status = 'processing'
      AND started_at < now() - make_interval(secs => :secs)
      AND attempts < :max
    """
)


def recover_stale_scans(engine: Engine, stale_after: timedelta = STALE_AFTER) -> tuple[int, int]:
    """Scans stuck in "processing" (their worker died) go back to the queue, or are
    marked failed after MAX_ATTEMPTS. Returns (requeued, failed)."""
    params = {"secs": stale_after.total_seconds(), "max": MAX_ATTEMPTS}
    with engine.begin() as conn:
        failed = conn.execute(GIVE_UP_SQL, params).rowcount
        requeued = conn.execute(REQUEUE_SQL, params).rowcount
    if requeued or failed:
        log.warning("recovered stale scans: %d requeued, %d failed", requeued, failed)
    return requeued, failed


def run_worker(
    engine: Engine | None = None, *, once: bool = False, poll_seconds: float = POLL_SECONDS
) -> int:
    """Process queued scans until stopped (or, with once=True, until none are left).
    Returns how many scans were processed."""
    engine = engine or make_engine()
    processed = 0
    last_recovery = float("-inf")
    log.info("worker started%s", " (once)" if once else "")
    try:
        while True:
            if time.monotonic() - last_recovery >= RECOVER_EVERY_SECONDS:
                recover_stale_scans(engine)
                last_recovery = time.monotonic()
            scan_id = claim_next_scan(engine)
            if scan_id is None:
                if once:
                    break
                time.sleep(poll_seconds)
                continue
            try:
                status = process_scan(engine, scan_id)
                log.info("scan %s: %s", scan_id, status)
            except Exception as exc:
                # e.g. the database went away mid-save. The scan stays "processing" and
                # is picked up again by recover_stale_scans. Only the error type is
                # logged: database error text can quote the row being saved, and
                # scanner alerts can quote secrets.
                log.error("scan %s: unexpected %s, will be retried", scan_id, type(exc).__name__)
            processed += 1
    except KeyboardInterrupt:
        log.info("stopping on Ctrl+C")
    log.info("worker stopped after %d scan(s)", processed)
    return processed
