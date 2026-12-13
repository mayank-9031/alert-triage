"""Tests for the background worker and the findings endpoint (real Postgres, see conftest.py)."""

import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from alert_triage import worker
from alert_triage.db.models import FindingRow, Report, Scan, ScanStatus
from alert_triage.parsers import parse_report
from alert_triage.worker import claim_next_scan, process_scan, recover_stale_scans, run_worker

FIXTURES = Path(__file__).parent / "fixtures"
ROOT = "datasets/sources/lets-be-bad-guys"
SCANS = "/api/v1/scans"


def add_scan(engine, *reports: str | tuple[str, bytes, str], age_minutes: int = 0, **fields):
    """Store a scan with reports. A report is a fixture name, or (filename, content, tool)."""
    created = datetime.now(UTC) - timedelta(minutes=age_minutes)
    with Session(engine) as s:
        scan = Scan(project="shop-app", root=ROOT, created_at=created, **fields)
        for r in reports:
            if isinstance(r, str):
                r = (f"{r}.json", (FIXTURES / f"{r}.json").read_bytes(), r)
            name, content, tool = r
            sha = hashlib.sha256(content).hexdigest()
            scan.reports.append(
                Report(
                    filename=name, tool=tool, sha256=sha, size_bytes=len(content), content=content
                )
            )
        s.add(scan)
        s.commit()
        return scan.id


def get_scan(engine, scan_id) -> Scan:
    with Session(engine) as s:
        return s.get(Scan, scan_id)


def stored_fingerprints(engine, scan_id) -> list[str]:
    with Session(engine) as s:
        rows = s.scalars(select(FindingRow.fingerprint).where(FindingRow.scan_id == scan_id))
        return sorted(rows)


def expected_fingerprints(*fixtures: str) -> list[str]:
    found = []
    for name in fixtures:
        report = json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
        found += [f.fingerprint for f in parse_report(report, root=ROOT)]
    return sorted(found)


def test_claim_takes_the_oldest_queued_scan(clean_db):
    newer = add_scan(clean_db, "bandit", age_minutes=1)
    older = add_scan(clean_db, "trivy", age_minutes=5)

    assert claim_next_scan(clean_db) == older
    scan = get_scan(clean_db, older)
    assert scan.status == ScanStatus.PROCESSING
    assert scan.attempts == 1
    assert scan.started_at is not None

    assert claim_next_scan(clean_db) == newer
    assert claim_next_scan(clean_db) is None  # nothing left


def test_two_workers_never_take_the_same_scan(clean_db):
    first = add_scan(clean_db, "bandit", age_minutes=5)
    second = add_scan(clean_db, "trivy", age_minutes=1)
    # Another worker holds the oldest scan locked (in the middle of claiming it).
    with clean_db.connect() as other_worker:
        tx = other_worker.begin()
        other_worker.execute(text("SELECT id FROM scans WHERE id = :id FOR UPDATE"), {"id": first})
        # SKIP LOCKED: we don't wait for it, we take the next one.
        assert claim_next_scan(clean_db) == second
        tx.rollback()


def test_worker_turns_a_queued_scan_into_findings(clean_db):
    scan_id = add_scan(clean_db, "bandit", "trivy")

    assert run_worker(clean_db, once=True) == 1

    scan = get_scan(clean_db, scan_id)
    assert scan.status == ScanStatus.DONE
    assert scan.finding_count == 5  # 3 from Bandit + 2 from Trivy
    assert scan.error is None
    assert scan.started_at <= scan.finished_at
    assert stored_fingerprints(clean_db, scan_id) == expected_fingerprints("bandit", "trivy")


def test_processing_a_scan_twice_changes_nothing(clean_db):
    # At-least-once delivery: after a crash, the same scan can be processed again.
    scan_id = add_scan(clean_db, "bandit", "semgrep", "trivy", "grype")
    run_worker(clean_db, once=True)
    before = stored_fingerprints(clean_db, scan_id)

    with clean_db.begin() as conn:
        conn.execute(text("UPDATE scans SET status = 'processing' WHERE id = :id"), {"id": scan_id})
    assert process_scan(clean_db, scan_id) == ScanStatus.DONE

    assert stored_fingerprints(clean_db, scan_id) == before
    assert get_scan(clean_db, scan_id).finding_count == len(before) == 9


def test_a_report_that_cannot_be_converted_fails_the_scan_safely(clean_db):
    broken = json.dumps(
        {"errors": [], "generated_at": "", "metrics": {}, "results": [{"secret": "hunter2"}]}
    ).encode()
    scan_id = add_scan(clean_db, "trivy", ("broken.json", broken, "bandit"))

    run_worker(clean_db, once=True)

    scan = get_scan(clean_db, scan_id)
    assert scan.status == ScanStatus.FAILED
    assert scan.error == "broken.json: could not be converted (KeyError)"
    assert "hunter2" not in scan.error  # file contents never leak into the message
    assert scan.finished_at is not None
    assert stored_fingerprints(clean_db, scan_id) == []  # all or nothing


def test_only_claimed_scans_are_processed(clean_db):
    scan_id = add_scan(clean_db, "bandit")
    assert process_scan(clean_db, scan_id) == ScanStatus.QUEUED
    assert stored_fingerprints(clean_db, scan_id) == []
    assert process_scan(clean_db, uuid.uuid4()) == "missing"


def test_stale_scans_are_requeued_and_eventually_given_up(clean_db):
    hour_ago = datetime.now(UTC) - timedelta(hours=1)
    retry = add_scan(clean_db, "bandit", status="processing", started_at=hour_ago, attempts=1)
    give_up = add_scan(clean_db, "trivy", status="processing", started_at=hour_ago, attempts=3)
    busy = add_scan(
        clean_db, "grype", status="processing", started_at=datetime.now(UTC), attempts=1
    )

    assert recover_stale_scans(clean_db) == (1, 1)

    assert get_scan(clean_db, retry).status == ScanStatus.QUEUED
    gave_up = get_scan(clean_db, give_up)
    assert gave_up.status == ScanStatus.FAILED
    assert gave_up.error == "gave up after 3 attempts"
    assert get_scan(clean_db, busy).status == ScanStatus.PROCESSING  # still being worked on


def upload(client, *fixtures: str) -> str:
    files = [
        ("files", (f"{n}.json", (FIXTURES / f"{n}.json").read_bytes(), "application/json"))
        for n in fixtures
    ]
    response = client.post(SCANS, data={"project": "shop-app", "root": ROOT}, files=files)
    assert response.status_code == 202
    return response.json()["id"]


def test_upload_then_worker_end_to_end(client, clean_db):
    scan_id = upload(client, "bandit", "trivy")
    assert client.get(f"{SCANS}/{scan_id}").json()["status"] == "queued"
    assert client.get(f"{SCANS}/{scan_id}/findings").json()["total"] == 0

    run_worker(clean_db, once=True)

    scan = client.get(f"{SCANS}/{scan_id}").json()
    assert scan["status"] == "done"
    assert scan["finding_count"] == 5
    assert scan["started_at"] is not None and scan["finished_at"] is not None
    assert client.get(f"{SCANS}/{scan_id}/findings").json()["total"] == 5


def test_findings_endpoint_pages_and_filters(client, clean_db):
    scan_id = upload(client, "bandit", "trivy")
    run_worker(clean_db, once=True)
    url = f"{SCANS}/{scan_id}/findings"

    page = client.get(url, params={"limit": 2}).json()
    assert (page["total"], page["limit"], page["offset"], len(page["items"])) == (5, 2, 0, 2)
    rest = client.get(url, params={"limit": 2, "offset": 2}).json()["items"]
    assert {i["id"] for i in page["items"]}.isdisjoint(i["id"] for i in rest)

    assert client.get(url, params={"tool": "trivy"}).json()["total"] == 2
    assert client.get(url, params={"kind": "code"}).json()["total"] == 3
    only = client.get(url, params={"family": "code_injection"}).json()
    assert only["total"] == 1
    assert only["items"][0]["rule_id"] == "B102"


def test_findings_endpoint_rejects_bad_requests(client):
    assert client.get(f"{SCANS}/{uuid.uuid4()}/findings").status_code == 404
    scan_id = upload(client, "bandit")
    url = f"{SCANS}/{scan_id}/findings"
    assert client.get(url, params={"limit": 501}).status_code == 422
    assert client.get(url, params={"offset": -1}).status_code == 422
    assert client.get(url, params={"tool": "nmap"}).status_code == 422
    assert client.get(url, params={"kind": "other"}).status_code == 422


def bandit_report(issue_text: str) -> bytes:
    return json.dumps(
        {
            "errors": [],
            "generated_at": "",
            "metrics": {},
            "results": [
                {
                    "filename": "app/settings.py",
                    "line_number": 3,
                    "test_id": "B105",
                    "test_name": "hardcoded_password_string",
                    "issue_severity": "LOW",
                    "issue_confidence": "MEDIUM",
                    "issue_cwe": {"id": 259},
                    "issue_text": issue_text,
                }
            ],
        }
    ).encode()


def test_nul_characters_in_a_report_are_removed_not_fatal(clean_db):
    # Postgres text can't hold NUL characters; an untrusted report containing one
    # must not make the scan fail forever.
    report = ("nul.json", bandit_report("Possible hardcoded password: 'a\x00b'"), "bandit")
    scan_id = add_scan(clean_db, report)

    run_worker(clean_db, once=True)

    assert get_scan(clean_db, scan_id).status == ScanStatus.DONE
    with Session(clean_db) as s:
        message = s.scalar(select(FindingRow.message).where(FindingRow.scan_id == scan_id))
    assert message == "Possible hardcoded password: 'ab'"


def test_data_the_database_refuses_fails_the_scan_without_leaking_values(clean_db, monkeypatch):
    secret_report = (
        "secret.json",
        bandit_report("Possible hardcoded password: 'hunter2'"),
        "bandit",
    )
    scan_id = add_scan(clean_db, secret_report)
    original = FindingRow.values_from

    def broken_values(finding, scan_id, report_id):
        values = original(finding, scan_id, report_id)
        values["severity"] = "super-high"  # violates a CHECK constraint
        return values

    monkeypatch.setattr(worker.FindingRow, "values_from", staticmethod(broken_values))

    assert process_scan(clean_db, claim_next_scan(clean_db)) == ScanStatus.FAILED
    scan = get_scan(clean_db, scan_id)
    assert scan.error == "could not save findings (CheckViolation)"
    assert "hunter2" not in scan.error
    assert stored_fingerprints(clean_db, scan_id) == []


def test_sqlalchemy_never_echoes_the_values_being_saved(clean_db):
    # hide_parameters=True: SQLAlchemy's own error text omits the bound values.
    # (Postgres may still quote the failing row in its DETAIL line, which is why the
    # worker never stores or logs database error text, only its type.)
    scan_id = add_scan(clean_db, "bandit")
    with Session(clean_db) as s:
        report_id = s.scalar(select(Report.id).where(Report.scan_id == scan_id))
        s.add(
            FindingRow(
                scan_id=scan_id,
                report_id=report_id,
                fingerprint="f" * 64,
                tool="bandit",
                rule_id="B105",
                kind="code",
                severity="super-high",
                message="password 'hunter2'",
                family="hardcoded_secret",
                file_path="a.py",
                start_line=1,
                end_line=1,
            )
        )
        try:
            s.flush()
        except IntegrityError as exc:
            error = str(exc)
        else:
            raise AssertionError("the database accepted an invalid severity")
    assert "[SQL parameters hidden due to hide_parameters=True]" in error


def test_unexpected_errors_are_logged_without_their_message(clean_db, monkeypatch, caplog):
    add_scan(clean_db, "bandit")

    def explode(engine, scan_id):
        raise RuntimeError("row contains password 'hunter2'")

    monkeypatch.setattr(worker, "process_scan", explode)
    with caplog.at_level("ERROR", logger="alert_triage.worker"):
        run_worker(clean_db, once=True)

    assert "unexpected RuntimeError" in caplog.text
    assert "hunter2" not in caplog.text
