"""Database tests against a real Postgres.

Each test run creates a fresh, throw-away database (alert_triage_test), builds it with
the Alembic migrations, and drops it at the end. Skipped when Postgres isn't running,
e.g. on a machine without Docker.
"""

import hashlib
import json
import uuid
from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from alert_triage.config import REPO_ROOT, get_settings
from alert_triage.db.models import Base, FindingRow, Report, Scan, ScanStatus
from alert_triage.findings import Kind
from alert_triage.parsers import parse_report

TEST_DB = "alert_triage_test"
FIXTURES = Path(__file__).parent / "fixtures"
ROOT = "datasets/sources/lets-be-bad-guys"


@pytest.fixture(scope="module")
def engine():
    settings = get_settings()
    admin = create_engine(
        settings.database_url(database="postgres"),
        isolation_level="AUTOCOMMIT",
        connect_args={"connect_timeout": 5},
    )
    try:
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{TEST_DB}" WITH (FORCE)'))
            conn.execute(text(f'CREATE DATABASE "{TEST_DB}"'))
    except OperationalError:
        admin.dispose()
        pytest.skip("Postgres is not running (start it with: docker compose up -d)")

    test_engine = create_engine(settings.database_url(database=TEST_DB))
    alembic_cfg = Config(str(REPO_ROOT / "alembic.ini"))
    with test_engine.begin() as conn:
        alembic_cfg.attributes["connection"] = conn
        command.upgrade(alembic_cfg, "head")

    yield test_engine

    test_engine.dispose()
    with admin.connect() as conn:
        conn.execute(text(f'DROP DATABASE IF EXISTS "{TEST_DB}" WITH (FORCE)'))
    admin.dispose()


@pytest.fixture
def session(engine):
    """A session whose changes are rolled back after each test."""
    with engine.connect() as conn:
        outer = conn.begin()
        with Session(bind=conn, join_transaction_mode="create_savepoint") as s:
            yield s
        outer.rollback()


def add_scan_with_report(session, fixture: str = "bandit") -> tuple[Scan, Report, list]:
    content = (FIXTURES / f"{fixture}.json").read_bytes()
    scan = Scan(project="lets-be-bad-guys", root=ROOT)
    report = Report(
        scan=scan,
        filename=f"{fixture}.json",
        tool=fixture,
        sha256=hashlib.sha256(content).hexdigest(),
        size_bytes=len(content),
        content=content,
    )
    session.add_all([scan, report])
    session.flush()
    findings = parse_report(json.loads(content), root=ROOT)
    return scan, report, findings


def test_migration_creates_the_three_tables(engine):
    tables = set(inspect(engine).get_table_names())
    assert {"scans", "reports", "findings"} <= tables


def test_models_and_migrations_match(engine):
    # If someone changes a model but forgets to write a migration, this fails.
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert diff == []


def test_new_scan_starts_queued_with_random_id(session):
    scan, _, _ = add_scan_with_report(session)
    assert scan.status == ScanStatus.QUEUED
    assert isinstance(scan.id, uuid.UUID)
    assert scan.created_at is not None


@pytest.mark.parametrize("fixture", ["bandit", "semgrep", "trivy", "grype"])
def test_findings_survive_a_round_trip(session, fixture):
    scan, report, findings = add_scan_with_report(session, fixture)
    session.add_all(FindingRow.from_finding(f, scan.id, report.id) for f in findings)
    session.flush()
    session.expire_all()

    rows = session.scalars(select(FindingRow).where(FindingRow.scan_id == scan.id)).all()
    assert sorted(r.to_finding().fingerprint for r in rows) == sorted(f.fingerprint for f in findings)
    assert {r.to_finding() for r in rows} == set(findings)


def test_report_content_is_stored_unchanged(session):
    scan, report, _ = add_scan_with_report(session)
    session.expire_all()
    stored = session.get(Report, report.id)
    assert stored.content == (FIXTURES / "bandit.json").read_bytes()
    assert hashlib.sha256(stored.content).hexdigest() == stored.sha256


def test_same_alert_cannot_be_stored_twice_in_a_scan(session):
    scan, report, findings = add_scan_with_report(session)
    session.add(FindingRow.from_finding(findings[0], scan.id, report.id))
    session.flush()
    session.add(FindingRow.from_finding(findings[0], scan.id, report.id))
    with pytest.raises(IntegrityError, match="uq_findings_scan_id_fingerprint"):
        session.flush()


def test_database_rejects_a_backwards_line_range(session):
    # The Finding model already refuses this. The database refuses it too, in case
    # a bug ever writes rows without going through the model.
    scan, report, findings = add_scan_with_report(session)
    row = FindingRow.from_finding(findings[0], scan.id, report.id)
    row.start_line, row.end_line = 80, 68
    session.add(row)
    with pytest.raises(IntegrityError, match="ck_findings_code_has_location"):
        session.flush()


def test_database_rejects_a_package_finding_without_version(session):
    scan, report, findings = add_scan_with_report(session, "trivy")
    row = FindingRow.from_finding(findings[0], scan.id, report.id)
    assert row.kind == Kind.PACKAGE.value
    row.package_version = None
    session.add(row)
    with pytest.raises(IntegrityError, match="ck_findings_package_has_identity"):
        session.flush()


def test_database_rejects_an_unknown_status(session):
    scan, _, _ = add_scan_with_report(session)
    scan.status = "almost-done"
    with pytest.raises(IntegrityError, match="ck_scans_status_valid"):
        session.flush()


def test_deleting_a_scan_deletes_its_reports_and_findings(session):
    scan, report, findings = add_scan_with_report(session)
    session.add_all(FindingRow.from_finding(f, scan.id, report.id) for f in findings)
    session.flush()

    scan_id = scan.id
    session.execute(text("DELETE FROM scans WHERE id = :id"), {"id": scan_id})
    session.expire_all()
    assert session.scalar(select(Report).where(Report.scan_id == scan_id)) is None
    assert session.scalar(select(FindingRow).where(FindingRow.scan_id == scan_id)) is None


def test_password_is_never_shown_when_printing_settings():
    settings = get_settings()
    secret = settings.postgres_password.get_secret_value()
    assert secret not in repr(settings)
    assert secret not in str(settings.database_url())
