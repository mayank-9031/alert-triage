"""Shared test setup: a throw-away Postgres database built from the migrations.

The database (alert_triage_test) is created once per test run and dropped at the end.
Tests that need it are skipped when Postgres isn't running.
"""

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from alert_triage.api.deps import get_session
from alert_triage.api.main import app
from alert_triage.config import REPO_ROOT, get_settings
from alert_triage.db.session import make_engine

TEST_DB = "alert_triage_test"


@pytest.fixture(scope="session")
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

    # Same settings as the app (timeouts, hidden parameters), pointed at the test database.
    test_engine = make_engine(settings.database_url(database=TEST_DB))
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
def clean_db(engine):
    """For tests whose code commits for real: empty the tables afterwards."""
    yield engine
    with engine.begin() as conn:
        conn.execute(text("TRUNCATE scans CASCADE"))


@pytest.fixture
def client(clean_db):
    """The API, wired to the throw-away test database."""

    def test_session():
        with Session(clean_db) as session:
            yield session

    app.dependency_overrides[get_session] = test_session
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()
