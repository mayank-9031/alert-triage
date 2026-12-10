"""Shared test setup: a throw-away Postgres database built from the migrations.

The database (alert_triage_test) is created once per test run and dropped at the end.
Tests that need it are skipped when Postgres isn't running.
"""

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError

from alert_triage.config import REPO_ROOT, get_settings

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
