"""Shared pieces that API endpoints ask for, such as a database session."""

from collections.abc import Iterator
from functools import lru_cache

from sqlalchemy import Engine
from sqlalchemy.orm import Session

from alert_triage.db.session import make_engine


@lru_cache
def get_engine() -> Engine:
    """One connection pool for the whole app, created on first use."""
    return make_engine()


def get_session() -> Iterator[Session]:
    """A database session for one request, closed when the request ends.
    Tests replace this to point at their throw-away database."""
    with Session(get_engine()) as session:
        yield session
