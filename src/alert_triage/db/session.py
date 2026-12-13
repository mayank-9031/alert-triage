from sqlalchemy import Engine, create_engine
from sqlalchemy.engine import URL

from alert_triage.config import get_settings

CONNECT_TIMEOUT_SECONDS = 10


def make_engine(url: URL | str | None = None) -> Engine:
    """A connection pool to Postgres.

    - `connect_timeout`: fail after 10 seconds with a clear error instead of hanging
      when the database can't be reached.
    - `pool_pre_ping`: drop dead connections, e.g. after the database container restarts.
    - `hide_parameters`: database errors and logs never show the values being saved.
      Scanner alerts can quote secrets ("Possible hardcoded password: '...'"), and
      error messages end up in log files.
    """
    return create_engine(
        url or get_settings().database_url(),
        pool_pre_ping=True,
        hide_parameters=True,
        connect_args={"connect_timeout": CONNECT_TIMEOUT_SECONDS},
    )
