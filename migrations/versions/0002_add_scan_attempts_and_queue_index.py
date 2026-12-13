"""add scan attempts and queue index

For the background worker (see docs/decisions/005-background-worker.md):
- scans.attempts counts how often a worker picked a scan up, so a scan that keeps
  crashing workers is given up instead of retried forever;
- a partial index on queued scans keeps "take the oldest waiting scan" fast.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-12 22:56:36.793049

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0002"
down_revision: str | Sequence[str] | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("scans", sa.Column("attempts", sa.Integer(), server_default="0", nullable=False))
    # Autogenerate doesn't detect CHECK constraints, so this one is written by hand.
    op.create_check_constraint(op.f("ck_scans_attempts_not_negative"), "scans", "attempts >= 0")
    op.create_index(
        "ix_scans_queue",
        "scans",
        ["created_at"],
        unique=False,
        postgresql_where=sa.text("status = 'queued'"),
    )


def downgrade() -> None:
    op.drop_index(
        "ix_scans_queue", table_name="scans", postgresql_where=sa.text("status = 'queued'")
    )
    op.drop_constraint(op.f("ck_scans_attempts_not_negative"), "scans", type_="check")
    op.drop_column("scans", "attempts")
