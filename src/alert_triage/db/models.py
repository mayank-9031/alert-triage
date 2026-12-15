"""Database tables: scans, reports and findings (see decision 003).

    scans      one upload of scanner results for a project, with its processing status
    reports    the original scanner files of a scan, stored unchanged
    findings   every alert from those reports, in the common Finding format

The database repeats the most important rules of the `Finding` model as CHECK
constraints. If a bug in our code ever tries to save a broken row, Postgres refuses it.
"""

import uuid
from datetime import datetime
from enum import StrEnum

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    MetaData,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from alert_triage.findings import Confidence, Finding, Kind, Severity


class ScanStatus(StrEnum):
    QUEUED = "queued"  # uploaded, waiting for a worker
    PROCESSING = "processing"  # a worker is converting the reports
    DONE = "done"
    FAILED = "failed"


# Predictable constraint names, so migrations can refer to them.
NAMING_CONVENTION = {
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)


def one_of(column: str, values: list[str]) -> str:
    """SQL for 'column must be one of these values'."""
    quoted = ", ".join(f"'{v}'" for v in values)
    return f"{column} IN ({quoted})"


class Scan(Base):
    __tablename__ = "scans"

    # Random UUIDs, not 1, 2, 3...: an ID in a URL reveals nothing and can't be
    # guessed to reach someone else's scan.
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    project: Mapped[str] = mapped_column(String(200))
    root: Mapped[str] = mapped_column(String(500), default="", server_default="")
    status: Mapped[str] = mapped_column(
        String(20), default=ScanStatus.QUEUED.value, server_default=ScanStatus.QUEUED.value
    )
    error: Mapped[str | None] = mapped_column(Text)
    finding_count: Mapped[int | None] = mapped_column(Integer)
    # How many times a worker has picked this scan up. A scan that keeps crashing
    # workers is given up after a few attempts instead of looping forever.
    attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    # Identifies "the same upload": project + root + the set of report hashes.
    # Repeating an upload returns the existing scan (decision 006).
    upload_fingerprint: Mapped[str | None] = mapped_column(String(64))
    # Optional Idempotency-Key header sent by the client with the upload.
    idempotency_key: Mapped[str | None] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    reports: Mapped[list["Report"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True
    )

    __table_args__ = (
        CheckConstraint(one_of("status", [s.value for s in ScanStatus]), name="status_valid"),
        CheckConstraint("attempts >= 0", name="attempts_not_negative"),
        # The worker's "oldest waiting scan" query only reads queued rows; a partial
        # index keeps it fast however many finished scans pile up.
        Index("ix_scans_queue", "created_at", postgresql_where=text("status = 'queued'")),
        # At most one live scan per upload. Failed scans don't count, so an upload can
        # be retried after a failure. This also settles two identical uploads racing.
        Index(
            "uq_scans_upload_fingerprint",
            "upload_fingerprint",
            unique=True,
            postgresql_where=text("status <> 'failed' AND upload_fingerprint IS NOT NULL"),
        ),
        Index(
            "uq_scans_idempotency_key",
            "idempotency_key",
            unique=True,
            postgresql_where=text("idempotency_key IS NOT NULL"),
        ),
    )


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    scan_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), index=True
    )
    filename: Mapped[str] = mapped_column(String(255))
    tool: Mapped[str | None] = mapped_column(String(20))  # set once the report is recognised
    sha256: Mapped[str] = mapped_column(String(64))
    size_bytes: Mapped[int] = mapped_column(Integer)
    # The file exactly as uploaded. `deferred`: not loaded unless asked for, so listing
    # reports doesn't pull megabytes of JSON.
    content: Mapped[bytes] = mapped_column(LargeBinary, deferred=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    scan: Mapped[Scan] = relationship(back_populates="reports")

    __table_args__ = (
        UniqueConstraint("scan_id", "sha256"),  # the same file once per scan
        CheckConstraint("size_bytes >= 0", name="size_not_negative"),
        CheckConstraint("char_length(sha256) = 64", name="sha256_length"),
    )


class FindingRow(Base):
    """One stored alert. Mirrors `alert_triage.findings.Finding`."""

    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    report_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("reports.id", ondelete="CASCADE"), index=True
    )
    fingerprint: Mapped[str] = mapped_column(String(64))

    tool: Mapped[str] = mapped_column(String(20))
    tool_version: Mapped[str | None] = mapped_column(String(50))
    rule_id: Mapped[str] = mapped_column(String(300))
    kind: Mapped[str] = mapped_column(String(10))
    severity: Mapped[str] = mapped_column(String(10))
    confidence: Mapped[str | None] = mapped_column(String(10))
    message: Mapped[str] = mapped_column(Text)
    cwes: Mapped[list[str]] = mapped_column(ARRAY(String(20)), default=list, server_default="{}")
    family: Mapped[str] = mapped_column(String(50))

    file_path: Mapped[str | None] = mapped_column(String(1000))
    start_line: Mapped[int | None] = mapped_column(Integer)
    end_line: Mapped[int | None] = mapped_column(Integer)

    package_name: Mapped[str | None] = mapped_column(String(300))
    package_version: Mapped[str | None] = mapped_column(String(100))
    package_ecosystem: Mapped[str | None] = mapped_column(String(30))
    vuln_id: Mapped[str | None] = mapped_column(String(100))
    aliases: Mapped[list[str]] = mapped_column(
        ARRAY(String(100)), default=list, server_default="{}"
    )
    fixed_versions: Mapped[list[str]] = mapped_column(
        ARRAY(String(100)), default=list, server_default="{}"
    )

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        # The same alert can be stored only once per scan. This is what will make
        # re-processing a report safe (week 2, step 5).
        UniqueConstraint("scan_id", "fingerprint"),
        CheckConstraint(one_of("kind", [k.value for k in Kind]), name="kind_valid"),
        CheckConstraint(one_of("severity", [s.value for s in Severity]), name="severity_valid"),
        CheckConstraint(
            "confidence IS NULL OR " + one_of("confidence", [c.value for c in Confidence]),
            name="confidence_valid",
        ),
        CheckConstraint(
            "kind <> 'code' OR "
            "(file_path IS NOT NULL AND start_line >= 1 AND end_line >= start_line)",
            name="code_has_location",
        ),
        CheckConstraint(
            "kind <> 'package' OR "
            "(package_name IS NOT NULL AND package_version IS NOT NULL AND vuln_id IS NOT NULL)",
            name="package_has_identity",
        ),
    )

    @staticmethod
    def values_from(finding: Finding, scan_id: uuid.UUID, report_id: uuid.UUID) -> dict:
        """Column values for one finding, ready for a bulk INSERT."""
        data = finding.model_dump(exclude={"fingerprint"})
        for key in ("cwes", "aliases", "fixed_versions"):
            data[key] = list(data[key])
        for key in ("kind", "severity", "confidence"):
            data[key] = data[key].value if data[key] is not None else None
        return {
            "scan_id": scan_id,
            "report_id": report_id,
            "fingerprint": finding.fingerprint,
            **data,
        }

    @classmethod
    def from_finding(
        cls, finding: Finding, scan_id: uuid.UUID, report_id: uuid.UUID
    ) -> "FindingRow":
        return cls(**cls.values_from(finding, scan_id, report_id))

    def to_finding(self) -> Finding:
        fields = Finding.model_fields.keys()
        return Finding(**{name: getattr(self, name) for name in fields})
