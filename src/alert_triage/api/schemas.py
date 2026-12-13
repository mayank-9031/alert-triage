"""The shape of the JSON the API sends back."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    filename: str
    tool: str | None
    size_bytes: int
    sha256: str


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project: str
    root: str
    status: str
    finding_count: int | None
    error: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    reports: list[ReportOut]


class FindingOut(BaseModel):
    """One alert, in the common format (see decision 002)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    report_id: uuid.UUID
    fingerprint: str
    tool: str
    tool_version: str | None
    rule_id: str
    kind: str
    severity: str
    confidence: str | None
    message: str
    cwes: list[str]
    family: str
    file_path: str | None
    start_line: int | None
    end_line: int | None
    package_name: str | None
    package_version: str | None
    package_ecosystem: str | None
    vuln_id: str | None
    aliases: list[str]
    fixed_versions: list[str]


class FindingPage(BaseModel):
    """One page of a scan's findings. `total` counts all matches, not just this page."""

    total: int
    limit: int
    offset: int
    items: list[FindingOut]


class HealthOut(BaseModel):
    status: str
    database: str
