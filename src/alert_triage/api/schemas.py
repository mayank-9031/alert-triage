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


class HealthOut(BaseModel):
    status: str
    database: str
