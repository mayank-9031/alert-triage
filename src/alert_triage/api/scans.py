"""Endpoints for uploading scanner reports and checking on a scan.

    POST /api/v1/scans                 upload 1-10 scanner report files -> 202 + the new scan
    GET  /api/v1/scans/{id}            the scan's status and its files
    GET  /api/v1/scans/{id}/findings   the scan's alerts, one page at a time

The upload only *stores* the files and answers straight away with status "queued".
Turning the files into findings is the background worker's job (alert_triage.worker),
so nobody waits for it during the request.
"""

import hashlib
import json
import uuid
from typing import Annotated, Literal

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    Header,
    HTTPException,
    Query,
    Response,
    UploadFile,
    status,
)
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from alert_triage.api.deps import get_session
from alert_triage.api.schemas import FindingPage, ScanOut
from alert_triage.db.models import FindingRow, Report, Scan, ScanStatus
from alert_triage.findings import Kind
from alert_triage.parsers import UnknownReportError, detect_tool

router = APIRouter(prefix="/api/v1/scans", tags=["scans"])

MAX_FILES = 10
MAX_FILE_BYTES = 20 * 1024 * 1024  # 20 MB: far above a normal scanner report
PROJECT_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]*$"


def _safe_filename(name: str | None) -> str:
    """Keep only the last part of a name like '../../etc/passwd' or 'C:\\x\\bandit.json'."""
    base = (name or "").replace("\\", "/").rsplit("/", 1)[-1].strip()
    return base[:255] or "report.json"


def _read_limited(upload: UploadFile, name: str) -> bytes:
    """Read the file, refusing anything bigger than MAX_FILE_BYTES."""
    content = upload.file.read(MAX_FILE_BYTES + 1)
    if len(content) > MAX_FILE_BYTES:
        raise HTTPException(
            status.HTTP_413_CONTENT_TOO_LARGE,
            f"{name}: larger than {MAX_FILE_BYTES // (1024 * 1024)} MB",
        )
    return content


def _check_report(content: bytes, name: str) -> str:
    """Make sure the file is a report we understand. Returns the scanner's name."""
    # "from None": the client gets a clear message; the parser's internal error is not
    # chained onto it, because it is expected and says nothing useful about our code.
    try:
        report = json.loads(content)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"{name}: not a valid JSON file"
        ) from None
    try:
        return detect_tool(report)
    except UnknownReportError:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            f"{name}: not a Bandit, Semgrep, Trivy or Grype JSON report",
        ) from None


@router.post(
    "",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=ScanOut,
    summary="Upload scanner reports",
)
def create_scan(
    response: Response,
    session: Annotated[Session, Depends(get_session)],
    project: Annotated[
        str,
        Form(
            min_length=1,
            max_length=200,
            pattern=PROJECT_PATTERN,
            description="Name of the codebase these reports are about. "
            "Letters, numbers, dot, underscore and dash only.",
            examples=["shop-app"],
        ),
    ],
    files: Annotated[
        list[UploadFile],
        File(
            description="1 to 10 scanner reports (.json) made by Bandit, Semgrep, Trivy or Grype.",
            # OpenAPI 3.1 marks files with contentMediaType, which Swagger UI does not
            # turn into a file picker for a list of files. "format: binary" makes it do so.
            json_schema_extra={
                "items": {
                    "type": "string",
                    "format": "binary",
                    "contentMediaType": "application/octet-stream",
                }
            },
        ),
    ],
    root: Annotated[
        str,
        Form(
            max_length=500,
            description="Optional. The folder path the scanners were run on, e.g. "
            "datasets/sources/shop-app. It is cut from the front of file paths in the "
            "alerts. Leave empty if unsure.",
            examples=[""],
        ),
    ] = "",
    idempotency_key: Annotated[
        str | None,
        Header(
            alias="Idempotency-Key",
            max_length=255,
            pattern=r"^[\x21-\x7e]+$",
            description="Optional. A unique value per upload; resending the same key with "
            "the same files returns the same scan.",
        ),
    ] = None,
) -> Scan:
    """Upload scanner reports for one project.

    Answers at once with the new scan (202) and status "queued"; the reports are
    processed in the background. Every file is checked before anything is saved: if
    one file is bad, nothing is stored.

    Sending the same upload again (same project, root and files, in any order) returns
    the existing scan with 200 and the header `Idempotent-Replayed: true`, unless that
    scan failed. Reusing an Idempotency-Key with different files is refused (422).
    """
    if len(files) > MAX_FILES:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"at most {MAX_FILES} files per upload"
        )

    reports: list[Report] = []
    seen: set[str] = set()
    for upload in files:
        name = _safe_filename(upload.filename)
        content = _read_limited(upload, name)
        tool = _check_report(content, name)
        digest = hashlib.sha256(content).hexdigest()
        if digest in seen:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT, f"{name}: the same file was attached twice"
            )
        seen.add(digest)
        reports.append(
            Report(
                filename=name, tool=tool, sha256=digest, size_bytes=len(content), content=content
            )
        )

    fingerprint = upload_fingerprint(project, root, seen)
    existing = _find_existing(session, fingerprint, idempotency_key)
    if existing is None:
        scan = Scan(
            project=project,
            root=root,
            reports=reports,
            upload_fingerprint=fingerprint,
            idempotency_key=idempotency_key,
        )
        session.add(scan)
        try:
            session.commit()
        except IntegrityError:
            # An identical upload committed a moment before us: use its scan.
            session.rollback()
            existing = _find_existing(session, fingerprint, idempotency_key)
            if existing is None:
                raise
        else:
            session.refresh(scan)
            response.headers["Location"] = f"/api/v1/scans/{scan.id}"
            return scan

    response.status_code = status.HTTP_200_OK
    response.headers["Idempotent-Replayed"] = "true"
    response.headers["Location"] = f"/api/v1/scans/{existing.id}"
    return existing


def upload_fingerprint(project: str, root: str, report_hashes: set[str]) -> str:
    """Same project, same root and the same set of files (in any order) = same upload."""
    key = json.dumps([project, root, sorted(report_hashes)])
    return hashlib.sha256(key.encode()).hexdigest()


def _find_existing(session: Session, fingerprint: str, idempotency_key: str | None) -> Scan | None:
    if idempotency_key is not None:
        by_key = session.scalar(select(Scan).where(Scan.idempotency_key == idempotency_key))
        if by_key is not None:
            if by_key.upload_fingerprint != fingerprint:
                raise HTTPException(
                    status.HTTP_422_UNPROCESSABLE_CONTENT,
                    "this Idempotency-Key was already used for a different upload",
                )
            return by_key
    return session.scalar(
        select(Scan).where(Scan.upload_fingerprint == fingerprint, Scan.status != ScanStatus.FAILED)
    )


@router.get("/{scan_id}", response_model=ScanOut, summary="Get a scan's status")
def get_scan(scan_id: uuid.UUID, session: Annotated[Session, Depends(get_session)]) -> Scan:
    scan = session.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    return scan


@router.get("/{scan_id}/findings", response_model=FindingPage, summary="List a scan's findings")
def list_findings(
    scan_id: uuid.UUID,
    session: Annotated[Session, Depends(get_session)],
    limit: Annotated[int, Query(ge=1, le=500, description="Findings per page")] = 100,
    offset: Annotated[int, Query(ge=0, description="How many to skip")] = 0,
    tool: Annotated[Literal["bandit", "semgrep", "trivy", "grype"] | None, Query()] = None,
    kind: Annotated[Kind | None, Query()] = None,
    family: Annotated[str | None, Query(max_length=50, examples=["code_injection"])] = None,
) -> FindingPage:
    """The scan's findings, oldest first. Empty until the worker has processed the scan."""
    if session.get(Scan, scan_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "scan not found")
    query = select(FindingRow).where(FindingRow.scan_id == scan_id)
    if tool is not None:
        query = query.where(FindingRow.tool == tool)
    if kind is not None:
        query = query.where(FindingRow.kind == kind.value)
    if family is not None:
        query = query.where(FindingRow.family == family)
    total = session.scalar(select(func.count()).select_from(query.subquery()))
    items = session.scalars(query.order_by(FindingRow.id).limit(limit).offset(offset)).all()
    return FindingPage(total=total, limit=limit, offset=offset, items=items)
