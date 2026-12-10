"""Tests for the upload API, against the throw-away test database (see conftest.py)."""

import hashlib
import json
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.orm import Session

from alert_triage.api import scans
from alert_triage.api.deps import get_session
from alert_triage.api.main import app
from alert_triage.db.models import Report, Scan

FIXTURES = Path(__file__).parent / "fixtures"
SCANS = "/api/v1/scans"


@pytest.fixture
def client(engine):
    def test_session():
        with Session(engine) as session:
            yield session

    app.dependency_overrides[get_session] = test_session
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()
    with engine.begin() as conn:
        conn.execute(text("TRUNCATE scans CASCADE"))


def fixture_file(name: str, upload_as: str | None = None):
    return (
        "files",
        (upload_as or f"{name}.json", (FIXTURES / f"{name}.json").read_bytes(), "application/json"),
    )


def count_scans(engine) -> int:
    with Session(engine) as s:
        return s.scalar(select(func.count()).select_from(Scan))


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "database": "ok"}


def test_health_reports_a_missing_database():
    unreachable = create_engine(
        "postgresql+psycopg://x:y@127.0.0.1:1/none", connect_args={"connect_timeout": 2}
    )

    def broken_session():
        with Session(unreachable) as session:
            yield session

    app.dependency_overrides[get_session] = broken_session
    try:
        response = TestClient(app).get("/health")
    finally:
        app.dependency_overrides.clear()
    assert response.status_code == 503
    assert response.json()["database"] == "unreachable"


def test_docs_page_shows_file_pickers_and_a_sensible_example():
    # Swagger UI draws a file picker for a list only when its items say "format: binary",
    # and it fills the form with our example instead of random text made from the pattern.
    schema = app.openapi()
    body_ref = schema["paths"][SCANS]["post"]["requestBody"]["content"]["multipart/form-data"][
        "schema"
    ]
    fields = schema["components"]["schemas"][body_ref["$ref"].rsplit("/", 1)[-1]]["properties"]
    assert fields["files"]["items"]["format"] == "binary"
    assert fields["project"]["examples"] == ["shop-app"]


def test_docs_page_uses_a_pinned_swagger_ui_version(client):
    page = client.get("/docs")
    assert page.status_code == 200
    assert "swagger-ui-dist@5.36.0/swagger-ui-bundle.js" in page.text
    assert "swagger-ui-dist@5/" not in page.text  # never "the latest 5.x"
    assert client.get("/redoc").status_code == 404


def test_home_page_leads_to_the_docs(client):
    response = client.get("/", follow_redirects=False)
    assert response.status_code == 307
    assert response.headers["location"] == "/docs"


def test_upload_stores_the_scan_and_answers_at_once(client, engine):
    response = client.post(
        SCANS,
        data={"project": "lets-be-bad-guys", "root": "datasets/sources/lets-be-bad-guys"},
        files=[fixture_file("bandit"), fixture_file("trivy")],
    )
    assert response.status_code == 202
    body = response.json()
    assert body["status"] == "queued"
    assert body["project"] == "lets-be-bad-guys"
    assert body["finding_count"] is None
    assert response.headers["location"] == f"{SCANS}/{body['id']}"
    assert sorted((r["filename"], r["tool"]) for r in body["reports"]) == [
        ("bandit.json", "bandit"),
        ("trivy.json", "trivy"),
    ]

    # The original files are stored byte for byte, with the right fingerprint.
    original = (FIXTURES / "bandit.json").read_bytes()
    with Session(engine) as s:
        stored = s.scalar(select(Report).where(Report.filename == "bandit.json"))
        assert stored.content == original
        assert stored.sha256 == hashlib.sha256(original).hexdigest()
        assert stored.size_bytes == len(original)


def test_get_scan_returns_what_was_uploaded(client):
    created = client.post(SCANS, data={"project": "shop-app"}, files=[fixture_file("grype")]).json()
    response = client.get(f"{SCANS}/{created['id']}")
    assert response.status_code == 200
    assert response.json() == created


def test_unknown_scan_is_404(client):
    assert client.get(f"{SCANS}/{uuid.uuid4()}").status_code == 404


def test_malformed_scan_id_is_422(client):
    assert client.get(f"{SCANS}/42").status_code == 422


def test_file_that_is_not_json_is_refused(client, engine):
    response = client.post(
        SCANS,
        data={"project": "shop-app"},
        files=[("files", ("notes.txt", b"hello", "text/plain"))],
    )
    assert response.status_code == 422
    assert response.json()["detail"] == "notes.txt: not a valid JSON file"
    assert count_scans(engine) == 0


def test_json_that_is_not_a_scanner_report_is_refused(client):
    response = client.post(
        SCANS,
        data={"project": "shop-app"},
        files=[("files", ("data.json", json.dumps({"hello": 1}).encode(), "application/json"))],
    )
    assert response.status_code == 422
    assert "not a Bandit, Semgrep, Trivy or Grype" in response.json()["detail"]


def test_one_bad_file_means_nothing_is_stored(client, engine):
    response = client.post(
        SCANS,
        data={"project": "shop-app"},
        files=[fixture_file("bandit"), ("files", ("broken.json", b"{oops", "application/json"))],
    )
    assert response.status_code == 422
    assert count_scans(engine) == 0


def test_same_file_twice_in_one_upload_is_refused(client):
    response = client.post(
        SCANS,
        data={"project": "shop-app"},
        files=[fixture_file("bandit"), fixture_file("bandit", upload_as="copy.json")],
    )
    assert response.status_code == 422
    assert "attached twice" in response.json()["detail"]


def test_too_large_file_is_refused(client, monkeypatch):
    monkeypatch.setattr(scans, "MAX_FILE_BYTES", 100)
    response = client.post(SCANS, data={"project": "shop-app"}, files=[fixture_file("bandit")])
    assert response.status_code == 413


def test_too_many_files_are_refused(client, monkeypatch):
    monkeypatch.setattr(scans, "MAX_FILES", 1)
    response = client.post(
        SCANS, data={"project": "shop-app"}, files=[fixture_file("bandit"), fixture_file("trivy")]
    )
    assert response.status_code == 422


def test_upload_without_files_is_refused(client):
    assert client.post(SCANS, data={"project": "shop-app"}).status_code == 422


@pytest.mark.parametrize("project", ["", "shop app", "../etc", "-starts-with-dash", "x" * 201])
def test_bad_project_names_are_refused(client, project):
    response = client.post(SCANS, data={"project": project}, files=[fixture_file("bandit")])
    assert response.status_code == 422


@pytest.mark.parametrize(
    "sent_name", ["../../etc/bandit.json", "C:\\Users\\x\\bandit.json", "/home/x/bandit.json"]
)
def test_folder_parts_are_removed_from_file_names(client, sent_name):
    content = (FIXTURES / "bandit.json").read_bytes()
    response = client.post(
        SCANS,
        data={"project": "shop-app"},
        files=[("files", (sent_name, content, "application/json"))],
    )
    assert response.status_code == 202
    assert response.json()["reports"][0]["filename"] == "bandit.json"


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("bandit.json", "bandit.json"),
        ("../../x.json", "x.json"),
        ("a\\b\\c.json", "c.json"),
        ("", "report.json"),
        (None, "report.json"),
        ("dir/", "report.json"),
        ("x" * 300 + ".json", "x" * 255),
    ],
)
def test_safe_filename(raw, expected):
    assert scans._safe_filename(raw) == expected
