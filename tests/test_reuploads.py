"""Safe re-uploads: sending the same upload twice must not create a second scan."""

from pathlib import Path

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from alert_triage.api import scans
from alert_triage.db.models import FindingRow, Report, Scan
from alert_triage.worker import run_worker

FIXTURES = Path(__file__).parent / "fixtures"
SCANS = "/api/v1/scans"


def files(*names: str):
    return [
        ("files", (f"{n}.json", (FIXTURES / f"{n}.json").read_bytes(), "application/json"))
        for n in names
    ]


def upload(client, *names: str, project: str = "shop-app", root: str = "", key: str | None = None):
    headers = {"Idempotency-Key": key} if key else {}
    return client.post(
        SCANS, data={"project": project, "root": root}, files=files(*names), headers=headers
    )


def table_counts(engine) -> tuple[int, int, int]:
    with Session(engine) as s:
        return tuple(
            s.scalar(select(func.count()).select_from(model))
            for model in (Scan, Report, FindingRow)
        )


def test_the_same_upload_twice_returns_the_same_scan(client, clean_db):
    first = upload(client, "bandit", "trivy")
    assert first.status_code == 202
    before = table_counts(clean_db)

    again = upload(client, "bandit", "trivy")

    assert again.status_code == 200
    assert again.headers["Idempotent-Replayed"] == "true"
    assert again.json()["id"] == first.json()["id"]
    assert again.headers["location"] == f"{SCANS}/{first.json()['id']}"
    assert table_counts(clean_db) == before  # the database is unchanged


def test_file_order_does_not_matter(client):
    first = upload(client, "bandit", "trivy").json()["id"]
    assert upload(client, "trivy", "bandit").json()["id"] == first


def test_a_different_project_root_or_file_set_is_a_new_upload(client):
    ids = {
        upload(client, "bandit").json()["id"],
        upload(client, "bandit", project="other-app").json()["id"],
        upload(client, "bandit", root="src").json()["id"],
        upload(client, "bandit", "trivy").json()["id"],
    }
    assert len(ids) == 4


def test_a_repeat_after_processing_returns_the_finished_scan(client, clean_db):
    first = upload(client, "bandit").json()["id"]
    run_worker(clean_db, once=True)

    again = upload(client, "bandit")

    assert again.status_code == 200
    assert again.json()["id"] == first
    assert again.json()["status"] == "done"


def test_a_failed_scan_can_be_uploaded_again(client, clean_db):
    first = upload(client, "bandit").json()["id"]
    with clean_db.begin() as conn:
        conn.execute(text("UPDATE scans SET status = 'failed' WHERE id = :id"), {"id": first})

    retry = upload(client, "bandit")

    assert retry.status_code == 202
    assert retry.json()["id"] != first


def test_reusing_a_key_with_the_same_files_returns_the_same_scan(client):
    first = upload(client, "bandit", key="ci-run-41")
    again = upload(client, "bandit", key="ci-run-41")
    assert again.status_code == 200
    assert again.json()["id"] == first.json()["id"]


def test_reusing_a_key_with_different_files_is_refused(client, clean_db):
    upload(client, "bandit", key="ci-run-41")
    before = table_counts(clean_db)

    clash = upload(client, "trivy", key="ci-run-41")

    assert clash.status_code == 422
    assert clash.json()["detail"] == "this Idempotency-Key was already used for a different upload"
    assert table_counts(clean_db) == before


def test_bad_keys_are_refused(client):
    assert upload(client, "bandit", key="has space").status_code == 422
    assert upload(client, "bandit", key="x" * 256).status_code == 422


def test_two_identical_uploads_at_the_same_moment_create_one_scan(client, clean_db, monkeypatch):
    # Simulate the race: the first request is committed, but the second one looked
    # for an existing scan before that and saw none. The unique index must stop it.
    first = upload(client, "bandit").json()["id"]
    real_find = scans._find_existing
    calls = {"n": 0}

    def find_too_early(session, fingerprint, key):
        calls["n"] += 1
        return None if calls["n"] == 1 else real_find(session, fingerprint, key)

    monkeypatch.setattr(scans, "_find_existing", find_too_early)
    second = upload(client, "bandit")

    assert second.status_code == 200
    assert second.json()["id"] == first
    assert table_counts(clean_db)[0] == 1


def test_fingerprint_ignores_file_order_but_not_content():
    a, b = "a" * 64, "b" * 64
    assert scans.upload_fingerprint("p", "", {a, b}) == scans.upload_fingerprint("p", "", {b, a})
    assert scans.upload_fingerprint("p", "", {a}) != scans.upload_fingerprint("p", "", {b})
    assert scans.upload_fingerprint("p", "", {a}) != scans.upload_fingerprint("q", "", {a})
