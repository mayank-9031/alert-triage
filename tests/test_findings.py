import pytest
from pydantic import ValidationError

from alert_triage.families import family_for
from alert_triage.findings import (
    Finding,
    Kind,
    Severity,
    normalize_cwe,
    normalize_cwes,
    normalize_ecosystem,
    normalize_package_name,
    normalize_path,
    normalize_severity,
)


def code_finding(**overrides) -> Finding:
    fields = dict(
        tool="bandit",
        rule_id="B102",
        kind=Kind.CODE,
        severity=Severity.MEDIUM,
        message="Use of exec detected.",
        family="code_injection",
        file_path="app/views.py",
        start_line=72,
        end_line=72,
    )
    return Finding(**(fields | overrides))


def package_finding(**overrides) -> Finding:
    fields = dict(
        tool="grype",
        rule_id="GHSA-hmr4-m2h5-33qx",
        kind=Kind.PACKAGE,
        severity=Severity.CRITICAL,
        message="SQL injection in Django",
        family="vulnerable_dependency",
        package_name="django",
        package_version="1.9.6",
        vuln_id="GHSA-hmr4-m2h5-33qx",
        aliases=("CVE-2020-7471",),
    )
    return Finding(**(fields | overrides))


@pytest.mark.parametrize(
    "raw, expected",
    [
        (79, "CWE-79"),
        ("79", "CWE-79"),
        ("CWE-79", "CWE-79"),
        ("CWE-352: Cross-Site Request Forgery (CSRF)", "CWE-352"),
        ({"id": 78, "link": "https://cwe.mitre.org/data/definitions/78.html"}, "CWE-78"),
        ("cwe-089", "CWE-89"),
        ("not a cwe", None),
        (None, None),
    ],
)
def test_normalize_cwe(raw, expected):
    assert normalize_cwe(raw) == expected


def test_normalize_cwes_drops_repeats_and_junk():
    assert normalize_cwes(["CWE-79", "79", None, "CWE-80"]) == ("CWE-79", "CWE-80")


def test_package_names_from_different_tools_match():
    # Trivy writes "Django", Grype writes "django".
    assert normalize_package_name("Django") == normalize_package_name("django") == "django"
    assert normalize_package_name("Flask_SQLAlchemy") == "flask-sqlalchemy"


def test_ecosystem_names_from_different_tools_match():
    # Trivy says "pip", Grype says "python".
    assert normalize_ecosystem("pip") == normalize_ecosystem("python") == "pypi"


@pytest.mark.parametrize(
    "path, root, expected",
    [
        (
            "datasets/sources/app\\badguys\\settings.py",
            "datasets/sources/app",
            "badguys/settings.py",
        ),
        ("datasets/sources/app/app.py", "datasets/sources/app/", "app.py"),
        ("/requirements.txt", "", "requirements.txt"),
        ("./src/main.py", "", "src/main.py"),
        ("other/place.py", "datasets/sources/app", "other/place.py"),
    ],
)
def test_normalize_path(path, root, expected):
    assert normalize_path(path, root) == expected


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("CRITICAL", Severity.CRITICAL),
        ("ERROR", Severity.HIGH),
        ("WARNING", Severity.MEDIUM),
        ("Negligible", Severity.INFO),
        ("something-new", Severity.UNKNOWN),
        (None, Severity.UNKNOWN),
    ],
)
def test_normalize_severity(raw, expected):
    assert normalize_severity(raw) == expected


def test_code_finding_needs_a_location():
    with pytest.raises(ValidationError):
        code_finding(file_path=None)


def test_code_finding_rejects_backwards_line_range():
    with pytest.raises(ValidationError):
        code_finding(start_line=80, end_line=68)


def test_package_finding_needs_package_and_id():
    with pytest.raises(ValidationError):
        package_finding(vuln_id=None)


def test_findings_are_immutable():
    finding = code_finding()
    with pytest.raises(ValidationError):
        finding.start_line = 1


def test_fingerprint_is_stable_and_location_sensitive():
    assert code_finding().fingerprint == code_finding().fingerprint
    assert code_finding().fingerprint != code_finding(start_line=76, end_line=76).fingerprint
    # The message is not part of the identity: rewording by a newer tool version
    # must not make the same alert look new.
    assert code_finding().fingerprint == code_finding(message="reworded").fingerprint


def test_canonical_id_prefers_cve():
    finding = package_finding()
    assert finding.all_ids == {"GHSA-hmr4-m2h5-33qx", "CVE-2020-7471"}
    assert finding.canonical_id == "CVE-2020-7471"
    assert package_finding(aliases=()).canonical_id == "GHSA-hmr4-m2h5-33qx"


def test_bandit_exec_and_semgrep_exec_share_a_family():
    # Decision 001: Bandit reports CWE-78 for exec(), Semgrep reports CWE-95.
    assert family_for("bandit", "B102", ("CWE-78",)) == "code_injection"
    assert family_for("semgrep", "user-exec-format-string", ("CWE-95",)) == "code_injection"


def test_family_falls_back_to_unknown_cwe_then_unknown():
    assert family_for("semgrep", "some-rule", ("CWE-99999",)) == "CWE-99999"
    assert family_for("semgrep", "some-rule", ()) == "unknown"
