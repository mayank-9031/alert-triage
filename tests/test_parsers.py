import json
from pathlib import Path

import pytest

from alert_triage.findings import Kind, Severity
from alert_triage.parsers import UnknownReportError, detect_tool, parse_report

FIXTURES = Path(__file__).parent / "fixtures"
ROOT = "datasets/sources/lets-be-bad-guys"  # the folder the fixture scans were run on


def load(name: str) -> dict:
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("tool", ["bandit", "semgrep", "trivy", "grype"])
def test_detect_tool(tool):
    assert detect_tool(load(tool)) == tool


@pytest.mark.parametrize("report", [{}, {"results": []}, [], {"matches": []}])
def test_unknown_reports_are_rejected(report):
    with pytest.raises(UnknownReportError):
        detect_tool(report)


def test_bandit():
    findings = {f.start_line: f for f in parse_report(load("bandit"), root=ROOT)}
    assert sorted(findings) == [24, 65, 72]

    exec_call = findings[72]
    assert exec_call.kind is Kind.CODE
    assert exec_call.rule_id == "B102"
    assert exec_call.file_path == "badguys/vulnerable/views.py"
    assert exec_call.end_line == 72  # the exact line, not the whole statement
    assert exec_call.cwes == ("CWE-78",)
    assert exec_call.family == "code_injection"  # corrected, see decision 001

    password = findings[24]
    assert password.file_path == "badguys/settings.py"
    assert password.family == "hardcoded_secret"
    assert password.severity is Severity.LOW


def test_semgrep():
    findings = {f.start_line: f for f in parse_report(load("semgrep"), root=ROOT)}
    assert sorted(findings) == [18, 68]

    exec_span = findings[68]
    assert (exec_span.start_line, exec_span.end_line) == (68, 80)  # a wide span is kept
    assert exec_span.cwes == ("CWE-95",)
    assert exec_span.family == "code_injection"
    assert exec_span.rule_id.endswith("user-exec-format-string")  # full rule ID kept
    assert exec_span.tool_version == "1.187.0"

    csrf = findings[18]
    assert csrf.family == "csrf"
    assert csrf.severity is Severity.MEDIUM  # Semgrep WARNING
    assert csrf.file_path.endswith("csrf/gift_card.html")


def test_trivy():
    findings = {f.vuln_id: f for f in parse_report(load("trivy"), root=ROOT)}
    sql = findings["CVE-2020-7471"]
    assert sql.kind is Kind.PACKAGE
    assert sql.package_name == "django"  # Trivy wrote "Django"
    assert sql.package_version == "1.9.6"
    assert sql.package_ecosystem == "pypi"
    assert sql.file_path == "requirements.txt"
    assert sql.family == "vulnerable_dependency"
    assert "GHSA-hmr4-m2h5-33qx" in sql.aliases
    assert findings["CVE-2016-9013"].fixed_versions == ("1.10.3", "1.9.11", "1.8.16")


def test_grype():
    findings = {f.vuln_id: f for f in parse_report(load("grype"), root=ROOT)}
    sql = findings["GHSA-hmr4-m2h5-33qx"]
    assert sql.package_name == "django"
    assert sql.package_ecosystem == "pypi"  # Grype wrote "python"
    assert sql.file_path == "requirements.txt"  # Grype wrote "/requirements.txt"
    assert sql.aliases == ("CVE-2020-7471",)
    assert sql.canonical_id == "CVE-2020-7471"
    assert sql.tool_version == "0.122.1"


def test_trivy_and_grype_describe_the_same_bugs():
    # Decision 001, case C: same bugs, different ID systems.
    def bug_keys(tool):
        return {
            (f.package_ecosystem, f.package_name, f.package_version, f.canonical_id)
            for f in parse_report(load(tool), root=ROOT)
        }

    trivy, grype = bug_keys("trivy"), bug_keys("grype")
    assert trivy == grype
    assert len(trivy) == 2


def test_empty_reports_give_no_findings():
    assert parse_report({"errors": [], "generated_at": "", "metrics": {}, "results": []}) == []
    assert parse_report({"SchemaVersion": 2, "ArtifactName": "."}) == []
