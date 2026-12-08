"""Bandit JSON report -> Findings.

Bandit gives two line numbers: `line_number`, the exact line of the problem, and
`line_range`, the whole statement around it (a dict literal can span 8 lines). We use
the exact line, because the whole statement would make the alert look "wide" and
blur duplicate matching (decision 001, rule 4).
"""

from alert_triage.families import family_for
from alert_triage.findings import (
    Finding,
    Kind,
    normalize_confidence,
    normalize_cwes,
    normalize_path,
    normalize_severity,
)

TOOL = "bandit"


def parse(report: dict, root: str = "") -> list[Finding]:
    findings = []
    for result in report.get("results") or []:
        rule_id = result["test_id"]
        cwes = normalize_cwes(result.get("issue_cwe"))
        line = int(result["line_number"])
        findings.append(
            Finding(
                tool=TOOL,
                rule_id=rule_id,
                kind=Kind.CODE,
                severity=normalize_severity(result.get("issue_severity")),
                confidence=normalize_confidence(result.get("issue_confidence")),
                message=result.get("issue_text", "").strip(),
                cwes=cwes,
                family=family_for(TOOL, rule_id, cwes),
                file_path=normalize_path(result["filename"], root),
                start_line=line,
                end_line=line,
            )
        )
    return findings
