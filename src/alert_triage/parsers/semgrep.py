"""Semgrep JSON report -> Findings.

Semgrep reports the full span it matched (start and end line), which can be wide:
a whole `return` statement of 14 lines, for example. We keep the span as-is.
Duplicate merging treats wide spans carefully (decision 001, rule 4).

Rule IDs are kept in full (e.g. python.flask.security...raw-html-format), because
the Flask and Django rule packs can contain rules with the same short name.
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

TOOL = "semgrep"


def parse(report: dict, root: str = "") -> list[Finding]:
    version = report.get("version")
    findings = []
    for result in report.get("results") or []:
        extra = result.get("extra") or {}
        metadata = extra.get("metadata") or {}
        rule_id = result["check_id"]
        cwes = normalize_cwes(metadata.get("cwe") or [])
        findings.append(
            Finding(
                tool=TOOL,
                tool_version=version,
                rule_id=rule_id,
                kind=Kind.CODE,
                severity=normalize_severity(extra.get("severity")),
                confidence=normalize_confidence(metadata.get("confidence")),
                message=" ".join(str(extra.get("message", "")).split()),
                cwes=cwes,
                family=family_for(TOOL, rule_id, cwes),
                file_path=normalize_path(result["path"], root),
                start_line=int(result["start"]["line"]),
                end_line=int(result["end"]["line"]),
            )
        )
    return findings
