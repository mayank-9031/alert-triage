"""Convert scanner reports into the common `Finding` format.

Usage:
    findings = parse_report(report_dict, root="datasets/sources/my-app")

The tool is detected from the report's shape, so callers don't have to say which
scanner produced it.
"""

from collections.abc import Callable

from alert_triage.findings import Finding
from alert_triage.parsers import bandit, grype, semgrep, trivy

Parser = Callable[..., list[Finding]]

PARSERS: dict[str, Parser] = {
    "bandit": bandit.parse,
    "semgrep": semgrep.parse,
    "trivy": trivy.parse,
    "grype": grype.parse,
}


class UnknownReportError(ValueError):
    """The JSON doesn't look like a report from any supported scanner."""


def detect_tool(report: dict) -> str:
    """Recognise the scanner from keys that only its reports have."""
    if not isinstance(report, dict):
        raise UnknownReportError("a scanner report must be a JSON object")
    if "matches" in report and "descriptor" in report:
        return "grype"
    if "SchemaVersion" in report and ("Results" in report or "ArtifactName" in report):
        return "trivy"
    if "results" in report and "metrics" in report and "generated_at" in report:
        return "bandit"
    if "results" in report and "paths" in report:
        return "semgrep"
    raise UnknownReportError("not a Bandit, Semgrep, Trivy or Grype JSON report")


def parse_report(report: dict, root: str = "", tool: str | None = None) -> list[Finding]:
    """Convert one scanner report. `root` is the folder that was scanned."""
    tool = tool or detect_tool(report)
    if tool not in PARSERS:
        raise UnknownReportError(f"no parser for '{tool}'")
    return PARSERS[tool](report, root=root)


__all__ = ["PARSERS", "UnknownReportError", "detect_tool", "parse_report"]
