"""Grype JSON report -> Findings.

Grype usually names Python bugs by their GitHub advisory ID (GHSA-...) and lists the
matching CVE under `relatedVulnerabilities`. Those become aliases. Without them,
Trivy and Grype share almost no IDs (1 of 24 in our first test).
"""

from alert_triage.families import PACKAGE_FAMILY
from alert_triage.findings import (
    Finding,
    Kind,
    normalize_cwes,
    normalize_ecosystem,
    normalize_package_name,
    normalize_path,
    normalize_severity,
)

TOOL = "grype"


def parse(report: dict, root: str = "") -> list[Finding]:
    version = (report.get("descriptor") or {}).get("version")
    findings = []
    for match in report.get("matches") or []:
        vuln = match["vulnerability"]
        artifact = match["artifact"]
        vuln_id = vuln["id"]
        aliases = tuple(
            r["id"] for r in match.get("relatedVulnerabilities") or [] if r.get("id") != vuln_id
        )
        locations = artifact.get("locations") or []
        manifest = normalize_path(locations[0]["path"], root) if locations else None
        description = (vuln.get("description") or "").strip().split("\n")[0]
        findings.append(
            Finding(
                tool=TOOL,
                tool_version=version,
                rule_id=vuln_id,
                kind=Kind.PACKAGE,
                severity=normalize_severity(vuln.get("severity")),
                message=description[:300] or vuln_id,
                cwes=normalize_cwes([c.get("cwe") for c in vuln.get("cwes") or []]),
                family=PACKAGE_FAMILY,
                file_path=manifest,
                package_name=normalize_package_name(artifact["name"]),
                package_version=artifact["version"],
                package_ecosystem=normalize_ecosystem(artifact.get("type")),
                vuln_id=vuln_id,
                aliases=aliases,
                fixed_versions=tuple((vuln.get("fix") or {}).get("versions") or []),
            )
        )
    return findings
