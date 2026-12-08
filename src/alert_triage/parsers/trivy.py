"""Trivy JSON report (`trivy fs --format json`) -> Findings.

Trivy names bugs by CVE and lists the GitHub advisory (GHSA) in `VendorIDs`. Those
become aliases, so the same bug reported by Grype under its GHSA ID can be matched.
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

TOOL = "trivy"


def _split_versions(value: str | None) -> tuple[str, ...]:
    # Trivy writes several fixed versions in one string: "1.10.3, 1.9.11, 1.8.16".
    if not value:
        return ()
    return tuple(v.strip() for v in value.split(",") if v.strip())


def parse(report: dict, root: str = "") -> list[Finding]:
    version = (report.get("Trivy") or {}).get("Version")
    findings = []
    for result in report.get("Results") or []:
        manifest = normalize_path(result.get("Target", ""), root) or None
        ecosystem = normalize_ecosystem(result.get("Type"))
        for vuln in result.get("Vulnerabilities") or []:
            vuln_id = vuln["VulnerabilityID"]
            aliases = tuple(a for a in vuln.get("VendorIDs") or [] if a != vuln_id)
            findings.append(
                Finding(
                    tool=TOOL,
                    tool_version=version,
                    rule_id=vuln_id,
                    kind=Kind.PACKAGE,
                    severity=normalize_severity(vuln.get("Severity")),
                    message=vuln.get("Title") or vuln_id,
                    cwes=normalize_cwes(vuln.get("CweIDs") or []),
                    family=PACKAGE_FAMILY,
                    file_path=manifest,
                    package_name=normalize_package_name(vuln["PkgName"]),
                    package_version=vuln["InstalledVersion"],
                    package_ecosystem=ecosystem,
                    vuln_id=vuln_id,
                    aliases=aliases,
                    fixed_versions=_split_versions(vuln.get("FixedVersion")),
                )
            )
    return findings
