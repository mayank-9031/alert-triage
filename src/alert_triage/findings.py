"""The common finding format that every scanner report is converted into.

Each scanner writes its own JSON shape. Converting them all into one `Finding` model
means the rest of the system (storage, duplicate merging, ranking, LLM triage) only
has to understand one format. The fields follow decision 001: everything needed to
decide whether two alerts are the same issue.
"""

import hashlib
import json
import re
from enum import StrEnum
from typing import Self

from pydantic import BaseModel, ConfigDict, computed_field, model_validator


class Kind(StrEnum):
    CODE = "code"  # a problem in the app's own source code (Bandit, Semgrep)
    PACKAGE = "package"  # a known bug in a third-party package (Trivy, Grype)


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Finding(BaseModel):
    """One alert from one scanner, in the common format."""

    model_config = ConfigDict(frozen=True)

    tool: str
    tool_version: str | None = None
    rule_id: str
    kind: Kind
    severity: Severity
    confidence: Confidence | None = None
    message: str
    cwes: tuple[str, ...] = ()
    family: str

    # Location. For code findings: the source file and lines.
    # For package findings: the manifest file (e.g. requirements.txt), no lines.
    file_path: str | None = None
    start_line: int | None = None
    end_line: int | None = None

    # Package findings only.
    package_name: str | None = None
    package_version: str | None = None
    package_ecosystem: str | None = None
    vuln_id: str | None = None
    aliases: tuple[str, ...] = ()
    fixed_versions: tuple[str, ...] = ()

    @model_validator(mode="before")
    @classmethod
    def _remove_nul_characters(cls, data: object) -> object:
        """Scanner reports are untrusted input. Postgres text can't hold NUL ("\\x00")
        characters, so a report containing one would fail on every save attempt."""
        if not isinstance(data, dict):
            return data

        def clean(value: object) -> object:
            if isinstance(value, str):
                return value.replace("\x00", "")
            if isinstance(value, list | tuple):
                return type(value)(clean(v) for v in value)
            return value

        return {key: clean(value) for key, value in data.items()}

    @model_validator(mode="after")
    def _check_required_fields(self) -> Self:
        if self.kind is Kind.CODE:
            if not self.file_path or self.start_line is None or self.end_line is None:
                raise ValueError("code findings need file_path, start_line and end_line")
            if self.start_line < 1 or self.end_line < self.start_line:
                raise ValueError(f"bad line range {self.start_line}-{self.end_line}")
        else:
            if not (self.package_name and self.package_version and self.vuln_id):
                raise ValueError("package findings need package_name, package_version and vuln_id")
        return self

    @computed_field
    @property
    def fingerprint(self) -> str:
        """Identifies this exact alert: same tool, same rule, same place.

        Used to recognise the *same report uploaded twice*. It is not the duplicate
        merging from decision 001, which compares alerts from different tools.
        """
        key = [
            self.tool,
            self.rule_id,
            self.file_path,
            self.start_line,
            self.end_line,
            self.package_name,
            self.package_version,
            self.vuln_id,
        ]
        return hashlib.sha256(json.dumps(key).encode()).hexdigest()

    @property
    def all_ids(self) -> frozenset[str]:
        """The vulnerability ID plus every alias, e.g. {GHSA-..., CVE-...}."""
        ids = {self.vuln_id, *self.aliases} if self.vuln_id else set(self.aliases)
        return frozenset(ids)

    @property
    def canonical_id(self) -> str | None:
        """One main ID per package bug. Prefers a CVE, since most tools know CVEs."""
        cves = sorted(i for i in self.all_ids if i.startswith("CVE-"))
        return cves[0] if cves else self.vuln_id


# ---- Small normalisation helpers shared by the parsers ----

_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)


def normalize_cwe(value: object) -> str | None:
    """Turn the many ways tools write a CWE into 'CWE-79'.

    Handles 79, '79', 'CWE-79', 'CWE-79: Improper Neutralization...' and {'id': 79}.
    """
    if isinstance(value, dict):
        value = value.get("id")
    if isinstance(value, int):
        return f"CWE-{value}"
    if isinstance(value, str):
        match = _CWE_RE.search(value)
        if match:
            return f"CWE-{int(match.group(1))}"
        if value.strip().isdigit():
            return f"CWE-{int(value)}"
    return None


def normalize_cwes(values: object) -> tuple[str, ...]:
    """Normalise one CWE or a list of them, dropping unreadable ones and repeats."""
    items = values if isinstance(values, list | tuple) else [values]
    seen: dict[str, None] = {}
    for item in items:
        cwe = normalize_cwe(item)
        if cwe:
            seen[cwe] = None
    return tuple(seen)


def normalize_package_name(name: str) -> str:
    """'Django', 'django' and 'DJANGO' are the same package (PEP 503 style)."""
    return re.sub(r"[-_.]+", "-", name).lower()


_ECOSYSTEMS = {
    "pip": "pypi",
    "python": "pypi",
    "pipenv": "pypi",
    "poetry": "pypi",
    "uv": "pypi",
    "npm": "npm",
    "yarn": "npm",
    "pnpm": "npm",
    "node-pkg": "npm",
    "gomod": "go",
    "go-module": "go",
    "gobinary": "go",
    "jar": "maven",
    "pom": "maven",
    "java-archive": "maven",
    "gradle": "maven",
}


def normalize_ecosystem(value: str | None) -> str | None:
    """Trivy says 'pip', Grype says 'python': both mean PyPI."""
    if not value:
        return None
    return _ECOSYSTEMS.get(value.lower(), value.lower())


def normalize_path(path: str, root: str = "") -> str:
    """Make a scanner's file path relative to the scanned folder, with '/' separators.

    Scanners print paths the way they were called, e.g.
    'datasets/sources/app\\badguys\\settings.py' or '/requirements.txt'.
    """
    p = path.replace("\\", "/")
    r = root.replace("\\", "/").strip("/")
    while p.startswith("./"):
        p = p[2:]
    if r and (p == r or p.startswith(r + "/")):
        p = p[len(r) :]
    return p.lstrip("/")


_SEVERITIES = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "error": Severity.HIGH,  # Semgrep's top level
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "warning": Severity.MEDIUM,  # Semgrep's middle level
    "low": Severity.LOW,
    "info": Severity.INFO,
    "negligible": Severity.INFO,  # Grype
}


def normalize_severity(value: str | None) -> Severity:
    if not value:
        return Severity.UNKNOWN
    return _SEVERITIES.get(value.strip().lower(), Severity.UNKNOWN)


def normalize_confidence(value: str | None) -> Confidence | None:
    if not value:
        return None
    try:
        return Confidence(value.strip().lower())
    except ValueError:
        return None
