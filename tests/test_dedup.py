"""Tests for merging duplicate findings into issues (decision 001's cases A to E)."""

import json
import random
from pathlib import Path

import pytest

from alert_triage.dedup import UnionFind, find_issues, group_findings, line_gap
from alert_triage.findings import Finding, Kind, Severity
from alert_triage.parsers import parse_report

FIXTURES = Path(__file__).parent / "fixtures"
REPO = Path(__file__).parent.parent


def code(tool="bandit", rule="B102", family="code_injection", file="app/views.py",
         start=72, end=None, severity=Severity.MEDIUM) -> Finding:  # fmt: skip
    return Finding(
        tool=tool, rule_id=rule, kind=Kind.CODE, severity=severity, message="m",
        family=family, file_path=file, start_line=start, end_line=end or start,
    )  # fmt: skip


def package(tool="trivy", vuln_id="CVE-2020-7471", aliases=(), name="django",
            version="1.9.6") -> Finding:  # fmt: skip
    return Finding(
        tool=tool, rule_id=vuln_id, kind=Kind.PACKAGE, severity=Severity.HIGH, message="m",
        family="vulnerable_dependency", file_path="requirements.txt", package_name=name,
        package_version=version, package_ecosystem="pypi", vuln_id=vuln_id, aliases=aliases,
    )  # fmt: skip


def groups(*findings: Finding) -> list[list[int]]:
    return group_findings(list(findings))


# ---- union-find and helpers ----


def test_union_find_groups_linked_items():
    uf = UnionFind(6)
    uf.union(0, 2)
    uf.union(2, 4)
    uf.union(1, 5)
    assert uf.groups() == [[0, 2, 4], [1, 5], [3]]
    assert uf.find(4) == uf.find(0)


def test_line_gap():
    assert line_gap(code(start=72), code(start=72)) == 0
    assert line_gap(code(start=68, end=80), code(start=72)) == 0  # overlap
    assert line_gap(code(start=72), code(start=75)) == 3
    assert line_gap(code(start=76), code(start=72)) == 4


# ---- decision 001, cases A to E ----


def test_case_a_same_place_different_bug_family_stays_separate():
    xss = code(tool="semgrep", rule="raw-html-format", family="xss", start=117, end=130)
    eval_call = code(tool="bandit", rule="B307", family="code_injection", start=120)
    assert groups(xss, eval_call) == [[0], [1]]


def test_case_b_same_line_different_rules_same_family_merge():
    a = code(tool="semgrep", rule="directly-returned-format-string", family="xss", start=189)
    b = code(tool="semgrep", rule="raw-html-format", family="xss", start=189)
    assert groups(a, b) == [[0, 1]]


def test_case_c_cve_and_ghsa_for_the_same_bug_merge():
    trivy = package(tool="trivy", vuln_id="CVE-2020-7471", aliases=("GHSA-hmr4-m2h5-33qx",))
    grype = package(tool="grype", vuln_id="GHSA-hmr4-m2h5-33qx", aliases=("CVE-2020-7471",))
    other = package(tool="grype", vuln_id="GHSA-mv8g-fhh6-6267", aliases=("CVE-2016-9013",))
    assert groups(trivy, grype, other) == [[0, 1], [2]]


def test_case_d_a_wide_finding_never_chains_two_issues():
    exec_72 = code(start=72)
    exec_76 = code(start=76)
    wide = code(tool="semgrep", rule="user-exec-format-string", start=68, end=80)
    result = groups(exec_72, exec_76, wide)
    assert len(result) == 2  # 72 and 76 stay separate
    assert [0, 2] in result  # the wide finding joins only one of them


def test_case_e_same_root_cause_in_different_files_stays_separate():
    forms = [code(tool="semgrep", rule="django-no-csrf-token", family="csrf",
                  file=f"templates/{n}.html", start=18) for n in ("a", "b", "c", "d")]  # fmt: skip
    assert groups(*forms) == [[0], [1], [2], [3]]


# ---- the line-distance rule and its guards ----


@pytest.mark.parametrize(("second_line", "merged"), [(72, True), (75, True), (76, False)])
def test_findings_at_most_three_lines_apart_merge(second_line, merged):
    bandit = code(tool="bandit", rule="B102", start=72)
    semgrep = code(tool="semgrep", rule="exec-detected", start=second_line)
    assert (len(groups(bandit, semgrep)) == 1) is merged


def test_same_tool_and_rule_at_different_lines_are_different_places():
    # e.g. two separate `try/except: pass` blocks two lines apart
    assert groups(code(rule="B110", start=77), code(rule="B110", start=79)) == [[0], [1]]


def test_wide_findings_merge_only_with_near_identical_spans():
    a = code(tool="semgrep", rule="r1", family="xss", start=117, end=130)
    b = code(tool="semgrep", rule="r2", family="xss", start=117, end=130)
    far = code(tool="semgrep", rule="r3", family="xss", start=125, end=150)
    assert groups(a, b, far) == [[0, 1], [2]]


def test_different_files_kinds_or_versions_never_merge():
    assert len(groups(code(file="a.py"), code(file="b.py"))) == 2
    assert len(groups(package(version="1.9.6"), package(version="1.11.0"))) == 2
    assert len(groups(package(name="django"), package(name="flask"))) == 2


def test_unknown_family_merges_only_the_same_rule():
    a = code(tool="semgrep", rule="r1", family="unknown", start=10)
    b = code(tool="bandit", rule="r2", family="unknown", start=10)
    c = code(tool="semgrep", rule="r1", family="unknown", start=10)
    assert groups(a, b, c) == [[0, 2], [1]]


# ---- group-level guards (a chain of acceptable pairs must not sneak in a bad merge) ----


def test_a_third_finding_cannot_bridge_two_places_one_tool_reported():
    # Bandit: two different exec calls at 72 and 74. Semgrep at 73 is close to both.
    # Pair by pair everything looks mergeable; the group check must keep 72 and 74 apart.
    exec_72 = code(tool="bandit", rule="B102", start=72)
    semgrep_73 = code(tool="semgrep", rule="exec-detected", start=73)
    exec_74 = code(tool="bandit", rule="B102", start=74)
    result = groups(exec_72, semgrep_73, exec_74)
    assert not any(0 in g and 2 in g for g in result)
    assert len(result) == 2


def test_long_chains_of_neighbours_are_cut():
    # Four tools, each 3 lines from the next: lines 10..19 would be one "issue".
    chain = [code(tool=t, rule=t, start=line)
             for t, line in zip(("a", "b", "c", "d"), (10, 13, 16, 19), strict=True)]  # fmt: skip
    result = groups(*chain)
    assert len(result) == 2
    for group in result:
        lines = [chain[i].start_line for i in group]
        assert max(lines) - min(lines) + 1 <= 8


def test_bulk_advisories_never_link_different_bugs():
    a = package(tool="trivy", vuln_id="CVE-2024-0001", aliases=("RHSA-2024:1234",))
    b = package(tool="grype", vuln_id="CVE-2024-0002", aliases=("RHSA-2024:1234",))
    assert groups(a, b) == [[0], [1]]


def test_two_cves_sharing_an_advisory_stay_separate():
    a = package(tool="trivy", vuln_id="CVE-2024-0001", aliases=("GHSA-aaaa-bbbb-cccc",))
    b = package(tool="trivy", vuln_id="CVE-2024-0002", aliases=("GHSA-aaaa-bbbb-cccc",))
    assert groups(a, b) == [[0], [1]]


def test_one_tool_listing_a_bug_under_two_linked_ids_is_one_issue():
    # Grype reported GHSA-6w2r-... and CVE-2025-57833 separately; the GHSA entry
    # lists the CVE as its alias, so it is one bug (seen in a real report).
    ghsa = package(tool="grype", vuln_id="GHSA-6w2r-r2m5-xq5w", aliases=("CVE-2025-57833",))
    cve = package(tool="grype", vuln_id="CVE-2025-57833")
    trivy = package(tool="trivy", vuln_id="CVE-2025-57833", aliases=("GHSA-6w2r-r2m5-xq5w",))
    assert groups(ghsa, cve, trivy) == [[0, 1, 2]]


def test_one_tool_with_two_unlinked_ids_is_two_issues():
    a = package(tool="grype", vuln_id="GHSA-aaaa-bbbb-cccc", aliases=("CVE-2024-0001",))
    b = package(tool="grype", vuln_id="PYSEC-2024-1", aliases=("CVE-2024-0001",))
    assert groups(a, b) == [[0], [1]]


# ---- issue summaries ----


def test_issue_summary_for_merged_code_findings():
    findings = [
        code(tool="bandit", start=72, severity=Severity.LOW),
        code(tool="semgrep", rule="user-exec", start=68, end=80, severity=Severity.HIGH),
    ]
    [issue] = find_issues(findings)
    assert issue.members == (0, 1)
    assert issue.tools == ("bandit", "semgrep")
    assert issue.severity is Severity.HIGH  # the highest any member reported
    assert (issue.start_line, issue.end_line) == (72, 72)  # the precise member's location


def test_issue_summary_for_package_findings_prefers_the_cve():
    findings = [
        package(tool="grype", vuln_id="GHSA-hmr4-m2h5-33qx", aliases=("CVE-2020-7471",)),
        package(tool="trivy", vuln_id="CVE-2020-7471", aliases=("GHSA-hmr4-m2h5-33qx",)),
    ]
    [issue] = find_issues(findings)
    assert issue.vuln_id == "CVE-2020-7471"
    assert issue.aliases == ("GHSA-hmr4-m2h5-33qx",)
    assert issue.tools == ("grype", "trivy")


# ---- real reports ----


def load_fixtures(*names: str) -> list[Finding]:
    found = []
    for name in names:
        report = json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))
        found += parse_report(report, root="datasets/sources/lets-be-bad-guys")
    return found


def test_fixture_reports():
    findings = load_fixtures("bandit", "semgrep", "trivy", "grype")
    issues = find_issues(findings)
    # 9 findings: Semgrep's exec span joins Bandit's exec call, and the two package
    # bugs are each reported by Trivy and Grype.
    assert len(issues) == 6
    assert sorted(len(i.members) for i in issues) == [1, 1, 1, 2, 2, 2]


def test_every_finding_lands_in_exactly_one_group_and_order_does_not_matter():
    findings = load_fixtures("bandit", "semgrep", "trivy", "grype")
    result = group_findings(findings)
    assert sorted(i for g in result for i in g) == list(range(len(findings)))

    # Same groups (by content) whatever order the findings arrive in.
    def as_sets(fs, grouped):
        return sorted(sorted(fs[i].fingerprint for i in g) for g in grouped)

    expected = as_sets(findings, result)
    for seed in range(5):
        shuffled = findings[:]
        random.Random(seed).shuffle(shuffled)
        assert as_sets(shuffled, group_findings(shuffled)) == expected


REAL = REPO / "scan-reports" / "lets-be-bad-guys"


@pytest.mark.skipif(not REAL.exists(), reason="no local scan reports")
def test_full_lets_be_bad_guys_reports():
    findings = []
    for path in sorted(REAL.glob("*.json")):
        findings += parse_report(json.loads(path.read_text(encoding="utf-8")),
                                 root="datasets/sources/lets-be-bad-guys")  # fmt: skip
    issues = find_issues(findings)
    packages = [i for i in issues if i.kind is Kind.PACKAGE]
    assert len(findings) == 62
    assert len(packages) == 24  # 49 package alerts are 24 bugs (decision 001, case C)
    assert len(issues) == 36
