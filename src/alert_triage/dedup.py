"""Merge duplicate findings into issues, following decision 001.

Two findings are the same issue when:

- **Package findings:** same ecosystem, package and version, and they share a
  one-to-one vulnerability ID (CVE, GHSA, ... e.g. CVE-2020-7471 = GHSA-hmr4-...).
  Bulk advisories (RHSA, DSA, USN, ...) cover many bugs, so they are never used to match.
- **Code findings:** same file and same bug family, and their line ranges overlap or
  are at most MAX_GAP_LINES apart.

Matching pairs alone is not enough: union-find would chain A~B and B~C into one group
even when A and C must stay apart. So every merge is checked **group against group**
and refused when the combined group would break a rule:

- the same tool and rule at different lines (the tool itself reported two places);
- for packages: two different CVEs, or the same tool reporting two different IDs;
- for code: precise findings spread over more than MAX_GROUP_SPAN lines (stops long
  chains of "3 lines apart" neighbours);
- a *wide* finding (more than WIDE_LINES lines) is vague: it joins at most one issue.

Candidate pairs are tried closest first, so results don't depend on input order.
When unsure, findings stay separate: a leftover duplicate is an annoyance, a wrong
merge can hide a real bug.

How it stays fast (no comparing every pair, O(n^2)):
- **blocking**: only findings that share a block key (same file + family, or same
  package + version) are ever compared;
- inside a block, code findings are sorted by line, so the comparison loop stops as
  soon as findings are too far apart;
- **union-find** turns the matched pairs into groups.
"""

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass

from alert_triage.findings import Finding, Kind, Severity

MAX_GAP_LINES = 3  # code findings at most this many lines apart can be the same issue
WIDE_LINES = 5  # a finding spanning more lines than this is "wide"
MAX_GROUP_SPAN = WIDE_LINES + MAX_GAP_LINES  # precise members of one code issue fit in this

# IDs that name exactly one vulnerability. Others (RHSA-, DSA-, USN-, ALAS-, ...) are
# vendor bulletins that bundle many vulnerabilities, so sharing one proves nothing.
ONE_TO_ONE_ID_PREFIXES = ("CVE-", "GHSA-", "PYSEC-", "GO-", "RUSTSEC-", "OSV-")

_SEVERITY_ORDER = [
    Severity.UNKNOWN,
    Severity.INFO,
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
]


class UnionFind:
    """Groups items that are linked by pairs. Near-constant time per operation
    (path halving + union by rank)."""

    def __init__(self, size: int) -> None:
        self._parent = list(range(size))
        self._rank = [0] * size

    def find(self, item: int) -> int:
        while self._parent[item] != item:
            self._parent[item] = self._parent[self._parent[item]]  # path halving
            item = self._parent[item]
        return item

    def union(self, a: int, b: int) -> None:
        root_a, root_b = self.find(a), self.find(b)
        if root_a == root_b:
            return
        if self._rank[root_a] < self._rank[root_b]:
            root_a, root_b = root_b, root_a
        self._parent[root_b] = root_a
        if self._rank[root_a] == self._rank[root_b]:
            self._rank[root_a] += 1

    def groups(self) -> list[list[int]]:
        """All groups, each sorted, ordered by their first item."""
        by_root: dict[int, list[int]] = defaultdict(list)
        for item in range(len(self._parent)):
            by_root[self.find(item)].append(item)
        return sorted(by_root.values(), key=lambda group: group[0])


def line_gap(a: Finding, b: Finding) -> int:
    """0 when two code findings' line ranges overlap, else how many lines apart they are."""
    return max(0, max(a.start_line, b.start_line) - min(a.end_line, b.end_line))


def is_wide(finding: Finding) -> bool:
    return finding.end_line - finding.start_line + 1 > WIDE_LINES


def _same_rule_elsewhere(a: Finding, b: Finding) -> bool:
    """The same tool and rule at different lines: the tool says these are two places."""
    return a.tool == b.tool and a.rule_id == b.rule_id and a.start_line != b.start_line


def _close_enough(a: Finding, b: Finding) -> bool:
    return line_gap(a, b) <= MAX_GAP_LINES and not _same_rule_elsewhere(a, b)


def _one_to_one_ids(finding: Finding) -> set[str]:
    return {i.upper() for i in finding.all_ids if i.upper().startswith(ONE_TO_ONE_ID_PREFIXES)}


def _compatible(group_a: list[Finding], group_b: list[Finding]) -> bool:
    """May these two groups become one issue? Checked on whole groups, so a chain of
    acceptable pairs can't sneak a forbidden combination in."""
    if any(_same_rule_elsewhere(a, b) for a in group_a for b in group_b):
        return False
    if group_a[0].kind is Kind.PACKAGE:
        cves_a = {i for f in group_a for i in _one_to_one_ids(f) if i.startswith("CVE-")}
        cves_b = {i for f in group_b for i in _one_to_one_ids(f) if i.startswith("CVE-")}
        if cves_a and cves_b and cves_a.isdisjoint(cves_b):
            return False  # two different CVEs are two different bugs
        # One tool reporting these under different IDs means it sees two bugs, unless
        # its own entry says the IDs are aliases (e.g. Grype listing a bug both as
        # GHSA-6w2r-... and as CVE-2025-57833, with the CVE among the GHSA's aliases).
        return not any(
            a.tool == b.tool
            and a.vuln_id != b.vuln_id
            and a.vuln_id not in b.all_ids
            and b.vuln_id not in a.all_ids
            for a in group_a
            for b in group_b
        )
    precise = [f for f in (*group_a, *group_b) if not is_wide(f)]
    if precise:
        span = max(f.end_line for f in precise) - min(f.start_line for f in precise) + 1
        if span > MAX_GROUP_SPAN:
            return False
    return True


class _Grouping:
    """Union-find plus each group's members, so merges can be checked group to group."""

    def __init__(self, findings: Sequence[Finding]) -> None:
        self._findings = findings
        self._uf = UnionFind(len(findings))
        self._members = {i: [i] for i in range(len(findings))}

    def try_merge(self, a: int, b: int) -> bool:
        root_a, root_b = self._uf.find(a), self._uf.find(b)
        if root_a == root_b:
            return True
        members_a, members_b = self._members[root_a], self._members[root_b]
        group_a = [self._findings[i] for i in members_a]
        group_b = [self._findings[i] for i in members_b]
        if not _compatible(group_a, group_b):
            return False
        self._uf.union(a, b)
        del self._members[root_a], self._members[root_b]
        self._members[self._uf.find(a)] = members_a + members_b
        return True

    def groups(self) -> list[list[int]]:
        return self._uf.groups()


def _block_key(finding: Finding) -> tuple:
    if finding.kind is Kind.PACKAGE:
        return (
            Kind.PACKAGE,
            finding.package_ecosystem,
            finding.package_name,
            finding.package_version,
        )
    # An unknown bug type gives no evidence that two different rules mean the same thing.
    rule = finding.rule_id if finding.family == "unknown" else ""
    return (Kind.CODE, finding.file_path, finding.family, rule)


def group_findings(findings: Sequence[Finding]) -> list[list[int]]:
    """Group findings into issues. Returns lists of indexes into `findings`; every
    finding is in exactly one group, and the result doesn't depend on input order."""
    grouping = _Grouping(findings)
    blocks: dict[tuple, list[int]] = defaultdict(list)
    for index, finding in enumerate(findings):
        blocks[_block_key(finding)].append(index)
    for key in sorted(blocks, key=repr):
        if key[0] is Kind.PACKAGE:
            _merge_packages(findings, blocks[key], grouping)
        else:
            _merge_code(findings, blocks[key], grouping)
    return grouping.groups()


def _sort_key(finding: Finding) -> tuple:
    """A content-based order, so results don't depend on the order findings arrive in."""
    return (finding.start_line or 0, finding.end_line or 0, finding.tool, finding.rule_id,
            finding.vuln_id or "", finding.fingerprint)  # fmt: skip


def _merge_packages(findings: Sequence[Finding], members: list[int], grouping: _Grouping) -> None:
    ordered = sorted(members, key=lambda i: _sort_key(findings[i]))
    pairs = []
    for x, a in enumerate(ordered):
        ids_a = _one_to_one_ids(findings[a])
        for b in ordered[x + 1 :]:
            if ids_a & _one_to_one_ids(findings[b]):
                pairs.append((a, b))
    for a, b in pairs:
        grouping.try_merge(a, b)


def _merge_code(findings: Sequence[Finding], members: list[int], grouping: _Grouping) -> None:
    ordered = sorted(members, key=lambda i: _sort_key(findings[i]))
    precise = [i for i in ordered if not is_wide(findings[i])]
    wide = [i for i in ordered if is_wide(findings[i])]
    position = {index: n for n, index in enumerate(ordered)}

    # 1. Precise findings, closest pairs first. Sorted by start line, so the inner loop
    #    stops once findings are too far apart (a precise finding is short).
    pairs = []
    for x, a_index in enumerate(precise):
        a = findings[a_index]
        for b_index in precise[x + 1 :]:
            b = findings[b_index]
            if b.start_line - a.end_line > MAX_GAP_LINES:
                break
            if _close_enough(a, b):
                pairs.append((line_gap(a, b), position[a_index], position[b_index]))
    for _, x, y in sorted(pairs):
        grouping.try_merge(ordered[x], ordered[y])

    # 2. Each wide finding joins at most one precise finding: the closest one it may join.
    unattached = []
    for w_index in wide:
        w = findings[w_index]
        middle = (w.start_line + w.end_line) / 2
        candidates = sorted(
            (p for p in precise if _close_enough(w, findings[p])),
            key=lambda p: (
                line_gap(w, findings[p]),
                abs(findings[p].start_line - middle),
                position[p],
            ),
        )
        if not any(grouping.try_merge(w_index, p) for p in candidates[:1]):
            unattached.append(w_index)

    # 3. Wide findings with no precise neighbour merge only with near-identical spans.
    for x, a_index in enumerate(unattached):
        a = findings[a_index]
        for b_index in unattached[x + 1 :]:
            b = findings[b_index]
            same_span = (
                abs(a.start_line - b.start_line) <= MAX_GAP_LINES
                and abs(a.end_line - b.end_line) <= MAX_GAP_LINES
            )
            if same_span:
                grouping.try_merge(a_index, b_index)


@dataclass(frozen=True)
class Issue:
    """One problem, possibly reported by several findings."""

    members: tuple[int, ...]  # indexes into the findings list
    kind: Kind
    family: str
    severity: Severity  # the highest severity any member reported
    tools: tuple[str, ...]
    file_path: str | None
    start_line: int | None
    end_line: int | None
    package_name: str | None
    package_version: str | None
    package_ecosystem: str | None
    vuln_id: str | None  # one main ID, a CVE when there is one
    aliases: tuple[str, ...]  # every other ID any member used


def summarize(findings: Sequence[Finding], group: Sequence[int]) -> Issue:
    members = [findings[i] for i in group]
    first = members[0]
    severity = max((f.severity for f in members), key=_SEVERITY_ORDER.index)
    tools = tuple(sorted({f.tool for f in members}))
    if first.kind is Kind.CODE:
        # Precise members say where the problem is; wide ones only roughly.
        located = [f for f in members if not is_wide(f)] or members
        return Issue(
            members=tuple(group),
            kind=first.kind,
            family=first.family,
            severity=severity,
            tools=tools,
            file_path=first.file_path,
            start_line=min(f.start_line for f in located),
            end_line=max(f.end_line for f in located),
            package_name=None,
            package_version=None,
            package_ecosystem=None,
            vuln_id=None,
            aliases=(),
        )
    ids = set().union(*(f.all_ids for f in members))
    cves = sorted(i for i in ids if i.startswith("CVE-"))
    main_id = cves[0] if cves else sorted(ids)[0]
    return Issue(
        members=tuple(group),
        kind=first.kind,
        family=first.family,
        severity=severity,
        tools=tools,
        file_path=first.file_path,
        start_line=None,
        end_line=None,
        package_name=first.package_name,
        package_version=first.package_version,
        package_ecosystem=first.package_ecosystem,
        vuln_id=main_id,
        aliases=tuple(sorted(ids - {main_id})),
    )


def find_issues(findings: Sequence[Finding]) -> list[Issue]:
    return [summarize(findings, group) for group in group_findings(findings)]
