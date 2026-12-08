"""Bug families: groups of CWE numbers that describe the same kind of bug.

Decision 001 found that tools disagree on CWE numbers for the same bug. For one
`exec(user_input)` call, Bandit says CWE-78, Semgrep says CWE-95 and the answer key
says CWE-94. So duplicate merging compares families, not exact CWE numbers.
"""

FAMILIES: dict[str, set[int]] = {
    "sql_injection": {89, 564, 943},
    "command_injection": {77, 78, 88},
    "code_injection": {94, 95, 96},
    "template_injection": {1336},
    "xss": {79, 80, 83, 87},
    "path_traversal": {22, 23, 36, 73},
    "ssrf": {918},
    "xxe": {611, 776},
    "insecure_deserialization": {502},
    "hardcoded_secret": {259, 321, 798},
    "csrf": {352},
    "open_redirect": {601},
    "weak_crypto": {326, 327, 328, 330, 338, 916},
    "insecure_tls": {295, 297},
    "access_control": {284, 285, 639, 862, 863},
    "authentication": {287, 306, 307, 384, 521, 613},
    "file_upload": {434},
    "misconfiguration": {16, 215, 489, 605, 614, 668, 1004, 1021},
    "information_exposure": {200, 209, 312, 319, 532},
    "error_handling": {390, 391, 703, 754},
    "denial_of_service": {400, 770, 1333},
}

# Rules known to report a misleading CWE. Key: (tool, rule_id) -> family.
RULE_OVERRIDES: dict[tuple[str, str], str] = {
    ("bandit", "B102"): "code_injection",  # exec(), Bandit reports CWE-78
    ("bandit", "B307"): "code_injection",  # eval(), Bandit reports CWE-78
}

# Every package finding is a known bug in a dependency. Its CWE describes the bug
# inside the package, not a bug in our code, so it gets its own family.
PACKAGE_FAMILY = "vulnerable_dependency"

_CWE_TO_FAMILY: dict[str, str] = {
    f"CWE-{number}": family for family, numbers in FAMILIES.items() for number in numbers
}


def family_for(tool: str, rule_id: str, cwes: tuple[str, ...]) -> str:
    """Pick the bug family for a code finding.

    Order: a rule override, then the first CWE we know, then the first CWE itself
    (so two alerts with the same unknown CWE still match), then 'unknown'.
    """
    override = RULE_OVERRIDES.get((tool, rule_id))
    if override:
        return override
    for cwe in cwes:
        if cwe in _CWE_TO_FAMILY:
            return _CWE_TO_FAMILY[cwe]
    return cwes[0] if cwes else "unknown"
