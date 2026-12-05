# 001: When are two alerts the same issue?

- **Status:** Accepted (v1, to be measured in week 3)
- **Date:** 2026-12-05

## The problem

We run four scanners. They often report the same bug more than once:

- **Different tools** report it with different rule names, line numbers and even different bug-type numbers (CWE).
- **The same tool** sometimes reports it several times.
- **Package scanners** name the same known bug with different ID systems.

If we don't merge these, the user sees the same problem 2–4 times. If we merge too much, two different bugs become one issue and one of them is effectively hidden. **Hiding a real bug is the worse mistake**, so when in doubt we keep alerts separate.

## Five real cases from our first scans

### Case A: Different tools, different lines, different bug types → **separate issues**

Practice app 1, lines 117–120: Semgrep reports **XSS** (user data returned in HTML), and Bandit reports **`eval()` code injection** on line 120. The lines overlap, but these are two different problems with two different fixes. The answer key also lists them as two bugs.

**Lesson:** being close together isn't enough. The **bug type** must match too.

### Case B: Same tool, same line, reported 3 times → **one issue**

Semgrep flagged line 117 three times with two different rules, all XSS. Same place and same bug type, so it's one issue.

**Lesson:** two different rules can catch the same bug.

### Case C: Same package bug, different names → **one issue**

For `Django==1.9.6`, Trivy reports `CVE-2020-7471` and Grype reports `GHSA-hmr4-m2h5-33qx`. Grype's report lists the CVE as a related ID, so they're the same known bug.

- Matching on the exact ID text found **1** duplicate out of 24.
- Matching through the related-ID list found **24** out of 24.

**Lesson:** for package bugs, compare **IDs and their aliases**, not just the ID text. We'll store one main ID per issue, preferring the CVE when there is one.

### Case D: One wide alert covering two narrow ones → **two issues, and the wide alert can't join them**

Practice app 2, `views.py`:

- Bandit flags `exec()` on line 72 and again on line 76.
- Semgrep flags one range, lines 68–80, which covers both.

Lines 72 and 76 are two separate dangerous calls. Fixing one doesn't fix the other, and the answer key counts them as two bugs. So they're **two issues**.

The trap: if "overlapping lines" were enough, Semgrep's wide alert would overlap both, and chained merging would glue 72 and 76 into one issue. That's the classic chaining problem (A matches B, B matches C, so A gets merged with C).

**Lesson:** a **wide alert is vague**. It can join the closest precise issue, but it can never be the link that merges two precise alerts together.

### Case E: Same root cause, different places → **separate issues** (root-cause grouping is a later feature)

Four HTML forms are missing `{% csrf_token %}`. They all exist because one line in `settings.py` turns CSRF protection off for the whole app, and no scanner flagged that line.

The four forms are at four different places, so they're **not duplicates**. They're **related** through a shared root cause. v1 keeps them as separate issues. Grouping by root cause ("fix this one setting and 4 issues go away") is a useful later feature, but it's a different problem from merging duplicates.

**Lesson:** "duplicate" (the same bug reported twice) and "related" (different bugs with a shared cause) are different things.

## Another finding: tools disagree on bug-type numbers

For the same `exec()` bug:

| Source | CWE |
|---|---|
| Bandit | CWE-78 (OS command injection) |
| Semgrep | CWE-95 (eval injection) |
| Answer key | CWE-94 (code injection) |

So comparing exact CWE numbers would miss real duplicates. We compare **bug families** instead (for example, CWE-94 and CWE-95 are both "code injection"). We also keep a small table that corrects rules known to report a misleading CWE, such as Bandit `B102` (`exec`) and `B307` (`eval`) mapping to code injection.

## Decision (v1 rule)

**Code alerts** are the same issue when all of these hold:

1. Same file.
2. Their line ranges overlap, or are at most **3 lines apart**.
3. Same bug family, after the CWE corrections above.
4. If one alert is **wide** (more than **5 lines**), it can attach to only one issue, the closest one, and never merge two issues together.

**Package alerts** are the same issue when they are for the same package and version, and their vulnerability IDs are equal or listed as aliases of each other.

When unsure, **keep them separate**. A leftover duplicate is a small annoyance; a wrong merge can hide a real bug.

The numbers (3 lines, 5 lines) are starting guesses. In week 3 we'll check them against hand-labeled duplicate pairs and adjust them based on the results.

## Information we need from every alert

| For | Fields |
|---|---|
| All alerts | tool, rule ID, severity, message |
| Code alerts | file path (normalized), start line, end line, CWE(s) → bug family |
| Package alerts | package name, installed version, vulnerability ID, alias IDs |

This list defines the common alert format we build in week 2.

## Options we rejected

| Option | Why not |
|---|---|
| Exact match on (file, line, rule) | Misses Cases B and C, and different tools never share rule names |
| Exact match on CWE number | Tools disagree on CWE numbers for the same bug (see the table above) |
| "Any overlapping lines = same issue" | Merges different bugs (Case A) and chains through wide alerts (Case D) |
| Let an LLM decide every pair | Slow and costly, and most pairs are easy for rules. The LLM is reserved for the unclear middle cases (week 5) |
