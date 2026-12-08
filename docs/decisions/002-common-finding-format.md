# 002: One common format for all scanner alerts

- **Status:** Accepted
- **Date:** 2026-12-08

## The problem

Each scanner writes a different JSON shape:

| | Bandit | Semgrep | Trivy | Grype |
|---|---|---|---|---|
| Where the bug is | `filename`, `line_number` | `path`, `start.line`, `end.line` | `Target` (manifest) | `artifact.locations[].path` |
| Bug type | `issue_cwe: {"id": 78}` | `"CWE-95: Improper ..."` | `CweIDs: ["CWE-89"]` | `cwes: [{"cwe": "CWE-89"}]` |
| Severity words | LOW / MEDIUM / HIGH | INFO / WARNING / ERROR | LOW ... CRITICAL | Negligible ... Critical |
| Package name | — | — | `Django` | `django` |
| Bug ID | — | — | `CVE-2020-7471` | `GHSA-hmr4-m2h5-33qx` |

Everything after this step (storage, duplicate merging, ranking, LLM triage) would otherwise need to understand four formats.

## Decision

Convert every report into one `Finding` model (Pydantic, immutable) as soon as it arrives. The fields are the ones decision 001 needs, plus a few that ranking will need later. Each scanner gets its own small converter in `src/alert_triage/parsers/`.

### The normalisation rules, and why

| Rule | Why |
|---|---|
| CWEs are written as `CWE-79`, whatever the input looks like | So they can be compared |
| Every code finding gets a **bug family** (e.g. `code_injection`) | Tools disagree on exact CWE numbers for the same bug (decision 001) |
| Bandit `B102` (`exec`) and `B307` (`eval`) are corrected to `code_injection` | Bandit reports CWE-78 (OS command injection) for them, which doesn't match other tools |
| For Bandit, use the **exact line**, not the whole statement | Bandit's statement range can be 8 lines for a 1-line problem, which would make it look "wide" |
| For Semgrep, keep the **full span** and the **full rule ID** | The span is what Semgrep matched. Flask and Django rule packs share short rule names |
| Paths become relative to the scanned folder, with `/` | Scanners print paths the way they were called (`datasets\app\x.py`, `/requirements.txt`) |
| Package names are lowercased (PEP 503) | `Django` (Trivy) and `django` (Grype) are the same package |
| Ecosystems are unified (`pip`, `python` → `pypi`) | Trivy and Grype use different words for the same thing |
| Every alias ID is kept, and the **CVE is the main ID** when there is one | Grype names Python bugs by GHSA, Trivy by CVE. With aliases, 49 package alerts become 24 bugs |
| Severity words are mapped to one scale | Semgrep's `WARNING` and Bandit's `MEDIUM` mean roughly the same level |
| Package findings get the family `vulnerable_dependency` | Their CWE describes the bug inside the library, not a bug in our code |

### Fingerprint

Each finding gets a `fingerprint`: a hash of tool, rule, file, lines, package, version and bug ID. It answers "**is this exactly the same alert as before?**", for example when the same report is uploaded twice (week 2). It deliberately leaves out the message text, so a reworded message in a newer scanner version doesn't look like a new alert.

It is **not** the duplicate merging from decision 001, which compares alerts from *different* tools.

Known limit: the fingerprint includes line numbers, so adding a line above a bug changes it. Stable IDs across code changes are a week 7 task.

## Results on real reports

| Practice app | Alerts in | Code alerts | Package alerts → different bugs |
|---|---|---|---|
| lets-be-bad-guys (Django) | 62 | 13 | 49 → 24 |
| damn-vulnerable-flask-application | 122 | 22 | 100 → 50 |

## Options we rejected

| Option | Why not |
|---|---|
| Store each tool's JSON as-is and handle formats later | Every later step would need four code paths |
| Use SARIF as the common format | It describes code alerts well but has no proper place for package name, version and alias IDs, and each tool fills it differently. We may still *export* SARIF later |
| Plain dicts instead of a model | No validation. A code finding without a file would silently get through |
