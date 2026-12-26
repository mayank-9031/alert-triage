"""Command line.

    # convert a folder of scanner reports and print the findings
    uv run python -m alert_triage show scan-reports/lets-be-bad-guys \\
        --root datasets/sources/lets-be-bad-guys

    # run the background worker (Ctrl+C to stop); --once stops when the queue is empty
    uv run python -m alert_triage worker
"""

import argparse
import json
import logging
import sys
from collections import Counter
from pathlib import Path

from alert_triage.dedup import find_issues
from alert_triage.findings import Finding, Kind
from alert_triage.parsers import UnknownReportError, parse_report


def load_findings(report_dir: Path, root: str) -> list[Finding]:
    findings: list[Finding] = []
    for path in sorted(report_dir.glob("*.json")):
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
            findings.extend(parse_report(report, root=root))
        except (json.JSONDecodeError, UnknownReportError) as exc:
            print(f"skipped {path.name}: {exc}", file=sys.stderr)
    return findings


def show(findings: list[Finding]) -> None:
    by_tool = Counter(f.tool for f in findings)
    print(f"{len(findings)} findings: " + ", ".join(f"{t} {n}" for t, n in sorted(by_tool.items())))

    code = sorted(
        (f for f in findings if f.kind is Kind.CODE), key=lambda f: (f.file_path, f.start_line)
    )
    if code:
        print("\nCODE")
        print(f"  {'tool':8} {'location':40} {'family':22} {'severity':8} rule")
        for f in code:
            where = f"{f.file_path}:{f.start_line}" + (
                f"-{f.end_line}" if f.end_line != f.start_line else ""
            )
            rule = f.rule_id.split(".")[-1]
            print(f"  {f.tool:8} {where[-40:]:40} {f.family:22} {f.severity:8} {rule}")

    packages = [f for f in findings if f.kind is Kind.PACKAGE]
    if packages:
        unique = {
            (f.package_ecosystem, f.package_name, f.package_version, f.canonical_id)
            for f in packages
        }
        print(f"\nPACKAGES: {len(packages)} alerts, {len(unique)} different bugs (aliases merged)")

    issues = find_issues(findings)
    print(f"\nISSUES: {len(findings)} findings merged into {len(issues)} issues")
    merged = [i for i in issues if i.kind is Kind.CODE and len(i.members) > 1]
    for issue in merged:
        where = f"{issue.file_path}:{issue.start_line}-{issue.end_line}"
        print(
            f"  {where[-40:]:40} {issue.family:22} "
            f"{len(issue.members)} findings from {', '.join(issue.tools)}"
        )


def main() -> None:
    parser = argparse.ArgumentParser(prog="alert_triage")
    sub = parser.add_subparsers(dest="command", required=True)
    show_cmd = sub.add_parser("show", help="convert scanner reports in a folder and print them")
    show_cmd.add_argument("report_dir", type=Path)
    show_cmd.add_argument("--root", default="", help="the folder the scanners were run on")
    worker_cmd = sub.add_parser("worker", help="turn queued scans into findings")
    worker_cmd.add_argument("--once", action="store_true", help="stop when nothing is queued")
    worker_cmd.add_argument("--poll", type=float, default=1.0, help="seconds between checks")
    args = parser.parse_args()
    if args.command == "show":
        show(load_findings(args.report_dir, args.root))
    elif args.command == "worker":
        from alert_triage.worker import run_worker  # needs the database settings

        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
        run_worker(once=args.once, poll_seconds=args.poll)


if __name__ == "__main__":
    main()
