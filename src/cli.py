"""
IAM Security Auditor — CLI implementation.

Collects IAM state from the AWS account boto3 is configured for, runs it
through the checks in src/checks.py, and reports findings via
src/report.py. This is what both the top-level `python main.py` (run
in-place, no install needed) and the installed `iam-audit` console script
(after `pip install -e .`) call into — see pyproject.toml's
[project.scripts] entry point.

Usage:
    iam-audit
    iam-audit --output all --severity-threshold MEDIUM
    iam-audit --max-key-age-days 60 --cis-only
"""
import argparse
import sys

from . import checks, collector, report

SEVERITY_CHOICES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="iam-audit",
        description="Audit an AWS account's IAM configuration for common security misconfigurations.",
    )
    parser.add_argument(
        "--output",
        choices=["json", "html", "console", "all"],
        default="console",
        help="Report format(s) to produce (default: console).",
    )
    parser.add_argument(
        "--severity-threshold",
        choices=SEVERITY_CHOICES,
        default="LOW",
        help="Only include findings at or above this severity (default: LOW, i.e. everything).",
    )
    parser.add_argument(
        "--max-key-age-days",
        type=int,
        default=90,
        help="Access keys older than this (in days) are flagged (default: 90).",
    )
    parser.add_argument(
        "--json-path",
        default="iam_audit_report.json",
        help="Where to write the JSON report when --output json/all is used.",
    )
    parser.add_argument(
        "--html-path",
        default="iam_audit_report.html",
        help="Where to write the HTML report when --output html/all is used.",
    )
    parser.add_argument(
        "--cis-only",
        action="store_true",
        help="Only show findings that map to a CIS AWS Foundations Benchmark control.",
    )
    return parser.parse_args(argv)


def filter_by_severity(findings: list[dict], threshold: str) -> list[dict]:
    min_rank = checks.SEVERITY_ORDER[threshold]
    return [f for f in findings if checks.SEVERITY_ORDER.get(f["severity"], 0) >= min_rank]


def filter_cis_only(findings: list[dict]) -> list[dict]:
    return [f for f in findings if f.get("cis_control")]


def main(argv=None) -> int:
    args = parse_args(argv)

    print("=" * 60)
    print("IAM Security Auditor")
    print("=" * 60)

    try:
        data = collector.collect_all()
    except Exception as e:
        print(f"\n[FATAL] Could not complete data collection: {e}", file=sys.stderr)
        return 1

    print("\n[*] Running checks...")
    findings = checks.run_all_checks(data, args)
    findings = filter_by_severity(findings, args.severity_threshold)
    if args.cis_only:
        findings = filter_cis_only(findings)

    scope_note = " (CIS-mapped only)" if args.cis_only else ""
    print(f"[*] {len(findings)} finding(s) at or above severity {args.severity_threshold}{scope_note}.")

    if args.output in ("console", "all"):
        report.print_console(findings)
    if args.output in ("json", "all"):
        report.write_json(findings, args.json_path, account_id=data.get("account_id"))
    if args.output in ("html", "all"):
        report.write_html(findings, args.html_path, account_id=data.get("account_id"))

    return 0
