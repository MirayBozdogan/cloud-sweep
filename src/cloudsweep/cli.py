"""Command line interface."""

import argparse
import json
import sys
from dataclasses import asdict

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from cloudsweep.checks import CHECKS


def scan(session, snapshot_days):
    """Run every check. One failing check does not stop the others."""
    findings, errors = [], []
    for check in CHECKS:
        try:
            findings.extend(check(session, snapshot_days))
        except (BotoCoreError, ClientError) as error:
            errors.append(f"{check.__name__}: {error}")
    findings.sort(key=lambda finding: finding.monthly_usd, reverse=True)
    return findings, errors


def format_table(findings):
    if not findings:
        return "No forgotten resources found."
    rows = [("CHECK", "RESOURCE", "DETAIL", "USD/MONTH")]
    rows += [
        (f.check, f.resource_id, f.detail, f"{f.monthly_usd:.2f}") for f in findings
    ]
    widths = [max(len(row[i]) for row in rows) for i in range(4)]
    lines = [
        "  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip()
        for row in rows
    ]
    total = sum(f.monthly_usd for f in findings)
    lines += ["", f"{len(findings)} findings, about ${total:.2f} per month"]
    return "\n".join(lines)


def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="cloudsweep",
        description="Find forgotten AWS resources. Read-only: nothing is changed.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    scan_parser = commands.add_parser("scan", help="scan one AWS region")
    scan_parser.add_argument("--region", required=True, help="for example eu-north-1")
    scan_parser.add_argument("--profile", help="AWS profile name")
    scan_parser.add_argument(
        "--snapshot-days",
        type=int,
        default=90,
        help="report snapshots older than this many days (default: 90)",
    )
    scan_parser.add_argument("--json", action="store_true", help="print JSON")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    try:
        session = boto3.Session(profile_name=args.profile, region_name=args.region)
    except BotoCoreError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    if session.get_credentials() is None:
        print("error: no AWS credentials found, run 'aws configure'", file=sys.stderr)
        return 1

    findings, errors = scan(session, args.snapshot_days)
    for error in errors:
        print(f"error: {error}", file=sys.stderr)

    if args.json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
    elif findings or not errors:
        print(format_table(findings))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
