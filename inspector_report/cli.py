"""Command-line front end: argparse in, stdout and an exit code out."""

import argparse
import sys

from .ignore import build_ignore_map
from .runner import RunConfig, run


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Generate an Excel report from AWS Inspector v2 ECR findings."
    )
    parser.add_argument(
        "--output", default=None,
        help="Output filename (default: <aws_account_id>-inspector-report-<YYMMDD>-<HHmm>.xlsx)"
    )
    parser.add_argument(
        "--severity", action="append", default=[],
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "UNTRIAGED"],
        metavar="LEVEL",
        help="Filter by severity (repeatable): CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL, UNTRIAGED. "
             "Findings display as 'Untriaged' regardless of which of INFORMATIONAL/UNTRIAGED "
             "Inspector reported; pass both to catch every finding in that display bucket."
    )
    parser.add_argument(
        "--repo", action="append", default=[],
        metavar="NAME",
        help="Filter to specific ECR repo name (repeatable)"
    )
    parser.add_argument(
        "--status", action="append", default=None,
        choices=["ACTIVE", "SUPPRESSED", "CLOSED"],
        metavar="STATUS",
        help="Filter by finding status (default: ACTIVE). Options: ACTIVE, SUPPRESSED, CLOSED"
    )
    parser.add_argument(
        "--region", default=None,
        help="AWS region (default: from AWS_DEFAULT_REGION env var)"
    )
    parser.add_argument(
        "--skip-latest", action="store_true",
        help="Skip generating the latest-image-only report"
    )
    parser.add_argument(
        "--skip-cleanup", action="store_true",
        help="Skip generating the ECR image cleanup report"
    )
    parser.add_argument(
        "--history-days", type=int, default=60, metavar="DAYS",
        help="Look back N days of past -latest.xlsx reports to preserve first-discovered dates. "
             "Set to 0 to disable. Only applies to the latest-image report. Default: 60"
    )
    parser.add_argument(
        "--ignore-cve", action="append", default=[], metavar="CVE_ID",
        help="Ignore a CVE ID in summaries; still listed on the 'Ignored Findings' sheet (repeatable)"
    )
    parser.add_argument(
        "--ignore-file", default=None, metavar="PATH",
        help="Path to a file with CVE IDs to ignore (one per line; '# reason' allowed for trailing notes)"
    )
    args = parser.parse_args(argv)
    if args.status is None:
        args.status = ["ACTIVE"]
    return args


def config_from_args(args):
    """Build a RunConfig from parsed CLI arguments.

    allow_unknown_account preserves the CLI's historical tolerance of an STS failure;
    the GUI never sets it, because an unknown account silently disables history.
    """
    return RunConfig(
        name="",
        credentials=None,
        region=args.region,
        output_dir=".",
        output_name=args.output,
        severities=args.severity,
        repos=args.repo,
        statuses=args.status,
        history_days=args.history_days,
        ignore_map=build_ignore_map(ignore_file=args.ignore_file, ignore_cves=args.ignore_cve),
        skip_latest=args.skip_latest,
        skip_cleanup=args.skip_cleanup,
        allow_unknown_account=True,
    )


def main(argv=None):
    """Run once and return an exit code: 0 clean, 2 completed with issues, 1 failed."""
    args = parse_args(argv)
    config = config_from_args(args)
    reported_error = []

    def report(event):
        stream = sys.stderr if event.level in ("warning", "error") else sys.stdout
        prefix = {"warning": "Warning: ", "error": "Error: "}.get(event.level, "")
        if event.level == "error":
            # The event stream already told the user why the run failed; the
            # summary below would only repeat it in different words.
            reported_error.append(True)
        print(prefix + event.message, file=stream)

    result = run(config, progress=report)

    if not result.ok:
        if not reported_error:
            print("Error: {}".format(result.error), file=sys.stderr)
        return 1
    if result.issues:
        print("Completed with {} issue(s); see the 'Run Issues' sheet.".format(len(result.issues)))
        return 2
    return 0
