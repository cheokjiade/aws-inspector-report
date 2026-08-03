#!/usr/bin/env python3
"""AWS Inspector v2 ECR vulnerability report generator."""

import argparse
import os
import sys
from datetime import datetime, timezone

import boto3
import openpyxl
from openpyxl.styles import Font

from inspector_report.excel import write_ecr_cleanup_report, write_report
from inspector_report.history import apply_history, find_history_reports, load_history, read_history_from_report
from inspector_report.ignore import build_ignore_map, parse_ignore_file, partition_by_ignore
from inspector_report.naming import parse_report_filename
from inspector_report.processing import (
    AGE_BUCKETS,
    SEVERITY_ORDER,
    age_bucket,
    build_repo_findings,
    build_repo_summary,
    build_severity_summary,
    filter_findings_by_repo,
    filter_latest_image_findings,
    get_image_details,
    latest_digests_from_images,
    normalize_findings,
)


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
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"],
        metavar="LEVEL",
        help="Filter by severity (repeatable): CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL"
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


def get_account_id(region=None):
    """Fetch the AWS account ID using STS."""
    kwargs = {}
    if region:
        kwargs["region_name"] = region
    sts = boto3.client("sts", **kwargs)
    try:
        return sts.get_caller_identity()["Account"]
    except Exception:
        return "unknown"


def fetch_all_ecr_repos(region=None):
    """Return the set of all ECR repository names in the account/region.

    Returns an empty set on error so the caller can fall back to repos derived
    from findings (fail-open, matching fetch_ecr_images).
    """
    kwargs = {}
    if region:
        kwargs["region_name"] = region
    try:
        ecr = boto3.client("ecr", **kwargs)
        paginator = ecr.get_paginator("describe_repositories")
        names = set()
        for page in paginator.paginate():
            for repo in page.get("repositories", []):
                name = repo.get("repositoryName")
                if name:
                    names.add(name)
        return names
    except Exception:
        return set()


def fetch_ecr_images(repo_names, region=None):
    """Fetch all image details from ECR for the given repos.

    Returns {repo: [{"digest", "tags", "pushed_at", "last_pulled"}, ...]}.
    """
    kwargs = {}
    if region:
        kwargs["region_name"] = region
    ecr = boto3.client("ecr", **kwargs)
    all_images = {}
    for repo in repo_names:
        try:
            paginator = ecr.get_paginator("describe_images")
            images = []
            for page in paginator.paginate(repositoryName=repo):
                for img in page.get("imageDetails", []):
                    digest = img.get("imageDigest")
                    pushed = img.get("imagePushedAt")
                    if digest and pushed:
                        images.append({
                            "digest": digest,
                            "tags": img.get("imageTags", []),
                            "pushed_at": pushed,
                            "last_pulled": img.get("lastRecordedPullTime"),
                        })
            all_images[repo] = images
        except Exception:
            continue
    return all_images


def fetch_findings(args):
    """Fetch ECR findings from AWS Inspector v2, returning a flat list."""
    kwargs = {}
    if args.region:
        kwargs["region_name"] = args.region

    client = boto3.client("inspector2", **kwargs)
    paginator = client.get_paginator("list_findings")

    filter_criteria = {
        "findingType": [{"comparison": "EQUALS", "value": "PACKAGE_VULNERABILITY"}],
        "resourceType": [{"comparison": "EQUALS", "value": "AWS_ECR_CONTAINER_IMAGE"}],
        "findingStatus": [
            {"comparison": "EQUALS", "value": s} for s in args.status
        ],
    }

    if args.severity:
        filter_criteria["severity"] = [
            {"comparison": "EQUALS", "value": s} for s in args.severity
        ]

    # Pass repo filter only for single repo (API uses AND for multiple values).
    # For multiple repos, filter client-side after fetching.
    if len(args.repo) == 1:
        filter_criteria["ecrImageRepositoryName"] = [
            {"comparison": "EQUALS", "value": args.repo[0]}
        ]

    findings = []
    for page in paginator.paginate(filterCriteria=filter_criteria):
        findings.extend(page.get("findings", []))

    # Client-side repo filter when multiple repos are specified
    if len(args.repo) > 1:
        findings = filter_findings_by_repo(findings, args.repo)

    return findings


def main():
    args = parse_args()

    account_id = get_account_id(args.region)

    if args.output is None:
        timestamp = datetime.now().strftime("%y%m%d-%H%M")
        args.output = f"{account_id}-inspector-report-{timestamp}.xlsx"

    print("Fetching findings from AWS Inspector v2...")
    raw_findings = fetch_findings(args)
    print(f"Retrieved {len(raw_findings)} findings.")

    ignore_map = build_ignore_map(ignore_file=args.ignore_file, ignore_cves=args.ignore_cve)
    if ignore_map:
        print(f"Ignore list: {len(ignore_map)} CVE ID(s) will be moved to 'Ignored Findings' sheet.")

    findings = normalize_findings(raw_findings)
    findings, ignored = partition_by_ignore(findings, ignore_map)

    severity_summary = build_severity_summary(findings)
    repo_summary = build_repo_summary(findings)
    repo_findings = build_repo_findings(findings)

    write_report(args.output, severity_summary, repo_summary, repo_findings,
                 ignored_findings=ignored)
    print(f"Report written to: {args.output} ({len(findings)} active, {len(ignored)} ignored)")

    need_ecr = not args.skip_latest or not args.skip_cleanup
    ecr_images = {}
    ecr_latest = {}
    if need_ecr:
        repos_in_findings = set()
        for f in raw_findings:
            details = get_image_details(f)
            repo = details.get("repositoryName")
            if repo:
                repos_in_findings.add(repo)
        if args.repo:
            repo_set = set(args.repo)
        else:
            repo_set = fetch_all_ecr_repos(args.region) | repos_in_findings
        print(f"Querying ECR for image details across {len(repo_set)} repos...")
        ecr_images = fetch_ecr_images(repo_set, args.region)
        ecr_latest = latest_digests_from_images(ecr_images)

    if not args.skip_latest:
        latest_raw = filter_latest_image_findings(raw_findings, ecr_latest)
        print(f"Filtered to {len(latest_raw)} findings for latest images.")
        latest_findings = normalize_findings(latest_raw)

        if args.history_days > 0:
            history_dir = os.path.dirname(os.path.abspath(args.output)) or "."
            history = load_history(history_dir, account_id, args.history_days)
            if history:
                matched = apply_history(latest_findings, history)
                print(f"Applied {matched} first-discovered dates from {len(history)} historical entries.")

        latest_findings, latest_ignored = partition_by_ignore(latest_findings, ignore_map)

        latest_severity = build_severity_summary(latest_findings)
        latest_repo = build_repo_summary(latest_findings, repos=ecr_latest.keys())
        latest_repo_findings = build_repo_findings(latest_findings)
        latest_output = args.output.replace(".xlsx", "-latest.xlsx")
        write_report(latest_output, latest_severity, latest_repo, latest_repo_findings,
                     ignored_findings=latest_ignored)
        print(f"Latest-image report written to: {latest_output} "
              f"({len(latest_findings)} active, {len(latest_ignored)} ignored)")

    in_use_digests = set()
    for f in raw_findings:
        d = get_image_details(f)
        if d.get("inUseCount", 0) > 0 and d.get("imageHash"):
            in_use_digests.add(d["imageHash"])

    if not args.skip_cleanup:
        cleanup_output = args.output.replace(".xlsx", "-ecr-cleanup.xlsx")
        write_ecr_cleanup_report(cleanup_output, ecr_images, ecr_latest, in_use_digests, args.region)
        total_old = sum(
            sum(1 for img in imgs if img["digest"] != ecr_latest.get(repo) and img["digest"] not in in_use_digests)
            for repo, imgs in ecr_images.items()
        )
        print(f"ECR cleanup report written to: {cleanup_output} ({total_old} old/idle images across {len(ecr_images)} repos)")


if __name__ == "__main__":
    main()
