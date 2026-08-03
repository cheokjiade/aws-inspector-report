import os
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import openpyxl

from inspector_report import cli, runner

SAMPLE_FINDING = {
    "findingArn": "arn:aws:inspector2:us-east-1:123:finding/app-a-CRITICAL",
    "title": "CVE-2023-1234 - Vulnerability in app-a.",
    "severity": {"label": "CRITICAL"},
    "firstObservedAt": (datetime.now(timezone.utc) - timedelta(days=5)).isoformat(),
    "status": "ACTIVE",
    "remediation": {"recommendation": {"text": "Fix app-a"}},
    "resources": [{
        "type": "AWS_ECR_CONTAINER_IMAGE",
        "details": {"awsEcrContainerImage": {"repositoryName": "app-a"}}
    }],
}


def _stub_awsapi(mock_awsapi, findings):
    mock_awsapi.make_session.return_value = MagicMock()
    mock_awsapi.get_account_id.return_value = "111222333444"
    mock_awsapi.fetch_findings.return_value = findings
    mock_awsapi.fetch_all_ecr_repos.return_value = set()
    mock_awsapi.fetch_ecr_images.return_value = {}
    mock_awsapi.describe_error.side_effect = lambda e: str(e)


@patch("inspector_report.runner.awsapi")
def test_main_creates_report(mock_awsapi, tmp_path):
    _stub_awsapi(mock_awsapi, [SAMPLE_FINDING])
    out = str(tmp_path / "report.xlsx")
    assert cli.main(["--output", out]) == 0

    wb = openpyxl.load_workbook(out)
    assert "Severity Summary" in wb.sheetnames
    assert "Repository Summary" in wb.sheetnames


@patch("inspector_report.runner.awsapi")
def test_main_empty_findings_creates_report(mock_awsapi, tmp_path):
    _stub_awsapi(mock_awsapi, [])
    out = str(tmp_path / "report.xlsx")
    assert cli.main(["--output", out]) == 0
    assert os.path.exists(out)


def test_latest_report_inherits_first_discovered_from_prior_report(tmp_path, monkeypatch):
    from inspector_report.history import apply_history, load_history
    from inspector_report.processing import (
        build_repo_findings,
        build_repo_summary,
        build_severity_summary,
    )
    from inspector_report.excel import write_report

    # Step 1: write a "prior" report with an old date for CVE-A in app-a
    old_date = datetime(2025, 1, 1, tzinfo=timezone.utc)
    prior_findings = [{
        "repo": "app-a",
        "severity": "HIGH",
        "title": "CVE-A",
        "remediation": "",
        "first_observed": old_date,
        "age_days": 400,
        "age_bucket": "> 90 days",
        "vulnerability_id": "CVE-2025-0001",
    }]
    prior_path = str(tmp_path / "111-inspector-report-250101-1200-latest.xlsx")
    write_report(
        prior_path,
        build_severity_summary(prior_findings),
        build_repo_summary(prior_findings),
        build_repo_findings(prior_findings),
    )

    # Step 2: simulate current Inspector findings where the image is brand-new
    new_date = datetime(2026, 4, 1, tzinfo=timezone.utc)
    current = [{
        "repo": "app-a",
        "severity": "HIGH",
        "title": "CVE-A",
        "remediation": "",
        "first_observed": new_date,
        "age_days": 13,
        "age_bucket": "< 30 days",
        "vulnerability_id": "CVE-2025-0001",
    }]

    # Step 3: load history and apply
    history = load_history(str(tmp_path), "111", max_age_days=600,
                           now=datetime(2026, 4, 14, tzinfo=timezone.utc))
    assert history[("app-a", "CVE-A")] == old_date
    matched = apply_history(current, history, now=datetime(2026, 4, 14, tzinfo=timezone.utc))
    assert matched == 1
    assert current[0]["first_observed"] == old_date
    assert current[0]["age_bucket"] == "> 90 days"
