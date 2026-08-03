import os
from unittest.mock import MagicMock, patch

import openpyxl
import pytest
from botocore.exceptions import ClientError

from inspector_report import runner
from inspector_report.awsapi import PartialFindingsError
from inspector_report.issues import RUN_ISSUES_SHEET

FINDING = {
    "findingArn": "arn:1",
    "title": "CVE-2023-1234 - libssl",
    "severity": {"label": "HIGH"},
    "firstObservedAt": "2024-01-01T00:00:00Z",
    "resources": [{"details": {"awsEcrContainerImage": {
        "repositoryName": "my-app",
        "imageHash": "sha256:a",
        "pushedAt": "2024-01-01T00:00:00Z",
    }}}],
}


def _client_error(code):
    return ClientError({"Error": {"Code": code, "Message": code}}, "Op")


@pytest.fixture
def aws(monkeypatch):
    """Stub every awsapi entry point the runner uses."""
    stub = MagicMock()
    stub.make_session.return_value = MagicMock()
    stub.get_account_id.return_value = "111222333444"
    stub.fetch_findings.return_value = [FINDING]
    stub.fetch_all_ecr_repos.return_value = {"my-app"}
    stub.fetch_ecr_images.return_value = {"my-app": [
        {"digest": "sha256:a", "tags": ["v1"], "pushed_at": None, "last_pulled": None},
    ]}
    stub.describe_error.side_effect = lambda e: str(e)
    monkeypatch.setattr(runner, "awsapi", stub)
    return stub


def _config(tmp_path, **kwargs):
    return runner.RunConfig(name="prod", output_dir=str(tmp_path), history_days=0, **kwargs)


def test_run_writes_three_reports(aws, tmp_path):
    result = runner.run(_config(tmp_path))
    assert result.ok
    assert len(result.paths) == 3
    for path in result.paths:
        assert os.path.exists(path)
        assert os.path.basename(path).startswith("111222333444-inspector-report-")
    assert any(p.endswith("-latest.xlsx") for p in result.paths)
    assert any(p.endswith("-ecr-cleanup.xlsx") for p in result.paths)


def test_run_emits_events_in_phase_order(aws, tmp_path):
    events = []
    runner.run(_config(tmp_path), progress=events.append)
    messages = [e.message for e in events]
    assert messages[0] == "Fetching findings from AWS Inspector v2..."
    assert "Retrieved 1 findings." in messages
    assert any(m.startswith("Report written to:") for m in messages)
    assert all(e.env == "prod" for e in events)


def test_identity_failure_is_fatal_and_writes_nothing(aws, tmp_path):
    aws.get_account_id.side_effect = _client_error("ExpiredTokenException")
    result = runner.run(_config(tmp_path))
    assert not result.ok
    assert result.paths == []
    assert list(tmp_path.iterdir()) == []


def test_findings_failure_on_first_page_is_fatal(aws, tmp_path):
    aws.fetch_findings.side_effect = _client_error("AccessDeniedException")
    result = runner.run(_config(tmp_path))
    assert not result.ok
    assert result.paths == []


def test_partial_findings_still_writes_and_records_issue(aws, tmp_path):
    aws.fetch_findings.side_effect = PartialFindingsError([FINDING], _client_error("ExpiredTokenException"))
    result = runner.run(_config(tmp_path))
    assert result.ok
    assert len(result.paths) == 3
    assert any(i.code == "findings-truncated" for i in result.issues)
    assert all(i.history_safe is False for i in result.issues if i.code == "findings-truncated")


def test_ecr_failure_still_writes_reports_and_records_issue(aws, tmp_path):
    aws.fetch_ecr_images.side_effect = _client_error("ExpiredTokenException")
    result = runner.run(_config(tmp_path))
    assert result.ok
    assert result.issues
    assert any(i.phase == "ecr" for i in result.issues)


def test_describe_repositories_failure_degrades(aws, tmp_path):
    aws.fetch_all_ecr_repos.side_effect = _client_error("AccessDeniedException")
    result = runner.run(_config(tmp_path))
    assert result.ok
    assert any(i.code == "repos-undiscoverable" for i in result.issues)


def test_issues_reach_the_workbook(aws, tmp_path):
    aws.fetch_ecr_images.side_effect = _client_error("ExpiredTokenException")
    result = runner.run(_config(tmp_path))
    main_path = [p for p in result.paths if p.endswith("-latest.xlsx")][0]
    wb = openpyxl.load_workbook(main_path)
    assert RUN_ISSUES_SHEET in wb.sheetnames


def test_cancel_before_fetch_returns_cancelled(aws, tmp_path):
    result = runner.run(_config(tmp_path), cancel=lambda: True)
    assert not result.ok
    assert "cancelled" in result.error.lower()


def test_skip_flags_reduce_outputs(aws, tmp_path):
    result = runner.run(_config(tmp_path, skip_latest=True, skip_cleanup=True))
    assert len(result.paths) == 1


def test_output_name_overrides_default(aws, tmp_path):
    result = runner.run(_config(tmp_path, output_name="custom.xlsx"))
    assert os.path.basename(result.paths[0]) == "custom.xlsx"


def test_second_run_does_not_overwrite_the_first(aws, tmp_path):
    first = runner.run(_config(tmp_path))
    second = runner.run(_config(tmp_path))
    assert set(first.paths).isdisjoint(second.paths)


def test_counts_reported(aws, tmp_path):
    result = runner.run(_config(tmp_path))
    assert result.counts["active"] == 1
    assert result.counts["ignored"] == 0
