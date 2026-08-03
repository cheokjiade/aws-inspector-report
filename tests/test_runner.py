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


def test_incomplete_credentials_is_fatal_and_writes_nothing(tmp_path):
    """Exercises the real awsapi.make_session (not the stubbed module), so this
    proves runner.run's try/except around make_session actually surfaces the
    ValueError as a fatal RunResult with no files written."""
    from inspector_report.credentials import Credentials

    config = runner.RunConfig(
        name="prod", output_dir=str(tmp_path), history_days=0,
        credentials=Credentials(access_key="AKIA1", secret_key="", region="us-east-1"),
    )
    result = runner.run(config)
    assert not result.ok
    assert result.paths == []
    assert list(tmp_path.iterdir()) == []
    assert "access key" in result.error.lower()
    assert "secret key" in result.error.lower()
    assert "region" in result.error.lower()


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
    issue = [i for i in result.issues if i.code == "ecr-sweep-aborted"][0]
    assert issue.history_safe is False


def test_describe_repositories_failure_degrades(aws, tmp_path):
    aws.fetch_all_ecr_repos.side_effect = _client_error("AccessDeniedException")
    result = runner.run(_config(tmp_path))
    assert result.ok
    issue = [i for i in result.issues if i.code == "repos-undiscoverable"][0]
    # Only repos with zero findings are dropped - every finding that reaches
    # -latest.xlsx is still present, so this does not taint history.
    assert issue.history_safe is True


def test_issues_reach_the_workbook(aws, tmp_path):
    aws.fetch_ecr_images.side_effect = _client_error("ExpiredTokenException")
    result = runner.run(_config(tmp_path))
    assert len(result.paths) == 3
    counts = set()
    for path in result.paths:
        wb = openpyxl.load_workbook(path)
        assert RUN_ISSUES_SHEET in wb.sheetnames
        ws = wb[RUN_ISSUES_SHEET]
        # Row 1 is the header banner, row 4 is the column header, data starts row 5.
        data_rows = sum(1 for row in range(5, ws.max_row + 1) if ws.cell(row, 1).value is not None)
        counts.add(data_rows)
    assert len(counts) == 1
    assert counts == {len(result.issues)}


def test_per_repository_failure_is_recorded_and_run_continues(aws, tmp_path):
    def fake_fetch(session, repo_names, cancel=None, on_error=None):
        on_error("broken-repo", RuntimeError("denied"))
        return {"my-app": [{"digest": "sha256:a", "tags": [], "pushed_at": None, "last_pulled": None}]}

    aws.fetch_ecr_images.side_effect = fake_fetch
    result = runner.run(_config(tmp_path))
    assert result.ok
    issue = [i for i in result.issues if i.code == "describe-images-failed"][0]
    assert issue.scope == "broken-repo"
    assert issue.history_safe is False
    assert len(result.paths) == 3


def test_partial_ecr_images_salvaged_into_cleanup_report(aws, tmp_path):
    """A credential error mid-ECR-sweep must not throw away images already fetched
    from repositories that succeeded before the failure."""
    from inspector_report.awsapi import PartialEcrImagesError

    partial_images = {"my-app": [
        {"digest": "sha256:a", "tags": ["v1"], "pushed_at": None, "last_pulled": None},
    ]}
    aws.fetch_ecr_images.side_effect = PartialEcrImagesError(
        partial_images, _client_error("ExpiredTokenException")
    )
    result = runner.run(_config(tmp_path))
    assert result.ok
    assert any(i.code == "ecr-sweep-aborted" for i in result.issues)
    cleanup_path = [p for p in result.paths if p.endswith("-ecr-cleanup.xlsx")][0]
    wb = openpyxl.load_workbook(cleanup_path)
    ws = wb["Retained Images"]
    digests = [ws.cell(r, 3).value for r in range(2, ws.max_row + 1)]
    assert "sha256:a" in digests


def test_cancel_during_findings_still_writes_and_marks_unsafe(aws, tmp_path):
    calls = []

    def cancel():
        calls.append(1)
        return len(calls) > 1   # False on the pre-flight check, True afterwards

    result = runner.run(_config(tmp_path), cancel=cancel)
    assert not result.ok
    assert "cancel" in result.error.lower()
    assert result.paths                      # partial reports were still written
    assert any(i.code == "cancelled" for i in result.issues)
    assert all(i.history_safe is False for i in result.issues if i.code == "cancelled")


def test_cancelled_run_marks_the_latest_report_untrustworthy(aws, tmp_path):
    calls = []

    def cancel():
        calls.append(1)
        return len(calls) > 1

    result = runner.run(_config(tmp_path), cancel=cancel)
    latest = [p for p in result.paths if p.endswith("-latest.xlsx")]
    # Previously wrapped in "if latest:" and passed vacuously when the list was
    # empty - assert the file actually exists before asserting anything about it.
    assert latest, "expected a partial -latest.xlsx to still be written"
    ws = openpyxl.load_workbook(latest[0])[RUN_ISSUES_SHEET]
    assert ws.cell(2, 1).value.endswith("No")


def test_write_failure_permission_error_is_translated(aws, tmp_path):
    """A Windows user with the workbook open in Excel gets a translated message
    rather than a raw '[Errno 13] Permission denied'. Uses the real describe_error
    (the `aws` fixture stubs it to str(e) by default) to prove the translation is
    actually wired into the write-failure path, not just implemented in isolation."""
    from inspector_report.awsapi import describe_error as real_describe_error
    aws.describe_error.side_effect = real_describe_error

    exc = PermissionError(13, "Permission denied")
    exc.filename = "locked.xlsx"
    with patch("inspector_report.runner.excel.write_report", side_effect=exc):
        result = runner.run(_config(tmp_path))
    issue = [i for i in result.issues if i.code == "write-failed"][0]
    assert "open in another program" in issue.message
    assert "Errno 13" not in issue.message


def test_all_writes_failing_is_fatal_and_writes_nothing(aws, tmp_path):
    """BLOCKER 3: with no workbook written at all, there is no 'Run Issues' sheet for
    anyone to consult, so this must be fatal (ok is False) rather than the degraded
    exit-2 path."""
    with patch("inspector_report.runner.excel.write_report", side_effect=RuntimeError("disk full")), \
         patch("inspector_report.runner.excel.write_ecr_cleanup_report", side_effect=RuntimeError("disk full")):
        result = runner.run(_config(tmp_path))
    assert not result.ok
    assert result.paths == []
    assert "disk full" in result.error


def test_write_failure_does_not_abort_the_other_reports(aws, tmp_path):
    result = {}
    with patch("inspector_report.runner.excel.write_report", side_effect=[RuntimeError("disk full"), None]):
        result = runner.run(_config(tmp_path))
    assert result.ok
    assert any(i.code == "write-failed" for i in result.issues)
    # Main report failed; the latest-image report (2nd write_report call) and the
    # ECR cleanup report (a different function, unaffected) still made it out.
    assert len(result.paths) == 2
    assert any(p.endswith("-latest.xlsx") for p in result.paths)
    assert any(p.endswith("-ecr-cleanup.xlsx") for p in result.paths)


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


def test_explicit_output_name_is_not_uniquified_and_overwrites(aws, tmp_path):
    """BLOCKER 4: the -N uniquifier exists only to protect a same-minute default-named
    re-run. An explicit --output must overwrite, as it always did - anything downstream
    reading a fixed filename must keep seeing the same path, not a fresh -2, -3, ..."""
    first = runner.run(_config(tmp_path, output_name="fixed.xlsx"))
    second = runner.run(_config(tmp_path, output_name="fixed.xlsx"))
    assert first.paths == second.paths
    assert os.path.basename(first.paths[0]) == "fixed.xlsx"


def test_second_run_does_not_overwrite_the_first(aws, tmp_path):
    first = runner.run(_config(tmp_path))
    second = runner.run(_config(tmp_path))
    assert set(first.paths).isdisjoint(second.paths)


def test_counts_reported(aws, tmp_path):
    result = runner.run(_config(tmp_path))
    assert result.counts["active"] == 1
    assert result.counts["ignored"] == 0
