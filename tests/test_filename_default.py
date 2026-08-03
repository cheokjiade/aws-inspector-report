from unittest.mock import MagicMock, patch

from inspector_report import cli, runner


@patch("inspector_report.runner.awsapi")
def test_main_uses_default_filename(mock_awsapi, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    mock_awsapi.make_session.return_value = MagicMock()
    mock_awsapi.get_account_id.return_value = "111222333444"
    mock_awsapi.fetch_findings.return_value = []
    mock_awsapi.fetch_all_ecr_repos.return_value = set()
    mock_awsapi.fetch_ecr_images.return_value = {}

    # runner.py does "from .naming import default_basename", so the name must be patched
    # where it is used, not where it is defined.
    with patch("inspector_report.runner.default_basename",
               return_value="111222333444-inspector-report-260309-1430.xlsx"):
        exit_code = cli.main([])

    assert exit_code == 0
    written = sorted(p.name for p in tmp_path.iterdir())
    assert written == [
        "111222333444-inspector-report-260309-1430-ecr-cleanup.xlsx",
        "111222333444-inspector-report-260309-1430-latest.xlsx",
        "111222333444-inspector-report-260309-1430.xlsx",
    ]


@patch("inspector_report.runner.awsapi")
def test_main_returns_2_when_the_run_had_issues(mock_awsapi, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    mock_awsapi.make_session.return_value = MagicMock()
    mock_awsapi.get_account_id.return_value = "111"
    mock_awsapi.fetch_findings.return_value = []
    mock_awsapi.fetch_all_ecr_repos.side_effect = RuntimeError("denied")
    mock_awsapi.fetch_ecr_images.return_value = {}
    mock_awsapi.describe_error.side_effect = lambda e: str(e)

    assert cli.main([]) == 2


@patch("inspector_report.runner.awsapi")
def test_main_returns_1_when_the_run_failed(mock_awsapi, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    # make_session failure is unconditionally fatal (unlike get_account_id, which the
    # CLI tolerates via allow_unknown_account=True), so this is the case that actually
    # drives cli.main() to exit code 1.
    mock_awsapi.make_session.side_effect = RuntimeError("no credentials")
    mock_awsapi.describe_error.side_effect = lambda e: str(e)

    assert cli.main([]) == 1


def test_config_from_args_maps_every_flag(tmp_path):
    args = cli.parse_args([
        "--output", "custom.xlsx",
        "--severity", "CRITICAL",
        "--repo", "app-a",
        "--status", "SUPPRESSED",
        "--region", "eu-west-1",
        "--history-days", "10",
        "--ignore-cve", "CVE-2024-1",
        "--skip-cleanup",
    ])
    config = cli.config_from_args(args)
    assert config.output_name == "custom.xlsx"
    assert config.severities == ["CRITICAL"]
    assert config.repos == ["app-a"]
    assert config.statuses == ["SUPPRESSED"]
    assert config.region == "eu-west-1"
    assert config.history_days == 10
    assert config.ignore_map == {"CVE-2024-1": ""}
    assert config.skip_cleanup is True
    assert config.skip_latest is False
    assert config.allow_unknown_account is True
