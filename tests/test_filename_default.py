from unittest.mock import MagicMock, patch

from inspector_report import cli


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
def test_relative_output_prints_and_returns_the_bare_name(mock_awsapi, tmp_path, monkeypatch, capsys):
    """runner.py joins the CLI's output_dir='.' with the filename unnormalised, which
    used to print './myreport.xlsx' (or '.\\myreport.xlsx' on Windows) where the old
    single-file report.py printed the bare name."""
    monkeypatch.chdir(tmp_path)
    mock_awsapi.make_session.return_value = MagicMock()
    mock_awsapi.get_account_id.return_value = "111"
    mock_awsapi.fetch_findings.return_value = []
    mock_awsapi.fetch_all_ecr_repos.return_value = set()
    mock_awsapi.fetch_ecr_images.return_value = {}
    mock_awsapi.describe_error.side_effect = lambda e: str(e)

    exit_code = cli.main(["--output", "myreport.xlsx"])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "myreport.xlsx" in captured.out
    assert "./myreport.xlsx" not in captured.out
    assert ".\\myreport.xlsx" not in captured.out
    assert (tmp_path / "myreport.xlsx").exists()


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
def test_degraded_run_puts_warning_on_stderr_and_progress_on_stdout(mock_awsapi, tmp_path, monkeypatch, capsys):
    """The event stream is the only place a warning is printed - main() must not
    also re-print result.error, and the warning must be typographically distinct
    (on stderr, prefixed) from ordinary progress lines on stdout."""
    monkeypatch.chdir(tmp_path)
    mock_awsapi.make_session.return_value = MagicMock()
    mock_awsapi.get_account_id.return_value = "111"
    mock_awsapi.fetch_findings.return_value = []
    mock_awsapi.fetch_all_ecr_repos.side_effect = RuntimeError("denied")
    mock_awsapi.fetch_ecr_images.return_value = {}
    mock_awsapi.describe_error.side_effect = lambda e: str(e)

    exit_code = cli.main([])
    captured = capsys.readouterr()

    assert exit_code == 2
    assert "Warning:" in captured.err
    assert "denied" in captured.err
    assert "Warning:" not in captured.out
    assert "Fetching findings from AWS Inspector v2..." in captured.out


@patch("inspector_report.runner.awsapi")
def test_main_returns_1_when_the_run_failed(mock_awsapi, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    # make_session failure is unconditionally fatal (unlike get_account_id, which the
    # CLI tolerates via allow_unknown_account=True), so this is the case that actually
    # drives cli.main() to exit code 1.
    mock_awsapi.make_session.side_effect = RuntimeError("no credentials")
    mock_awsapi.describe_error.side_effect = lambda e: str(e)

    assert cli.main([]) == 1


@patch("inspector_report.runner.awsapi")
def test_a_fatal_session_failure_prints_exactly_one_error_line(mock_awsapi, tmp_path, monkeypatch, capsys):
    """CRITICAL 1: result.error is the bare message but the emitted event is
    prefixed ('Could not create AWS session: ...'), so string-matching them to
    suppress the summary line never actually matched - main() printed the
    error twice. Track whether an error event was seen with a flag instead."""
    monkeypatch.chdir(tmp_path)
    mock_awsapi.make_session.side_effect = RuntimeError("no credentials")
    mock_awsapi.describe_error.side_effect = lambda e: str(e)

    assert cli.main([]) == 1
    stderr = capsys.readouterr().err
    assert stderr.count("Error:") == 1
    assert "no credentials" in stderr


@patch("inspector_report.runner.awsapi")
def test_a_fatal_findings_failure_prints_exactly_one_error_line(mock_awsapi, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    mock_awsapi.make_session.return_value = MagicMock()
    mock_awsapi.get_account_id.return_value = "111"
    mock_awsapi.fetch_findings.side_effect = RuntimeError("throttled")
    mock_awsapi.describe_error.side_effect = lambda e: str(e)

    assert cli.main([]) == 1
    stderr = capsys.readouterr().err
    assert stderr.count("Error:") == 1


@patch("inspector_report.runner.awsapi")
def test_main_returns_1_when_every_write_fails(mock_awsapi, tmp_path, monkeypatch):
    """BLOCKER 3: previously this printed 'Completed with N issue(s); see the Run
    Issues sheet' and exited 2 even though nothing was written at all - there is no
    sheet anywhere to see."""
    monkeypatch.chdir(tmp_path)
    mock_awsapi.make_session.return_value = MagicMock()
    mock_awsapi.get_account_id.return_value = "111"
    mock_awsapi.fetch_findings.return_value = []
    mock_awsapi.fetch_all_ecr_repos.return_value = set()
    mock_awsapi.fetch_ecr_images.return_value = {}
    mock_awsapi.describe_error.side_effect = lambda e: str(e)

    with patch("inspector_report.runner.excel.write_report", side_effect=RuntimeError("disk full")), \
         patch("inspector_report.runner.excel.write_ecr_cleanup_report", side_effect=RuntimeError("disk full")):
        exit_code = cli.main([])

    assert exit_code == 1
    assert list(tmp_path.iterdir()) == []


@patch("inspector_report.runner.awsapi")
def test_main_returns_2_when_one_of_three_writes_fails(mock_awsapi, tmp_path, monkeypatch):
    """A run that wrote *some* reports keeps the degraded exit-2 path."""
    from inspector_report import excel

    monkeypatch.chdir(tmp_path)
    mock_awsapi.make_session.return_value = MagicMock()
    mock_awsapi.get_account_id.return_value = "111"
    mock_awsapi.fetch_findings.return_value = []
    mock_awsapi.fetch_all_ecr_repos.return_value = set()
    mock_awsapi.fetch_ecr_images.return_value = {}
    mock_awsapi.describe_error.side_effect = lambda e: str(e)

    real_write_report = excel.write_report
    calls = []

    def flaky_write_report(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("disk full")
        return real_write_report(*args, **kwargs)

    with patch("inspector_report.runner.excel.write_report", side_effect=flaky_write_report):
        exit_code = cli.main([])

    assert exit_code == 2
    written = [f for f in tmp_path.iterdir() if f.is_file()]
    assert len(written) == 2
    for f in written:
        assert f.exists()


@patch("inspector_report.runner.awsapi")
def test_main_prints_the_error_when_no_reports_were_written(mock_awsapi, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    mock_awsapi.make_session.return_value = MagicMock()
    mock_awsapi.get_account_id.return_value = "111"
    mock_awsapi.fetch_findings.return_value = []
    mock_awsapi.fetch_all_ecr_repos.return_value = set()
    mock_awsapi.fetch_ecr_images.return_value = {}
    mock_awsapi.describe_error.side_effect = lambda e: str(e)

    with patch("inspector_report.runner.excel.write_report", side_effect=OSError("disk full")), \
         patch("inspector_report.runner.excel.write_ecr_cleanup_report", side_effect=OSError("disk full")):
        code = cli.main([])

    assert code == 1
    assert "Error:" in capsys.readouterr().err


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
