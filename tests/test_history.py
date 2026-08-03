import os
from datetime import datetime, timezone, timedelta
import pytest
import openpyxl

from inspector_report.history import (
    find_history_reports,
    read_history_from_report,
    load_history,
    report_is_history_safe,
    apply_history,
)
from inspector_report.issues import RUN_ISSUES_SHEET, HISTORY_MARKER_PREFIX
from inspector_report.naming import parse_report_filename
from inspector_report.excel import write_report
from inspector_report.processing import (
    age_bucket,
    build_severity_summary,
    build_repo_summary,
    build_repo_findings,
)


NOW = datetime(2026, 4, 14, 15, 0, tzinfo=timezone.utc)


def test_parse_report_filename_valid():
    # naming.parse_report_filename returns a local-aware datetime (see its docstring:
    # filenames are written in local time by default_basename), so this asserts the
    # wall-clock fields and tz-awareness rather than a hardcoded UTC instant - the
    # latter would only hold on a machine whose local zone happens to be UTC.
    account, ts = parse_report_filename("111222333444-inspector-report-260309-1430-latest.xlsx")
    assert account == "111222333444"
    assert (ts.year, ts.month, ts.day, ts.hour, ts.minute) == (2026, 3, 9, 14, 30)
    assert ts.tzinfo is not None


def test_parse_report_filename_with_dir_prefix():
    account, ts = parse_report_filename("/tmp/out/555-inspector-report-251201-0900-latest.xlsx")
    assert account == "555"
    assert (ts.year, ts.month, ts.day, ts.hour, ts.minute) == (2025, 12, 1, 9, 0)


def test_parse_report_filename_non_latest_returns_none():
    assert parse_report_filename("111-inspector-report-260309-1430.xlsx") is None


def test_parse_report_filename_non_matching_returns_none():
    assert parse_report_filename("something-else.xlsx") is None
    assert parse_report_filename("111-inspector-report-260309-1430-ecr-cleanup.xlsx") is None


def test_find_history_reports_filters_by_account(tmp_path):
    (tmp_path / "111-inspector-report-260310-1000-latest.xlsx").write_bytes(b"")
    (tmp_path / "999-inspector-report-260310-1000-latest.xlsx").write_bytes(b"")
    result = find_history_reports(str(tmp_path), "111", max_age_days=60, now=NOW)
    assert len(result) == 1
    assert result[0].endswith("111-inspector-report-260310-1000-latest.xlsx")


def test_find_history_reports_filters_by_age(tmp_path):
    (tmp_path / "111-inspector-report-260410-1000-latest.xlsx").write_bytes(b"")  # 4 days old
    (tmp_path / "111-inspector-report-260101-1000-latest.xlsx").write_bytes(b"")  # >90 days old
    result = find_history_reports(str(tmp_path), "111", max_age_days=60, now=NOW)
    assert len(result) == 1
    assert "260410" in result[0]


def test_find_history_reports_excludes_non_latest(tmp_path):
    (tmp_path / "111-inspector-report-260410-1000-latest.xlsx").write_bytes(b"")
    (tmp_path / "111-inspector-report-260410-1000.xlsx").write_bytes(b"")
    (tmp_path / "111-inspector-report-260410-1000-ecr-cleanup.xlsx").write_bytes(b"")
    result = find_history_reports(str(tmp_path), "111", max_age_days=60, now=NOW)
    assert len(result) == 1
    assert result[0].endswith("latest.xlsx")


def test_find_history_reports_empty_dir(tmp_path):
    assert find_history_reports(str(tmp_path), "111", max_age_days=60, now=NOW) == []


def test_find_history_reports_missing_dir():
    assert find_history_reports("/nonexistent/path/xyz", "111", max_age_days=60, now=NOW) == []


def test_parse_report_filename_invalid_date_in_valid_pattern():
    # Regex matches (6 digits + 4 digits) but date is semantically invalid
    assert parse_report_filename("111-inspector-report-261399-2500-latest.xlsx") is None


def test_find_history_reports_includes_report_at_exact_cutoff(tmp_path):
    # Report timestamped exactly at (now - max_age_days) should be included (cutoff is strict <).
    # parse_report_filename now reads the filename digits as local time (matching
    # default_basename, which writes local time), so the fixture must encode the local
    # wall-clock representation of the target instant rather than its raw UTC fields -
    # otherwise this test's own outcome would depend on the machine's UTC offset.
    exact_cutoff = NOW - timedelta(days=60)
    fname = f"111-inspector-report-{exact_cutoff.astimezone().strftime('%y%m%d-%H%M')}-latest.xlsx"
    (tmp_path / fname).write_bytes(b"")
    result = find_history_reports(str(tmp_path), "111", max_age_days=60, now=NOW)
    assert len(result) == 1
    assert result[0].endswith(fname)


def test_find_history_reports_excludes_report_just_before_cutoff(tmp_path):
    # One minute older than the cutoff — must be excluded
    just_before = NOW - timedelta(days=60, minutes=1)
    fname = f"111-inspector-report-{just_before.astimezone().strftime('%y%m%d-%H%M')}-latest.xlsx"
    (tmp_path / fname).write_bytes(b"")
    result = find_history_reports(str(tmp_path), "111", max_age_days=60, now=NOW)
    assert result == []


def _finding(repo, title, date, vuln="CVE-2024-0001"):
    return {
        "repo": repo,
        "severity": "HIGH",
        "title": title,
        "remediation": "fix",
        "first_observed": date,
        "age_days": 30,
        "age_bucket": "30-60 days",
        "vulnerability_id": vuln,
    }


def _write_fixture_report(path, findings):
    write_report(
        path,
        build_severity_summary(findings),
        build_repo_summary(findings),
        build_repo_findings(findings),
    )


def test_read_history_from_report_basic(tmp_path):
    date1 = datetime(2025, 8, 1, tzinfo=timezone.utc)
    date2 = datetime(2025, 9, 15, tzinfo=timezone.utc)
    findings = [
        _finding("app-a", "CVE-A - openssl", date1),
        _finding("app-b", "CVE-B - python", date2),
    ]
    path = str(tmp_path / "111-inspector-report-250915-1000-latest.xlsx")
    _write_fixture_report(path, findings)

    history = read_history_from_report(path)
    assert history[("app-a", "CVE-A - openssl")] == date1
    assert history[("app-b", "CVE-B - python")] == date2


def test_read_history_from_report_handles_truncated_repo_name(tmp_path):
    # Two repos that both truncate to the same 31-char prefix
    repo_long_a = "a" * 32 + "X"
    repo_long_b = "a" * 32 + "Y"
    date_a = datetime(2025, 10, 1, tzinfo=timezone.utc)
    date_b = datetime(2025, 11, 1, tzinfo=timezone.utc)
    findings = [
        _finding(repo_long_a, "Title A", date_a),
        _finding(repo_long_b, "Title B", date_b),
    ]
    path = str(tmp_path / "111-inspector-report-251001-1000-latest.xlsx")
    _write_fixture_report(path, findings)

    history = read_history_from_report(path)
    # Distinct dates confirm each repo's sheet was resolved correctly,
    # not just that both keys landed in the result.
    assert history[(repo_long_a, "Title A")] == date_a
    assert history[(repo_long_b, "Title B")] == date_b


def test_read_history_from_report_missing_file_returns_empty(tmp_path):
    history = read_history_from_report(str(tmp_path / "nonexistent.xlsx"))
    assert history == {}


def test_read_history_from_report_skips_total_row(tmp_path):
    date = datetime(2025, 10, 1, tzinfo=timezone.utc)
    findings = [_finding("app-a", "T1", date)]
    path = str(tmp_path / "111-inspector-report-251001-1000-latest.xlsx")
    _write_fixture_report(path, findings)

    history = read_history_from_report(path)
    # Confirm no entry keyed by "Total" leaked in
    assert not any(k[0] == "Total" for k in history)


def test_load_history_merges_across_reports_taking_earliest(tmp_path):
    earlier = datetime(2025, 6, 1, tzinfo=timezone.utc)
    later = datetime(2025, 9, 1, tzinfo=timezone.utc)

    # Newer report has a later date for the same finding
    findings1 = [_finding("app-a", "CVE-A", later)]
    _write_fixture_report(str(tmp_path / "111-inspector-report-250901-1000-latest.xlsx"), findings1)

    # Older report has the true earliest date
    findings2 = [_finding("app-a", "CVE-A", earlier)]
    _write_fixture_report(str(tmp_path / "111-inspector-report-250601-1000-latest.xlsx"), findings2)

    now = datetime(2025, 9, 2, tzinfo=timezone.utc)
    history = load_history(str(tmp_path), "111", max_age_days=365, now=now)
    assert history[("app-a", "CVE-A")] == earlier


def test_load_history_returns_empty_when_no_reports(tmp_path):
    history = load_history(str(tmp_path), "111", max_age_days=60)
    assert history == {}


def test_apply_history_overrides_with_earlier_date():
    now = datetime(2026, 4, 14, tzinfo=timezone.utc)
    current_date = datetime(2026, 3, 1, tzinfo=timezone.utc)
    historical = datetime(2025, 1, 1, tzinfo=timezone.utc)

    findings = [{
        "repo": "app-a",
        "severity": "HIGH",
        "title": "CVE-A",
        "remediation": "",
        "first_observed": current_date,
        "age_days": (now - current_date).days,
        "age_bucket": age_bucket((now - current_date).days),
        "vulnerability_id": "CVE-2024-0001",
    }]
    history = {("app-a", "CVE-A"): historical}

    matched = apply_history(findings, history, now=now)
    assert matched == 1
    assert findings[0]["first_observed"] == historical
    assert findings[0]["age_days"] == (now - historical).days
    assert findings[0]["age_bucket"] == "> 90 days"


def test_apply_history_ignores_later_date():
    now = datetime(2026, 4, 14, tzinfo=timezone.utc)
    current_date = datetime(2025, 1, 1, tzinfo=timezone.utc)
    historical = datetime(2026, 3, 1, tzinfo=timezone.utc)  # later than current

    findings = [{
        "repo": "app-a", "severity": "HIGH", "title": "CVE-A", "remediation": "",
        "first_observed": current_date,
        "age_days": (now - current_date).days,
        "age_bucket": age_bucket((now - current_date).days),
        "vulnerability_id": "",
    }]
    history = {("app-a", "CVE-A"): historical}

    matched = apply_history(findings, history, now=now)
    assert matched == 0
    assert findings[0]["first_observed"] == current_date


def test_apply_history_no_match_leaves_finding_unchanged():
    now = datetime(2026, 4, 14, tzinfo=timezone.utc)
    current_date = datetime(2026, 3, 1, tzinfo=timezone.utc)
    findings = [{
        "repo": "app-a", "severity": "HIGH", "title": "CVE-A", "remediation": "",
        "first_observed": current_date,
        "age_days": (now - current_date).days,
        "age_bucket": "30-60 days",
        "vulnerability_id": "",
    }]
    history = {("other-repo", "other-title"): datetime(2024, 1, 1, tzinfo=timezone.utc)}

    matched = apply_history(findings, history, now=now)
    assert matched == 0
    assert findings[0]["first_observed"] == current_date


from inspector_report.issues import Issue


def test_zero_row_repo_does_not_steal_a_truncated_sheet_name(tmp_path):
    """A clean repo appears in the summary with no sheet of its own.

    If the reader allocates a name for it, the colliding repo that *does* have findings
    is read from the wrong sheet and its history is lost.
    """
    clean_repo = "a" * 32 + "-clean"     # zero findings, summary row only
    busy_repo = "a" * 32 + "-busy"       # has findings, same 31-char truncation
    date = datetime(2025, 7, 1, tzinfo=timezone.utc)
    findings = [_finding(busy_repo, "Title B", date)]

    path = str(tmp_path / "111-inspector-report-250701-1000-latest.xlsx")
    write_report(
        path,
        build_severity_summary(findings),
        build_repo_summary(findings, repos=[clean_repo, busy_repo]),
        build_repo_findings(findings),
    )

    history = read_history_from_report(path)
    assert history[(busy_repo, "Title B")] == date
    assert not any(key[0] == clean_repo for key in history)


def test_report_marked_untrustworthy_is_skipped(tmp_path):
    date = datetime(2025, 7, 1, tzinfo=timezone.utc)
    findings = [_finding("app-a", "Title A", date)]
    path = str(tmp_path / "111-inspector-report-250701-1000-latest.xlsx")
    write_report(
        path,
        build_severity_summary(findings),
        build_repo_summary(findings),
        build_repo_findings(findings),
        issues=[Issue("ecr", "app-b", "describe-failed", "boom", "Repo omitted", history_safe=False)],
    )

    assert read_history_from_report(path) == {}


def test_load_history_reports_untrusted_report_as_issue(tmp_path):
    """A past report marked untrustworthy for history must be reported with its own
    code (history-untrusted), distinct from an unreadable file or a clean empty one."""
    date = datetime(2025, 7, 1, tzinfo=timezone.utc)
    findings = [_finding("app-a", "Title A", date)]
    path = str(tmp_path / "111-inspector-report-250701-1000-latest.xlsx")
    write_report(
        path,
        build_severity_summary(findings),
        build_repo_summary(findings),
        build_repo_findings(findings),
        issues=[Issue("ecr", "app-b", "describe-failed", "boom", "Repo omitted", history_safe=False)],
    )

    seen = []
    result = load_history(str(tmp_path), "111", 3650, now=datetime(2025, 7, 2, tzinfo=timezone.utc), on_issue=seen.append)
    assert result == {}
    assert len(seen) == 1
    assert seen[0].phase == "history"
    assert seen[0].code == "history-untrusted"
    assert seen[0].history_safe is True


def test_load_history_clean_empty_report_produces_no_issue(tmp_path):
    """BLOCKER 2 regression: a past -latest.xlsx from a run that legitimately found
    nothing must not be mistaken for a partial/untrustworthy one. A healthy run
    followed by another healthy run must not stamp the second run PARTIAL."""
    path = str(tmp_path / "111-inspector-report-250701-1000-latest.xlsx")
    write_report(
        path,
        build_severity_summary([]),
        build_repo_summary([]),
        build_repo_findings([]),
    )

    seen = []
    result = load_history(str(tmp_path), "111", 3650, now=datetime(2025, 7, 2, tzinfo=timezone.utc), on_issue=seen.append)
    assert result == {}
    assert seen == []


def test_load_history_unreadable_file_reports_history_unreadable(tmp_path):
    path = tmp_path / "111-inspector-report-250701-1000-latest.xlsx"
    path.write_bytes(b"not actually an xlsx file")

    seen = []
    result = load_history(str(tmp_path), "111", 3650, now=datetime(2025, 7, 2, tzinfo=timezone.utc), on_issue=seen.append)
    assert result == {}
    assert len(seen) == 1
    assert seen[0].code == "history-unreadable"


def _workbook_with_marker(marker_value):
    wb = openpyxl.Workbook()
    ws = wb.create_sheet(RUN_ISSUES_SHEET)
    ws.cell(1, 1).value = "PARTIAL REPORT - 1 issue(s); see below"
    ws.cell(2, 1).value = marker_value
    return wb


def test_report_is_history_safe_absent_sheet_is_trustworthy():
    wb = openpyxl.Workbook()  # no Run Issues sheet at all
    assert report_is_history_safe(wb) is True


def test_report_is_history_safe_exact_yes_marker_is_trustworthy():
    wb = _workbook_with_marker("{} Yes".format(HISTORY_MARKER_PREFIX))
    assert report_is_history_safe(wb) is True


def test_report_is_history_safe_no_marker_is_untrustworthy():
    wb = _workbook_with_marker("{} No".format(HISTORY_MARKER_PREFIX))
    assert report_is_history_safe(wb) is False


def test_report_is_history_safe_blank_marker_is_untrustworthy():
    wb = _workbook_with_marker(None)
    assert report_is_history_safe(wb) is False


def test_report_is_history_safe_malformed_marker_is_untrustworthy():
    wb = _workbook_with_marker("garbage that does not match the marker format")
    assert report_is_history_safe(wb) is False


def test_read_history_from_report_round_trips_namespaced_repo_name(tmp_path):
    """Proves the reader now matches write_report's sanitised sheet name.

    write_report derives sheet names via naming.derive_sheet_name, which replaces
    characters Excel rejects (e.g. "/") before truncating. Before this task,
    read_history_from_report reproduced the truncation but not the sanitising, so it
    looked up the sheet under the raw repo name ("team/payments-api") while the sheet
    was actually written as "team-payments-api" - a silent miss on every namespaced
    ECR repository.
    """
    repo = "team/payments-api"
    date = datetime(2025, 7, 1, tzinfo=timezone.utc)
    findings = [_finding(repo, "CVE-2024-9999 - libfoo", date)]

    path = str(tmp_path / "111-inspector-report-250701-1000-latest.xlsx")
    write_report(
        path,
        build_severity_summary(findings),
        build_repo_summary(findings),
        build_repo_findings(findings),
    )

    history = read_history_from_report(path)
    assert history[(repo, "CVE-2024-9999 - libfoo")] == date
