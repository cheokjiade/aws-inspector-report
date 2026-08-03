import os
from datetime import datetime, timezone
import pytest
import openpyxl
from inspector_report.excel import write_report
from inspector_report.processing import build_severity_summary, build_repo_summary, build_repo_findings


def make_normalized(severity="HIGH", repo="my-app", age_bucket="< 30 days", vuln_id="CVE-2024-0001"):
    return {
        "repo": repo,
        "severity": severity,
        "title": "A vulnerability.",
        "remediation": "Update the package.",
        "first_observed": datetime(2024, 6, 1, tzinfo=timezone.utc),
        "age_days": 10,
        "age_bucket": age_bucket,
        "vulnerability_id": vuln_id,
    }


@pytest.fixture
def sample_findings():
    return [
        make_normalized("CRITICAL", "app-a", "< 30 days"),
        make_normalized("HIGH", "app-a", "> 90 days"),
        make_normalized("HIGH", "app-b", "30-60 days"),
    ]


@pytest.fixture
def report_file(sample_findings, tmp_path):
    output = str(tmp_path / "test_report.xlsx")
    severity_summary = build_severity_summary(sample_findings)
    repo_summary = build_repo_summary(sample_findings)
    repo_findings = build_repo_findings(sample_findings)
    write_report(output, severity_summary, repo_summary, repo_findings)
    return output


def test_creates_file(report_file):
    assert os.path.exists(report_file)


def test_sheet_names(report_file):
    wb = openpyxl.load_workbook(report_file)
    sheets = wb.sheetnames
    assert sheets[0] == "Severity Summary"
    assert sheets[1] == "Repository Summary"
    assert "app-a" in sheets
    assert "app-b" in sheets


def test_severity_summary_headers(report_file):
    wb = openpyxl.load_workbook(report_file)
    ws = wb["Severity Summary"]
    headers = [ws.cell(1, c).value for c in range(1, 7)]
    assert headers[0] == "Severity Level"
    assert headers[1] == "Total"
    assert "< 30 days" in headers


def test_severity_summary_values(report_file):
    wb = openpyxl.load_workbook(report_file)
    ws = wb["Severity Summary"]
    # Find CRITICAL row (row 2)
    row_vals = [ws.cell(2, c).value for c in range(1, 7)]
    assert row_vals[0] == "Critical"
    assert row_vals[1] == 1  # total CRITICAL


def test_repo_summary_headers(report_file):
    wb = openpyxl.load_workbook(report_file)
    ws = wb["Repository Summary"]
    headers = [ws.cell(1, c).value for c in range(1, 8)]
    assert headers[0] == "Amazon ECR Container"
    assert "Critical" in headers
    assert "Total" in headers


def test_per_repo_sheet_headers(report_file):
    wb = openpyxl.load_workbook(report_file)
    ws = wb["app-a"]
    headers = [ws.cell(1, c).value for c in range(1, 7)]
    assert headers == ["S/N", "Title", "Remediation", "Severity", "First Discovered", "Vulnerability ID"]


def test_per_repo_sheet_all_eight_headers_and_tags_in_use_values(tmp_path):
    """test_per_repo_sheet_headers above only reads range(1, 7) and would still pass
    against the old 6-column layout - this asserts the full 8-column header row plus
    actual Tags/In Use cell values for a finding that has them."""
    findings = [{
        "repo": "app-a",
        "severity": "HIGH",
        "title": "A vulnerability.",
        "remediation": "Update the package.",
        "first_observed": datetime(2024, 6, 1, tzinfo=timezone.utc),
        "age_days": 10,
        "age_bucket": "< 30 days",
        "vulnerability_id": "CVE-2024-0001",
        "tags": ["v1.2", "prod"],
        "in_use": True,
    }]
    output = str(tmp_path / "tags_in_use.xlsx")
    write_report(
        output,
        build_severity_summary(findings),
        build_repo_summary(findings),
        build_repo_findings(findings),
    )
    wb = openpyxl.load_workbook(output)
    ws = wb["app-a"]
    headers = [ws.cell(1, c).value for c in range(1, 9)]
    assert headers == [
        "S/N", "Title", "Remediation", "Severity", "First Discovered",
        "Vulnerability ID", "Tags", "In Use",
    ]
    row = [ws.cell(2, c).value for c in range(1, 9)]
    assert row[6] == "v1.2, prod"
    assert row[7] == "Yes"


def test_per_repo_sheet_includes_vuln_id(report_file):
    wb = openpyxl.load_workbook(report_file)
    ws = wb["app-a"]
    assert ws.cell(2, 6).value == "CVE-2024-0001"


def test_per_repo_sheet_row_count(report_file):
    wb = openpyxl.load_workbook(report_file)
    ws = wb["app-a"]
    # 1 header + 2 findings
    assert ws.max_row == 3


def test_sheet_name_truncated_to_31_chars(tmp_path):
    long_repo = "a" * 40
    findings = [make_normalized("HIGH", long_repo)]
    output = str(tmp_path / "long.xlsx")
    write_report(
        output,
        build_severity_summary(findings),
        build_repo_summary(findings),
        build_repo_findings(findings),
    )
    wb = openpyxl.load_workbook(output)
    for sheet in wb.sheetnames[2:]:
        assert len(sheet) <= 31


def test_empty_repo_name_uses_unknown(tmp_path):
    findings = [{
        "repo": "(unknown)",
        "severity": "HIGH",
        "title": "A vulnerability.",
        "remediation": "",
        "first_observed": datetime(2024, 6, 1, tzinfo=timezone.utc),
        "age_days": 10,
        "age_bucket": "< 30 days",
        "vulnerability_id": "",
    }]
    output = str(tmp_path / "unknown_repo.xlsx")
    write_report(
        output,
        build_severity_summary(findings),
        build_repo_summary(findings),
        build_repo_findings(findings),
    )
    wb = openpyxl.load_workbook(output)
    assert "(unknown)" in wb.sheetnames


def test_duplicate_truncated_sheet_names_no_crash(tmp_path):
    findings = [
        make_normalized("HIGH", "a" * 32 + "X"),
        make_normalized("HIGH", "a" * 32 + "Y"),
    ]
    output = str(tmp_path / "dup_names.xlsx")
    write_report(
        output,
        build_severity_summary(findings),
        build_repo_summary(findings),
        build_repo_findings(findings),
    )
    wb = openpyxl.load_workbook(output)
    # Should have 2 distinct per-repo sheets, both <= 31 chars
    repo_sheets = wb.sheetnames[2:]
    assert len(repo_sheets) == 2
    assert len(set(repo_sheets)) == 2  # no duplicates
    for s in repo_sheets:
        assert len(s) <= 31


from inspector_report.issues import Issue, RUN_ISSUES_SHEET


def _minimal_args(findings):
    return (
        build_severity_summary(findings),
        build_repo_summary(findings),
        build_repo_findings(findings),
    )


def test_namespaced_repo_name_does_not_crash(tmp_path):
    findings = [{
        "repo": "team/payments-api",
        "severity": "HIGH",
        "title": "CVE-1 - openssl",
        "remediation": "",
        "first_observed": datetime(2025, 1, 1, tzinfo=timezone.utc),
        "age_days": 10,
        "age_bucket": "< 30 days",
        "vulnerability_id": "CVE-1",
    }]
    path = str(tmp_path / "report.xlsx")
    write_report(path, *_minimal_args(findings))

    wb = openpyxl.load_workbook(path)
    assert "team-payments-api" in wb.sheetnames
    # The full name is still the source of truth in the summary
    assert wb["Repository Summary"].cell(2, 1).value == "team/payments-api"


def test_no_run_issues_sheet_when_no_issues(tmp_path):
    path = str(tmp_path / "report.xlsx")
    write_report(path, *_minimal_args([]))
    assert RUN_ISSUES_SHEET not in openpyxl.load_workbook(path).sheetnames


def test_run_issues_sheet_lists_issues_and_marks_history_safe(tmp_path):
    path = str(tmp_path / "report.xlsx")
    issues = [Issue("ecr", "app-a", "describe-images-failed", "boom", "Repo omitted", history_safe=False)]
    write_report(path, *_minimal_args([]), issues=issues)

    ws = openpyxl.load_workbook(path)[RUN_ISSUES_SHEET]
    assert "PARTIAL REPORT" in ws.cell(1, 1).value
    assert ws.cell(2, 1).value == "Trustworthy for history: No"
    assert [ws.cell(4, c).value for c in range(1, 7)] == [
        "S/N", "Time (UTC)", "Phase", "Scope", "Message", "Effect on this report"
    ]
    assert ws.cell(5, 3).value == "ecr"
    assert ws.cell(5, 4).value == "app-a"


def test_run_issues_sheet_stays_history_safe_when_all_issues_are(tmp_path):
    path = str(tmp_path / "report.xlsx")
    issues = [Issue("history", "old.xlsx", "unreadable", "locked", "One past report skipped")]
    write_report(path, *_minimal_args([]), issues=issues)
    ws = openpyxl.load_workbook(path)[RUN_ISSUES_SHEET]
    assert ws.cell(2, 1).value == "Trustworthy for history: Yes"


def test_write_is_atomic_leaving_no_temp_file(tmp_path):
    path = str(tmp_path / "report.xlsx")
    write_report(path, *_minimal_args([]))
    leftovers = [p.name for p in tmp_path.iterdir() if p.name != "report.xlsx"]
    assert leftovers == []
