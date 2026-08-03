from datetime import datetime

import pytest

from inspector_report.naming import (
    OutputPaths,
    default_basename,
    derive_output_paths,
    derive_sheet_name,
    parse_report_filename,
    unique_main_path,
)


# --- derive_output_paths ---

def test_derive_output_paths_plain_name():
    paths = derive_output_paths("report.xlsx")
    assert paths == OutputPaths(
        main="report.xlsx",
        latest="report-latest.xlsx",
        cleanup="report-ecr-cleanup.xlsx",
    )


def test_derive_output_paths_appends_missing_extension():
    paths = derive_output_paths("myreport")
    assert paths.main == "myreport.xlsx"
    assert paths.latest == "myreport-latest.xlsx"
    assert paths.cleanup == "myreport-ecr-cleanup.xlsx"


def test_derive_output_paths_strips_only_one_extension():
    paths = derive_output_paths("a.xlsx.xlsx")
    assert paths.main == "a.xlsx.xlsx"
    assert paths.latest == "a.xlsx-latest.xlsx"


def test_derive_output_paths_ignores_xlsx_in_directory_name(tmp_path):
    base = str(tmp_path / "xlsx.reports" / "report.xlsx")
    paths = derive_output_paths(base)
    assert paths.latest.endswith("report-latest.xlsx")
    assert "xlsx.reports" in paths.latest


# --- unique_main_path ---

def test_unique_main_path_returns_input_when_nothing_exists():
    assert unique_main_path("report.xlsx", exists=lambda p: False) == "report.xlsx"


def test_unique_main_path_suffixes_when_any_derived_path_exists():
    taken = {"report-latest.xlsx"}
    assert unique_main_path("report.xlsx", exists=lambda p: p in taken) == "report-2.xlsx"


def test_unique_main_path_increments_until_free():
    taken = {"report.xlsx", "report-2.xlsx"}
    assert unique_main_path("report.xlsx", exists=lambda p: p in taken) == "report-3.xlsx"


# --- derive_sheet_name ---

def test_derive_sheet_name_short_name_unchanged():
    assert derive_sheet_name("my-app", set()) == "my-app"


def test_derive_sheet_name_truncates_to_31_chars():
    assert derive_sheet_name("a" * 40, set()) == "a" * 31


def test_derive_sheet_name_collision_gets_suffix():
    used = {"a" * 31}
    name = derive_sheet_name("a" * 40, used)
    assert name == "a" * 29 + "_2"
    assert len(name) == 31


def test_derive_sheet_name_sanitises_characters_excel_rejects():
    assert derive_sheet_name("team/app", set()) == "team-app"
    assert derive_sheet_name("a:b*c?d[e]f\\g", set()) == "a-b-c-d-e-f-g"


def test_derive_sheet_name_does_not_mutate_used_names():
    used = set()
    derive_sheet_name("my-app", used)
    assert used == set()


# --- default_basename ---

def test_default_basename_formats_local_time():
    now = datetime(2026, 3, 9, 14, 30)
    assert default_basename("111222333444", now) == "111222333444-inspector-report-260309-1430.xlsx"


# --- parse_report_filename ---

def test_parse_report_filename_valid():
    account, ts = parse_report_filename("111222333444-inspector-report-260309-1430-latest.xlsx")
    assert account == "111222333444"
    assert (ts.year, ts.month, ts.day, ts.hour, ts.minute) == (2026, 3, 9, 14, 30)
    assert ts.tzinfo is not None


def test_parse_report_filename_accepts_uniquifier():
    account, ts = parse_report_filename("111-inspector-report-260309-1430-2-latest.xlsx")
    assert account == "111"
    assert ts.minute == 30


def test_parse_report_filename_with_dir_prefix(tmp_path):
    path = str(tmp_path / "111-inspector-report-260309-1430-latest.xlsx")
    assert parse_report_filename(path)[0] == "111"


@pytest.mark.parametrize("name", [
    "111-inspector-report-260309-1430.xlsx",
    "not-a-report.xlsx",
    "111-inspector-report-999999-1430-latest.xlsx",
])
def test_parse_report_filename_rejects(name):
    assert parse_report_filename(name) is None
