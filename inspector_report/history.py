"""Reads past ``-latest.xlsx`` reports so a finding keeps its true first-discovered date.

The writer (excel.py) and this reader must agree exactly on which repositories get a
per-repo sheet and what that sheet is named - see ``_repos_in_order_from_summary`` and
``naming.derive_sheet_name``.
"""

import os
from datetime import datetime, timedelta, timezone

import openpyxl

from .issues import (
    Issue,
    RUN_ISSUES_SHEET,
    HISTORY_MARKER_PREFIX,
    REPOSITORY_SUMMARY_SHEET,
    IGNORED_FINDINGS_SHEET,
    TITLE_HEADER,
    FIRST_DISCOVERED_HEADER,
)
from .naming import derive_sheet_name, parse_report_filename
from .processing import age_bucket


def find_history_reports(search_dir, account_id, max_age_days, now=None):
    """Return sorted list of -latest.xlsx report paths matching account_id within max_age_days."""
    if not os.path.isdir(search_dir):
        return []
    if now is None:
        now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=max_age_days)
    results = []
    for name in os.listdir(search_dir):
        parsed = parse_report_filename(name)
        if parsed is None:
            continue
        acct, ts = parsed
        if acct != account_id:
            continue
        if ts < cutoff:
            continue
        results.append(os.path.join(search_dir, name))
    results.sort()
    return results


def _repos_in_order_from_summary(workbook):
    """Read repo names from Repository Summary, in the order write_report used.

    Only repositories with at least one finding get a per-repo sheet, so zero-total rows
    must be skipped here too: allocating a sheet name for them would shift every
    subsequent collision suffix and silently pair repos with the wrong sheet.
    """
    if REPOSITORY_SUMMARY_SHEET not in workbook.sheetnames:
        return []
    ws = workbook[REPOSITORY_SUMMARY_SHEET]
    headers = {ws.cell(1, c).value: c for c in range(1, ws.max_column + 1)}
    total_col = headers.get("Total")
    repos = []
    for row in range(2, ws.max_row + 1):
        name = ws.cell(row, 1).value
        if name is None or name == "Total":
            continue
        if total_col and not ws.cell(row, total_col).value:
            continue
        repos.append(str(name))
    return repos


def _parse_history_date(value):
    """Parse a date cell from a past report. Returns UTC datetime or None."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str):
        try:
            return datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


_SAFE_MARKER = "{} Yes".format(HISTORY_MARKER_PREFIX)


def report_is_history_safe(workbook):
    """False when the report records that missing data changed which findings it lists.

    Trustworthy only when the Run Issues sheet is absent (the run had nothing to
    report) or its marker reads exactly "{prefix} Yes". A blank or malformed marker is
    untrusted rather than assumed safe - guessing wrong here would silently poison every
    future report's first-discovered dates with data that was known to be incomplete.
    """
    if RUN_ISSUES_SHEET not in workbook.sheetnames:
        return True
    marker = workbook[RUN_ISSUES_SHEET].cell(2, 1).value
    return marker is not None and str(marker).strip() == _SAFE_MARKER


def read_history_from_report(path):
    """Read {(repo, title): first_discovered_utc} from a past latest-report xlsx.

    Uses the Repository Summary sheet to learn full repo names, then reproduces
    write_report's sheet-name truncation to locate each per-repo sheet. Column
    indices are looked up by header name (resilient to new columns). Returns an
    empty dict on any error (missing file, unreadable, unexpected format).
    """
    try:
        wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
    except Exception:
        return {}

    result = {}
    try:
        if not report_is_history_safe(wb):
            return {}
        repos = _repos_in_order_from_summary(wb)
        used_sheet_names = set()
        # Reproduce write_report's collision assignment: repos must be iterated
        # in the same order write_report used (sorted alphabetically). The sheet
        # is written in that order, so reading Repository Summary row-by-row
        # recovers the same sequence. Do not change this ordering without
        # updating write_report in lockstep, or truncated sheet names will
        # silently mismatch.
        for repo in repos:
            sheet_name = derive_sheet_name(repo, used_sheet_names)
            used_sheet_names.add(sheet_name)
            if sheet_name not in wb.sheetnames:
                continue
            ws = wb[sheet_name]
            headers = {ws.cell(1, c).value: c for c in range(1, ws.max_column + 1)}
            title_col = headers.get(TITLE_HEADER)
            date_col = headers.get(FIRST_DISCOVERED_HEADER)
            if not title_col or not date_col:
                continue
            for row in range(2, ws.max_row + 1):
                title = ws.cell(row, title_col).value
                date_raw = ws.cell(row, date_col).value
                if not title or not date_raw:
                    continue
                parsed_date = _parse_history_date(date_raw)
                if parsed_date is None:
                    continue
                key = (repo, str(title))
                if key not in result or parsed_date < result[key]:
                    result[key] = parsed_date

        if IGNORED_FINDINGS_SHEET in wb.sheetnames:
            ws = wb[IGNORED_FINDINGS_SHEET]
            ig_headers = {ws.cell(1, c).value: c for c in range(1, ws.max_column + 1)}
            repo_col = ig_headers.get("Repository")
            title_col = ig_headers.get(TITLE_HEADER)
            date_col = ig_headers.get(FIRST_DISCOVERED_HEADER)
            if repo_col and title_col and date_col:
                for row in range(2, ws.max_row + 1):
                    repo = ws.cell(row, repo_col).value
                    title = ws.cell(row, title_col).value
                    date_raw = ws.cell(row, date_col).value
                    if not repo or not title or not date_raw:
                        continue
                    parsed_date = _parse_history_date(date_raw)
                    if parsed_date is None:
                        continue
                    key = (str(repo), str(title))
                    if key not in result or parsed_date < result[key]:
                        result[key] = parsed_date
    finally:
        wb.close()
    return result


def load_history(search_dir, account_id, max_age_days, now=None, on_issue=None):
    """Merge historical first-discovered dates across qualifying past reports.

    Earliest date wins per (repo, title). A past report that simply had no entries is
    not an issue - only an unreadable file or one marked untrustworthy for history is
    reported through on_issue, and each gets its own code so a healthy run with a clean
    (empty) history report is never mistaken for a partial one. Nothing here prints;
    a frozen windowed app has no stdout.
    """
    merged = {}
    for path in find_history_reports(search_dir, account_id, max_age_days, now=now):
        scope = os.path.basename(path)
        try:
            wb = openpyxl.load_workbook(path, read_only=True, data_only=True)
        except Exception as exc:
            if on_issue:
                on_issue(Issue(
                    phase="history",
                    scope=scope,
                    code="history-unreadable",
                    message=str(exc),
                    effect="First-discovered dates from this past report were not applied.",
                ))
            continue

        try:
            safe = report_is_history_safe(wb)
        finally:
            wb.close()

        if not safe:
            if on_issue:
                on_issue(Issue(
                    phase="history",
                    scope=scope,
                    code="history-untrusted",
                    message="The past report recorded missing data and was marked untrustworthy for history.",
                    effect="First-discovered dates from this past report were not applied.",
                ))
            continue

        # report_is_history_safe already confirmed this report is safe to read, so
        # read_history_from_report's own (re-)check of the same marker is redundant
        # here but harmless - it keeps that function correct for its other callers.
        per_report = read_history_from_report(path)
        for key, date in per_report.items():
            if key not in merged or date < merged[key]:
                merged[key] = date
    return merged


def apply_history(findings, history, now=None):
    """Override first_observed with earlier historical date when available.

    Mutates findings in place; recomputes age_days and age_bucket when a date
    is replaced. Returns the count of findings updated.
    """
    if now is None:
        now = datetime.now(timezone.utc)
    updated = 0
    for f in findings:
        key = (f["repo"], f["title"])
        hist_date = history.get(key)
        if hist_date is not None and hist_date < f["first_observed"]:
            f["first_observed"] = hist_date
            f["age_days"] = (now - hist_date).days
            f["age_bucket"] = age_bucket(f["age_days"])
            updated += 1
    return updated
