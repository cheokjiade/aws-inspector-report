import os
import tempfile
from datetime import datetime, timezone

import openpyxl
from openpyxl.styles import Font

from .naming import derive_sheet_name
from .issues import (
    RUN_ISSUES_SHEET,
    HISTORY_MARKER_PREFIX,
    REPOSITORY_SUMMARY_SHEET,
    IGNORED_FINDINGS_SHEET,
    TITLE_HEADER,
    FIRST_DISCOVERED_HEADER,
)
from .processing import AGE_BUCKETS, SEVERITY_ORDER, is_deletable_image


def _bold(ws, row, col):
    ws.cell(row, col).font = Font(bold=True)


def write_report(
    output_path: str,
    severity_summary: dict,
    repo_summary: dict,
    repo_findings: dict,
    ignored_findings: list = None,
    issues=None,
):
    """Write all report data to an Excel workbook."""
    wb = openpyxl.Workbook()

    # --- Sheet 1: Severity Summary ---
    ws1 = wb.active
    ws1.title = "Severity Summary"
    headers = ["Severity Level", "Total"] + AGE_BUCKETS
    ws1.append(headers)
    for col in range(1, len(headers) + 1):
        _bold(ws1, 1, col)

    severity_display = {
        "CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium",
        "LOW": "Low", "UNTRIAGED": "Untriaged"
    }
    totals = {bucket: 0 for bucket in ["total"] + AGE_BUCKETS}
    for sev in SEVERITY_ORDER:
        data = severity_summary[sev]
        row = [severity_display[sev], data["total"]] + [data[b] for b in AGE_BUCKETS]
        ws1.append(row)
        totals["total"] += data["total"]
        for b in AGE_BUCKETS:
            totals[b] += data[b]

    total_row = ["Total", totals["total"]] + [totals[b] for b in AGE_BUCKETS]
    ws1.append(total_row)
    for col in range(1, len(headers) + 1):
        _bold(ws1, ws1.max_row, col)

    ws1.freeze_panes = "A2"

    # --- Sheet 2: Repository Summary ---
    ws2 = wb.create_sheet(REPOSITORY_SUMMARY_SHEET)
    sev_labels = ["Critical", "High", "Medium", "Low", "Untriaged"]
    sev_keys = SEVERITY_ORDER
    headers2 = ["Amazon ECR Container"] + sev_labels + ["Total"]
    ws2.append(headers2)
    for col in range(1, len(headers2) + 1):
        _bold(ws2, 1, col)

    repo_totals = {key: 0 for key in sev_keys + ["total"]}
    for repo in sorted(repo_summary.keys()):
        data = repo_summary[repo]
        row = [repo] + [data[k] for k in sev_keys] + [data["total"]]
        ws2.append(row)
        for k in sev_keys:
            repo_totals[k] += data[k]
        repo_totals["total"] += data["total"]

    total_row2 = ["Total"] + [repo_totals[k] for k in sev_keys] + [repo_totals["total"]]
    ws2.append(total_row2)
    for col in range(1, len(headers2) + 1):
        _bold(ws2, ws2.max_row, col)

    ws2.freeze_panes = "A2"

    # --- Sheet 3+: Per-repository findings ---
    used_sheet_names = set()
    for repo in sorted(repo_findings.keys()):
        sheet_name = derive_sheet_name(repo, used_sheet_names)
        used_sheet_names.add(sheet_name)
        ws = wb.create_sheet(sheet_name)
        repo_headers = ["S/N", TITLE_HEADER, "Remediation", "Severity", FIRST_DISCOVERED_HEADER, "Vulnerability ID", "Tags", "In Use"]
        ws.append(repo_headers)
        for col in range(1, len(repo_headers) + 1):
            _bold(ws, 1, col)
        for i, f in enumerate(repo_findings[repo], start=1):
            ws.append([
                i,
                f["title"],
                f["remediation"],
                f["severity"].capitalize(),
                f["first_observed"].strftime("%Y-%m-%d"),
                f.get("vulnerability_id", ""),
                ", ".join(f.get("tags", [])) if f.get("tags") else "",
                "Yes" if f.get("in_use") else "No",
            ])
        ws.freeze_panes = "A2"

    if ignored_findings:
        ws = wb.create_sheet(IGNORED_FINDINGS_SHEET)
        ig_headers = ["S/N", "Repository", TITLE_HEADER, "Severity",
                      FIRST_DISCOVERED_HEADER, "Vulnerability ID", "Ignore Reason"]
        ws.append(ig_headers)
        for col in range(1, len(ig_headers) + 1):
            _bold(ws, 1, col)
        for i, f in enumerate(ignored_findings, start=1):
            ws.append([
                i,
                f["repo"],
                f["title"],
                f["severity"].capitalize(),
                f["first_observed"].strftime("%Y-%m-%d"),
                f.get("vulnerability_id", ""),
                f.get("ignore_reason", ""),
            ])
        ws.freeze_panes = "A2"

    _write_issues_sheet(wb, issues)

    _save_atomic(wb, output_path)


def write_ecr_cleanup_report(output_path, all_images, latest_digests, in_use_digests=None, region=None, issues=None):
    """Write an ECR image cleanup report with images to delete and retained images."""
    if in_use_digests is None:
        in_use_digests = set()
    wb = openpyxl.Workbook()

    region_flag = f" --region {region}" if region else ""

    # --- Sheet 1: Images to Delete ---
    ws1 = wb.active
    ws1.title = "Images to Delete"
    headers = ["Repository", "Image Tags", "Image Digest", "Date Pushed",
               "Date Last Pulled", "Delete Command"]
    ws1.append(headers)
    for col in range(1, len(headers) + 1):
        _bold(ws1, 1, col)

    for repo in sorted(all_images.keys()):
        latest_digest = latest_digests.get(repo)
        old_images = [
            img for img in all_images[repo]
            if is_deletable_image(img["digest"], latest_digest, in_use_digests)
        ]
        old_images.sort(key=lambda img: img["pushed_at"], reverse=True)
        for img in old_images:
            tags = ", ".join(img["tags"]) if img["tags"] else "(untagged)"
            pushed_str = img["pushed_at"].strftime("%Y-%m-%d %H:%M:%S") if img["pushed_at"] else ""
            pulled_str = img["last_pulled"].strftime("%Y-%m-%d %H:%M:%S") if img["last_pulled"] else ""
            cmd = (f"aws ecr batch-delete-image --repository-name {repo}"
                   f" --image-ids imageDigest={img['digest']}{region_flag}")
            ws1.append([repo, tags, img["digest"], pushed_str, pulled_str, cmd])

    ws1.freeze_panes = "A2"

    # --- Sheet 2: Retained Images ---
    ws2 = wb.create_sheet("Retained Images")
    headers2 = ["Repository", "Image Tags", "Image Digest", "Date Pushed",
                "Date Last Pulled", "Reason"]
    ws2.append(headers2)
    for col in range(1, len(headers2) + 1):
        _bold(ws2, 1, col)

    for repo in sorted(all_images.keys()):
        latest_digest = latest_digests.get(repo)
        for img in all_images[repo]:
            reasons = []
            if img["digest"] == latest_digest:
                reasons.append("Latest")
            if img["digest"] in in_use_digests:
                reasons.append("In Use")
            if reasons:
                tags = ", ".join(img["tags"]) if img["tags"] else "(untagged)"
                pushed_str = img["pushed_at"].strftime("%Y-%m-%d %H:%M:%S") if img["pushed_at"] else ""
                pulled_str = img["last_pulled"].strftime("%Y-%m-%d %H:%M:%S") if img["last_pulled"] else ""
                ws2.append([repo, tags, img["digest"], pushed_str, pulled_str, " & ".join(reasons)])

    ws2.freeze_panes = "A2"

    _write_issues_sheet(wb, issues)

    _save_atomic(wb, output_path)


def _write_issues_sheet(wb, issues):
    """Append the Run Issues sheet when a run had gaps.

    The marker in A2 is read back by history.py: a report whose contents were changed by
    missing data must not be inherited as history, or findings from superseded images
    would keep stale first-discovered dates alive forever.
    """
    if not issues:
        return
    ws = wb.create_sheet(RUN_ISSUES_SHEET)
    ws.cell(1, 1).value = "PARTIAL REPORT - {} issue(s); see below".format(len(issues))
    _bold(ws, 1, 1)
    safe = all(issue.history_safe for issue in issues)
    ws.cell(2, 1).value = "{} {}".format(HISTORY_MARKER_PREFIX, "Yes" if safe else "No")
    _bold(ws, 2, 1)

    headers = ["S/N", "Time (UTC)", "Phase", "Scope", "Message", "Effect on this report"]
    for col, header in enumerate(headers, start=1):
        ws.cell(4, col).value = header
        _bold(ws, 4, col)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    for i, issue in enumerate(issues, start=1):
        row = 4 + i
        for col, value in enumerate(
            [i, stamp, issue.phase, issue.scope, issue.message, issue.effect], start=1
        ):
            ws.cell(row, col).value = value
    ws.freeze_panes = "A5"


def _save_atomic(wb, output_path):
    """Save to a temp file in the same directory, then move into place.

    A workbook interrupted mid-save (crash, disk full) never replaces a valid report
    with a truncated one: the rename is the only step that can make the final path
    point at the new file, and it only runs after the save completes. A reader for
    this path therefore always finds either the previous complete report or no file
    at all - never a half-written one. (A genuinely corrupt -latest.xlsx encountered
    for some other reason still fails to open; history.py catches that and records
    history-unreadable rather than treating it as a report with zero entries.)
    """
    directory = os.path.dirname(os.path.abspath(output_path))
    handle, tmp_path = tempfile.mkstemp(suffix=".xlsx", dir=directory)
    os.close(handle)
    try:
        wb.save(tmp_path)
        os.replace(tmp_path, output_path)
    except Exception:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise
