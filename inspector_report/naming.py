"""Every generated name in one place: report paths, sheet names, history filenames.

The history reader and the workbook writer must agree exactly on sheet names, and the
history discovery regex must match what the report writer produces. Keeping all of it
here makes that agreement structural instead of a comment asking two functions to stay
in sync.
"""

import itertools
import os
import re
from dataclasses import dataclass
from datetime import datetime

EXTENSION = ".xlsx"
LATEST_SUFFIX = "-latest"
CLEANUP_SUFFIX = "-ecr-cleanup"
MAX_SHEET_NAME = 31

# Characters Excel (and therefore openpyxl) rejects in a sheet title.
_INVALID_SHEET_CHARS = re.compile(r"[\\/*?:\[\]]")

_LATEST_REPORT_RE = re.compile(
    r"^(?P<account>\d+)-inspector-report-(?P<date>\d{6})-(?P<time>\d{4})"
    r"(?:-(?P<seq>\d+))?-latest\.xlsx$"
)


@dataclass(frozen=True)
class OutputPaths:
    """The three workbooks a single run can produce."""

    main: str
    latest: str
    cleanup: str


def _split(main_path):
    """Return (directory, stem) for a main-report path, tolerating a missing extension."""
    directory, filename = os.path.split(main_path)
    stem, ext = os.path.splitext(filename)
    if ext.lower() != EXTENSION:
        stem = filename
    return directory, stem


def derive_output_paths(main_path):
    """Derive the three report paths from the main report path.

    Replaces the old ``args.output.replace(".xlsx", "-latest.xlsx")``, which replaced
    every occurrence (mangling any path containing ".xlsx" more than once) and silently
    wrote all three reports to the same file when the name had no extension at all.
    """
    directory, stem = _split(main_path)

    def build(suffix):
        return os.path.join(directory, stem + suffix + EXTENSION)

    return OutputPaths(main=build(""), latest=build(LATEST_SUFFIX), cleanup=build(CLEANUP_SUFFIX))


def unique_main_path(main_path, exists=os.path.exists):
    """Return main_path, or the first "-N" variant whose three derived paths are all free.

    A GUI re-run inside the same minute would otherwise overwrite the previous report
    set, including the -latest.xlsx that feeds history.
    """
    directory, stem = _split(main_path)
    for seq in itertools.count(1):
        candidate_stem = stem if seq == 1 else "{}-{}".format(stem, seq)
        candidate = os.path.join(directory, candidate_stem + EXTENSION)
        paths = derive_output_paths(candidate)
        if not any(exists(p) for p in (paths.main, paths.latest, paths.cleanup)):
            return candidate


def derive_sheet_name(repo, used_names):
    """Return the worksheet name for a repository, unique within used_names.

    Sanitises the characters Excel rejects (ECR repositories may be namespaced, e.g.
    "team/app", which would otherwise raise when creating the sheet), truncates to 31
    characters, then appends _2, _3, ... on collision. Does not mutate used_names.
    """
    base = _INVALID_SHEET_CHARS.sub("-", repo)[:MAX_SHEET_NAME]
    name = base
    counter = 2
    while name in used_names:
        suffix = "_{}".format(counter)
        name = base[:MAX_SHEET_NAME - len(suffix)] + suffix
        counter += 1
    return name


def default_basename(account_id, now=None):
    """Default main-report filename: {account}-inspector-report-{YYMMDD}-{HHmm}.xlsx.

    Local time, matching what parse_report_filename reads back.
    """
    if now is None:
        now = datetime.now()
    return "{}-inspector-report-{}{}".format(account_id, now.strftime("%y%m%d-%H%M"), EXTENSION)


def parse_report_filename(path):
    """Parse a -latest.xlsx report filename into (account_id, local-aware datetime).

    Returns None when the filename is not a default-pattern latest report. Timestamps are
    parsed as local time because default_basename writes them in local time; treating
    them as UTC skewed the history window by the local UTC offset.
    """
    match = _LATEST_REPORT_RE.match(os.path.basename(path))
    if not match:
        return None
    try:
        stamp = datetime.strptime(match.group("date") + match.group("time"), "%y%m%d%H%M")
    except ValueError:
        return None
    return (match.group("account"), stamp.astimezone())
