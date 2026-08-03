"""A recorded gap in a run's data.

A run that loses access part-way through still writes its reports; every gap becomes an
Issue so the log, the environment status and the workbook itself all say what is missing.
"""

from dataclasses import dataclass

RUN_ISSUES_SHEET = "Run Issues"
HISTORY_MARKER_PREFIX = "Trustworthy for history:"

# Sheet names and header text shared between the writer (excel.py) and the history
# reader (history.py). Both must agree exactly, so this is their one shared home rather
# than two modules independently spelling the same literal string.
REPOSITORY_SUMMARY_SHEET = "Repository Summary"
IGNORED_FINDINGS_SHEET = "Ignored Findings"
TITLE_HEADER = "Title"
FIRST_DISCOVERED_HEADER = "First Discovered"


@dataclass(frozen=True)
class Issue:
    phase: str          # "identity", "findings", "ecr", "history", "write"
    scope: str          # repository name, API name, or file path
    code: str           # short machine-readable slug
    message: str        # human-readable detail
    effect: str         # what this means for the report the user is holding
    history_safe: bool = True  # False when it changes which findings appear
