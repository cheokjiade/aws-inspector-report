# Inspector Report Engine Implementation Plan (Plan 1 of 3)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the single-file `report.py` CLI into an `inspector_report` package with an explicit-credentials, progress-emitting engine that writes partial reports with recorded issues instead of failing silently — while the CLI keeps working exactly as documented.

**Architecture:** Pure modules (`naming`, `processing`, `ignore`, `credentials`) have no IO. `awsapi` owns every boto3 call and takes a mandatory `boto3.Session`, so credentials are never ambient. `excel` and `history` share sheet-naming through `naming`. `runner` orchestrates one environment's run, emitting `Event`s and collecting `Issue`s, and returns a `RunResult`. `cli` builds a `RunConfig` from argparse and prints events to stdout. `report.py` becomes a three-line entry point.

**Tech Stack:** Python 3.8+, boto3, openpyxl, pytest. No new runtime dependencies.

**Spec:** `docs/superpowers/specs/2026-08-03-inspector-report-gui-design.md`

## Global Constraints

- Python 3.8+ compatible. No new runtime dependencies beyond `boto3` and `openpyxl`.
- No module inside `inspector_report/` may call `print()` except `cli.py`. A frozen windowed app has `sys.stdout is None`.
- No module except `awsapi.py` may import `boto3`.
- `awsapi` functions take `session` as a required first positional parameter. Never call `boto3.client(...)` directly anywhere else.
- Credential fields are declared with `field(repr=False)`. Credentials are never printed, logged, or written to disk.
- All generated names (report paths, sheet names, history filename pattern) come from `naming.py`. Nothing else may build them.
- Every task ends with the full suite green: `python -m pytest tests/ -q`. Baseline before this plan: **116 passed**.
- Existing behaviour documented in `docs/SPEC.md` must not change except where a task says so explicitly.
- Commit after every task using Conventional Commits (`feat:`, `refactor:`, `test:`, `docs:`, `fix:`).

---

## File Structure

| File | Responsibility |
|---|---|
| `inspector_report/__init__.py` | `__version__` only |
| `inspector_report/naming.py` | Output paths, sheet names, report-filename pattern |
| `inspector_report/credentials.py` | `Credentials` dataclass + paste-block parser |
| `inspector_report/processing.py` | Normalising and summarising findings (pure) |
| `inspector_report/ignore.py` | CVE ignore list |
| `inspector_report/issues.py` | `Issue` dataclass + history-trust constants |
| `inspector_report/excel.py` | Workbook writers, including the `Run Issues` sheet |
| `inspector_report/history.py` | Past-report discovery, reading, merging, applying |
| `inspector_report/awsapi.py` | Session construction + the four AWS calls |
| `inspector_report/runner.py` | `RunConfig` → `RunResult`, progress events |
| `inspector_report/cli.py` | argparse → `RunConfig`, stdout, exit codes |
| `report.py` | Entry point |
| `tests/test_naming.py` | New |
| `tests/test_credentials.py` | New |
| `tests/test_runner.py` | New |
| `tests/test_awsapi.py` | New (replaces the boto3-patching parts of `test_fetcher.py`, `test_latest_image.py`) |
| Existing test files | Imports retargeted; four files rewritten (Task 8) |

---

### Task 0: Land the pending working-tree changes and true up the docs

The working tree has uncommitted changes (in-use image handling, Tags/In Use columns, the
`Retained Images` sheet). Everything downstream treats the committed tree as the baseline,
so this lands first and the docs are corrected to match.

**Files:**
- Modify: `docs/SPEC.md`
- Modify: `README.md`
- Commit (already modified, do not edit): `report.py`, `tests/test_ecr_cleanup.py`, `tests/test_latest_image.py`, `tests/test_processor.py`

- [ ] **Step 1: Confirm the baseline is green**

Run: `python -m pytest tests/ -q`
Expected: `116 passed`

- [ ] **Step 2: Commit the pending feature work**

```bash
git add report.py tests/test_ecr_cleanup.py tests/test_latest_image.py tests/test_processor.py
git commit -m "feat: track in-use images and surface tags in reports"
```

- [ ] **Step 3: Correct `docs/SPEC.md` — per-repo sheet columns**

The sheet now writes 8 columns (`report.py:713`), not 6. Replace the
**Per-repository sheet columns** list with:

```markdown
**Per-repository sheet columns**
1. S/N — sequential row number
2. Title — Inspector-provided finding title (typically includes CVE ID and package)
3. Remediation — recommended fix text from Inspector, or empty
4. Severity — `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` / `UNTRIAGED`
5. First Discovered — date string `YYYY-MM-DD`
6. Vulnerability ID — CVE ID (e.g., `CVE-2024-1234`) or empty string
7. Tags — comma-separated image tags for the finding's image, or empty
8. In Use — `Yes` when Inspector reports `inUseCount > 0`, otherwise `No`
```

- [ ] **Step 4: Correct `docs/SPEC.md` — latest-image filtering rule**

The "if and only if" rule is now false: in-use images are included regardless of push
order (`report.py:447-449`). Replace the second bullet of **Latest-image filtering rules**
with:

```markdown
- A finding is included if its image digest equals the latest image's digest, **or** if
  Inspector reports the image as currently in use (`inUseCount > 0`). In-use images are
  included even when a newer image has been pushed, because a running workload is still
  exposed to their findings.
```

- [ ] **Step 5: Correct `docs/SPEC.md` — cleanup report sheets**

Sheet 2 is now `Retained Images` with a Reason column, and in-use digests are excluded
from deletion (`report.py:771-774`, `787-806`). Replace the cleanup **Sheets** block and
the delete-command block with:

```markdown
**Sheets**
- `Images to Delete` — one row per image that is neither the latest nor in use. Columns:
  Repository, Image Tags, Image Digest, Date Pushed, Date Last Pulled, Delete Command.
- `Retained Images` — one row per image that is kept. Columns: Repository, Image Tags,
  Image Digest, Date Pushed, Date Last Pulled, Reason. Reason is `Latest`, `In Use`, or
  `Latest & In Use`.

**Delete command format**
```
aws ecr batch-delete-image --repository-name {repo} --image-ids imageDigest={digest} --region {region}
```
The `--region` flag is omitted entirely when no region is configured.
```

- [ ] **Step 6: Correct `README.md`**

In the **Output** section, replace the per-repo sheet column sentence with:

```markdown
- **Per-repo sheets** — detailed findings for each repository. Columns: S/N, Title, Remediation, Severity, First Discovered, Vulnerability ID, Tags, In Use
```

and replace the cleanup-report bullets with:

```markdown
- **Images to Delete** — every image that is neither the latest nor currently in use, with repository name, image tags, image digest, date pushed, date last pulled, and the `aws ecr batch-delete-image` CLI command to delete it
- **Retained Images** — images kept because they are the latest and/or in use, with the reason
```

- [ ] **Step 7: Verify and commit**

Run: `python -m pytest tests/ -q`
Expected: `116 passed`

```bash
git add docs/SPEC.md README.md
git commit -m "docs: describe in-use handling, Tags/In Use columns and Retained Images sheet"
```

---

### Task 1: `naming.py` — one home for every generated name

**Files:**
- Create: `inspector_report/__init__.py`
- Create: `inspector_report/naming.py`
- Create: `tests/test_naming.py`

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `OutputPaths` frozen dataclass with `.main`, `.latest`, `.cleanup` (all `str`)
  - `default_basename(account_id: str, now: datetime | None = None) -> str` → `"{account}-inspector-report-{YYMMDD}-{HHmm}.xlsx"` using **local** time
  - `derive_output_paths(main_path: str) -> OutputPaths`
  - `unique_main_path(main_path: str, exists=os.path.exists) -> str`
  - `derive_sheet_name(repo: str, used_names: set) -> str` (does not mutate `used_names`)
  - `parse_report_filename(path: str) -> tuple[str, datetime] | None` → `(account_id, local-aware datetime)`

- [ ] **Step 1: Write the failing tests**

Create `tests/test_naming.py`:

```python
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
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python -m pytest tests/test_naming.py -q`
Expected: collection error — `ModuleNotFoundError: No module named 'inspector_report'`

- [ ] **Step 3: Create the package marker**

Create `inspector_report/__init__.py`:

```python
"""AWS Inspector v2 ECR vulnerability reporting."""

__version__ = "1.0.0"
```

- [ ] **Step 4: Implement `naming.py`**

Create `inspector_report/naming.py`:

```python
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
        candidate_stem = stem if seq == 1 else "{}-{}".format(stem, seq + 1)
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
```

- [ ] **Step 5: Run the tests to verify they pass**

Run: `python -m pytest tests/test_naming.py -q`
Expected: all pass

- [ ] **Step 6: Confirm nothing else broke**

Run: `python -m pytest tests/ -q`
Expected: no failures and no errors. The suite is the 116 baseline tests plus the new naming tests.

- [ ] **Step 7: Commit**

```bash
git add inspector_report/__init__.py inspector_report/naming.py tests/test_naming.py
git commit -m "feat: add naming module owning report paths and sheet names"
```

---

### Task 2: `credentials.py` — parse a pasted credential block

**Files:**
- Create: `inspector_report/credentials.py`
- Create: `tests/test_credentials.py`

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `Credentials` frozen dataclass: `access_key: str`, `secret_key: str` (`repr=False`), `session_token: str` (`repr=False`), `region: str`, `expires_at: datetime | None`; property `is_complete` → all of access_key, secret_key, region non-empty
  - `ParseResult` frozen dataclass: `credentials: Credentials`, `warnings: list[str]`
  - `parse_credentials_block(text: str) -> ParseResult`

- [ ] **Step 1: Write the failing tests**

Create `tests/test_credentials.py`:

```python
from datetime import datetime

from inspector_report.credentials import Credentials, parse_credentials_block

EXPORT_BLOCK = """
export AWS_ACCESS_KEY_ID=ASIAEXAMPLE123
export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
export AWS_SESSION_TOKEN=IQoJb3JpZ2luX2VjEXAMPLE
export AWS_DEFAULT_REGION=us-east-1
"""


def test_parses_export_block():
    result = parse_credentials_block(EXPORT_BLOCK)
    creds = result.credentials
    assert creds.access_key == "ASIAEXAMPLE123"
    assert creds.secret_key == "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    assert creds.session_token == "IQoJb3JpZ2luX2VjEXAMPLE"
    assert creds.region == "us-east-1"
    assert result.warnings == []


def test_parses_bare_key_value_lines():
    result = parse_credentials_block("AWS_ACCESS_KEY_ID=AKIA1\nAWS_SECRET_ACCESS_KEY=s3cret\n")
    assert result.credentials.access_key == "AKIA1"
    assert result.credentials.secret_key == "s3cret"


def test_parses_windows_set_syntax():
    result = parse_credentials_block("set AWS_ACCESS_KEY_ID=AKIA2\nset AWS_REGION=eu-west-1\n")
    assert result.credentials.access_key == "AKIA2"
    assert result.credentials.region == "eu-west-1"


def test_parses_powershell_syntax():
    text = '$env:AWS_ACCESS_KEY_ID = "AKIA3"\n$env:AWS_SECRET_ACCESS_KEY="sec3"\n'
    result = parse_credentials_block(text)
    assert result.credentials.access_key == "AKIA3"
    assert result.credentials.secret_key == "sec3"


def test_parses_ini_block_with_profile_header():
    text = "[prod]\naws_access_key_id = AKIA4\naws_secret_access_key = sec4\nregion = ap-southeast-1\n"
    result = parse_credentials_block(text)
    assert result.credentials.access_key == "AKIA4"
    assert result.credentials.secret_key == "sec4"
    assert result.credentials.region == "ap-southeast-1"


def test_strips_quotes_semicolons_and_crlf():
    text = 'export AWS_ACCESS_KEY_ID="AKIA5";\r\nexport AWS_SECRET_ACCESS_KEY=\'sec5\';\r\n'
    result = parse_credentials_block(text)
    assert result.credentials.access_key == "AKIA5"
    assert result.credentials.secret_key == "sec5"


def test_parses_expiration():
    result = parse_credentials_block("export AWS_CREDENTIAL_EXPIRATION=2026-08-03T14:30:00Z\n")
    expires = result.credentials.expires_at
    assert (expires.year, expires.month, expires.day, expires.hour, expires.minute) == (2026, 8, 3, 14, 30)
    assert expires.utcoffset().total_seconds() == 0


def test_unparseable_expiration_warns_without_losing_the_credentials():
    result = parse_credentials_block(
        "export AWS_ACCESS_KEY_ID=AKIA9\nexport AWS_CREDENTIAL_EXPIRATION=soon\n"
    )
    assert result.credentials.access_key == "AKIA9"
    assert result.credentials.expires_at is None
    assert any("expiry" in w.lower() for w in result.warnings)


def test_unrecognised_lines_become_warnings_without_aborting():
    text = "export AWS_ACCESS_KEY_ID=AKIA6\nsome noise here\n"
    result = parse_credentials_block(text)
    assert result.credentials.access_key == "AKIA6"
    assert len(result.warnings) == 1
    assert "some noise here" in result.warnings[0]


def test_aws_profile_gets_a_targeted_warning():
    result = parse_credentials_block("export AWS_PROFILE=prod\n")
    assert any("profile" in w.lower() and "CLI" in w for w in result.warnings)


def test_empty_text_yields_empty_credentials():
    result = parse_credentials_block("")
    assert result.credentials.access_key == ""
    assert result.credentials.is_complete is False


def test_is_complete_requires_key_secret_and_region():
    assert Credentials("k", "s", "", "us-east-1").is_complete is True
    assert Credentials("k", "s", "", "").is_complete is False
    assert Credentials("k", "", "", "us-east-1").is_complete is False


def test_repr_does_not_leak_secrets():
    creds = Credentials("AKIA7", "SUPERSECRET", "TOKENVALUE", "us-east-1")
    text = repr(creds)
    assert "SUPERSECRET" not in text
    assert "TOKENVALUE" not in text
    assert "AKIA7" in text
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python -m pytest tests/test_credentials.py -q`
Expected: `ModuleNotFoundError: No module named 'inspector_report.credentials'`

- [ ] **Step 3: Implement `credentials.py`**

Create `inspector_report/credentials.py`:

```python
"""Parse a pasted AWS credential block into structured credentials.

Users copy short-lived credentials out of an SSO portal or a terminal in whatever form
that tool emits. Accepting every common dialect in one text box is the whole point: the
alternative is the user hand-editing four fields under time pressure.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

_KEY_ALIASES = {
    "AWS_ACCESS_KEY_ID": "access_key",
    "AWS_SECRET_ACCESS_KEY": "secret_key",
    "AWS_SESSION_TOKEN": "session_token",
    "AWS_SECURITY_TOKEN": "session_token",
    "AWS_REGION": "region",
    "AWS_DEFAULT_REGION": "region",
    "AWS_CREDENTIAL_EXPIRATION": "expires_at",
    "AWS_SESSION_EXPIRATION": "expires_at",
    # ini-style keys, upper-cased before lookup
    "AWS_ACCESS_KEY": "access_key",
    "AWS_SECRET_KEY": "secret_key",
    "REGION": "region",
}

# "export K=V", "set K=V", "$env:K = V", "K=V", "k = v"
_ASSIGNMENT_RE = re.compile(
    r"""^\s*
    (?:export\s+|set\s+|\$env:)?      # optional shell prefix
    (?P<key>[A-Za-z_][A-Za-z0-9_]*)
    \s*=\s*
    (?P<value>.*?)
    \s*;?\s*$
    """,
    re.VERBOSE,
)

_INI_HEADER_RE = re.compile(r"^\s*\[[^\]]*\]\s*$")


@dataclass(frozen=True)
class Credentials:
    """One environment's AWS credentials. Secrets are kept out of the repr."""

    access_key: str = ""
    secret_key: str = field(default="", repr=False)
    session_token: str = field(default="", repr=False)
    region: str = ""
    expires_at: datetime = None

    @property
    def is_complete(self):
        """True when a run can be attempted.

        A partial set does not fail cleanly: botocore signs the request with whatever it
        has and dies somewhere unrecognisable, so callers check this first.
        """
        return bool(self.access_key and self.secret_key and self.region)


@dataclass(frozen=True)
class ParseResult:
    credentials: Credentials
    warnings: list


def _strip_value(raw):
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    return value.strip()


def _parse_expiration(value):
    """Parse an ISO-8601 expiry. Returns None when unparseable — expiry is advisory."""
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def parse_credentials_block(text):
    """Parse pasted credentials. Never raises: unknown lines become warnings."""
    fields = {}
    warnings = []

    for line in (text or "").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or _INI_HEADER_RE.match(stripped):
            continue

        match = _ASSIGNMENT_RE.match(stripped)
        if not match:
            warnings.append("Ignored line: {}".format(stripped))
            continue

        key = match.group("key").upper()
        value = _strip_value(match.group("value"))

        if key == "AWS_PROFILE":
            warnings.append(
                "AWS_PROFILE is CLI-only; paste the access key, secret and session token instead."
            )
            continue

        target = _KEY_ALIASES.get(key)
        if target is None:
            warnings.append("Ignored unrecognised variable: {}".format(key))
            continue

        if target == "expires_at":
            parsed = _parse_expiration(value)
            if parsed is None:
                warnings.append("Could not read expiry: {}".format(value))
            else:
                fields[target] = parsed
        else:
            fields[target] = value

    return ParseResult(credentials=Credentials(**fields), warnings=warnings)
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python -m pytest tests/test_credentials.py -q`
Expected: all pass

- [ ] **Step 5: Confirm nothing else broke**

Run: `python -m pytest tests/ -q`
Expected: no failures and no errors (baseline plus the naming and credentials tests).

- [ ] **Step 6: Commit**

```bash
git add inspector_report/credentials.py tests/test_credentials.py
git commit -m "feat: parse pasted AWS credential blocks"
```

---

### Task 3: Extract `processing.py` and `ignore.py`

Pure functions move out of `report.py` unchanged, except for one extraction: the
client-side multi-repo filter currently buried inside `fetch_findings`
(`report.py:487-495`) becomes its own function, because it is pure and `awsapi` should
only do IO.

**Files:**
- Create: `inspector_report/processing.py`
- Create: `inspector_report/ignore.py`
- Modify: `report.py` (delete moved functions, import them instead)
- Modify: `tests/test_processor.py`, `tests/test_builders.py`, `tests/test_latest_image.py`, `tests/test_ignore.py` (imports)

**Interfaces:**
- Consumes: nothing.
- Produces:
  - `processing.age_bucket(days: int) -> str`
  - `processing.normalize_findings(raw_findings: list) -> list[dict]`
  - `processing.build_severity_summary(findings: list) -> dict`
  - `processing.build_repo_summary(findings: list, repos=None) -> dict`
  - `processing.build_repo_findings(findings: list) -> dict`
  - `processing.get_image_details(finding: dict) -> dict` (renamed from `_get_image_details`)
  - `processing.latest_digests_from_images(all_images: dict) -> dict`
  - `processing.filter_latest_image_findings(raw_findings: list, ecr_latest=None) -> list`
  - `processing.filter_findings_by_repo(raw_findings: list, repos: list) -> list`
  - `ignore.parse_ignore_file(path: str) -> dict`
  - `ignore.build_ignore_map(ignore_file=None, ignore_cves=()) -> dict` (**signature change** — no longer takes an argparse namespace)
  - `ignore.partition_by_ignore(findings: list, ignore_map: dict) -> tuple[list, list]`

- [ ] **Step 1: Create `processing.py` by moving code verbatim**

Move these functions from `report.py` into `inspector_report/processing.py`, keeping
bodies byte-identical apart from the rename noted:

| From `report.py` | Note |
|---|---|
| `_get_image_details` (334-340) | rename to `get_image_details` |
| `latest_digests_from_images` (397-407) | verbatim |
| `filter_latest_image_findings` (410-450) | verbatim, but call `get_image_details` |
| `age_bucket` (500-509) | verbatim |
| `normalize_findings` (512-583) | verbatim |
| `build_severity_summary` (586-596) | verbatim |
| `build_repo_summary` (599-617) | verbatim |
| `build_repo_findings` (620-631) | verbatim |

Also move the module constants `SEVERITY_ORDER` and `AGE_BUCKETS` (`report.py:15-16`) and
add the module docstring `"""Pure transformations over Inspector findings."""` plus
`from datetime import datetime, timezone`.

- [ ] **Step 2: Add `filter_findings_by_repo` to `processing.py`**

Extract the client-side filter from `fetch_findings` (`report.py:487-495`):

```python
def filter_findings_by_repo(raw_findings, repos):
    """Keep only findings whose ECR repository is in repos.

    The Inspector API ANDs multiple ecrImageRepositoryName filter values, which would
    match nothing, so more than one repository is filtered here instead.
    """
    repo_set = set(repos)
    return [
        f for f in raw_findings
        if get_image_details(f).get("repositoryName") in repo_set
    ]
```

- [ ] **Step 3: Create `ignore.py`**

Move `parse_ignore_file` (211-232) and `partition_by_ignore` (245-263) verbatim, and
rewrite `build_ignore_map` (235-242) to take plain arguments instead of an argparse
namespace:

```python
def build_ignore_map(ignore_file=None, ignore_cves=()):
    """Combine an ignore file and inline CVE IDs into {cve_id: reason}.

    File entries win: an inline --ignore-cve that duplicates a file entry must not
    blank out the file's reason.
    """
    ignore = {}
    if ignore_file:
        ignore.update(parse_ignore_file(ignore_file))
    for cve in ignore_cves or []:
        ignore.setdefault(cve, "")
    return ignore
```

Add the docstring `"""CVE ignore list handling."""` at the top of the module.

- [ ] **Step 4: Update `report.py` to import instead of define**

Delete the moved functions from `report.py` and add near the top:

```python
from inspector_report.ignore import build_ignore_map, parse_ignore_file, partition_by_ignore
from inspector_report.processing import (
    AGE_BUCKETS,
    SEVERITY_ORDER,
    age_bucket,
    build_repo_findings,
    build_repo_summary,
    build_severity_summary,
    filter_findings_by_repo,
    filter_latest_image_findings,
    get_image_details,
    latest_digests_from_images,
    normalize_findings,
)
```

Update the three internal call sites of `_get_image_details` (`report.py:846`, `883-884`)
to `get_image_details`, replace the inline multi-repo filter in `fetch_findings` with
`findings = filter_findings_by_repo(findings, args.repo)`, and change `main()`'s
`build_ignore_map(args)` call to
`build_ignore_map(ignore_file=args.ignore_file, ignore_cves=args.ignore_cve)`.

- [ ] **Step 5: Retarget the test imports**

- `tests/test_processor.py:3` → `from inspector_report.processing import normalize_findings, age_bucket`
- `tests/test_builders.py:3` → `from inspector_report.processing import build_severity_summary, build_repo_summary, build_repo_findings`
- `tests/test_latest_image.py:3` → import `filter_latest_image_findings`, `latest_digests_from_images` from `inspector_report.processing`; leave the four `@patch("report.boto3")` tests importing `fetch_ecr_images` / `fetch_all_ecr_repos` from `report` (Task 6 rewrites them)
- `tests/test_ignore.py:8-17` → import `parse_ignore_file`, `partition_by_ignore`, `build_ignore_map` from `inspector_report.ignore`; keep `write_report` and `read_history_from_report` from `report`

In `tests/test_ignore.py`, the `_Args` helper (lines 20-23) is no longer needed. Replace
the two `build_ignore_map` tests with:

```python
def test_build_ignore_map_combines_cli_and_file(tmp_path):
    p = tmp_path / "ignore.txt"
    p.write_text("CVE-2024-FILE  # from file\n")
    result = build_ignore_map(ignore_file=str(p), ignore_cves=["CVE-2024-CLI"])
    assert result == {"CVE-2024-FILE": "from file", "CVE-2024-CLI": ""}


def test_build_ignore_map_empty_when_no_input():
    assert build_ignore_map() == {}


def test_build_ignore_map_file_reason_wins_over_inline_duplicate(tmp_path):
    p = tmp_path / "ignore.txt"
    p.write_text("CVE-2024-DUP  # documented reason\n")
    result = build_ignore_map(ignore_file=str(p), ignore_cves=["CVE-2024-DUP"])
    assert result == {"CVE-2024-DUP": "documented reason"}
```

Delete the now-unused `_Args` class.

- [ ] **Step 6: Run the full suite**

Run: `python -m pytest tests/ -q`
Expected: no failures and no errors. Test count grows by one (the new file-reason test); nothing may be lost, so compare against the previous run's total.

- [ ] **Step 7: Commit**

```bash
git add inspector_report/processing.py inspector_report/ignore.py report.py tests/
git commit -m "refactor: extract processing and ignore modules from report.py"
```

---

### Task 4: Extract `excel.py` with shared sheet naming, atomic writes and the Run Issues sheet

**Files:**
- Create: `inspector_report/issues.py`
- Create: `inspector_report/excel.py`
- Modify: `report.py`
- Modify: `tests/test_writer.py`, `tests/test_ecr_cleanup.py`, `tests/test_ignore.py` (imports)
- Create tests in: `tests/test_writer.py` (new cases appended)

**Interfaces:**
- Consumes: `naming.derive_sheet_name`
- Produces:
  - `issues.Issue` frozen dataclass: `phase: str`, `scope: str`, `code: str`, `message: str`, `effect: str`, `history_safe: bool = True`
  - `issues.RUN_ISSUES_SHEET = "Run Issues"`, `issues.HISTORY_MARKER_PREFIX = "Trustworthy for history:"`
  - `excel.write_report(output_path, severity_summary, repo_summary, repo_findings, ignored_findings=None, issues=None) -> None`
  - `excel.write_ecr_cleanup_report(output_path, all_images, latest_digests, in_use_digests=None, region=None, issues=None) -> None`

- [ ] **Step 1: Write the failing tests**

Append to `tests/test_writer.py`:

```python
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
```

Add `from datetime import datetime, timezone` to the imports at the top of the file if
not already present.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python -m pytest tests/test_writer.py -q`
Expected: `ModuleNotFoundError: No module named 'inspector_report.issues'`

- [ ] **Step 3: Create `issues.py`**

```python
"""A recorded gap in a run's data.

A run that loses access part-way through still writes its reports; every gap becomes an
Issue so the log, the environment status and the workbook itself all say what is missing.
"""

from dataclasses import dataclass

RUN_ISSUES_SHEET = "Run Issues"
HISTORY_MARKER_PREFIX = "Trustworthy for history:"


@dataclass(frozen=True)
class Issue:
    phase: str          # "identity", "findings", "ecr", "history", "write"
    scope: str          # repository name, API name, or file path
    code: str           # short machine-readable slug
    message: str        # human-readable detail
    effect: str         # what this means for the report the user is holding
    history_safe: bool = True  # False when it changes which findings appear
```

- [ ] **Step 4: Create `excel.py`**

Move `_bold` (634-635), `write_report` (638-749) and `write_ecr_cleanup_report`
(752-810) into `inspector_report/excel.py`, with these changes:

1. Import `from .naming import derive_sheet_name` and `from .issues import Issue, RUN_ISSUES_SHEET, HISTORY_MARKER_PREFIX`; import `AGE_BUCKETS`, `SEVERITY_ORDER` from `.processing`.
2. Replace the inline truncation block in `write_report` (703-711) with:

```python
    used_sheet_names = set()
    for repo in sorted(repo_findings.keys()):
        sheet_name = derive_sheet_name(repo, used_sheet_names)
        used_sheet_names.add(sheet_name)
        ws = wb.create_sheet(sheet_name)
```

3. Add an `issues=None` parameter to both writers and call `_write_issues_sheet(wb, issues)` immediately before saving.
4. Replace both `wb.save(output_path)` calls with `_save_atomic(wb, output_path)`.

Add these helpers:

```python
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

    A workbook interrupted mid-save would otherwise leave a truncated file carrying a
    valid -latest.xlsx name, which history silently treats as "no entries" - resetting
    every first-discovered date for that account.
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
```

Required imports at the top of `excel.py`: `os`, `tempfile`, `from datetime import
datetime, timezone`, `import openpyxl`, `from openpyxl.styles import Font`.

- [ ] **Step 5: Update `report.py` and test imports**

In `report.py`, delete the three moved functions and add
`from inspector_report.excel import write_ecr_cleanup_report, write_report`.

- `tests/test_writer.py:6` → `from inspector_report.excel import write_report` and `from inspector_report.processing import build_severity_summary, build_repo_summary, build_repo_findings`
- `tests/test_ecr_cleanup.py:4` → `from inspector_report.excel import write_ecr_cleanup_report`
- `tests/test_ignore.py` → import `write_report` from `inspector_report.excel`

- [ ] **Step 6: Run the full suite**

Run: `python -m pytest tests/ -q`
Expected: no failures and no errors, with five more tests than the previous task.

- [ ] **Step 7: Commit**

```bash
git add inspector_report/issues.py inspector_report/excel.py report.py tests/
git commit -m "feat: extract excel writers with atomic saves and Run Issues sheet

Namespaced ECR repository names (team/app) no longer crash sheet
creation, and every workbook is written via a temp file so an
interrupted save cannot leave a truncated report behind a valid
-latest.xlsx name."
```

---

### Task 5: Extract `history.py`, fix the zero-row sheet-name defect, honour the trust marker

The history reader allocates a sheet name for **every** Repository Summary row
(`report.py:124-128`), but the writer only creates sheets for repositories that have
findings (`report.py:703-711`). Since clean repositories became zero-rows, a zero-row
repository whose name shares a 31-character truncation with a real one steals the base
name — so the reader attributes the wrong sheet and loses the other repository's history.

**Files:**
- Create: `inspector_report/history.py`
- Modify: `report.py`
- Modify: `tests/test_history.py` (imports + two new regression tests)

**Interfaces:**
- Consumes: `naming.derive_sheet_name`, `naming.parse_report_filename`, `issues.Issue`
- Produces:
  - `history.find_history_reports(search_dir, account_id, max_age_days, now=None) -> list[str]`
  - `history.read_history_from_report(path) -> dict[(repo, title), datetime]`
  - `history.report_is_history_safe(workbook) -> bool`
  - `history.load_history(search_dir, account_id, max_age_days, now=None, on_issue=None) -> dict`
  - `history.apply_history(findings, history, now=None) -> int`

`on_issue` is a callable taking one `Issue`; `load_history` calls it instead of printing.

- [ ] **Step 1: Write the failing regression tests**

Append to `tests/test_history.py`:

```python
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


def test_load_history_reports_skipped_file_as_issue(tmp_path):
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
    assert seen[0].history_safe is True
```

Update the file's imports to pull `find_history_reports`, `read_history_from_report`,
`load_history`, `apply_history` from `inspector_report.history`,
`parse_report_filename` from `inspector_report.naming`, `write_report` from
`inspector_report.excel`, and the three builders from `inspector_report.processing`.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python -m pytest tests/test_history.py -q`
Expected: `ModuleNotFoundError: No module named 'inspector_report.history'`

- [ ] **Step 3: Create `history.py`**

Move `find_history_reports` (41-60), `_parse_history_date` (89-98),
`read_history_from_report` (101-168), `load_history` (171-188) and `apply_history`
(191-208) into `inspector_report/history.py`. Delete `parse_report_filename` (24-38),
`_derive_sheet_name_for_repo` (63-72) and the module-level `_LATEST_REPORT_RE` (19-21) —
they now live in `naming.py`. Apply these changes:

1. `_repos_in_order_from_summary` returns only repositories that had a sheet written —
   i.e. skip rows whose Total column is 0:

```python
def _repos_in_order_from_summary(workbook):
    """Read repo names from Repository Summary, in the order write_report used.

    Only repositories with at least one finding get a per-repo sheet, so zero-total rows
    must be skipped here too: allocating a sheet name for them would shift every
    subsequent collision suffix and silently pair repos with the wrong sheet.
    """
    if "Repository Summary" not in workbook.sheetnames:
        return []
    ws = workbook["Repository Summary"]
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
```

2. Replace the `_derive_sheet_name_for_repo(repo, used_sheet_names)` call with
   `derive_sheet_name(repo, used_sheet_names)` imported from `.naming`.

3. Add the trust check and call it at the top of `read_history_from_report`, right after
   the workbook loads:

```python
def report_is_history_safe(workbook):
    """False when the report records that missing data changed which findings it lists."""
    if RUN_ISSUES_SHEET not in workbook.sheetnames:
        return True
    marker = workbook[RUN_ISSUES_SHEET].cell(2, 1).value or ""
    return not str(marker).strip().lower().endswith("no")
```

```python
    result = {}
    try:
        if not report_is_history_safe(wb):
            return {}
        repos = _repos_in_order_from_summary(wb)
```

4. `load_history` gains `on_issue=None` and reports instead of printing:

```python
def load_history(search_dir, account_id, max_age_days, now=None, on_issue=None):
    """Merge historical first-discovered dates across qualifying past reports.

    Earliest date wins per (repo, title). Unreadable or untrustworthy reports are
    skipped and reported through on_issue rather than printed - nothing inside the
    package may print, because a frozen windowed app has no stdout.
    """
    merged = {}
    for path in find_history_reports(search_dir, account_id, max_age_days, now=now):
        try:
            per_report = read_history_from_report(path)
        except Exception as exc:
            if on_issue:
                on_issue(Issue(
                    phase="history",
                    scope=os.path.basename(path),
                    code="history-unreadable",
                    message=str(exc),
                    effect="First-discovered dates from this past report were not applied.",
                ))
            continue
        if not per_report and on_issue:
            on_issue(Issue(
                phase="history",
                scope=os.path.basename(path),
                code="history-skipped",
                message="Past report contributed no entries (unreadable, empty, or marked untrustworthy).",
                effect="First-discovered dates from this past report were not applied.",
            ))
        for key, date in per_report.items():
            if key not in merged or date < merged[key]:
                merged[key] = date
    return merged
```

5. Imports: `os`, `from datetime import datetime, timedelta, timezone`, `import openpyxl`,
   `from .issues import Issue, RUN_ISSUES_SHEET`, `from .naming import derive_sheet_name, parse_report_filename`.

- [ ] **Step 4: Update `report.py`**

Delete the moved functions and add:

```python
from inspector_report.history import apply_history, find_history_reports, load_history, read_history_from_report
from inspector_report.naming import parse_report_filename
```

- [ ] **Step 5: Run the full suite**

Run: `python -m pytest tests/ -q`
Expected: no failures and no errors, with three more tests than the previous task.

- [ ] **Step 6: Commit**

```bash
git add inspector_report/history.py report.py tests/test_history.py
git commit -m "fix: stop zero-finding repos stealing truncated sheet names

The history reader allocated a sheet name for every Repository Summary
row, but the writer only creates sheets for repos that have findings.
A clean repo sharing a 31-char truncation with a busy one therefore
shifted the collision suffixes and lost the busy repo's history.

Also skips reports marked untrustworthy by the Run Issues sheet."
```

---

### Task 6: `awsapi.py` — explicit sessions, no swallowed errors

Every AWS call moves here and takes a mandatory session. Nothing is caught and hidden:
the caller decides what a failure means, because the same exception is fatal during
identity resolution and merely degrading during the ECR sweep.

**Files:**
- Create: `inspector_report/awsapi.py`
- Create: `tests/test_awsapi.py`
- Modify: `report.py`
- Modify: `tests/test_latest_image.py` (delete the four boto3-patching tests — replaced here)

**Interfaces:**
- Consumes: `credentials.Credentials`, `processing.filter_findings_by_repo`
- Produces:
  - `awsapi.make_session(credentials=None, region=None) -> boto3.Session`
  - `awsapi.get_account_id(session) -> str` (raises)
  - `awsapi.fetch_findings(session, severities=(), repos=(), statuses=("ACTIVE",), cancel=None) -> list` (raises `PartialFindingsError` when at least one page was read)
  - `awsapi.fetch_all_ecr_repos(session) -> set` (raises)
  - `awsapi.fetch_ecr_images(session, repo_names, cancel=None, on_error=None) -> dict`
  - `awsapi.PartialFindingsError(findings, cause)` exception with `.findings` and `.cause`
  - `awsapi.is_credential_error(exc) -> bool`
  - `awsapi.describe_error(exc) -> str` — the translated message used by the log

- [ ] **Step 1: Write the failing tests**

Create `tests/test_awsapi.py`:

```python
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from inspector_report import awsapi
from inspector_report.credentials import Credentials

SAMPLE_FINDING = {
    "findingArn": "arn:1",
    "title": "CVE-2023-1234 - libssl",
    "severity": {"label": "HIGH"},
    "firstObservedAt": "2024-01-01T00:00:00Z",
    "resources": [{
        "type": "AWS_ECR_CONTAINER_IMAGE",
        "details": {"awsEcrContainerImage": {"repositoryName": "my-app"}},
    }],
}


def _client_error(code):
    return ClientError({"Error": {"Code": code, "Message": code}}, "Operation")


def _session_with_pages(pages):
    session = MagicMock()
    client = MagicMock()
    paginator = MagicMock()
    session.client.return_value = client
    client.get_paginator.return_value = paginator
    paginator.paginate.return_value = pages
    return session, paginator


# --- make_session ---

def test_make_session_uses_explicit_credentials():
    creds = Credentials("AKIA1", "secret", "token", "us-west-2")
    session = awsapi.make_session(creds)
    assert session.region_name == "us-west-2"
    resolved = session.get_credentials()
    assert resolved.access_key == "AKIA1"
    assert resolved.token == "token"


def test_make_session_without_credentials_is_ambient():
    session = awsapi.make_session(None, region="eu-west-1")
    assert session.region_name == "eu-west-1"


# --- fetch_findings ---

def test_fetch_findings_returns_findings():
    session, _ = _session_with_pages([{"findings": [SAMPLE_FINDING]}])
    assert awsapi.fetch_findings(session) == [SAMPLE_FINDING]


def test_fetch_findings_builds_severity_filter():
    session, paginator = _session_with_pages([{"findings": []}])
    awsapi.fetch_findings(session, severities=["CRITICAL", "HIGH"])
    criteria = paginator.paginate.call_args[1]["filterCriteria"]
    assert [s["value"] for s in criteria["severity"]] == ["CRITICAL", "HIGH"]


def test_fetch_findings_omits_severity_filter_when_empty():
    session, paginator = _session_with_pages([{"findings": []}])
    awsapi.fetch_findings(session)
    assert "severity" not in paginator.paginate.call_args[1]["filterCriteria"]


def test_fetch_findings_single_repo_uses_api_filter():
    session, paginator = _session_with_pages([{"findings": []}])
    awsapi.fetch_findings(session, repos=["my-app"])
    criteria = paginator.paginate.call_args[1]["filterCriteria"]
    assert criteria["ecrImageRepositoryName"][0]["value"] == "my-app"


def test_fetch_findings_multi_repo_filters_client_side():
    other = dict(SAMPLE_FINDING, findingArn="arn:2", resources=[{
        "details": {"awsEcrContainerImage": {"repositoryName": "other"}}}])
    session, paginator = _session_with_pages([{"findings": [SAMPLE_FINDING, other]}])
    result = awsapi.fetch_findings(session, repos=["my-app", "app-b"])
    assert [f["findingArn"] for f in result] == ["arn:1"]
    assert "ecrImageRepositoryName" not in paginator.paginate.call_args[1]["filterCriteria"]


def test_fetch_findings_raises_when_first_page_fails():
    session, paginator = _session_with_pages(None)
    paginator.paginate.side_effect = _client_error("ExpiredTokenException")
    with pytest.raises(ClientError):
        awsapi.fetch_findings(session)


def test_fetch_findings_raises_partial_after_first_page():
    def pages():
        yield {"findings": [SAMPLE_FINDING]}
        raise _client_error("ExpiredTokenException")

    session, paginator = _session_with_pages(pages())
    with pytest.raises(awsapi.PartialFindingsError) as excinfo:
        awsapi.fetch_findings(session)
    assert excinfo.value.findings == [SAMPLE_FINDING]


def test_fetch_findings_stops_when_cancelled():
    session, _ = _session_with_pages([{"findings": [SAMPLE_FINDING]}, {"findings": [SAMPLE_FINDING]}])
    calls = []

    def cancel():
        calls.append(1)
        return len(calls) > 1

    assert len(awsapi.fetch_findings(session, cancel=cancel)) == 1


# --- fetch_ecr_images ---

def test_fetch_ecr_images_collects_image_details():
    session = MagicMock()
    client = MagicMock()
    paginator = MagicMock()
    session.client.return_value = client
    client.get_paginator.return_value = paginator
    paginator.paginate.return_value = [{"imageDetails": [
        {"imageDigest": "sha256:a", "imagePushedAt": "PUSHED", "imageTags": ["v1"]},
    ]}]

    result = awsapi.fetch_ecr_images(session, ["my-app"])
    assert result["my-app"][0]["digest"] == "sha256:a"
    assert result["my-app"][0]["tags"] == ["v1"]


def test_fetch_ecr_images_reports_per_repo_errors_and_continues():
    session = MagicMock()
    client = MagicMock()
    paginator = MagicMock()
    session.client.return_value = client
    client.get_paginator.return_value = paginator
    paginator.paginate.side_effect = [
        _client_error("RepositoryNotFoundException"),
        [{"imageDetails": [{"imageDigest": "sha256:b", "imagePushedAt": "PUSHED"}]}],
    ]
    seen = []

    result = awsapi.fetch_ecr_images(session, ["gone", "present"], on_error=lambda r, e: seen.append(r))
    assert [r for r in seen] == ["gone"]
    assert result["present"][0]["digest"] == "sha256:b"


def test_fetch_ecr_images_stops_on_credential_error():
    session = MagicMock()
    client = MagicMock()
    paginator = MagicMock()
    session.client.return_value = client
    client.get_paginator.return_value = paginator
    paginator.paginate.side_effect = _client_error("ExpiredTokenException")

    with pytest.raises(ClientError):
        awsapi.fetch_ecr_images(session, ["a", "b", "c"])


# --- error helpers ---

@pytest.mark.parametrize("code", ["ExpiredTokenException", "ExpiredToken", "UnrecognizedClientException", "InvalidClientTokenId"])
def test_is_credential_error_true(code):
    assert awsapi.is_credential_error(_client_error(code)) is True


def test_is_credential_error_false_for_repo_missing():
    assert awsapi.is_credential_error(_client_error("RepositoryNotFoundException")) is False


def test_describe_error_translates_expiry():
    assert "expired" in awsapi.describe_error(_client_error("ExpiredTokenException")).lower()
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python -m pytest tests/test_awsapi.py -q`
Expected: `ModuleNotFoundError: No module named 'inspector_report.awsapi'`

- [ ] **Step 3: Implement `awsapi.py`**

```python
"""Every AWS call, and nothing else.

Each function takes an explicit boto3.Session. Constructing clients from ambient
credentials would let one environment silently inherit another's - or the developer
machine's - identity when several accounts are processed in one process.

Nothing here is swallowed. The same ExpiredTokenException is fatal while resolving
identity and merely degrading during the ECR sweep, so the caller decides.
"""

import boto3

from .processing import filter_findings_by_repo

CREDENTIAL_ERROR_CODES = {
    "ExpiredToken",
    "ExpiredTokenException",
    "InvalidClientTokenId",
    "UnrecognizedClientException",
    "RequestExpired",
    "AuthFailure",
}

_MESSAGES = {
    "ExpiredToken": "credentials expired - paste fresh ones and re-run this environment",
    "ExpiredTokenException": "credentials expired - paste fresh ones and re-run this environment",
    "RequestExpired": "credentials expired - paste fresh ones and re-run this environment",
    "UnrecognizedClientException": "access key not valid in this region",
    "InvalidClientTokenId": "access key not valid in this region",
    "AccessDenied": "access denied - the credentials lack the required permission",
    "AccessDeniedException": "access denied - the credentials lack the required permission",
    "UnauthorizedException": "access denied - the credentials lack the required permission",
}


class PartialFindingsError(Exception):
    """Raised when findings pagination fails after at least one page was read.

    Carries what was retrieved so the caller can still write a (marked) report.
    """

    def __init__(self, findings, cause):
        super().__init__(str(cause))
        self.findings = findings
        self.cause = cause


def error_code(exc):
    """Return the AWS error code for a botocore ClientError, else ''."""
    response = getattr(exc, "response", None) or {}
    return response.get("Error", {}).get("Code", "")


def is_credential_error(exc):
    return error_code(exc) in CREDENTIAL_ERROR_CODES


def describe_error(exc):
    """Translate an AWS exception into something a user can act on."""
    code = error_code(exc)
    if code in _MESSAGES:
        return _MESSAGES[code]
    if type(exc).__name__ == "EndpointConnectionError":
        return "cannot reach AWS - check the region and network"
    return str(exc)


def make_session(credentials=None, region=None):
    """Build a session. credentials=None resolves ambiently (CLI only)."""
    if credentials is None:
        return boto3.Session(region_name=region) if region else boto3.Session()
    return boto3.Session(
        aws_access_key_id=credentials.access_key or None,
        aws_secret_access_key=credentials.secret_key or None,
        aws_session_token=credentials.session_token or None,
        region_name=region or credentials.region or None,
    )


def get_account_id(session):
    """Resolve the AWS account ID. Raises - the caller decides what that means."""
    return session.client("sts").get_caller_identity()["Account"]


def fetch_findings(session, severities=(), repos=(), statuses=("ACTIVE",), cancel=None):
    """Fetch ECR package-vulnerability findings.

    Raises PartialFindingsError if pagination fails after at least one page, so a run
    that loses access mid-fetch can still report what it has.
    """
    client = session.client("inspector2")
    paginator = client.get_paginator("list_findings")

    filter_criteria = {
        "findingType": [{"comparison": "EQUALS", "value": "PACKAGE_VULNERABILITY"}],
        "resourceType": [{"comparison": "EQUALS", "value": "AWS_ECR_CONTAINER_IMAGE"}],
        "findingStatus": [{"comparison": "EQUALS", "value": s} for s in statuses],
    }
    if severities:
        filter_criteria["severity"] = [
            {"comparison": "EQUALS", "value": s} for s in severities
        ]
    # The API ANDs multiple repository values, so only a single repo can be filtered
    # server-side; more than one is filtered client-side below.
    if len(repos) == 1:
        filter_criteria["ecrImageRepositoryName"] = [
            {"comparison": "EQUALS", "value": repos[0]}
        ]

    findings = []
    pages = paginator.paginate(filterCriteria=filter_criteria)
    try:
        for page in pages:
            findings.extend(page.get("findings", []))
            if cancel and cancel():
                break
    except Exception as exc:
        if findings:
            raise PartialFindingsError(findings, exc)
        raise

    if len(repos) > 1:
        findings = filter_findings_by_repo(findings, repos)
    return findings


def fetch_all_ecr_repos(session):
    """Return every ECR repository name in the account/region. Raises on failure."""
    paginator = session.client("ecr").get_paginator("describe_repositories")
    names = set()
    for page in paginator.paginate():
        for repo in page.get("repositories", []):
            name = repo.get("repositoryName")
            if name:
                names.add(name)
    return names


def fetch_ecr_images(session, repo_names, cancel=None, on_error=None):
    """Fetch image details per repository.

    Per-repository failures are reported through on_error(repo, exc) and skipped, which
    is what the old bare "except Exception: continue" did - except that a credential
    failure is re-raised instead of quietly emptying the rest of the report.
    """
    client = session.client("ecr")
    all_images = {}
    for repo in repo_names:
        if cancel and cancel():
            break
        try:
            paginator = client.get_paginator("describe_images")
            images = []
            for page in paginator.paginate(repositoryName=repo):
                for img in page.get("imageDetails", []):
                    digest = img.get("imageDigest")
                    pushed = img.get("imagePushedAt")
                    if digest and pushed:
                        images.append({
                            "digest": digest,
                            "tags": img.get("imageTags", []),
                            "pushed_at": pushed,
                            "last_pulled": img.get("lastRecordedPullTime"),
                        })
            all_images[repo] = images
        except Exception as exc:
            if is_credential_error(exc):
                raise
            if on_error:
                on_error(repo, exc)
    return all_images
```

- [ ] **Step 4: Run the new tests**

Run: `python -m pytest tests/test_awsapi.py -q`
Expected: all pass

- [ ] **Step 5: Point `report.py` at the new module and delete the old fetchers**

Delete `get_account_id` (322-331), `fetch_all_ecr_repos` (343-363), `fetch_ecr_images`
(366-394) and `fetch_findings` (453-497) from `report.py`. In `main()`, build one session
up front and pass it down:

```python
    session = awsapi.make_session(region=args.region)
    account_id = awsapi.get_account_id(session)
```

Wrap that `get_account_id` call in `try/except Exception: account_id = "unknown"` for now
— Task 7 replaces `main()` wholesale, and this keeps the tree green in between. Replace
the other three call sites with `awsapi.fetch_findings(session, severities=args.severity,
repos=args.repo, statuses=args.status)`, `awsapi.fetch_all_ecr_repos(session)` wrapped in
`try/except Exception: set()`, and `awsapi.fetch_ecr_images(session, repo_set)`.

- [ ] **Step 6: Delete the superseded boto3-patching tests**

Delete these from `tests/test_latest_image.py` (they patched `report.boto3`, which no
longer exists; `tests/test_awsapi.py` covers the same behaviour against a session):
`test_fetch_ecr_images`, `test_fetch_all_ecr_repos`, `test_fetch_all_ecr_repos_handles_error`,
`test_fetch_ecr_images_handles_error`. Remove the now-unused `patch` import if nothing
else in the file uses it.

Delete `tests/test_fetcher.py` entirely — every test in it is reproduced in
`tests/test_awsapi.py` against an explicit session.

- [ ] **Step 7: Run the full suite**

Run: `python -m pytest tests/ -q`
Expected: no failures and no errors. `tests/test_awsapi.py` adds ~19 tests while 6 (test_fetcher.py) and 4 (test_latest_image.py) are deleted, so the total moves up by roughly 9. Confirm the *deleted* behaviours all have a replacement in test_awsapi.py before accepting a drop.

- [ ] **Step 8: Commit**

```bash
git add inspector_report/awsapi.py tests/test_awsapi.py tests/test_latest_image.py report.py
git rm tests/test_fetcher.py
git commit -m "feat: move AWS calls behind explicit sessions

Credentials can no longer resolve ambiently, so one environment cannot
inherit another's identity. Nothing is swallowed: a credential failure
during the ECR sweep raises instead of quietly emptying the report."
```

---

### Task 7: `runner.py` — one environment's run, with events and issues

**Files:**
- Create: `inspector_report/runner.py`
- Create: `tests/test_runner.py`

**Interfaces:**
- Consumes: everything above.
- Produces:
  - `runner.Event` frozen dataclass: `env: str`, `phase: str`, `level: str` (`"info"`/`"warning"`/`"error"`), `message: str`
  - `runner.RunConfig` frozen dataclass: `name="", credentials=None, region=None, output_dir=".", output_name=None, severities=(), repos=(), statuses=("ACTIVE",), history_days=60, ignore_map=None, skip_latest=False, skip_cleanup=False, allow_unknown_account=False`
  - `runner.RunResult` frozen dataclass: `paths: list[str]`, `counts: dict`, `issues: list[Issue]`, `error: str | None`; property `ok` → `error is None`
  - `runner.run(config, progress=None, cancel=None) -> RunResult`

**Ordering note:** all three workbooks are written at the end, after every fetch, so the
`Run Issues` sheet can list issues discovered during the ECR sweep. The CLI's stdout
lines are unchanged in wording; the three "written to" lines now appear together at the
end rather than interleaved with the fetch lines.

- [ ] **Step 1: Write the failing tests**

Create `tests/test_runner.py`:

```python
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


def test_describe_repositories_failure_degrades(aws, tmp_path):
    aws.fetch_all_ecr_repos.side_effect = _client_error("AccessDeniedException")
    result = runner.run(_config(tmp_path))
    assert result.ok
    assert any(i.code == "repos-undiscoverable" for i in result.issues)


def test_issues_reach_the_workbook(aws, tmp_path):
    aws.fetch_ecr_images.side_effect = _client_error("ExpiredTokenException")
    result = runner.run(_config(tmp_path))
    main_path = [p for p in result.paths if p.endswith("-latest.xlsx")][0]
    wb = openpyxl.load_workbook(main_path)
    assert RUN_ISSUES_SHEET in wb.sheetnames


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


def test_second_run_does_not_overwrite_the_first(aws, tmp_path):
    first = runner.run(_config(tmp_path))
    second = runner.run(_config(tmp_path))
    assert set(first.paths).isdisjoint(second.paths)


def test_counts_reported(aws, tmp_path):
    result = runner.run(_config(tmp_path))
    assert result.counts["active"] == 1
    assert result.counts["ignored"] == 0
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python -m pytest tests/test_runner.py -q`
Expected: `ModuleNotFoundError: No module named 'inspector_report.runner'`

- [ ] **Step 3: Implement `runner.py`**

```python
"""Run one environment end to end.

Reports are written at the end, after every fetch, so the Run Issues sheet can list
everything that went wrong - including failures during the ECR sweep, which happens
after the findings the main report is built from.
"""

import os
from dataclasses import dataclass, field

from . import awsapi, excel, history as history_mod, processing
from .awsapi import PartialFindingsError
from .ignore import partition_by_ignore
from .issues import Issue
from .naming import default_basename, derive_output_paths, unique_main_path


@dataclass(frozen=True)
class Event:
    env: str
    phase: str
    level: str
    message: str


@dataclass(frozen=True)
class RunConfig:
    name: str = ""
    credentials: object = field(default=None, repr=False)
    region: str = None
    output_dir: str = "."
    output_name: str = None
    severities: tuple = ()
    repos: tuple = ()
    statuses: tuple = ("ACTIVE",)
    history_days: int = 60
    ignore_map: dict = None
    skip_latest: bool = False
    skip_cleanup: bool = False
    allow_unknown_account: bool = False


@dataclass(frozen=True)
class RunResult:
    paths: list
    counts: dict
    issues: list
    error: str = None

    @property
    def ok(self):
        return self.error is None


def run(config, progress=None, cancel=None):
    """Execute one environment's reporting run. Never raises for AWS problems."""
    issues = []
    counts = {}

    def emit(message, level="info", phase="run"):
        if progress:
            progress(Event(env=config.name, phase=phase, level=level, message=message))

    def add_issue(issue):
        issues.append(issue)
        emit(
            "{}: {} ({})".format(issue.scope, issue.message, issue.effect),
            level="warning",
            phase=issue.phase,
        )

    def cancelled():
        return bool(cancel and cancel())

    if cancelled():
        return RunResult([], counts, issues, error="Run cancelled before it started")

    session = awsapi.make_session(config.credentials, config.region)

    # --- Identity: fatal, because nothing has been gathered yet and an unknown
    # account both disables history and risks overwriting another account's file.
    try:
        account_id = awsapi.get_account_id(session)
    except Exception as exc:
        if not config.allow_unknown_account:
            message = awsapi.describe_error(exc)
            emit("Could not resolve AWS account: {}".format(message), level="error", phase="identity")
            return RunResult([], counts, issues, error=message)
        account_id = "unknown"
        add_issue(Issue(
            phase="identity", scope="sts", code="identity-unresolved",
            message=awsapi.describe_error(exc),
            effect="Filename uses 'unknown' and history lookup is disabled.",
        ))

    base = config.output_name or default_basename(account_id)
    if not os.path.isabs(base):
        base = os.path.join(config.output_dir, base)
    paths = derive_output_paths(unique_main_path(base))

    # --- Findings: fatal only when nothing at all was retrieved.
    emit("Fetching findings from AWS Inspector v2...", phase="findings")
    try:
        raw_findings = awsapi.fetch_findings(
            session,
            severities=list(config.severities),
            repos=list(config.repos),
            statuses=list(config.statuses),
            cancel=cancel,
        )
    except PartialFindingsError as partial:  # imported directly: tests stub the awsapi
                                             # module, and "except <Mock>" is a TypeError
        raw_findings = partial.findings
        add_issue(Issue(
            phase="findings", scope="inspector2:ListFindings", code="findings-truncated",
            message=awsapi.describe_error(partial.cause),
            effect="Findings are incomplete; counts understate the true totals.",
            history_safe=False,
        ))
    except Exception as exc:
        message = awsapi.describe_error(exc)
        emit("Failed to fetch findings: {}".format(message), level="error", phase="findings")
        return RunResult([], counts, issues, error=message)

    emit("Retrieved {} findings.".format(len(raw_findings)), phase="findings")

    ignore_map = config.ignore_map or {}
    if ignore_map:
        emit("Ignore list: {} CVE ID(s) will be moved to 'Ignored Findings' sheet.".format(len(ignore_map)))

    findings = processing.normalize_findings(raw_findings)
    findings, ignored = partition_by_ignore(findings, ignore_map)
    counts["active"] = len(findings)
    counts["ignored"] = len(ignored)

    # --- ECR: degrading from here on; whatever is missing is recorded.
    ecr_images = {}
    ecr_latest = {}
    if not config.skip_latest or not config.skip_cleanup:
        repos_in_findings = {
            processing.get_image_details(f).get("repositoryName")
            for f in raw_findings
        }
        repos_in_findings.discard(None)
        if config.repos:
            repo_set = set(config.repos)
        else:
            try:
                repo_set = awsapi.fetch_all_ecr_repos(session) | repos_in_findings
            except Exception as exc:
                repo_set = set(repos_in_findings)
                add_issue(Issue(
                    phase="ecr", scope="ecr:DescribeRepositories", code="repos-undiscoverable",
                    message=awsapi.describe_error(exc),
                    effect="Repositories with no findings are missing from the summary.",
                    history_safe=False,
                ))
        emit("Querying ECR for image details across {} repos...".format(len(repo_set)), phase="ecr")
        try:
            ecr_images = awsapi.fetch_ecr_images(
                session, repo_set, cancel=cancel,
                on_error=lambda repo, exc: add_issue(Issue(
                    phase="ecr", scope=repo, code="describe-images-failed",
                    message=awsapi.describe_error(exc),
                    effect="This repository's images are missing from the cleanup report.",
                    history_safe=False,
                )),
            )
        except Exception as exc:
            add_issue(Issue(
                phase="ecr", scope="ecr:DescribeImages", code="ecr-sweep-aborted",
                message=awsapi.describe_error(exc),
                effect="Latest-image filtering is unverified and the cleanup report is incomplete.",
                history_safe=False,
            ))
        ecr_latest = processing.latest_digests_from_images(ecr_images)

    written = []

    severity_summary = processing.build_severity_summary(findings)
    repo_summary = processing.build_repo_summary(findings)
    repo_findings = processing.build_repo_findings(findings)

    latest_payload = None
    if not config.skip_latest:
        latest_raw = processing.filter_latest_image_findings(raw_findings, ecr_latest)
        emit("Filtered to {} findings for latest images.".format(len(latest_raw)), phase="latest")
        latest_findings = processing.normalize_findings(latest_raw)

        if config.history_days > 0 and account_id != "unknown":
            history_dir = os.path.dirname(os.path.abspath(paths.main)) or "."
            past = history_mod.load_history(
                history_dir, account_id, config.history_days, on_issue=add_issue
            )
            if past:
                matched = history_mod.apply_history(latest_findings, past)
                emit("Applied {} first-discovered dates from {} historical entries.".format(matched, len(past)), phase="history")

        latest_findings, latest_ignored = partition_by_ignore(latest_findings, ignore_map)
        counts["latest_active"] = len(latest_findings)
        counts["latest_ignored"] = len(latest_ignored)
        latest_payload = (
            processing.build_severity_summary(latest_findings),
            processing.build_repo_summary(latest_findings, repos=ecr_latest.keys()),
            processing.build_repo_findings(latest_findings),
            latest_ignored,
        )

    excel.write_report(paths.main, severity_summary, repo_summary, repo_findings,
                       ignored_findings=ignored, issues=issues)
    written.append(paths.main)
    emit("Report written to: {} ({} active, {} ignored)".format(paths.main, len(findings), len(ignored)), phase="write")

    if latest_payload is not None:
        excel.write_report(paths.latest, latest_payload[0], latest_payload[1],
                           latest_payload[2], ignored_findings=latest_payload[3], issues=issues)
        written.append(paths.latest)
        emit("Latest-image report written to: {} ({} active, {} ignored)".format(
            paths.latest, counts["latest_active"], counts["latest_ignored"]), phase="write")

    if not config.skip_cleanup:
        in_use_digests = set()
        for finding in raw_findings:
            details = processing.get_image_details(finding)
            if details.get("inUseCount", 0) > 0 and details.get("imageHash"):
                in_use_digests.add(details["imageHash"])
        excel.write_ecr_cleanup_report(paths.cleanup, ecr_images, ecr_latest,
                                       in_use_digests, config.region, issues=issues)
        written.append(paths.cleanup)
        old_images = sum(
            sum(1 for img in imgs
                if img["digest"] != ecr_latest.get(repo) and img["digest"] not in in_use_digests)
            for repo, imgs in ecr_images.items()
        )
        counts["old_images"] = old_images
        emit("ECR cleanup report written to: {} ({} old/idle images across {} repos)".format(
            paths.cleanup, old_images, len(ecr_images)), phase="write")

    if issues:
        emit("Completed with {} issue(s).".format(len(issues)), level="warning", phase="run")

    return RunResult(written, counts, issues)
```

- [ ] **Step 4: Run the runner tests**

Run: `python -m pytest tests/test_runner.py -q`
Expected: all pass

- [ ] **Step 5: Run the full suite**

Run: `python -m pytest tests/ -q`
Expected: no failures and no errors, with the runner tests added.

- [ ] **Step 6: Commit**

```bash
git add inspector_report/runner.py tests/test_runner.py
git commit -m "feat: add run orchestration with progress events and issues

A run that loses access part-way through now writes every report it
can and records each gap, instead of returning a green result built
from partial data."
```

---

### Task 8: `cli.py`, exit codes, and the `report.py` entry point

**Files:**
- Create: `inspector_report/cli.py`
- Rewrite: `report.py`
- Rewrite: `tests/test_filename_default.py`, `tests/test_integration.py`
- Modify: `tests/test_cli.py` (import), `tests/test_ignore.py`, `tests/test_history.py` (imports if still pointing at `report`)
- Modify: `README.md`, `docs/SPEC.md`

**Interfaces:**
- Consumes: `runner.run`, `runner.RunConfig`, `ignore.build_ignore_map`
- Produces:
  - `cli.parse_args(argv=None) -> argparse.Namespace` (unchanged flags)
  - `cli.config_from_args(args) -> RunConfig`
  - `cli.main(argv=None) -> int` — `0` clean, `2` completed with issues, `1` failed

- [ ] **Step 1: Write the failing tests**

Replace `tests/test_filename_default.py` entirely:

```python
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
    mock_awsapi.make_session.return_value = MagicMock()
    mock_awsapi.get_account_id.side_effect = RuntimeError("no credentials")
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
```

In `tests/test_integration.py`, replace the two `@patch("report.boto3.client")` tests with
session-stub equivalents and keep the history round-trip test, adjusting its imports:

```python
from unittest.mock import MagicMock, patch

from inspector_report import cli, runner


def _stub_awsapi(mock_awsapi, findings):
    mock_awsapi.make_session.return_value = MagicMock()
    mock_awsapi.get_account_id.return_value = "111222333444"
    mock_awsapi.fetch_findings.return_value = findings
    mock_awsapi.fetch_all_ecr_repos.return_value = set()
    mock_awsapi.fetch_ecr_images.return_value = {}
    mock_awsapi.describe_error.side_effect = lambda e: str(e)


@patch("inspector_report.runner.awsapi")
def test_main_creates_report(mock_awsapi, tmp_path):
    _stub_awsapi(mock_awsapi, [SAMPLE_FINDING])
    out = str(tmp_path / "report.xlsx")
    assert cli.main(["--output", out]) == 0

    wb = openpyxl.load_workbook(out)
    assert "Severity Summary" in wb.sheetnames
    assert "Repository Summary" in wb.sheetnames


@patch("inspector_report.runner.awsapi")
def test_main_empty_findings_creates_report(mock_awsapi, tmp_path):
    _stub_awsapi(mock_awsapi, [])
    out = str(tmp_path / "report.xlsx")
    assert cli.main(["--output", out]) == 0
    assert os.path.exists(out)
```

Keep the existing `SAMPLE_FINDING` fixture and the
`test_latest_report_inherits_first_discovered_from_prior_report` test, updating its
imports and replacing its `sys.argv` manipulation with `cli.main([...])`.

Update `tests/test_cli.py:2` to `from inspector_report.cli import parse_args`.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python -m pytest tests/test_filename_default.py -q`
Expected: `ModuleNotFoundError: No module named 'inspector_report.cli'`

- [ ] **Step 3: Implement `cli.py`**

Move `parse_args` (266-319) from `report.py` verbatim, then add:

```python
"""Command-line front end: argparse in, stdout and an exit code out."""

import sys

from .ignore import build_ignore_map
from .runner import RunConfig, run


def config_from_args(args):
    """Build a RunConfig from parsed CLI arguments.

    allow_unknown_account preserves the CLI's historical tolerance of an STS failure;
    the GUI never sets it, because an unknown account silently disables history.
    """
    return RunConfig(
        name="",
        credentials=None,
        region=args.region,
        output_dir=".",
        output_name=args.output,
        severities=args.severity,
        repos=args.repo,
        statuses=args.status,
        history_days=args.history_days,
        ignore_map=build_ignore_map(ignore_file=args.ignore_file, ignore_cves=args.ignore_cve),
        skip_latest=args.skip_latest,
        skip_cleanup=args.skip_cleanup,
        allow_unknown_account=True,
    )


def main(argv=None):
    """Run once and return an exit code: 0 clean, 2 completed with issues, 1 failed."""
    args = parse_args(argv)
    config = config_from_args(args)
    result = run(config, progress=lambda event: print(event.message))

    if not result.ok:
        print("Run failed: {}".format(result.error), file=sys.stderr)
        return 1
    if result.issues:
        print("Completed with {} issue(s); see the 'Run Issues' sheet.".format(len(result.issues)))
        return 2
    return 0
```

- [ ] **Step 4: Replace `report.py`**

```python
#!/usr/bin/env python3
"""AWS Inspector v2 ECR vulnerability report generator."""

import sys

from inspector_report.cli import main

if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 5: Run the full suite**

Run: `python -m pytest tests/ -q`
Expected: all pass, no failures. Note the count in the commit message.

- [ ] **Step 6: Smoke-test the CLI surface**

Run: `python report.py --help`
Expected: the same flag list as before, exit code 0.

- [ ] **Step 7: Update `README.md` and `docs/SPEC.md`**

Add to `README.md` after the Options table:

```markdown
### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Completed with no issues |
| 2 | Reports were written, but some data was missing — see the **Run Issues** sheet |
| 1 | The run failed before any report could be written |

Exit code 2 is new: runs that previously reported success while silently producing a
partial report are now visible to schedulers.
```

Add to `docs/SPEC.md` under Outputs:

```markdown
### Run Issues sheet

Present in every workbook a run writes when that run recorded at least one issue.

- Cell A1: `PARTIAL REPORT - N issue(s); see below`
- Cell A2: `Trustworthy for history: Yes|No`
- Row 4 headers: S/N, Time (UTC), Phase, Scope, Message, Effect on this report

A `-latest.xlsx` report marked `Trustworthy for history: No` is skipped by history
lookup, because missing ECR data changes which findings the report lists.
```

Replace the SPEC's error-handling table rows for `sts:GetCallerIdentity`,
`ecr:DescribeRepositories` and `ecr:DescribeImages` with:

```markdown
| `sts:GetCallerIdentity` fails | CLI: account ID resolves to `"unknown"`, run continues with an issue recorded. Programmatic callers that disallow this abort before writing anything |
| `ecr:DescribeRepositories` fails | Repository set falls back to repos derived from current findings; an issue is recorded and the latest-image report is marked untrustworthy for history |
| `ecr:DescribeImages` fails for a specific repo | That repo's cleanup data is empty, an issue names the repo, and the report is marked untrustworthy for history. A credential failure stops the sweep instead of repeating for every remaining repo |
```

- [ ] **Step 8: Commit**

```bash
git add inspector_report/cli.py report.py tests/ README.md docs/SPEC.md
git commit -m "feat: move the CLI into the package with explicit exit codes

report.py is now a three-line entry point. Exit code 2 marks a run that
wrote its reports but recorded issues, so a scheduled run can no longer
pass silently on partial data."
```

---

## Verification

After Task 8:

- [ ] `python -m pytest tests/ -q` — all green
- [ ] `python report.py --help` — unchanged flag list
- [ ] `grep -rn "print(" inspector_report/ | grep -v cli.py` — no matches
- [ ] `grep -rn "boto3" inspector_report/ | grep -v awsapi.py` — no matches
- [ ] `git log --oneline` — one commit per task

## Follow-on plans

- **Plan 2 (GUI):** `gui/state.py` session model, then the Tk UI, `--selftest`, and the stdout/stderr shim.
- **Plan 3 (Packaging):** PyInstaller spec, `.gitlab-ci.yml` with `build:macos` commented out, `scripts/build-macos.sh`, `scripts/publish-macos.sh`, `docs/RUNNERS.md`, `AGENTS.md`, `CLAUDE.md` rewrite, `docs/ARCHITECTURE.md`, release skill.
