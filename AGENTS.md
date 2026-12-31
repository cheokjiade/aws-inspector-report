# AGENTS.md

The canonical agent guide for aws-inspector-report. Generating reports for a user? Read
[Using the tool](#using-the-tool). Changing the code? Read everything from
[Commands](#commands) on first.

## What this is

A tool that pulls AWS Inspector v2 findings for ECR container images and writes them
to Excel workbooks: a full findings report, a latest-image-only report (with
first-discovered dates preserved across runs), and an ECR cleanup report. It ships as
a CLI (`inspector_report/cli.py`) for scheduled runs and a Tk desktop app
(`inspector_report/gui/`) for interactive multi-account use, both built on the same
`runner.run()` engine. Precise behavior is in [docs/SPEC.md](docs/SPEC.md); how the
code is organized and what must not break is in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Using the tool

Use the CLI; the GUI needs a human. From the repository root, ideally in a virtual
environment (Python 3.8+):

```bash
python -m pip install -r requirements.txt
python report.py --region us-east-1
```

- **Credentials** come from the standard AWS chain (environment, `AWS_PROFILE`, role).
  Never ask the user to paste keys into chat; have them sign in or name a profile. The
  required IAM permissions, all read-only, are in [README.md](README.md#aws-credentials).
- **Confirm the account and region with the user** before the first run. A region must
  come from `--region`, `AWS_DEFAULT_REGION`, or the profile.
- **Exit codes:** `0` clean; `2` reports written but some data is missing, so read the
  **Run Issues** sheet and tell the user what is missing; `1` failed, reason on stderr.
- **Output** is up to three `.xlsx` files in the current directory, with their paths
  printed on stdout. Keep the default names and directory between runs: a custom
  `--output` name isn't picked up as history, so first-discovered dates are lost.
- **Never run the delete commands in the cleanup report without the user's explicit
  approval.** "In use" is known only from the findings fetched in that run, so a running
  image with no matching finding is listed under **Images to Delete**. `--severity`,
  `--repo` and `--status` make this worse: generate cleanup reports without them, and
  check that an image is really idle before deleting it.

All flags: `python report.py --help`, or [README.md](README.md#options).

## Commands

Run from the repository root.

```bash
# Install runtime and test dependencies
python -m pip install -r requirements-dev.txt

# Run the CLI (calls AWS; the test suite needs no credentials)
python report.py --help
python report.py --severity CRITICAL --severity HIGH

# Run the GUI
python gui.py

# Run the whole test suite
python -m pytest tests/ -q

# Run one test file
python -m pytest tests/test_runner.py -q

# Build the frozen binary (Windows shown; see .gitlab-ci.yml for the exact CI steps)
python -m venv .buildvenv
.buildvenv\Scripts\pip install -r requirements.txt -r requirements-build.txt
.buildvenv\Scripts\pyinstaller --clean --noconfirm packaging\inspector-report.spec

# The --selftest check: verifies a build can write a workbook, construct AWS
# clients, and load Tk. Works unfrozen too, for a quick check without a full build.
python gui.py --selftest
dist\InspectorReport.exe --selftest
```

`--selftest` degrades the Tk window check to a warning (not a failure) when no
display is available — expected on a headless build runner, see
[docs/RUNNERS.md](docs/RUNNERS.md).

## Layout

Don't duplicate it here — see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the
module table, the data flow (`RunConfig → runner.run → RunResult`), and the GUI
layering rule (`state.py`/`worker.py`/`redact.py` are Tk-free and tested; widget
modules hold no logic, with one documented carve-out in `app.py` for the
**Test connection** button — see ARCHITECTURE.md for why that one belongs there).

## Conventions

- **Python 3.8 compatibility.** No walrus-in-comprehension edge cases, no
  `match` statements, nothing that needs 3.9+ stdlib typing generics at runtime. The
  frozen builds target whatever Python the build runner has (3.11 in CI), but the
  source must still run on 3.8.
- **Conventional Commits** (`feat:`, `fix:`, `docs:`, `build:`, `ci:`, `chore:`) — see
  `git log` for the pattern already in use on this branch.
- **No new runtime dependencies.** `requirements.txt` is boto3 and openpyxl, on
  purpose — every added dependency is another thing PyInstaller has to bundle
  correctly (see the `hiddenimports` comment in `packaging/inspector-report.spec`) and
  another thing that can silently break the frozen build without breaking `pytest`.
  Build-only tools go in `requirements-build.txt` instead, never `requirements.txt`.
- **Tests live in `tests/`, grouped by behavior, not always 1:1 by module.** Most
  modules do get one same-named file — `naming.py` → `test_naming.py`, `runner.py` →
  `test_runner.py`, `gui/state.py` → `test_gui_state.py` — but a module with more than
  one distinct behavior is split across several behavior-named files instead of one
  large one:
  - `processing.py` → `test_processor.py` (normalize/age-bucket), `test_builders.py`
    (the summary builders), and `test_latest_image.py` (latest-image filtering)
  - `excel.py` → `test_writer.py` (the main/latest report writer) and
    `test_ecr_cleanup.py` (the cleanup report writer)
  When adding tests for a module already split this way, put them in whichever
  existing file matches the behavior, not in a new module-named file that would
  duplicate coverage. When adding tests for a module that doesn't fit any existing
  file's behavior, start a new behavior-named file rather than folding them into an
  unrelated one.

## Invariants

The six rules from [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), restated as rules.
An agent that breaks one silently breaks a report.

1. **All generated names come from `naming.py`.** A report path, sheet name, or
   filename built anywhere else will eventually disagree with the one place that
   reads it back.
2. **Only `awsapi.py` imports boto3; every function takes an explicit session.**
   Anything else that talks to AWS ambiently risks one environment silently reporting
   on another account's identity.
3. **No `print()` outside `cli.py`.** A frozen windowed GUI build has no console; a
   stray `print()` elsewhere can crash a thread that has no stdout to write to.
4. **The secret key and session token never appear in a repr, a log line, or the
   session file.** `Credentials` marks `repr=False` on exactly those two fields, and
   `gui/redact.py` scrubs them from log/status text by exact match — see
   `docs/ARCHITECTURE.md` for the module split. The access key ID and region are *not*
   secret and may legitimately appear in a repr, a log line, or the session file; don't
   over-scrub them. Credentials are short-lived and pasted by the user, so treat every
   new code path that touches a `Credentials` object's `secret_key` or `session_token`
   as a place a secret could leak until proven otherwise.
5. **The Excel writer and the history reader must agree on sheet names** — both call
   `naming.derive_sheet_name`, in the same iteration order, for exactly this reason.
   Changing sheet-naming logic anywhere but `naming.py` breaks history silently, not
   loudly.
6. **Failures before any findings exist are fatal; everything after degrades with a
   recorded `Issue`; an issue that changes which findings appear sets
   `history_safe=False`.** Getting the `history_safe` flag wrong doesn't crash
   anything — it just poisons a future run's first-discovered dates with data that
   was known to be incomplete, silently.

## Where things go

| Change | Touch |
|---|---|
| A new report column | `excel.py` **and** `history.py` (both, or history silently breaks) **and** `docs/SPEC.md` |
| A new CLI flag | `cli.py` **and** `runner.RunConfig` **and** `README.md` |
| A new GUI decision (what's runnable, what a paste means, staleness, …) | `gui/state.py` — never a widget module |
| A new AWS call | `awsapi.py` only |

## Gotchas

- **Sheet names are truncated to 31 characters and sanitised** (`naming.py`,
  `MAX_SHEET_NAME`). The writer and the reader reproduce the same truncation and
  collision-suffix (`_2`, `_3`, …) algorithm independently — they must move together,
  or a repo's per-repo sheet and its history entry will quietly mismatch.
- **Report filenames are parsed back as local time**, not UTC
  (`naming.parse_report_filename`) — because `naming.default_basename` writes them in
  local time. Treating them as UTC skews the history lookback window by the local UTC
  offset.
- **`Credentials` is frozen with `repr=False` on the secret fields** (`secret_key`,
  `session_token`). Don't add a new secret field without also marking it
  `field(repr=False)`, and don't `str()`/format a `Credentials` instance anywhere that
  might end up in a log.
- **The GUI worker (`gui/worker.py`) must never touch a widget.** It runs on a
  background thread; Tk is not thread-safe, and touching a widget from off the main
  thread corrupts the event loop, sometimes only under load. Everything it needs to
  say goes on the queue as a `(kind, payload)` tuple for the Tk thread to drain via
  `root.after`.
