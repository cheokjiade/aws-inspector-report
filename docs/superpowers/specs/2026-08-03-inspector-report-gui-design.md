# Desktop GUI, multi-environment runs, and GitLab CI — Design

Date: 2026-08-03
Status: Approved (design)

## Problem

`report.py` is a single-file CLI. Running it today means pasting a block of short-lived
AWS credentials (they expire after two hours) into a terminal, exporting them, and
invoking `python report.py` with flags. Reporting on several AWS accounts means doing
that whole dance once per account, in sequence, by hand.

Three things are wanted:

1. A graphical program where the options are chosen rather than typed as flags.
2. Credentials supplied by pasting the `export …` block (or its equivalents) into the app.
3. Several environments (accounts) processed in one session.

Plus: the repository moves to GitLab and needs a pipeline that builds Windows and macOS
binaries, and repository-level guidance so agents can work on this codebase effectively.

## Scope

**In scope**

- A Tkinter desktop application (`InspectorReport`) that configures and runs reports.
- Pasted-credentials input per environment, parsed into editable fields.
- Multiple environments configured and run sequentially in one session.
- Global report options with optional per-environment overrides.
- Restructuring `report.py` into an `inspector_report` package shared by GUI and CLI.
- A `.gitlab-ci.yml` that tests on Linux and builds unsigned Windows `.exe` and macOS
  `.app` artifacts on self-managed runners.
- `AGENTS.md`, a rewritten `CLAUDE.md`, `docs/ARCHITECTURE.md`, and one release skill.

**Out of scope**

- Changing what the reports contain. Sheets, columns, filtering, history preservation
  and the ignore list behave exactly as specified in [SPEC.md](../../SPEC.md).
- Code signing and notarization (artifacts ship unsigned; documented workaround).
- Parallel execution of environments.
- Storing credentials on disk, in any form.
- Non-Excel output formats.
- A GUI for editing the CVE ignore file (the app takes a path to one, as the CLI does).

## Decisions

| Decision | Choice | Why |
|---|---|---|
| GUI toolkit | Tkinter (stdlib, `ttk` widgets) | No runtime dependency, ~20–30 MB frozen bundles, real desktop window on both platforms |
| Credential entry | Paste box parsed into editable, masked fields | Matches the existing copy-from-SSO-portal habit while letting a single wrong field be fixed |
| Window layout | Environment list + detail pane, shared log | Scales past five environments and shows per-environment status at a glance |
| Options scope | Global options with per-environment overrides | Severity/ignore policy is usually shared; output folder and region are usually not |
| Execution | Sequential, one worker thread | Shared AWS rate limits, readable interleaved-free log, trivial cancel |
| Code layout | Split into an `inspector_report` package | GUI and CLI share one engine; smaller files are easier for humans and agents |
| Artifacts | Unsigned one-file `.exe` and zipped `.app` | No certificates to manage; internal distribution |
| CI | Self-managed GitLab runners selected by tag | PyInstaller cannot cross-compile |

## Architecture

### One engine, two front ends

```
RunConfig(name, credentials, region, output_dir, severities, repos,
          statuses, history_days, ignore_map, skip_latest, skip_cleanup)
        │
        ▼
runner.run(config, progress, cancel) ──► RunResult(paths, counts, errors)
        │            │
        │            └─ progress(Event(env, phase, message, level))
        │                 CLI  → stdout (same lines as today)
        │                 GUI  → queue → Tk poller → log pane
        ▼
awsapi.make_session(credentials, region) → boto3.Session
   fetch_findings(session, …)   fetch_ecr_images(session, …)
   fetch_all_ecr_repos(session) get_account_id(session)
```

`RunConfig` is a frozen dataclass. `credentials=None` means "use the ambient
environment", which is how the CLI preserves today's behaviour exactly.

### Modules

| Module | Responsibility | Depends on |
|---|---|---|
| `inspector_report/credentials.py` | Parse a pasted block into `Credentials`. Pure, no IO. | — |
| `inspector_report/awsapi.py` | Session construction and the four AWS calls. The only module importing boto3. | boto3 |
| `inspector_report/processing.py` | `normalize_findings`, `age_bucket`, summaries, grouping, latest-image filtering. Pure. | — |
| `inspector_report/history.py` | Past `-latest.xlsx` discovery, reading, merging, applying. | openpyxl |
| `inspector_report/ignore.py` | Ignore-file parsing, `build_ignore_map`, `partition_by_ignore`. | — |
| `inspector_report/excel.py` | `write_report`, `write_ecr_cleanup_report`. | openpyxl |
| `inspector_report/runner.py` | Orchestration currently in `main()`, emitting progress events. | all of the above |
| `inspector_report/cli.py` | argparse → `RunConfig`; progress → stdout. | runner |
| `inspector_report/gui/state.py` | Session model: environments, statuses, global options, overrides. Plain Python. | runner |
| `inspector_report/gui/app.py` and panels | Tk widgets only. No business logic. | tkinter |
| `report.py` | Entry point: `from inspector_report.cli import main`. | cli |

Existing tests move to per-module test files with mechanically updated imports.

### Invariants

- `excel.py`'s sheet-name truncation and collision suffixing must stay identical to the
  reader in `history.py`. Changing one without the other silently breaks history lookup.
- GUI widget modules contain no business logic; every decision lives in `gui/state.py`
  so it can be tested headless.
- Credentials are never written to disk and never appear in the log. The log formatter
  masks anything matching an access-key or token shape.

## Credential parsing

`parse_credentials_block(text) -> ParseResult(Credentials, warnings)` accepts, in one box:

- `export KEY=value`
- bare `KEY=value`
- `set KEY=value` (cmd.exe)
- `$env:KEY = "value"` (PowerShell)
- an ini block, with or without a `[profile]` header (`aws_access_key_id = …`)
- the JSON emitted by `aws sts assume-role` and
  `aws configure export-credentials --format process`

Recognised keys: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`,
`AWS_REGION` / `AWS_DEFAULT_REGION`, `AWS_CREDENTIAL_EXPIRATION` /
`AWS_SESSION_EXPIRATION`. Values may be single- or double-quoted and may carry a trailing
semicolon; CRLF and blank lines are tolerated. Unrecognised non-blank lines produce
warnings displayed next to the box; they never abort parsing.

`Credentials` carries `access_key`, `secret_key`, `session_token`, `region`, `expires_at`.

## GUI behaviour

### Layout

```
+---------------------------------------------------------------+
| File   Help                                                    |
+----------------------+----------------------------------------+
| Environments         | Environment: prod                      |
| [+ Add] [Duplicate]  |  Name    [prod                       ]  |
| [Remove]             |  Paste credentials:                    |
| -------------------- |  +----------------------------------+  |
| * dev      done      |  | export AWS_ACCESS_KEY_ID=ASIA... |  |
| * staging  expired   |  | export AWS_SECRET_ACCESS_KEY=... |  |
| > prod     verified  |  | export AWS_SESSION_TOKEN=IQo...  |  |
|                      |  +----------------------------------+  |
|                      |  Access Key [ASIA5R2...]               |
|                      |  Secret     [************]     [show]  |
|                      |  Token      [************]     [show]  |
|                      |  Region     [us-east-1        v]       |
|                      |  [Test connection]                     |
|                      |   account 1234...5678  expires in 1h47m|
|                      |  [ ] Override global options           |
|                      |  Output dir (override) [ ...  ][Browse]|
| -------------------- |  Reports written:                      |
| [Run all] [Run this] |   1234-inspector-report-260803-1412... |
| [Cancel]             |   [Open folder]                        |
+----------------------+----------------------------------------+
| Global options: severity [x][x][x][x][ ]  history [60] days   |
| ignore file [cves.txt][Browse]  reports [x]main [x]latest [x]cleanup |
| output dir [E:\reports                            ][Browse]   |
+---------------------------------------------------------------+
| Log                                       [Copy] [Save] [Clear]|
| 14:12:03 [prod] Fetching findings from Inspector v2...         |
| 14:12:19 [prod] Retrieved 412 findings.                        |
| 14:13:02 [staging] FAILED: credentials expired - re-paste      |
+---------------------------------------------------------------+
```

### Environment state machine

```
not_configured ──paste+test──► verified ──2h clock──► expired
                                  │                     │
                              run │                 re-paste
                                  ▼                     │
                               running ──► done ◄───────┘
                                  └─────► failed
```

A 30-second timer re-evaluates `verified` environments and flips them to `expired` when
`expires_at` has passed, so staleness is visible before a run starts rather than three
minutes into a fetch. When the paste carries no expiry, the app shows "verified HH:MM"
and marks it stale after two hours.

### Run behaviour

- **Run all** processes environments top to bottom. Unconfigured or expired environments
  are skipped with an explicit log line — never silently.
- **Run this** re-runs the selected environment only.
- **Cancel** sets a flag checked between phases and between API pagination pages; the
  current environment stops and the run ends.
- A failure in one environment never aborts the others. The run ends with a summary:
  `2 succeeded, 1 failed (staging: expired credentials)`.
- Per-environment results list the written file paths with an **Open folder** button.
- History lookup continues to scan the output folder of the run, filtered to that run's
  account ID (as today). Environments pointed at the same output folder therefore keep
  separate histories; environments given per-environment output folders keep their
  reports separate as well.

### Error translation

| Exception | Message shown |
|---|---|
| `ExpiredTokenException`, `ExpiredToken` | credentials expired — paste fresh ones and re-run this environment |
| `AccessDeniedException`, `UnauthorizedException` | missing permission `<api>` for account `<id>` |
| `UnrecognizedClientException`, `InvalidClientTokenId` | access key not valid in region `<region>` |
| `EndpointConnectionError` | cannot reach AWS in region `<region>` — check the region and network |
| anything else | the exception message, plus the full traceback in the log |

### Persistence

Non-secret configuration auto-saves to
`%APPDATA%\InspectorReport\session.json` (Windows) or
`~/Library/Application Support/InspectorReport/session.json` (macOS): environment names,
regions, output folders, global options, per-environment overrides, window geometry.
It loads at startup. **File → Clear saved configuration** deletes it.

Credentials live in memory only for the lifetime of the process.

## Packaging

`packaging/inspector-report.spec` drives both platforms: windowed mode, `--onefile` on
Windows, `.app` bundle on macOS. The version is read from `inspector_report.__version__`.

| Platform | Artifact |
|---|---|
| Windows | `InspectorReport-<version>-windows-x64.exe` |
| macOS | `InspectorReport-<version>-macos-<arch>.zip` (contains `InspectorReport.app`) |
| both | `SHA256SUMS.txt` |

Artifacts are unsigned. The README documents the one-time Gatekeeper workaround
(right-click → Open, or `xattr -dr com.apple.quarantine InspectorReport.app`) and the
Windows SmartScreen prompt.

## GitLab CI

| Stage | Job | Runner tag | Rules | Produces |
|---|---|---|---|---|
| test | `test:linux` | `docker` (`python:3.11`) | every push and MR | pytest + JUnit report |
| build | `build:windows` | `windows` | default branch, tags | Windows `.exe` |
| build | `build:macos` | `macos` | default branch, tags | macOS `.app` zip |
| package | `checksums` | `docker` | default branch, tags | `SHA256SUMS.txt` |
| release | `release` | `docker` | tags only | GitLab Release linking artifacts |

Both build jobs run the same three steps in their native shell: create a venv,
`pip install -r requirements.txt pyinstaller`, run the spec. Pip cache keyed on
`requirements.txt`. Artifacts expire after 30 days, except on tags. The release job
fails if the git tag does not match `inspector_report.__version__`.

No CI/CD variables and no secrets are required.

**`docs/RUNNERS.md`** documents the runner prerequisites:

- Windows runner: `shell` executor (PowerShell), python.org Python 3.11+ (Tk included), git.
- macOS runner: `shell` executor, python.org Python 3.11+ **or** Homebrew Python plus
  `python-tk`, Xcode command-line tools, git.
- Docker runner for tests and release jobs.

## Repository migration

A README checklist: create the GitLab project, `git remote add gitlab …`, push all
branches and tags, add `.gitlab-ci.yml`, register the two runners with the `windows` and
`macos` tags. Two housekeeping files land at the same time:

- `.gitattributes` — `* text=auto`, `*.py text eol=lf` — so a Windows runner and a macOS
  runner checking out the same tree do not produce spurious diffs.
- `.gitignore` additions for the generated `aws-inspector-report.zip` and stray HTML in
  the repository root.

## Agent-driven development

Written last, so it documents what was actually built.

- **`AGENTS.md`** — canonical agent guide: build/test commands, module map, conventions,
  and the invariants listed above.
- **`CLAUDE.md`** — rewritten as a short pointer to `AGENTS.md`. It currently claims no
  source code has been committed, which is wrong and actively misleading.
- **`docs/ARCHITECTURE.md`** — the data-flow diagram and module boundaries.
- **`.claude/skills/release/SKILL.md`** — the version-bump → tag → verify-pipeline ritual.

## Testing

| Area | Approach |
|---|---|
| `credentials.py` | Unit tests for every paste dialect, quoting, CRLF, partial and malformed input, and warning emission |
| `processing.py`, `ignore.py`, `history.py`, `excel.py` | Existing tests, moved and re-imported |
| `awsapi.py` | Session construction asserted; fetchers tested against a stub session |
| `runner.py` | Orchestration tested with a fake session and a recording progress callback; asserts phase order, per-environment isolation, and cancel |
| `gui/state.py` | Headless tests for the state machine, expiry transitions, override resolution, run eligibility, and persistence round-trip (including "no secret is ever serialised") |
| Tk widgets | Not unit-tested; smoke-checked by launching the app |

CI runs `python -m pytest tests/ -v` on Linux. GUI tests must not require a display.

## Implementation order

Each phase ends with a green test suite and is reviewable on its own.

0. Commit the pending Tags / In Use work; update README and SPEC to match it.
1. Extract the package (`credentials` stub, `awsapi`, `processing`, `history`, `ignore`,
   `excel`); move tests; keep the CLI byte-compatible.
2. Add `RunConfig` and `runner.run()` with progress events; CLI switches to it.
3. Implement credential parsing and its test suite.
4. Implement `gui/state.py`, tested headless.
5. Build the Tk UI on top of the state model.
6. PyInstaller spec, `.gitlab-ci.yml`, `docs/RUNNERS.md`, `.gitattributes`, README updates.
7. `AGENTS.md`, `CLAUDE.md` rewrite, `docs/ARCHITECTURE.md`, release skill.

## Risks

| Risk | Mitigation |
|---|---|
| Frozen macOS app launches to nothing because the build Python lacked Tk | `docs/RUNNERS.md` states the requirement; the macOS build job asserts `python -c "import tkinter"` before running PyInstaller |
| A credential dialect the parser does not recognise | Fields stay editable, warnings are shown rather than swallowed, and the paste box keeps its text so nothing is lost |
| Restructure silently changes report output | Phase 1 changes imports only; the existing suite is the regression net, and CLI output lines are preserved verbatim |
| Windows SmartScreen blocks the unsigned exe for some users | Documented in the README, with signing available later purely as a CI change |
