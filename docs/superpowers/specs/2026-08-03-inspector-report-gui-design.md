# Desktop GUI, multi-environment runs, and GitLab CI — Design

Date: 2026-08-03
Status: Approved (design), revised 2026-08-03 after adversarial review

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
- Global report options with a defined set of per-environment overrides.
- Restructuring `report.py` into an `inspector_report` package shared by GUI and CLI.
- Converting today's *silent* fail-open AWS error handling into *loud* degradation (see
  [Failure semantics](#failure-semantics)): the reports are still written from whatever
  data was gathered, but every gap is recorded in the log, in the environment status, in
  a `Run Issues` sheet inside the affected workbook, and in the CLI exit code.
- A `.gitlab-ci.yml` that tests on Linux and builds an unsigned Windows `.exe` on
  self-managed runners, with the macOS job written but commented out until a Mac runner
  exists.
- Scripts to build the unsigned macOS `.app` on a developer's Mac and attach it to the
  GitLab release the pipeline created.
- `AGENTS.md`, a rewritten `CLAUDE.md`, `docs/ARCHITECTURE.md`, and one release skill.

**Out of scope**

- Changing what the reports contain. Sheets, columns, filtering, history preservation
  and the ignore list behave as specified in [SPEC.md](../../SPEC.md), except for the
  two corrections in [Defects fixed en route](#defects-fixed-en-route) and the new
  conditional `Run Issues` sheet.
- Code signing and notarization (artifacts ship unsigned; documented workaround).
- Parallel execution of environments.
- Storing credentials on disk, in any form.
- Non-Excel output formats.
- A GUI for editing the CVE ignore file (the app takes a path to one, as the CLI does).
- Credential paste dialects beyond those listed in [Credential parsing](#credential-parsing)
  — notably the JSON emitted by `aws sts assume-role`, dropped as YAGNI.

## Decisions

| Decision | Choice | Why |
|---|---|---|
| GUI toolkit | Tkinter (stdlib, `ttk` widgets) | No runtime dependency, ~20–30 MB frozen bundles, real desktop window on both platforms |
| Credential entry | Paste box parsed into editable, masked fields | Matches the existing copy-from-SSO-portal habit while letting a single wrong field be fixed |
| Window layout | Environment list + detail pane, shared log | Scales past five environments and shows per-environment status at a glance |
| Options scope | Global options with an enumerated set of per-environment overrides | Severity/ignore policy is usually shared; output folder, region and repo filter are account-specific |
| Execution | Sequential, one worker thread, one run at a time | Shared AWS rate limits, readable log, trivial cancel |
| Code layout | Split into an `inspector_report` package | GUI and CLI share one engine; smaller files are easier for humans and agents |
| AWS errors | Write the partial report, record every gap as an issue | Losing an hour of gathered findings helps nobody; an unmarked partial report helps nobody either |
| Artifacts | Unsigned one-file `.exe` and `ditto`-zipped `.app` | No certificates to manage; internal distribution |
| CI | Self-managed GitLab runners selected by tag | PyInstaller cannot cross-compile |

## Architecture

### One engine, two front ends

```
RunConfig(name, credentials, region, output_dir, output_name, severities, repos,
          statuses, history_days, ignore_map, skip_latest, skip_cleanup)
        │
        ▼
runner.run(config, progress, cancel) ──► RunResult(paths, counts, issues, error)
        │            │
        │            └─ progress(Event(env, phase, level, message))
        │                 CLI  → stdout (same lines as today)
        │                 GUI  → queue → Tk poller → log pane
        ▼
awsapi.make_session(credentials, region) → boto3.Session   (session is mandatory downstream)
   fetch_findings(session, …)   fetch_ecr_images(session, …)
   fetch_all_ecr_repos(session) get_account_id(session)
```

`RunConfig` is a frozen dataclass.

- `output_name` carries the CLI's `--output` value: a filename or full path, or `None`
  for the default `{account}-inspector-report-{YYMMDD}-{HHmm}.xlsx` naming. The GUI
  always leaves it `None`, which is what keeps history lookup working (SPEC.md:98).
- `credentials=None` means "resolve from the ambient environment" and is reachable
  **only from the CLI**. A GUI-built `RunConfig` always carries explicit credentials and
  an explicit region; a unit test asserts a GUI config can never produce an ambient
  session. Without this, a mis-parsed paste would silently report on the developer
  machine's default profile under the label "prod".
- Every `awsapi` function takes `session` as a required first parameter. No module in
  the package calls `boto3.client(...)` directly, so `boto3.DEFAULT_SESSION` credential
  caching cannot leak one environment's credentials into the next.
- Credential fields are declared `field(repr=False)` so a dataclass repr in a traceback
  cannot print a secret.

### Modules

| Module | Responsibility | Depends on |
|---|---|---|
| `inspector_report/credentials.py` | Parse a pasted block into `Credentials`. Pure, no IO. | — |
| `inspector_report/awsapi.py` | Session construction and the four AWS calls, with typed error handling. The only module importing boto3. | boto3 |
| `inspector_report/processing.py` | `normalize_findings`, `age_bucket`, summaries, grouping, latest-image filtering, the multi-repo client-side filter. Pure. | — |
| `inspector_report/naming.py` | `derive_output_paths(base)`, `derive_sheet_name`, and the history filename pattern. The single source of truth for every generated name. | — |
| `inspector_report/history.py` | Past `-latest.xlsx` discovery, reading, merging, applying; skips reports marked untrustworthy. | openpyxl, naming |
| `inspector_report/ignore.py` | Ignore-file parsing, `build_ignore_map`, `partition_by_ignore`. | — |
| `inspector_report/excel.py` | `write_report`, `write_ecr_cleanup_report`, the conditional `Run Issues` sheet. Writes atomically. | openpyxl, naming |
| `inspector_report/runner.py` | Orchestration currently in `main()`, emitting progress events. | all of the above |
| `inspector_report/cli.py` | argparse → `RunConfig`; progress → stdout; exit codes. | runner |
| `inspector_report/gui/state.py` | Session model: environments, statuses, global options, overrides. Plain Python. | runner |
| `inspector_report/gui/app.py` and panels | Tk widgets only. No business logic. | tkinter |
| `report.py` | Entry point: `from inspector_report.cli import main`. | cli |

Existing tests split by module. Four test files need rewriting rather than re-importing
(see [Testing](#testing)).

### Invariants

- **All generated names come from `naming.py`.** Report paths, per-repo sheet names and
  the history filename regex are defined once. Today the sheet-name logic is duplicated
  (`report.py:63-72` and `report.py:703-711`) and has already drifted out of lockstep;
  a shared function replaces the "keep two copies identical" discipline with structure.
- GUI widget modules contain no business logic; every decision lives in `gui/state.py`
  so it can be tested headless.
- No module in `inspector_report/` calls `print()` except `cli.py`. A frozen windowed
  app has `sys.stdout is None`, so a stray `print` on the worker thread raises
  `AttributeError` in the shipped binary while working fine in development. Enforced by
  a CI grep.
- Credentials are never written to disk, never placed in a dataclass repr, and never
  logged. Log masking works by **exact value** — the formatter holds the secret strings
  currently in memory and redacts those substrings. Shape-based masking is not viable:
  an AWS secret key is 40 characters of `[A-Za-z0-9/+]` with no distinguishing prefix.

## Failure semantics

Today every AWS failure degrades silently: `get_account_id` returns `"unknown"`
(`report.py:328-331`), `fetch_all_ecr_repos` returns an empty set (`report.py:362-363`),
and `fetch_ecr_images` skips a repo on any exception (`report.py:392-394`). A token that
expires mid-run therefore produces a plausible-looking but wrong report: missing repos in
the cleanup sheet, no clean-repo zero-rows, and latest-image filtering silently falling
back to "keep everything" (`report.py:434-437`).

The package keeps degrading rather than aborting — a run that dies at minute 40 of a
45-minute sweep should still hand over what it found — but nothing degrades silently.
Every gap becomes an `Issue(phase, scope, code, message)` on the `RunResult`.

| Tier | Conditions | Behaviour |
|---|---|---|
| **Fatal** | Failure before any findings exist: STS identity resolution, or `list_findings` failing on its first page. Also incomplete credentials. | No report is written — there is nothing to salvage. Environment ends `failed`. Other environments still run. |
| **Degraded** | Any failure after data exists: token expiry mid-sweep, `DescribeRepositories` denied, `DescribeImages` failing for some repos, `list_findings` dying after page *n*, an unreadable history file. | Record an issue, continue, write every report that can be written. Environment ends `completed with issues`. |
| **Silent** | Nothing. | — |

STS failure is fatal rather than degraded because it happens before any work: the current
`"unknown"` fallback (`report.py:328-331`) means the history regex stops matching
(`report.py:19-21`) so history silently switches off, and two environments failing STS in
the same minute write to the same filename. Nothing is lost by stopping there. The CLI
keeps the legacy `"unknown"` fallback behind a prominent warning for backwards
compatibility; the GUI never uses it.

### Recording the gaps

Issues surface in four places, so a report that outlives the session still carries them:

1. **Log** — a `warning`/`error` progress event as it happens, plus a per-environment
   summary at the end of the run.
2. **Environment status** — `completed with issues (3)`, distinct from `done`, with the
   issue list in the detail pane.
3. **A `Run Issues` sheet** written into each affected workbook when the run had issues,
   following the same conditional-sheet pattern as `Ignored Findings`. Columns: S/N,
   Time (UTC), Phase, Scope (repository or API), Message, Effect on this report. Row 1
   carries a summary cell: `PARTIAL REPORT — N issue(s); see below` and a
   `Trustworthy for history: Yes/No` marker.
4. **CLI exit code** — `0` clean, `2` completed with issues, `1` failed. Documented in
   the README as a deliberate change: scheduled runs that used to pass silently while
   producing partial reports will now be visibly yellow.

### Degraded reports and history

A partial `-latest.xlsx` is not just an output, it is the *input* to the next run's
history lookup, so it needs to be refusable by machine and not only by a human.

When ECR data is incomplete, `filter_latest_image_findings` falls back to keeping every
image's findings (`report.py:434-437`), so the report can contain entries from images
that are no longer current. Inheriting those `(repo, title)` keys as history would keep
stale first-discovered dates alive indefinitely.

Therefore: any issue that changes *which findings appear* — incomplete ECR image data,
truncated findings pagination — sets `Trustworthy for history: No`. Issues that do not
(a single unreadable historical file, a repo missing from `DescribeRepositories` when
`--repo` was explicit) leave it `Yes`. `read_history_from_report` checks the marker and
skips a report marked `No`, emitting an issue of its own so the skip is visible rather
than mysterious. Reports written before this marker existed have no `Run Issues` sheet
and are treated as trustworthy, exactly as today.

## Credential parsing

`parse_credentials_block(text) -> ParseResult(Credentials, warnings)` accepts, in one box:

- `export KEY=value`
- bare `KEY=value`
- `set KEY=value` (cmd.exe)
- `$env:KEY = "value"` (PowerShell)
- an ini block, with or without a `[profile]` header (`aws_access_key_id = …`)

Recognised keys: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`,
`AWS_REGION` / `AWS_DEFAULT_REGION`, `AWS_CREDENTIAL_EXPIRATION` /
`AWS_SESSION_EXPIRATION`. Values may be single- or double-quoted and may carry a trailing
semicolon; CRLF and blank lines are tolerated. Unrecognised non-blank lines produce
warnings displayed next to the box; they never abort parsing. `AWS_PROFILE` gets a
targeted warning ("profiles are CLI-only") rather than a generic one.

`Credentials` carries `access_key`, `secret_key`, `session_token`, `region`, `expires_at`.
Parsing succeeds partially, but a run requires access key, secret key and region to be
non-empty — a partial credential set otherwise fails deep inside botocore's signer with
an unrecognisable `TypeError`.

On a successful parse the paste box is cleared (the parsed fields become the editable
source of truth) and the widget is created with `undo=False`, so the secret does not
linger in a Tk undo stack for the session's lifetime. The README notes that Windows
clipboard history (Win+V) retains the pasted block outside the application entirely.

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
| * dev      done (2!) |  | export AWS_ACCESS_KEY_ID=ASIA... |  |
| * staging  expired   |  | export AWS_SECRET_ACCESS_KEY=... |  |
| > prod     verified  |  +----------------------------------+  |
|                      |  Access Key [ASIA5R2...]               |
|                      |  Secret     [************]     [show]  |
|                      |  Token      [************]     [show]  |
|                      |  Region     [us-east-1        v]       |
|                      |  [Test connection]                     |
|                      |   account 1234...5678  expires in 1h47m|
|                      |  Overrides for this environment:       |
|                      |   [ ] Output folder [ ...    ][Browse] |
|                      |   [ ] Repositories  [ ...            ] |
| -------------------- |   [ ] Severity / history / ignore file |
| [Run all] [Run this] |  Reports written:                      |
| [Cancel]             |   1234-inspector-report-260803-1412... |
|                      |   [Open folder]                        |
+----------------------+----------------------------------------+
| Global options: severity [x]Crit [x]High [x]Med [x]Low [x]Untriaged |
| status [x]ACTIVE [ ]SUPPRESSED [ ]CLOSED   history [60] days   |
| ignore file [cves.txt][Browse]  ignore CVEs [CVE-2024-1,...]   |
| extra reports [x] latest-image  [x] ECR cleanup                |
| output dir [E:\reports                            ][Browse]    |
+---------------------------------------------------------------+
| Log                                       [Copy] [Save] [Clear]|
| 14:12:03 [prod] Fetching findings from Inspector v2...         |
| 14:12:19 [prod] Retrieved 412 findings.                        |
| 14:13:02 [staging] FAILED: credentials expired - re-paste      |
+---------------------------------------------------------------+
```

Every CLI flag has a GUI home: severity, status, repo filter, history days, ignore file,
ignore CVEs, output folder, skip-latest, skip-cleanup. The main report is always written
(there is no `--skip-main` today, and the other two filenames derive from it), so it is
stated rather than offered as a checkbox.

**Severity semantics:** all five boxes checked (the default) means *no severity filter*
— `severities=[]`, matching `report.py:470-473`. Sending five explicit `EQUALS` values
instead would exclude findings whose label Inspector omits, which `normalize_findings`
maps to `UNTRIAGED` (`report.py:522-523`). Unchecking any box switches to an explicit
filter list, and unchecking `Untriaged` is what excludes them.

**Per-environment overrides** are exactly three groups: output folder, repository filter,
and the reporting policy group (severity, status, history days, ignore file, ignore CVEs).
Region is always per-environment because it lives with the credentials. The repository
filter is *not* usefully global — repository names are account-specific, and a global
list applied to the wrong account yields an almost-empty workbook that reports success.

### Environment state machine

```
not_configured ──paste+test──► verified ──expiry/timer──► expired
                                  │                         │
                              run │                    re-paste
                                  ▼                         │
                               running ──► done ◄───────────┘
                                  ├──────► completed_with_issues (n)
                                  └──────► failed
```

A 30-second timer moves `verified` to `expired` when `expires_at` has passed. When the
paste carries no expiry the app shows "verified HH:MM" and marks it stale after two
hours — but that clock starts at *paste* time, not at token issue, so the heuristic is
treated as advisory only: an expired-looking environment can still be run after a
confirmation, and the authority on expiry is always the AWS error. Before starting an
environment whose known remaining lifetime is under 15 minutes, the app warns in the log.

### Run behaviour

- **Run all** processes environments top to bottom. Unconfigured environments are skipped
  with an explicit log line — never silently.
- **Run this** re-runs the selected environment only. All run buttons are disabled while
  a worker is alive, so two runs can never share an output folder.
- **Cancel** sets a flag checked between phases, between API pagination pages, and
  between repositories inside the ECR sweep (`report.py:376-394` is one phase that loops
  over every repository and would otherwise ignore Cancel for minutes). A cancelled
  environment ends as `failed("cancelled")` and lists whatever files it did write.
- The worker body is wrapped in `try/finally` that always posts a terminal event, so an
  unexpected exception cannot leave the UI stuck in `running`.
- Closing the window during a run prompts, then joins the worker rather than killing it
  mid-`wb.save()`.
- All workbook writes go to a temporary file and are moved into place with `os.replace()`.
  A half-written file carrying a valid `-latest.xlsx` name would otherwise become
  unreadable history — and since `read_history_from_report` swallows load errors
  (`report.py:110-111`), every first-discovered date for that account would silently
  reset to "today" on the next run.
- A failure in one environment never aborts the others. The run ends with a summary:
  `1 clean, 1 completed with issues (prod: 3), 1 failed (staging: expired credentials)`.
- An environment that ends `completed with issues` still lists its written files, with
  the issue count next to them, so it is obvious the workbook is partial before anyone
  opens it.
- The log pane drains at most 200 events per tick and keeps the last 10,000 lines.

### Error translation

| Exception | Message shown |
|---|---|
| `ExpiredTokenException`, `ExpiredToken` | credentials expired — paste fresh ones and re-run this environment |
| `AccessDeniedException`, `UnauthorizedException` | missing permission `<api>` for account `<id>` |
| `UnrecognizedClientException`, `InvalidClientTokenId` | access key not valid in region `<region>` |
| `EndpointConnectionError` | cannot reach AWS in region `<region>` — check the region and network |
| `PermissionError` on save | `<file>` is open in Excel — close it and re-run |
| incomplete credentials | access key, secret key and region are all required |
| anything else | the exception message, plus the full traceback in the log |

### Output paths and history isolation

`naming.derive_output_paths(base)` replaces `args.output.replace(".xlsx", "-latest.xlsx")`
(`report.py:876, 889`), which mangles any path containing `.xlsx` more than once and,
given `--output myreport`, writes all three reports to the same file. The new function
appends the suffix before a validated `.xlsx` extension.

If the main report path already exists, a `-2`, `-3` uniquifier is inserted before the
extension, so a re-run inside the same minute cannot overwrite the previous report set.
The history filename pattern accepts that optional uniquifier.

History lookup scans the run's output folder filtered to the run's account ID, as today.
Two environments for the *same* account (for example the same account in two regions)
sharing one output folder would cross-contaminate first-discovered dates, since history
matches on `(repo, title)` only (`report.py:143`). The GUI detects this — two verified
environments with the same account ID and the same effective output folder — and warns,
recommending a per-environment output folder.

Filename timestamps are generated in local time (`report.py:819`) but parsed as UTC
(`report.py:34-35`), skewing the history window by the local UTC offset. `naming.py`
parses them as local time to match generation.

### Persistence

Non-secret configuration auto-saves to
`%APPDATA%\InspectorReport\session.json` (Windows) or
`~/Library/Application Support/InspectorReport/session.json` (macOS): environment names,
regions, output folders, global options, per-environment overrides, window geometry.
Written atomically (temp file + `os.replace`); an unparseable file is treated as "no
saved configuration" rather than crashing startup. **File → Clear saved configuration**
deletes it.

Credentials live in memory only for the lifetime of the process.

## Defects fixed en route

Two pre-existing defects sit directly on the path of this work and are fixed as part of
the extraction, both requiring the writer and the history reader to change together:

1. **Zero-row repositories steal sheet names.** `_repos_in_order_from_summary`
   (`report.py:75-86`) returns every Repository Summary row, and the reader allocates a
   collision-suffixed name for each (`report.py:124-128`) — but the writer only creates
   sheets for repositories that *have* findings (`report.py:703-711`). Since clean repos
   became zero-rows, a repository with no findings whose name shares a 31-character
   truncation with one that has findings takes the base name during reading, so the
   reader attributes the second repo's findings to the first and loses the second's
   history entirely. Fix: the reader skips zero-total rows when allocating names,
   mirroring the writer's input exactly. Regression test: a zero-row plus a colliding
   long name, round-tripped.
2. **Repository names containing `/` crash the run.** ECR namespaced names (`team/app`)
   are rejected by openpyxl's sheet-title validation, aborting after all fetching is
   done. Fix: `derive_sheet_name` replaces the characters openpyxl rejects
   (`\ / * ? : [ ]`) with `-` before truncation, in writer and reader alike. Repository
   names in the summary sheet remain the untouched originals, so history keys are
   unaffected.

`docs/SPEC.md` is updated for both, alongside the phase-0 drift listed below.

## Packaging

`packaging/inspector-report.spec` drives both platforms: windowed mode, `--onefile` on
Windows, `.app` bundle on macOS. The version is read from `inspector_report.__version__`.
PyInstaller is pinned to an exact version in `requirements-build.txt`.

| Platform | Artifact |
|---|---|
| Windows | `InspectorReport-<version>-windows-x64.exe` |
| macOS | `InspectorReport-<version>-macos-<arch>.zip` (contains `InspectorReport.app`) |
| both | `SHA256SUMS.txt` |

- `<arch>` comes from the build Python's `platform.machine()`, not `uname -m`, so an
  x86_64 Python running under Rosetta on Apple Silicon is labelled correctly. Only the
  build machine's architecture is produced; the README states which Macs that binary
  supports and that an x86_64 build runs on Apple Silicon via Rosetta while the reverse
  is not true. Whoever runs `scripts/build-macos.sh` therefore decides the audience: if
  any Intel Macs need to run this, build on Intel (or with an x86_64 Python under
  Rosetta) and the artifact covers everyone.
- The `.app` is zipped with `ditto -c -k --keepParent`, which preserves the symlinks
  inside a bundle that `zip` and PowerShell's `Compress-Archive` corrupt.
- Artifacts are unsigned. The README documents the current macOS bypass — System
  Settings → Privacy & Security → **Open Anyway** — since the older right-click → Open
  gesture no longer works for unsigned apps on macOS 15, plus the Windows SmartScreen
  prompt.
- The GUI entry point installs a null-writer shim on `sys.stdout`/`sys.stderr` and sets
  `Tk.report_callback_exception` to the log, because a windowed frozen app has no
  standard streams.

## GitLab CI

| Stage | Job | Runner tag | Rules | Produces |
|---|---|---|---|---|
| test | `test:linux` | `docker` (`python:3.11`) | every push and MR | pytest + JUnit report |
| test | `check:version` | `docker` | tags only | fails if the tag ≠ `inspector_report.__version__` |
| build | `build:windows` | `windows` | default branch, tags | Windows `.exe` |
| build | ~~`build:macos`~~ | `macos` | **commented out — no macOS runner** | — |
| package | `checksums` | `docker` | default branch, tags | `SHA256SUMS.txt` for the artifacts that exist |
| release | `release` | `docker` | tags only | GitLab Release linking the Windows artifact |

- There is no macOS runner on this GitLab instance, so `build:macos` ships **commented
  out** in `.gitlab-ci.yml`, kept complete and adjacent to `build:windows` with a comment
  stating exactly what to do to enable it (register a runner with the `macos` tag, then
  uncomment). Mac binaries are built locally instead — see
  [macOS builds without a runner](#macos-builds-without-a-runner).
- `checksums` and `release` must not assume a Mac artifact exists. `SHA256SUMS.txt`
  covers whatever the pipeline actually produced, and the release is created with the
  Windows asset alone; the Mac asset is appended afterwards.
- The version check runs in the **test** stage so a mistagged release fails before the
  binary is built and attached, not after.
- The build job creates a **fresh** venv in the build directory (shell executors keep
  state between jobs, so a reused venv silently carries yesterday's dependencies),
  installs `requirements.txt` plus the pinned `requirements-build.txt`, then runs the
  spec. Pip cache keyed on the requirements files.
- The frozen binary is executed with `--selftest` (a hidden flag that constructs and
  destroys the Tk root, then exits 0) so a bundle that cannot start is caught in CI
  rather than by a user.
- Artifacts expire after 30 days, except on tags.
- The pipeline itself needs no CI/CD variables and no secrets.

**`docs/RUNNERS.md`** documents the runner prerequisites:

- Windows runner: `shell` executor (PowerShell), python.org Python 3.11+ (Tk included), git.
- A `docker`-tagged runner for the test, checksum and release jobs. Without one those
  jobs stay pending forever and every merge request blocks, so the migration checklist
  verifies it exists **before** the pipeline is enabled.
- macOS runner requirements are documented too, unused for now, so enabling the
  commented-out job later is a five-minute change: `shell` executor, python.org
  Python 3.11+ **or** Homebrew Python plus `python-tk`, Xcode command-line tools, git.

## macOS builds without a runner

The Mac build runs on a developer's Mac and its output is attached to the GitLab release
that the tag pipeline already created. Two scripts, both living in `scripts/`:

**`scripts/build-macos.sh`** — build only, no network credentials needed:

1. Verify it is running on macOS, and that `python3 -c "import tkinter"` succeeds
   (Homebrew Python without `python-tk` is the usual failure).
2. Create a fresh venv, install `requirements.txt` and the pinned
   `requirements-build.txt`.
3. Run the shared PyInstaller spec, producing `dist/InspectorReport.app`.
4. Run `dist/InspectorReport.app/Contents/MacOS/InspectorReport --selftest` — the same
   gate CI applies to the Windows binary.
5. Zip with `ditto -c -k --keepParent` (preserves the symlinks inside the bundle that
   `zip` corrupts) to
   `dist/InspectorReport-<version>-macos-<arch>.zip`, where `<version>` comes from
   `inspector_report.__version__` and `<arch>` from the build Python's
   `platform.machine()`.
6. Write `dist/InspectorReport-<version>-macos-<arch>.zip.sha256`.

**`scripts/publish-macos.sh <tag>`** — upload and attach:

1. Refuse to continue unless `<tag>` matches `inspector_report.__version__` and the built
   zip for that version exists. This is the same guard the pipeline's `check:version`
   job applies, because a locally-built artifact bypasses CI entirely.
2. Upload the zip and its `.sha256` to the project's **Generic Package Registry**:
   `PUT /api/v4/projects/:id/packages/generic/inspector-report/<version>/<file>`.
3. Attach them to the release for `<tag>` as asset links
   (`POST /api/v4/projects/:id/releases/<tag>/assets/links`, `link_type: package`),
   **creating the release if it does not exist yet** so the script works whether the Mac
   build happens before or after the Windows pipeline.
4. Re-running is safe: an existing link with the same name is deleted and re-created,
   so a rebuild of the same tag replaces rather than duplicates.

Authentication is a personal access token with `api` scope, read from
`$GITLAB_TOKEN` — never a committed file, never a script argument (arguments land in
shell history). If the instance has the Package Registry disabled, the documented
fallback is `POST /api/v4/projects/:id/uploads` followed by the same asset-link call;
the script detects a 404 on the package endpoint and says so rather than failing opaquely.

`glab release upload <tag> <file>` does all of step 2–3 in one command where `glab` is
installed and authenticated; the script uses it when present and falls back to `curl`
otherwise, so a Mac without `glab` still works.

The README gains a short "Releasing" section: tag → pipeline builds Windows and creates
the release → on a Mac, `./scripts/build-macos.sh && ./scripts/publish-macos.sh v1.2.0`.
Because the Mac step is manual, the release description is templated to state which
platforms are attached, so a release missing its Mac asset is obvious.

## Repository migration

A README checklist: create the GitLab project, `git remote add gitlab …`, push all
branches and tags, confirm the three runner tags resolve, run a trial pipeline on a
branch, then enable it on the default branch. Two housekeeping commits land alongside:

- `.gitattributes` (`* text=auto`, `*.py text eol=lf`) **plus a dedicated
  `git add --renormalize .` commit**, so the existing mixed line endings (git already
  warns on `tests/test_ecr_cleanup.py` and `tests/test_latest_image.py`) are normalised
  once instead of polluting every later diff.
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
| `credentials.py` | Unit tests for every paste dialect, quoting, CRLF, partial and malformed input, warning emission, and the `AWS_PROFILE` case |
| `naming.py` | Output-path derivation (including `myreport`, `a.xlsx.xlsx`, uniquifiers), sheet-name truncation/collision/sanitisation, history filename round-trip |
| `processing.py`, `ignore.py`, `history.py`, `excel.py` | Existing tests, moved and re-imported |
| `awsapi.py` | Stub-session tests asserting the error tiers: pre-data failures raise, post-data failures yield issues, and no function reaches for an ambient session |
| `runner.py` | Fake session plus a recording progress callback; asserts phase order, per-environment isolation, cancel between pages and repos, issue propagation, exit-code mapping, and that a mid-sweep expiry still writes the reports it can |
| Degraded output | A run with ECR failures writes a `Run Issues` sheet marked `Trustworthy for history: No`; the history reader skips that file and raises its own issue; a clean report round-trips as history unchanged |
| `gui/state.py` | Headless tests for the state machine, expiry transitions, override resolution, run eligibility, same-account/same-folder detection, and a persistence round-trip asserting no secret is serialised |
| Frozen binary | `--selftest` executed in both build jobs |
| Tk widgets | Not unit-tested |

Four existing test files are **rewrites, not import updates**, because they patch by
string path or drive `main()` directly: `tests/test_fetcher.py` (patches
`report.boto3.client`), `tests/test_integration.py` (patches `report.boto3.client`,
drives `main()` through `sys.argv`), `tests/test_filename_default.py` (patches
`report.datetime`, `report.get_account_id`, `report.write_report`), and the four
`@patch("report.boto3")` tests in `tests/test_latest_image.py`. The naming behaviour
those tests cover is re-pinned first as unmocked `naming.py` unit tests, so the contract
survives the transition.

CI runs `python -m pytest tests/ -v` on Linux. GUI tests must not require a display.

## Implementation order

Each phase ends with a green test suite and is reviewable on its own.

0. Commit the pending Tags / In Use work. Update README and SPEC for the drift it
   introduced: per-repo sheets now have 8 columns, not 6 (SPEC.md:60-69 vs
   `report.py:713`); in-use images are included alongside the latest image, so the
   "if and only if" rule at SPEC.md:87 is false (`report.py:447-449`); sheet 2 of the
   cleanup report is now "Retained Images" with a Reason column (SPEC.md:105-106 vs
   `report.py:787-789`); in-use digests are excluded from Images to Delete
   (`report.py:771-774`); the delete command puts `--region` last (SPEC.md:110 vs
   `report.py:780-781`).
1. Extract `naming.py` with tests **first**, then the rest of the package
   (`processing`, `history`, `ignore`, `excel`, `awsapi`); move tests and retarget mock
   paths; fix the two defects in [Defects fixed en route](#defects-fixed-en-route);
   keep `main()` in place and the CLI byte-compatible.
2. Thread the mandatory `Session` through `awsapi`, add the fatal/degraded error tiers
   and the `Issue` record, add `RunConfig` and `runner.run()` with progress events, add
   the `Run Issues` sheet and its history marker; CLI switches to the runner and gains
   explicit exit codes (`0`/`2`/`1`). Rewrite the four mock-heavy test files here.
3. Implement credential parsing and its test suite.
4. Implement `gui/state.py`, tested headless.
5. Build the Tk UI on top of the state model, including the stdout/stderr shim and
   `--selftest`.
6. PyInstaller spec, `.gitlab-ci.yml` (with `build:macos` commented out),
   `scripts/build-macos.sh`, `scripts/publish-macos.sh`, `docs/RUNNERS.md`,
   `.gitattributes` plus the renormalise commit, README updates including the Releasing
   section. Green criterion is a valid pipeline config plus a passing **local**
   PyInstaller build on Windows; the CI job and the Mac scripts can only be verified on
   their respective machines, so the plan calls that out as a hand-off step rather than
   pretending it is covered.
7. `AGENTS.md`, `CLAUDE.md` rewrite, `docs/ARCHITECTURE.md`, release skill.

## Risks

| Risk | Mitigation |
|---|---|
| Frozen macOS app launches to nothing because the build Python lacked Tk | `scripts/build-macos.sh` checks `import tkinter` before building and runs `--selftest` against the frozen bundle, the same gate CI applies to Windows |
| The manual Mac step is forgotten, so a release ships Windows-only | The release description states which platforms are attached, making a missing Mac asset visible on the release page |
| A locally-built Mac binary bypasses CI's version check | `scripts/publish-macos.sh` refuses to upload unless the tag matches `inspector_report.__version__` |
| A credential dialect the parser does not recognise | Fields stay editable and warnings are shown rather than swallowed; a missing required field blocks the run with a clear message instead of failing inside botocore |
| Restructure silently changes report output | `naming.py` tests are written before the move; phase 1 is otherwise imports-only; CLI output lines and exit codes are pinned by tests |
| A partial report gets read as complete by whoever receives the file | The `Run Issues` sheet travels inside the workbook, and the CLI's new exit code 2 makes partial runs visible to schedulers |
| A degraded `-latest.xlsx` poisons future history with stale dates | The `Trustworthy for history` marker; the reader skips marked reports and says so |
| Windows SmartScreen blocks the unsigned exe for some users | Documented in the README, with signing available later purely as a CI change |
