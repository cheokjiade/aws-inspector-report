# Architecture

How aws-inspector-report is put together, and the rules an agent must not break
while changing it. For *what* the tool produces, see [docs/SPEC.md](SPEC.md). For
*how* to work in this repo day to day, see [AGENTS.md](../AGENTS.md).

## Data flow

One call drives everything: `RunConfig → runner.run() → RunResult`.

```
RunConfig                    runner.run()                              RunResult
----------                   ------------                              ---------
credentials, region     ->   1. make_session, get_account_id           paths: []
severities, repos,           2. fetch_findings (Inspector v2)           counts: {}
statuses, history_days       3. normalize + partition_by_ignore (main)  issues: [Issue, ...]
ignore_map                   4. ECR sweep (repos, images)               error: str | None
skip_latest,                 5. build main-report summaries
skip_cleanup,                6. latest-image: history.load_history /    .ok -> error is None
allow_unknown_account           apply, then partition_by_ignore again
                              7. latest-image: build summaries
                              8. write up to 3 workbooks; return RunResult
```

Two different findings lists get partitioned by ignore, at two different points:
step 3 partitions the main report's findings right after normalizing them - long
before history ever runs. Step 6 re-derives a separate findings list for the
latest-image report, applies history to *that* list, and only then partitions it by
ignore - so for the latest-image report specifically, the order is history before
ignore, which is what lets its `Ignored Findings` sheet show the history-corrected
date rather than the live `firstObservedAt`. The main report has no history step at
all to interact with (`runner.py:150-282`). See
[docs/SPEC.md](SPEC.md#cve-ignore-list).

- **`RunConfig`** (`runner.py`) is the only way to start a run. Both entry points build
  one: `cli.config_from_args` sets `allow_unknown_account=True`; `gui/state.py`'s
  `SessionState.config_for` sets it `False` and always supplies explicit credentials.
- **`Event`** (`runner.py`) is the progress stream: `run(config, progress=callback)`
  calls `progress(Event(env, phase, level, message))` as it goes. The CLI prints these;
  the GUI worker relays them onto its queue for the Tk thread to render.
- **`Issue`** (`issues.py`) is a recorded gap — a repo whose images couldn't be listed,
  a page of findings lost to a token expiry, a workbook that failed to write. Every
  `Issue` carries a `history_safe` flag; the writer ANDs them all into the `Run Issues`
  sheet's "Trustworthy for history" marker (see invariant 6 below).
- **`RunResult`** is what both front ends render: `paths` (workbooks actually written),
  `counts`, `issues`, and `error` (`None` unless the run was fatal). `RunResult.ok` is
  `error is None`.

## Module table

One line each. Line counts from `wc -l inspector_report/*.py inspector_report/gui/*.py`
(will drift as the code changes — re-run it rather than trusting this table blindly).

| Module | Lines | Responsibility |
|---|---:|---|
| `inspector_report/__init__.py` | 3 | `__version__` — the single source the pipeline and packaging read |
| `inspector_report/naming.py` | 118 | Every generated name: report paths, sheet names, history filename parsing |
| `inspector_report/credentials.py` | 125 | Parse a pasted credential block into a frozen `Credentials` |
| `inspector_report/issues.py` | 28 | The `Issue` dataclass and the sheet/header name constants shared by `excel.py` and `history.py` |
| `inspector_report/processing.py` | 234 | Pure transforms over findings: normalize, age-bucket, build summaries, latest-image filtering |
| `inspector_report/ignore.py` | 60 | Parse the CVE ignore file/list and partition findings by it |
| `inspector_report/awsapi.py` | 219 | Every boto3 call, and nothing else — findings, ECR images/repos, identity |
| `inspector_report/excel.py` | 248 | Write the three workbook types; atomic save; the `Run Issues` sheet |
| `inspector_report/history.py` | 240 | Read past `-latest.xlsx` reports to recover first-discovered dates |
| `inspector_report/runner.py` | 333 | `run()` — the orchestration and failure-semantics contract described below |
| `inspector_report/cli.py` | 113 | argparse front end; the only module allowed to `print()` |
| `inspector_report/gui/__init__.py` | 1 | Package docstring only — no logic |
| `inspector_report/gui/state.py` | 393 | `SessionState`, `Environment`, `GlobalOptions` — every GUI decision, Tk-free |
| `inspector_report/gui/worker.py` | 150 | The one background thread; posts `(kind, payload)` onto a queue, touches no widget |
| `inspector_report/gui/redact.py` | 53 | Scrub secret values (by exact match) out of log text before it reaches a widget |
| `inspector_report/gui/persistence.py` | 145 | Save/load session settings to disk — never credentials |
| `inspector_report/gui/app.py` | 477 | The Tk window: layout, menu, the queue poller, window lifecycle; also the one widget-layer carve-out — see below |
| `inspector_report/gui/env_panel.py` | 584 | Environment list/detail widgets — binds to `state.py`, holds no logic |
| `inspector_report/gui/options_panel.py` | 190 | Report-options widgets — binds to `GlobalOptions`, holds no logic |
| `inspector_report/gui/log_panel.py` | 59 | The log pane widget — renders events, holds no decisions |
| `inspector_report/gui/__main__.py` | 192 | GUI entry point: stdout/stderr shim for a windowed build, `--selftest`, `main()` |

## The GUI layering rule

`state.py`, `worker.py`, `redact.py`, and `persistence.py` import no `tkinter` and are
unit-tested without a display (`test_gui_state.py`, `test_gui_worker.py`, `test_gui_redact.py`,
`test_gui_persistence.py`). `app.py`, `env_panel.py`, `options_panel.py`, and `log_panel.py`
are the widget layer: they read and write `state.py` objects and format what's on
screen, but a decision about what counts as runnable, what a paste means, or when
credentials go stale belongs in `state.py`, never in a widget module. If you find
yourself writing `if` around a business rule inside a widget class, that logic is
misplaced — move it to `gui/state.py` and have the widget call it.

**One documented carve-out:** `app.py`'s **Test connection** handler
(`_start_test_connection`/`_test_connection_worker`) builds an AWS session, calls
`awsapi.get_account_id`, translates the error, and spawns its own background thread —
all AWS I/O and threading that would otherwise belong in `worker.py`/`awsapi.py`
territory, inside a widget-layer file. This is deliberate, not drift: run orchestration
(the actual report-generation work) lives entirely in `worker.py`, which still touches
no widget and stays fully covered by `test_gui_worker.py`. The connection test is a UI
affordance — "does this pasted credential work?" — not part of a run, has no
`RunConfig`/`RunResult` shape, and posts its result onto the same queue the real worker
uses. Don't "fix" this by moving it into `gui/state.py`: `state.py` is Tk-free *and*
thread-free by design (see the module table above), and starting a background thread is
squarely a widget-layer/orchestration concern, not a decision `state.py` should own.

## Invariants

These hold today. An agent that breaks one silently breaks a report — verify each
still holds after a change that touches the area it names.

1. **All generated names come from `naming.py`.** Report paths, the `-latest`/
   `-ecr-cleanup` suffixes, per-repo sheet names, and the default-report filename
   pattern are each produced by exactly one function there. A second place that builds
   a similar-looking name will eventually drift from it, and `history.py`'s filename
   regex and `excel.py`'s sheet-name truncation would silently stop agreeing.
2. **Only `awsapi.py` imports boto3; every function takes an explicit session.** No
   other module talks to AWS, and no function resolves credentials ambiently on its own
   — the caller decides whether a session is explicit (GUI, one AWS account per
   `Environment`) or ambient (CLI). This is what stops one environment's run from
   silently reporting on another account's identity.
3. **No `print()` outside `cli.py`.** A frozen windowed GUI build has no console;
   `gui/__main__.py` even installs a null-stream shim for the case where `sys.stdout`
   is `None`. Anything that needs to reach a user goes through `progress()`/`Event` or
   the Tk log queue, not stdout.
4. **Credentials are never persisted, logged, or placed in a repr.** `Credentials` is
   `@dataclass(frozen=True)` with `repr=False` on `secret_key` and `session_token`;
   `gui/persistence.py` never serializes a `Credentials` object at all; `gui/redact.py`
   scrubs secret values out of log/status text by exact match before it can reach a
   widget or a saved log file.
5. **The Excel writer and the history reader must agree on sheet names — they share
   `naming.derive_sheet_name` for exactly this reason.** `excel.py` calls it while
   writing per-repo sheets in sorted-repo order; `history.py` calls it again, in the
   same order (recovered from the `Repository Summary` sheet, not from `wb.sheetnames`,
   which doesn't preserve write order), to relocate the same sheets when reading a past
   report. Change the truncation/collision algorithm in one place only — `naming.py` —
   or the two will silently start pairing the wrong sheet with the wrong repo.
6. **Failures before any findings exist are fatal; everything after degrades with a
   recorded `Issue`; an issue that changes which findings appear sets
   `history_safe=False`.** Concretely: session construction and identity resolution
   (unless `allow_unknown_account`) are fatal — nothing has been gathered yet, so
   there's nothing to report through a `Run Issues` sheet. A total findings-fetch
   failure is fatal for the same reason; a *partial* one degrades (`PartialFindingsError`
   carries what was read). Everything in the ECR sweep and beyond degrades: a repo that
   can't be described, an image sweep that aborts, a workbook that fails to write — each
   becomes an `Issue` and the run keeps going. Whether that `Issue` sets
   `history_safe=False` is not automatic: it's `True` only when the gap provably cannot
   have changed which findings ended up in `-latest.xlsx` (e.g. `DescribeRepositories`
   failing only drops zero-finding repos); anything that could have hidden or misfiltered
   a finding — a truncated ECR sweep, a `describe_images` failure for one repo, a
   cancelled run — sets `history_safe=False`, which `history.py` reads back as
   `history-untrusted` and skips entirely rather than guessing.

## Failure semantics at a glance

| Stage | On failure |
|---|---|
| `make_session` | Always fatal. Nothing gathered yet. |
| `get_account_id` (`sts:GetCallerIdentity`) | Fatal unless `allow_unknown_account` (CLI sets it; GUI doesn't) — then continues with account `"unknown"` and an `identity-unresolved` issue. |
| `fetch_findings` | Fatal if zero pages were read; degrades (`PartialFindingsError`, `history_safe=False`) if at least one page succeeded first. |
| `fetch_all_ecr_repos` | Degrades — falls back to repos derived from current findings, `history_safe=True` (only zero-finding repos are dropped). |
| `fetch_ecr_images` (per repo) | Degrades per repository (`history_safe=False`); a credential error still aborts the whole sweep rather than repeating the same failure per repo. |
| Any workbook write | Degrades per file (`history_safe=True`) — unless *no* workbook was written at all, in which case the run is fatal (exit 1, not 2): there's no `Run Issues` sheet anywhere to report the gap through. |

## Exit codes (CLI)

`0` clean, `2` completed with recorded issues (see the `Run Issues` sheet in the
workbook), `1` failed before any report was written.
