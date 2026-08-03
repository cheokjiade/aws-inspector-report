# Inspector Report GUI Implementation Plan (Plan 2 of 3)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Tkinter desktop application that configures several AWS environments from pasted short-lived credentials and runs the existing report engine against each of them in one session.

**Architecture:** Every decision lives in `gui/state.py` — a plain-Python session model with no Tk import, fully testable headless. `gui/worker.py` owns the one worker thread and the event queue. The Tk modules are dumb: they read and write the state model and render events. All three sit on top of `inspector_report.runner.run`, which Plan 1 built.

**Tech Stack:** Python 3.8+, Tkinter (stdlib), pytest. No new runtime dependencies.

**Spec:** `docs/superpowers/specs/2026-08-03-inspector-report-gui-design.md` (sections: GUI behaviour, Credential parsing, Persistence)

**Prerequisite:** Plan 1 (`docs/superpowers/plans/2026-08-03-inspector-report-engine.md`) is complete on this branch — `inspector_report` package with `runner.run(config, progress, cancel) -> RunResult`, `credentials.parse_credentials_block(text) -> ParseResult`, `awsapi.make_session/get_account_id/describe_error`.

## Global Constraints

- Python 3.8+ compatible. No new runtime dependencies. Tkinter is stdlib but must be imported only inside `inspector_report/gui/` — never by the engine.
- `gui/state.py` and `gui/worker.py` must not import `tkinter`. Every headless test imports them directly; a Tk import would fail on a CI runner with no display.
- Tk widget modules contain no business logic. If a widget module needs a decision, the decision belongs in `state.py`.
- No `print()` anywhere in `inspector_report/` except `cli.py`.
- **Credentials are never written to disk, never placed in a repr, and never logged.** The log formatter redacts by exact value against the secrets currently in memory.
- A GUI-built `RunConfig` always carries explicit credentials and an explicit region — `credentials=None` (the CLI's ambient path) must be unreachable from the GUI, and `allow_unknown_account` stays `False`.
- Every task ends with the full suite green: `python -m pytest tests/ -q`. Baseline entering this plan: **231 passed**.
- Commit after every task using Conventional Commits.

## Carried forward from Plan 1's final review

Two findings were parked with rulings and are fixed here rather than left:

- `RunResult.error` is not printed by the CLI when the fatal path sets an error without emitting an event (the "no reports were written" case). Task 5 fixes it while it is in `cli.py` anyway.
- Two self-contradictions in `docs/SPEC.md` (the atomic-write rationale versus `history-unreadable` handling; `get_account_id` fatality versus `allow_unknown_account`). Plan 3 owns the documentation pass and fixes them there.

---

## File Structure

| File | Responsibility |
|---|---|
| `inspector_report/gui/__init__.py` | Package marker |
| `inspector_report/gui/state.py` | `Environment`, `GlobalOptions`, `SessionState`: the whole session model, override resolution, status transitions. No Tk, no threads. |
| `inspector_report/gui/persistence.py` | Load/save the non-secret session file, atomically, with a defensive load |
| `inspector_report/gui/worker.py` | One worker thread, the event queue, cancellation, terminal events. No Tk. |
| `inspector_report/gui/redact.py` | Exact-value secret redaction for the log |
| `inspector_report/gui/app.py` | Tk root, menu, layout, the `after()` poller, window-close handling |
| `inspector_report/gui/env_panel.py` | Environment list + the detail pane (name, paste box, parsed fields, Test connection) |
| `inspector_report/gui/options_panel.py` | Global options bar and the per-environment override checkboxes |
| `inspector_report/gui/log_panel.py` | Log text widget, Copy / Save / Clear |
| `inspector_report/gui/__main__.py` | `python -m inspector_report.gui`, `--selftest`, stdout/stderr shim |
| `tests/test_gui_state.py` | New |
| `tests/test_gui_persistence.py` | New |
| `tests/test_gui_worker.py` | New |

---

### Task 1: `gui/state.py` — the session model

**Files:**
- Create: `inspector_report/gui/__init__.py`, `inspector_report/gui/state.py`
- Create: `tests/test_gui_state.py`

**Interfaces:**
- Consumes: `credentials.Credentials`, `credentials.parse_credentials_block`, `runner.RunConfig`
- Produces:
  - Status constants: `NOT_CONFIGURED = "not_configured"`, `VERIFIED = "verified"`, `EXPIRED = "expired"`, `RUNNING = "running"`, `DONE = "done"`, `COMPLETED_WITH_ISSUES = "completed_with_issues"`, `FAILED = "failed"`
  - `GlobalOptions` dataclass (mutable): `severities: list` (default all five checked → empty filter), `statuses: list = ["ACTIVE"]`, `history_days: int = 60`, `ignore_file: str = ""`, `ignore_cves: list`, `skip_latest: bool = False`, `skip_cleanup: bool = False`, `output_dir: str = "."`
  - `Environment` class: `name`, `paste_text`, `credentials`, `account_id`, `status`, `status_detail`, `verified_at`, `result_paths: list`, `issue_count: int`, `override_output_dir`, `override_repos`, `override_policy` (all three `None` when inheriting)
  - `Environment.apply_paste(text, now=None) -> list` — parses, stores credentials, returns warnings, resets status to `NOT_CONFIGURED`
  - `Environment.mark_verified(account_id, now)`, `.mark_expired()`, `.mark_running()`, `.mark_finished(run_result)`
  - `Environment.is_stale(now) -> bool` — expiry-aware staleness
  - `Environment.can_run() -> bool`
  - `SessionState`: `environments: list`, `options: GlobalOptions`, `add_environment(name=None) -> Environment`, `remove_environment(env)`, `duplicate_environment(env) -> Environment`, `config_for(env) -> RunConfig`, `runnable_environments() -> list`, `refresh_staleness(now) -> list` (returns environments that just became expired), `duplicate_account_output_conflicts() -> list`

`SEVERITY_LEVELS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNTRIAGED"]` is defined here; "all five selected" must map to an **empty** `severities` tuple in the `RunConfig`, because the Inspector API filter would otherwise exclude findings whose label the API omits.

- [ ] **Step 1: Write the failing tests**

Create `tests/test_gui_state.py`:

```python
from datetime import datetime, timedelta, timezone

import pytest

from inspector_report.credentials import Credentials
from inspector_report.gui import state as st

COMPLETE_PASTE = (
    "export AWS_ACCESS_KEY_ID=ASIAEXAMPLE\n"
    "export AWS_SECRET_ACCESS_KEY=secret\n"
    "export AWS_SESSION_TOKEN=token\n"
    "export AWS_DEFAULT_REGION=us-east-1\n"
)

NOW = datetime(2026, 8, 3, 12, 0, tzinfo=timezone.utc)


def _verified_env(session, name="prod", paste=COMPLETE_PASTE, account="111"):
    env = session.add_environment(name)
    env.apply_paste(paste)
    env.mark_verified(account, NOW)
    return env


# --- environments ---

def test_add_environment_gets_a_unique_default_name():
    session = st.SessionState()
    first = session.add_environment()
    second = session.add_environment()
    assert first.name != second.name
    assert len(session.environments) == 2


def test_new_environment_is_not_configured():
    env = st.SessionState().add_environment("dev")
    assert env.status == st.NOT_CONFIGURED
    assert env.can_run() is False


def test_apply_paste_populates_credentials_and_returns_warnings():
    env = st.SessionState().add_environment("dev")
    warnings = env.apply_paste(COMPLETE_PASTE + "junk line\n")
    assert env.credentials.access_key == "ASIAEXAMPLE"
    assert env.credentials.region == "us-east-1"
    assert len(warnings) == 1


def test_apply_paste_resets_a_previously_verified_environment():
    session = st.SessionState()
    env = _verified_env(session)
    env.apply_paste(COMPLETE_PASTE)
    assert env.status == st.NOT_CONFIGURED
    assert env.account_id == ""


def test_incomplete_paste_cannot_run():
    env = st.SessionState().add_environment("dev")
    env.apply_paste("export AWS_ACCESS_KEY_ID=ASIAEXAMPLE\n")
    assert env.credentials.is_complete is False
    assert env.can_run() is False


def test_verified_environment_can_run():
    env = _verified_env(st.SessionState())
    assert env.status == st.VERIFIED
    assert env.account_id == "111"
    assert env.can_run() is True


# --- staleness ---

def test_environment_with_known_expiry_goes_stale_after_it_passes():
    env = st.SessionState().add_environment("dev")
    env.apply_paste(COMPLETE_PASTE + "export AWS_CREDENTIAL_EXPIRATION=2026-08-03T13:00:00Z\n")
    env.mark_verified("111", NOW)
    assert env.is_stale(NOW + timedelta(minutes=30)) is False
    assert env.is_stale(NOW + timedelta(minutes=61)) is True


def test_environment_without_expiry_goes_stale_two_hours_after_verification():
    env = _verified_env(st.SessionState())
    assert env.is_stale(NOW + timedelta(hours=1, minutes=59)) is False
    assert env.is_stale(NOW + timedelta(hours=2, minutes=1)) is True


def test_refresh_staleness_flips_status_and_reports_what_changed():
    session = st.SessionState()
    env = _verified_env(session)
    changed = session.refresh_staleness(NOW + timedelta(hours=3))
    assert changed == [env]
    assert env.status == st.EXPIRED
    # Idempotent: a second refresh reports nothing new
    assert session.refresh_staleness(NOW + timedelta(hours=4)) == []


def test_expired_environment_may_still_be_run_after_confirmation():
    """Expiry is advisory - the AWS error is the authority."""
    session = st.SessionState()
    env = _verified_env(session)
    session.refresh_staleness(NOW + timedelta(hours=3))
    assert env.status == st.EXPIRED
    assert env.can_run() is True


# --- run outcomes ---

def test_mark_finished_clean_run():
    env = _verified_env(st.SessionState())
    env.mark_finished(_result(paths=["a.xlsx"], issues=[], error=None))
    assert env.status == st.DONE
    assert env.result_paths == ["a.xlsx"]
    assert env.issue_count == 0


def test_mark_finished_with_issues():
    env = _verified_env(st.SessionState())
    env.mark_finished(_result(paths=["a.xlsx"], issues=[object(), object()], error=None))
    assert env.status == st.COMPLETED_WITH_ISSUES
    assert env.issue_count == 2


def test_mark_finished_failed():
    env = _verified_env(st.SessionState())
    env.mark_finished(_result(paths=[], issues=[], error="credentials expired"))
    assert env.status == st.FAILED
    assert "expired" in env.status_detail


# --- config construction ---

def test_config_for_uses_explicit_credentials_never_ambient():
    session = st.SessionState()
    env = _verified_env(session)
    config = session.config_for(env)
    assert isinstance(config.credentials, Credentials)
    assert config.credentials.access_key == "ASIAEXAMPLE"
    assert config.region == "us-east-1"
    assert config.allow_unknown_account is False
    assert config.output_name is None


def test_config_for_all_severities_selected_means_no_filter():
    session = st.SessionState()
    env = _verified_env(session)
    session.options.severities = list(st.SEVERITY_LEVELS)
    assert list(session.config_for(env).severities) == []


def test_config_for_partial_severity_selection_filters():
    session = st.SessionState()
    env = _verified_env(session)
    session.options.severities = ["CRITICAL", "HIGH"]
    assert list(session.config_for(env).severities) == ["CRITICAL", "HIGH"]


def test_config_for_inherits_global_options():
    session = st.SessionState()
    env = _verified_env(session)
    session.options.output_dir = "E:/reports"
    session.options.history_days = 10
    session.options.skip_cleanup = True
    config = session.config_for(env)
    assert config.output_dir == "E:/reports"
    assert config.history_days == 10
    assert config.skip_cleanup is True


def test_config_for_applies_output_dir_override():
    session = st.SessionState()
    env = _verified_env(session)
    session.options.output_dir = "E:/reports"
    env.override_output_dir = "E:/prod-reports"
    assert session.config_for(env).output_dir == "E:/prod-reports"


def test_repo_filter_is_per_environment_only():
    session = st.SessionState()
    env = _verified_env(session)
    env.override_repos = ["app-a", "app-b"]
    assert list(session.config_for(env).repos) == ["app-a", "app-b"]
    other = _verified_env(session, name="dev", account="222")
    assert list(session.config_for(other).repos) == []


def test_policy_override_replaces_only_the_policy_group():
    session = st.SessionState()
    env = _verified_env(session)
    session.options.history_days = 60
    session.options.output_dir = "E:/reports"
    env.override_policy = st.GlobalOptions(history_days=5, ignore_cves=["CVE-2024-1"])
    config = session.config_for(env)
    assert config.history_days == 5
    assert config.ignore_map == {"CVE-2024-1": ""}
    # output_dir is not part of the policy group
    assert config.output_dir == "E:/reports"


# --- run eligibility and conflicts ---

def test_runnable_environments_skips_unconfigured():
    session = st.SessionState()
    good = _verified_env(session)
    session.add_environment("empty")
    assert session.runnable_environments() == [good]


def test_same_account_and_output_folder_is_reported_as_a_conflict():
    session = st.SessionState()
    session.options.output_dir = "E:/reports"
    first = _verified_env(session, name="prod-us", account="111")
    second = _verified_env(session, name="prod-eu", account="111")
    conflicts = session.duplicate_account_output_conflicts()
    assert len(conflicts) == 1
    assert set(conflicts[0]) == {first, second}


def test_different_output_folders_for_the_same_account_do_not_conflict():
    session = st.SessionState()
    session.options.output_dir = "E:/reports"
    _verified_env(session, name="prod-us", account="111")
    second = _verified_env(session, name="prod-eu", account="111")
    second.override_output_dir = "E:/eu"
    assert session.duplicate_account_output_conflicts() == []


def test_different_accounts_in_one_folder_do_not_conflict():
    session = st.SessionState()
    _verified_env(session, name="a", account="111")
    _verified_env(session, name="b", account="222")
    assert session.duplicate_account_output_conflicts() == []


# --- helpers ---

class _FakeResult:
    def __init__(self, paths, issues, error):
        self.paths = paths
        self.issues = issues
        self.error = error

    @property
    def ok(self):
        return self.error is None


def _result(paths, issues, error):
    return _FakeResult(paths, issues, error)
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python -m pytest tests/test_gui_state.py -q`
Expected: `ModuleNotFoundError: No module named 'inspector_report.gui'`

- [ ] **Step 3: Create the package marker**

`inspector_report/gui/__init__.py`:

```python
"""Desktop front end for the Inspector report engine."""
```

- [ ] **Step 4: Implement `state.py`**

Create `inspector_report/gui/state.py`. It must not import `tkinter`.

```python
"""The session model: environments, options, and every decision the UI makes.

Kept free of Tk so the whole model is testable without a display. The widget
modules read and write this and nothing else.
"""

import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from ..credentials import Credentials, parse_credentials_block
from ..ignore import build_ignore_map
from ..runner import RunConfig

SEVERITY_LEVELS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNTRIAGED"]
STATUS_LEVELS = ["ACTIVE", "SUPPRESSED", "CLOSED"]

NOT_CONFIGURED = "not_configured"
VERIFIED = "verified"
EXPIRED = "expired"
RUNNING = "running"
DONE = "done"
COMPLETED_WITH_ISSUES = "completed_with_issues"
FAILED = "failed"

# How long a credential set is assumed good when the paste carried no expiry.
# Advisory only: the clock starts at paste time, not at token issue, so the
# authority on expiry is always the AWS error.
ASSUMED_LIFETIME = timedelta(hours=2)


@dataclass
class GlobalOptions:
    """Report options. Shared by every environment unless one overrides them."""

    severities: list = field(default_factory=lambda: list(SEVERITY_LEVELS))
    statuses: list = field(default_factory=lambda: ["ACTIVE"])
    history_days: int = 60
    ignore_file: str = ""
    ignore_cves: list = field(default_factory=list)
    skip_latest: bool = False
    skip_cleanup: bool = False
    output_dir: str = "."

    def effective_severities(self):
        """All-selected means no filter at all.

        Sending five EQUALS values instead would exclude findings whose label
        Inspector omits, which the engine maps to UNTRIAGED.
        """
        if set(self.severities) >= set(SEVERITY_LEVELS):
            return []
        return list(self.severities)


class Environment:
    """One AWS account's credentials, settings and last run outcome."""

    def __init__(self, name):
        self.name = name
        self.paste_text = ""
        self.credentials = Credentials()
        self.account_id = ""
        self.status = NOT_CONFIGURED
        self.status_detail = ""
        self.verified_at = None
        self.result_paths = []
        self.issue_count = 0
        self.override_output_dir = None
        self.override_repos = None
        self.override_policy = None

    def apply_paste(self, text, now=None):
        """Parse pasted credentials. Returns the parser's warnings."""
        result = parse_credentials_block(text)
        self.credentials = result.credentials
        self.paste_text = ""     # the parsed fields are the source of truth now
        self.account_id = ""
        self.status = NOT_CONFIGURED
        self.status_detail = ""
        self.verified_at = None
        return result.warnings

    def mark_verified(self, account_id, now=None):
        self.account_id = account_id
        self.verified_at = now or datetime.now(timezone.utc)
        self.status = VERIFIED
        self.status_detail = "account {}".format(account_id)

    def mark_expired(self):
        self.status = EXPIRED
        self.status_detail = "credentials look stale - re-paste to be sure"

    def mark_running(self):
        self.status = RUNNING
        self.status_detail = ""
        self.result_paths = []
        self.issue_count = 0

    def mark_finished(self, result):
        self.result_paths = list(result.paths)
        self.issue_count = len(result.issues)
        if not result.ok:
            self.status = FAILED
            self.status_detail = result.error or "run failed"
        elif result.issues:
            self.status = COMPLETED_WITH_ISSUES
            self.status_detail = "{} issue(s)".format(len(result.issues))
        else:
            self.status = DONE
            self.status_detail = "{} report(s)".format(len(result.paths))

    def expires_at(self):
        """Best known expiry: the pasted value, else verification + 2 hours."""
        if self.credentials.expires_at:
            return self.credentials.expires_at
        if self.verified_at:
            return self.verified_at + ASSUMED_LIFETIME
        return None

    def is_stale(self, now=None):
        expiry = self.expires_at()
        if expiry is None:
            return False
        return (now or datetime.now(timezone.utc)) > expiry

    def can_run(self):
        """Runnable once the credentials are complete.

        Expired environments stay runnable: the staleness clock is a guess and
        refusing on it would block a valid 12-hour token.
        """
        return bool(self.credentials.is_complete)


class SessionState:
    """Everything the window knows. No Tk, no threads."""

    def __init__(self):
        self.environments = []
        self.options = GlobalOptions()

    # --- environment lifecycle ---

    def add_environment(self, name=None):
        env = Environment(name or self._next_name())
        self.environments.append(env)
        return env

    def remove_environment(self, env):
        if env in self.environments:
            self.environments.remove(env)

    def duplicate_environment(self, env):
        """Copy settings, never credentials - a second account needs its own."""
        copy = self.add_environment("{}-copy".format(env.name))
        copy.override_output_dir = env.override_output_dir
        copy.override_repos = list(env.override_repos) if env.override_repos else None
        copy.override_policy = env.override_policy
        return copy

    def _next_name(self):
        taken = {env.name for env in self.environments}
        for i in range(1, 1000):
            candidate = "environment-{}".format(i)
            if candidate not in taken:
                return candidate
        return "environment"

    # --- run planning ---

    def policy_for(self, env):
        return env.override_policy or self.options

    def output_dir_for(self, env):
        return env.override_output_dir or self.options.output_dir

    def config_for(self, env):
        """Build the RunConfig for one environment.

        Always explicit credentials and an explicit region: an ambient session
        would silently report on whichever account the machine is configured
        for, under this environment's name.
        """
        policy = self.policy_for(env)
        return RunConfig(
            name=env.name,
            credentials=env.credentials,
            region=env.credentials.region,
            output_dir=self.output_dir_for(env),
            output_name=None,
            severities=tuple(policy.effective_severities()),
            repos=tuple(env.override_repos or ()),
            statuses=tuple(policy.statuses),
            history_days=policy.history_days,
            ignore_map=build_ignore_map(
                ignore_file=policy.ignore_file or None,
                ignore_cves=policy.ignore_cves,
            ),
            skip_latest=policy.skip_latest,
            skip_cleanup=policy.skip_cleanup,
            allow_unknown_account=False,
        )

    def runnable_environments(self):
        return [env for env in self.environments if env.can_run()]

    def refresh_staleness(self, now=None):
        """Flip verified environments to expired. Returns the ones that changed."""
        changed = []
        for env in self.environments:
            if env.status == VERIFIED and env.is_stale(now):
                env.mark_expired()
                changed.append(env)
        return changed

    def duplicate_account_output_conflicts(self):
        """Environments sharing an account ID *and* an output folder.

        History matches on (repository, title) and is filtered by account only,
        so two environments for the same account writing to one folder would
        inherit each other's first-discovered dates.
        """
        groups = {}
        for env in self.environments:
            if not env.account_id:
                continue
            key = (env.account_id, os.path.abspath(self.output_dir_for(env)))
            groups.setdefault(key, []).append(env)
        return [envs for envs in groups.values() if len(envs) > 1]
```

- [ ] **Step 5: Run the tests to verify they pass**

Run: `python -m pytest tests/test_gui_state.py -q`
Expected: all pass

- [ ] **Step 6: Confirm the model is Tk-free and the suite is green**

Run: `python -c "import sys; import inspector_report.gui.state; print('tkinter' in sys.modules)"`
Expected: `False`

Run: `python -m pytest tests/ -q`
Expected: no failures

- [ ] **Step 7: Commit**

```bash
git add inspector_report/gui/__init__.py inspector_report/gui/state.py tests/test_gui_state.py
git commit -m "feat: add the GUI session model"
```

---

### Task 2: `gui/persistence.py` — remember settings, never secrets

**Files:**
- Create: `inspector_report/gui/persistence.py`
- Create: `tests/test_gui_persistence.py`

**Interfaces:**
- Consumes: `state.SessionState`, `state.GlobalOptions`, `state.Environment`
- Produces:
  - `config_path(platform=None, env=None) -> str`
  - `to_dict(session) -> dict`
  - `apply_dict(session, data) -> None`
  - `save(session, path=None) -> None` (atomic)
  - `load(session, path=None) -> bool` (returns False and leaves the session untouched on any problem)

- [ ] **Step 1: Write the failing tests**

Create `tests/test_gui_persistence.py`:

```python
import json
import os

from inspector_report.gui import persistence, state as st

COMPLETE_PASTE = (
    "export AWS_ACCESS_KEY_ID=ASIAEXAMPLE\n"
    "export AWS_SECRET_ACCESS_KEY=SUPERSECRETVALUE\n"
    "export AWS_SESSION_TOKEN=TOKENVALUE123\n"
    "export AWS_DEFAULT_REGION=us-east-1\n"
)


def _session_with_env():
    session = st.SessionState()
    session.options.output_dir = "E:/reports"
    session.options.history_days = 30
    session.options.severities = ["CRITICAL", "HIGH"]
    env = session.add_environment("prod")
    env.apply_paste(COMPLETE_PASTE)
    env.override_output_dir = "E:/prod"
    env.override_repos = ["app-a"]
    return session


def test_round_trip_preserves_settings(tmp_path):
    path = str(tmp_path / "session.json")
    persistence.save(_session_with_env(), path)

    restored = st.SessionState()
    assert persistence.load(restored, path) is True
    assert restored.options.output_dir == "E:/reports"
    assert restored.options.history_days == 30
    assert restored.options.severities == ["CRITICAL", "HIGH"]
    assert len(restored.environments) == 1
    env = restored.environments[0]
    assert env.name == "prod"
    assert env.override_output_dir == "E:/prod"
    assert env.override_repos == ["app-a"]


def test_no_secret_is_ever_serialised(tmp_path):
    path = str(tmp_path / "session.json")
    persistence.save(_session_with_env(), path)
    text = open(path, encoding="utf-8").read()
    assert "SUPERSECRETVALUE" not in text
    assert "TOKENVALUE123" not in text
    assert "ASIAEXAMPLE" not in text


def test_restored_environment_has_no_credentials(tmp_path):
    path = str(tmp_path / "session.json")
    persistence.save(_session_with_env(), path)
    restored = st.SessionState()
    persistence.load(restored, path)
    env = restored.environments[0]
    assert env.credentials.is_complete is False
    assert env.status == st.NOT_CONFIGURED
    assert env.can_run() is False


def test_region_is_remembered_because_it_is_not_a_secret(tmp_path):
    path = str(tmp_path / "session.json")
    persistence.save(_session_with_env(), path)
    restored = st.SessionState()
    persistence.load(restored, path)
    assert restored.environments[0].remembered_region == "us-east-1"


def test_load_of_missing_file_returns_false_and_changes_nothing():
    session = st.SessionState()
    assert persistence.load(session, "no-such-file.json") is False
    assert session.environments == []


def test_load_of_corrupt_file_returns_false_and_changes_nothing(tmp_path):
    path = tmp_path / "session.json"
    path.write_text("{not json at all")
    session = st.SessionState()
    assert persistence.load(session, str(path)) is False
    assert session.environments == []


def test_load_of_wrong_shape_returns_false(tmp_path):
    path = tmp_path / "session.json"
    path.write_text(json.dumps({"environments": "not a list"}))
    session = st.SessionState()
    assert persistence.load(session, str(path)) is False


def test_save_is_atomic_leaving_no_temp_file(tmp_path):
    path = str(tmp_path / "session.json")
    persistence.save(_session_with_env(), path)
    assert [p.name for p in tmp_path.iterdir()] == ["session.json"]


def test_save_creates_the_directory(tmp_path):
    path = str(tmp_path / "nested" / "dir" / "session.json")
    persistence.save(st.SessionState(), path)
    assert os.path.exists(path)


def test_config_path_is_platform_appropriate():
    win = persistence.config_path(platform="win32", env={"APPDATA": "C:/Users/Me/AppData/Roaming"})
    assert win.replace("\\", "/").endswith("InspectorReport/session.json")
    assert "AppData/Roaming" in win.replace("\\", "/")

    mac = persistence.config_path(platform="darwin", env={"HOME": "/Users/me"})
    assert mac.replace("\\", "/") == "/Users/me/Library/Application Support/InspectorReport/session.json"
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python -m pytest tests/test_gui_persistence.py -q`
Expected: `ModuleNotFoundError: No module named 'inspector_report.gui.persistence'`

- [ ] **Step 3: Add `remembered_region` to `Environment`**

In `inspector_report/gui/state.py`, add `self.remembered_region = ""` to `Environment.__init__`, and set it in `apply_paste` after parsing:

```python
        if result.credentials.region:
            self.remembered_region = result.credentials.region
```

A region is not a secret and is tedious to retype, so it survives a restart while the credentials do not.

- [ ] **Step 4: Implement `persistence.py`**

```python
"""Save the parts of a session worth remembering - and none of the parts that aren't.

Environment names, regions, output folders and options are tedious to retype and
harmless on disk. Credentials are neither: they expire within hours, so writing
them would add risk for no convenience.
"""

import json
import os
import sys
import tempfile

from .state import Environment, GlobalOptions, SessionState

APP_DIR_NAME = "InspectorReport"
FILE_NAME = "session.json"
FORMAT_VERSION = 1


def config_path(platform=None, env=None):
    """Return the per-user session file path for this platform."""
    platform = platform or sys.platform
    env = os.environ if env is None else env
    if platform == "win32":
        base = env.get("APPDATA") or os.path.expanduser("~")
    elif platform == "darwin":
        base = os.path.join(env.get("HOME") or os.path.expanduser("~"),
                            "Library", "Application Support")
    else:
        base = env.get("XDG_CONFIG_HOME") or os.path.join(
            env.get("HOME") or os.path.expanduser("~"), ".config")
    return os.path.join(base, APP_DIR_NAME, FILE_NAME)


def _options_to_dict(options):
    return {
        "severities": list(options.severities),
        "statuses": list(options.statuses),
        "history_days": options.history_days,
        "ignore_file": options.ignore_file,
        "ignore_cves": list(options.ignore_cves),
        "skip_latest": options.skip_latest,
        "skip_cleanup": options.skip_cleanup,
        "output_dir": options.output_dir,
    }


def _options_from_dict(data):
    options = GlobalOptions()
    for key, value in (data or {}).items():
        if hasattr(options, key):
            setattr(options, key, value)
    return options


def to_dict(session):
    """Serialise the session. Credentials are deliberately absent."""
    return {
        "version": FORMAT_VERSION,
        "options": _options_to_dict(session.options),
        "environments": [
            {
                "name": env.name,
                "remembered_region": env.remembered_region,
                "override_output_dir": env.override_output_dir,
                "override_repos": env.override_repos,
                "override_policy": (
                    _options_to_dict(env.override_policy) if env.override_policy else None
                ),
            }
            for env in session.environments
        ],
    }


def apply_dict(session, data):
    """Replace the session's contents from a parsed dict. Raises on a bad shape."""
    environments = data["environments"]
    if not isinstance(environments, list):
        raise ValueError("environments must be a list")

    session.options = _options_from_dict(data.get("options"))
    session.environments = []
    for entry in environments:
        env = Environment(entry["name"])
        env.remembered_region = entry.get("remembered_region", "")
        env.override_output_dir = entry.get("override_output_dir")
        env.override_repos = entry.get("override_repos")
        policy = entry.get("override_policy")
        env.override_policy = _options_from_dict(policy) if policy else None
        session.environments.append(env)


def save(session, path=None):
    """Write the session file atomically, creating its directory if needed."""
    path = path or config_path()
    directory = os.path.dirname(os.path.abspath(path))
    if directory and not os.path.isdir(directory):
        os.makedirs(directory)
    handle, tmp_path = tempfile.mkstemp(suffix=".json", dir=directory)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as f:
            json.dump(to_dict(session), f, indent=2)
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise


def load(session, path=None):
    """Load the session file if it is readable and well-formed.

    Returns False and leaves the session untouched on any problem - a corrupt
    file must not stop the application from starting.
    """
    path = path or config_path()
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        scratch = SessionState()
        apply_dict(scratch, data)
    except Exception:
        return False
    session.options = scratch.options
    session.environments = scratch.environments
    return True
```

- [ ] **Step 5: Run the tests**

Run: `python -m pytest tests/test_gui_persistence.py tests/test_gui_state.py -q`
Expected: all pass

- [ ] **Step 6: Full suite**

Run: `python -m pytest tests/ -q`
Expected: no failures

- [ ] **Step 7: Commit**

```bash
git add inspector_report/gui/persistence.py inspector_report/gui/state.py tests/test_gui_persistence.py
git commit -m "feat: persist GUI settings without ever storing credentials"
```

---

### Task 3: `gui/worker.py` and `gui/redact.py` — one thread, one queue, no leaks

**Files:**
- Create: `inspector_report/gui/redact.py`, `inspector_report/gui/worker.py`
- Create: `tests/test_gui_worker.py`

**Interfaces:**
- Consumes: `state.SessionState`, `runner.run`
- Produces:
  - `redact.Redactor`: `.add(secret)`, `.scrub(text) -> str`, `.clear()`
  - `worker.EVENT_PROGRESS = "progress"`, `EVENT_ENV_STARTED`, `EVENT_ENV_FINISHED`, `EVENT_RUN_FINISHED`
  - `worker.RunWorker(session, queue, run_callable=None, redactor=None)`
  - `.start(environments)`, `.cancel()`, `.is_running()`, `.join(timeout=None)`
  - Every message on the queue is a `(kind, payload)` tuple.

The worker never touches Tk. The Tk layer drains the queue from `root.after`.

- [ ] **Step 1: Write the failing tests**

Create `tests/test_gui_worker.py`:

```python
import queue
import threading

from inspector_report.gui import redact, state as st, worker

COMPLETE_PASTE = (
    "export AWS_ACCESS_KEY_ID=ASIAEXAMPLE\n"
    "export AWS_SECRET_ACCESS_KEY=SUPERSECRETVALUE\n"
    "export AWS_SESSION_TOKEN=TOKENVALUE123\n"
    "export AWS_DEFAULT_REGION=us-east-1\n"
)


class _Result:
    def __init__(self, paths=(), issues=(), error=None):
        self.paths = list(paths)
        self.issues = list(issues)
        self.error = error

    @property
    def ok(self):
        return self.error is None


class _Event:
    def __init__(self, message, level="info"):
        self.env = ""
        self.phase = "run"
        self.level = level
        self.message = message


def _session(names=("prod",)):
    session = st.SessionState()
    for name in names:
        env = session.add_environment(name)
        env.apply_paste(COMPLETE_PASTE)
        env.mark_verified("111")
    return session


def _drain(q):
    items = []
    while True:
        try:
            items.append(q.get_nowait())
        except queue.Empty:
            return items


# --- redaction ---

def test_redactor_replaces_known_secrets():
    r = redact.Redactor()
    r.add("SUPERSECRETVALUE")
    assert r.scrub("token=SUPERSECRETVALUE end") == "token=*** end"


def test_redactor_ignores_empty_and_short_values():
    r = redact.Redactor()
    r.add("")
    r.add("ab")
    assert r.scrub("ab cd") == "ab cd"


def test_redactor_clear_forgets_secrets():
    r = redact.Redactor()
    r.add("SUPERSECRETVALUE")
    r.clear()
    assert r.scrub("SUPERSECRETVALUE") == "SUPERSECRETVALUE"


# --- worker ---

def test_worker_runs_each_environment_and_posts_a_terminal_event():
    session = _session(("dev", "prod"))
    q = queue.Queue()
    seen = []

    def fake_run(config, progress=None, cancel=None):
        seen.append(config.name)
        progress(_Event("working on {}".format(config.name)))
        return _Result(paths=["{}.xlsx".format(config.name)])

    w = worker.RunWorker(session, q, run_callable=fake_run)
    w.start(session.environments)
    w.join(timeout=5)

    assert seen == ["dev", "prod"]
    kinds = [kind for kind, _ in _drain(q)]
    assert kinds.count(worker.EVENT_ENV_STARTED) == 2
    assert kinds.count(worker.EVENT_ENV_FINISHED) == 2
    assert kinds[-1] == worker.EVENT_RUN_FINISHED


def test_worker_posts_terminal_event_even_when_the_run_raises():
    session = _session()
    q = queue.Queue()

    def exploding_run(config, progress=None, cancel=None):
        raise RuntimeError("boom")

    w = worker.RunWorker(session, q, run_callable=exploding_run)
    w.start(session.environments)
    w.join(timeout=5)

    kinds = [kind for kind, _ in _drain(q)]
    assert kinds[-1] == worker.EVENT_RUN_FINISHED
    assert w.is_running() is False


def test_unexpected_exception_marks_the_environment_failed():
    session = _session()
    q = queue.Queue()

    def exploding_run(config, progress=None, cancel=None):
        raise RuntimeError("boom")

    w = worker.RunWorker(session, q, run_callable=exploding_run)
    w.start(session.environments)
    w.join(timeout=5)

    assert session.environments[0].status == st.FAILED
    assert "boom" in session.environments[0].status_detail


def test_cancel_stops_before_the_next_environment():
    session = _session(("a", "b", "c"))
    q = queue.Queue()
    started = []

    def fake_run(config, progress=None, cancel=None):
        started.append(config.name)
        return _Result(paths=[])

    w = worker.RunWorker(session, q, run_callable=fake_run)
    w.cancel()          # cancelled before it starts
    w.start(session.environments)
    w.join(timeout=5)
    assert started == []


def test_cancel_flag_is_passed_into_the_run():
    session = _session()
    q = queue.Queue()
    captured = {}

    def fake_run(config, progress=None, cancel=None):
        captured["cancel"] = cancel
        return _Result()

    w = worker.RunWorker(session, q, run_callable=fake_run)
    w.start(session.environments)
    w.join(timeout=5)
    assert callable(captured["cancel"])
    assert captured["cancel"]() is False


def test_progress_messages_are_redacted():
    session = _session()
    q = queue.Queue()

    def leaky_run(config, progress=None, cancel=None):
        progress(_Event("token is SUPERSECRETVALUE"))
        return _Result()

    r = redact.Redactor()
    r.add("SUPERSECRETVALUE")
    w = worker.RunWorker(session, q, run_callable=leaky_run, redactor=r)
    w.start(session.environments)
    w.join(timeout=5)

    messages = [payload["message"] for kind, payload in _drain(q) if kind == worker.EVENT_PROGRESS]
    assert any("***" in m for m in messages)
    assert not any("SUPERSECRETVALUE" in m for m in messages)


def test_environment_status_moves_running_then_finished():
    session = _session()
    q = queue.Queue()
    observed = []

    def fake_run(config, progress=None, cancel=None):
        observed.append(session.environments[0].status)
        return _Result(paths=["a.xlsx"])

    w = worker.RunWorker(session, q, run_callable=fake_run)
    w.start(session.environments)
    w.join(timeout=5)

    assert observed == [st.RUNNING]
    assert session.environments[0].status == st.DONE


def test_run_finished_payload_summarises_outcomes():
    session = _session(("good", "bad"))
    q = queue.Queue()

    def fake_run(config, progress=None, cancel=None):
        if config.name == "bad":
            return _Result(error="credentials expired")
        return _Result(paths=["good.xlsx"])

    w = worker.RunWorker(session, q, run_callable=fake_run)
    w.start(session.environments)
    w.join(timeout=5)

    summary = [payload for kind, payload in _drain(q) if kind == worker.EVENT_RUN_FINISHED][0]
    assert summary["succeeded"] == 1
    assert summary["failed"] == 1
    assert summary["with_issues"] == 0


def test_second_start_while_running_is_refused():
    session = _session()
    q = queue.Queue()
    release = threading.Event()

    def slow_run(config, progress=None, cancel=None):
        release.wait(timeout=5)
        return _Result()

    w = worker.RunWorker(session, q, run_callable=slow_run)
    w.start(session.environments)
    try:
        assert w.is_running() is True
        assert w.start(session.environments) is False
    finally:
        release.set()
        w.join(timeout=5)
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python -m pytest tests/test_gui_worker.py -q`
Expected: `ModuleNotFoundError: No module named 'inspector_report.gui.redact'`

- [ ] **Step 3: Implement `redact.py`**

```python
"""Redact secrets from log text by exact value.

Shape-based masking cannot work here: an AWS secret key is 40 characters of
[A-Za-z0-9/+] with no distinguishing prefix, so a pattern either misses it or
masks arbitrary report content. Matching the actual strings held in memory is
both precise and complete.
"""

MASK = "***"
MIN_LENGTH = 8


class Redactor:
    """Holds the secret values currently in memory and scrubs them from text."""

    def __init__(self):
        self._secrets = set()

    def add(self, secret):
        """Register a secret. Short or empty values are ignored as unmaskable."""
        if secret and len(secret) >= MIN_LENGTH:
            self._secrets.add(secret)

    def add_credentials(self, credentials):
        self.add(credentials.secret_key)
        self.add(credentials.session_token)

    def clear(self):
        self._secrets.clear()

    def scrub(self, text):
        if not text:
            return text
        result = str(text)
        # Longest first, so a secret containing another is masked whole.
        for secret in sorted(self._secrets, key=len, reverse=True):
            result = result.replace(secret, MASK)
        return result
```

- [ ] **Step 4: Implement `worker.py`**

```python
"""The one worker thread and the queue the UI drains.

Tk is not thread-safe: touching a widget from another thread corrupts the event
loop, sometimes only under load. So this module knows nothing about Tk - it puts
(kind, payload) tuples on a queue, and the UI polls that queue from its own
thread via root.after.
"""

import threading

from ..runner import run as default_run
from .redact import Redactor

EVENT_PROGRESS = "progress"
EVENT_ENV_STARTED = "env_started"
EVENT_ENV_FINISHED = "env_finished"
EVENT_RUN_FINISHED = "run_finished"


class RunWorker:
    """Runs environments one at a time on a background thread."""

    def __init__(self, session, event_queue, run_callable=None, redactor=None):
        self._session = session
        self._queue = event_queue
        self._run = run_callable or default_run
        self._redactor = redactor or Redactor()
        self._thread = None
        self._cancel = threading.Event()

    # --- control ---

    def start(self, environments):
        """Begin a run. Returns False if one is already in flight."""
        if self.is_running():
            return False
        targets = list(environments)
        self._thread = threading.Thread(
            target=self._run_all, args=(targets,), name="inspector-report-run", daemon=True
        )
        self._thread.start()
        return True

    def cancel(self):
        self._cancel.set()

    def is_running(self):
        return bool(self._thread and self._thread.is_alive())

    def join(self, timeout=None):
        if self._thread:
            self._thread.join(timeout)

    # --- internals ---

    def _post(self, kind, payload):
        self._queue.put((kind, payload))

    def _emit_progress(self, env_name, event):
        self._post(EVENT_PROGRESS, {
            "env": env_name,
            "level": getattr(event, "level", "info"),
            "message": self._redactor.scrub(getattr(event, "message", str(event))),
        })

    def _run_all(self, environments):
        succeeded = failed = with_issues = skipped = 0
        try:
            for env in environments:
                if self._cancel.is_set():
                    skipped += 1
                    continue
                if not env.can_run():
                    skipped += 1
                    self._post(EVENT_PROGRESS, {
                        "env": env.name, "level": "warning",
                        "message": "Skipped: credentials are incomplete.",
                    })
                    continue

                env.mark_running()
                self._redactor.add_credentials(env.credentials)
                self._post(EVENT_ENV_STARTED, {"env": env.name})

                try:
                    result = self._run(
                        self._session.config_for(env),
                        progress=lambda event, name=env.name: self._emit_progress(name, event),
                        cancel=self._cancel.is_set,
                    )
                except Exception as exc:                      # unexpected: never leave RUNNING
                    env.status_detail = self._redactor.scrub(str(exc))
                    env.status = _FAILED
                    env.result_paths = []
                    failed += 1
                    self._post(EVENT_PROGRESS, {
                        "env": env.name, "level": "error",
                        "message": self._redactor.scrub("Unexpected failure: {}".format(exc)),
                    })
                else:
                    env.mark_finished(result)
                    if not result.ok:
                        failed += 1
                    elif result.issues:
                        with_issues += 1
                    else:
                        succeeded += 1

                self._post(EVENT_ENV_FINISHED, {
                    "env": env.name, "status": env.status, "detail": env.status_detail,
                    "paths": list(env.result_paths), "issues": env.issue_count,
                })
        finally:
            # Always terminal, even on an unexpected exception: a UI stuck in
            # "running" with its buttons disabled is unrecoverable without a restart.
            self._post(EVENT_RUN_FINISHED, {
                "succeeded": succeeded, "failed": failed,
                "with_issues": with_issues, "skipped": skipped,
                "cancelled": self._cancel.is_set(),
            })
            self._cancel.clear()
```

Add `from .state import FAILED as _FAILED` to the imports.

- [ ] **Step 5: Run the tests**

Run: `python -m pytest tests/test_gui_worker.py -q`
Expected: all pass

- [ ] **Step 6: Confirm the worker is Tk-free, then run the full suite**

Run: `python -c "import sys, inspector_report.gui.worker; print('tkinter' in sys.modules)"`
Expected: `False`

Run: `python -m pytest tests/ -q`
Expected: no failures

- [ ] **Step 7: Commit**

```bash
git add inspector_report/gui/redact.py inspector_report/gui/worker.py tests/test_gui_worker.py
git commit -m "feat: add the GUI run worker with exact-value log redaction"
```

---

### Task 4: The Tk window

**Files:**
- Create: `inspector_report/gui/app.py`, `env_panel.py`, `options_panel.py`, `log_panel.py`

No unit tests — these modules hold no decisions. They are smoke-tested by Task 5's `--selftest` and by launching the app.

**Interfaces:**
- Consumes: `state.SessionState`, `persistence`, `worker.RunWorker`, `redact.Redactor`, `awsapi.make_session/get_account_id/describe_error`
- Produces: `app.InspectorReportApp(root)` with `.run()`; `app.main(argv=None) -> int`

**Layout** (from the spec):

```
+---------------------------------------------------------------+
| File   Help                                                    |
+----------------------+----------------------------------------+
| Environments         | Environment: prod                      |
| [+ Add] [Duplicate]  |  Name    [prod                       ]  |
| [Remove]             |  Paste credentials:                    |
| -------------------- |  +----------------------------------+  |
| * dev      done      |  | export AWS_ACCESS_KEY_ID=ASIA... |  |
| * staging  expired   |  +----------------------------------+  |
| > prod     verified  |  Access Key [ASIA5R2...]               |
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
| [Cancel]             |   ...-inspector-report-260803-1412...  |
|                      |   [Open folder]                        |
+----------------------+----------------------------------------+
| Global options: severity [x][x][x][x][x]  status [x]ACTIVE ... |
| history [60] days  ignore file [...][Browse]  ignore CVEs [...]|
| extra reports [x] latest-image  [x] ECR cleanup                |
| output dir [E:\reports                            ][Browse]    |
+---------------------------------------------------------------+
| Log                                       [Copy] [Save] [Clear]|
| 14:12:03 [prod] Fetching findings from Inspector v2...         |
+---------------------------------------------------------------+
```

- [ ] **Step 1: Build `log_panel.py`**

A `ttk.Frame` subclass holding a `tk.Text` with a vertical scrollbar and the three buttons.

```python
"""The log pane. Renders events; holds no decisions."""

import tkinter as tk
from tkinter import filedialog, ttk

MAX_LINES = 10000
LEVEL_COLOURS = {"warning": "#a06000", "error": "#b00020"}


class LogPanel(ttk.Frame):
    def __init__(self, master):
        ttk.Frame.__init__(self, master)
        header = ttk.Frame(self)
        header.pack(fill=tk.X)
        ttk.Label(header, text="Log").pack(side=tk.LEFT)
        ttk.Button(header, text="Clear", command=self.clear).pack(side=tk.RIGHT)
        ttk.Button(header, text="Save", command=self._save).pack(side=tk.RIGHT)
        ttk.Button(header, text="Copy", command=self._copy).pack(side=tk.RIGHT)

        self._text = tk.Text(self, height=10, wrap=tk.NONE, state=tk.DISABLED, undo=False)
        scroll = ttk.Scrollbar(self, orient=tk.VERTICAL, command=self._text.yview)
        self._text.configure(yscrollcommand=scroll.set)
        self._text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)
        for level, colour in LEVEL_COLOURS.items():
            self._text.tag_configure(level, foreground=colour)

    def append(self, timestamp, env, message, level="info"):
        prefix = "{} [{}] ".format(timestamp, env) if env else "{} ".format(timestamp)
        self._text.configure(state=tk.NORMAL)
        self._text.insert(tk.END, prefix + message + "\n", (level,) if level in LEVEL_COLOURS else ())
        self._trim()
        self._text.see(tk.END)
        self._text.configure(state=tk.DISABLED)

    def _trim(self):
        """Cap the buffer: a multi-hour session would otherwise slow every insert."""
        line_count = int(self._text.index("end-1c").split(".")[0])
        if line_count > MAX_LINES:
            self._text.delete("1.0", "{}.0".format(line_count - MAX_LINES))

    def contents(self):
        return self._text.get("1.0", tk.END)

    def clear(self):
        self._text.configure(state=tk.NORMAL)
        self._text.delete("1.0", tk.END)
        self._text.configure(state=tk.DISABLED)

    def _copy(self):
        self.clipboard_clear()
        self.clipboard_append(self.contents())

    def _save(self):
        path = filedialog.asksaveasfilename(defaultextension=".txt",
                                            filetypes=[("Text files", "*.txt")])
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.contents())
```

- [ ] **Step 2: Build `options_panel.py`**

A `ttk.LabelFrame` binding widgets to a `GlobalOptions` instance. Every widget writes straight back to the options object through its `command`/trace callback; the panel holds no copies. Provide:

- five severity checkbuttons over `state.SEVERITY_LEVELS`
- three status checkbuttons over `state.STATUS_LEVELS`
- a `ttk.Spinbox` (1-3650) for `history_days`
- an entry + Browse button for `ignore_file`
- a comma-separated entry for `ignore_cves` (split on commas, strip, drop empties)
- two checkbuttons for `skip_latest` / `skip_cleanup`, labelled positively ("Generate latest-image report", "Generate ECR cleanup report") and inverted on write
- an entry + Browse for `output_dir`

Expose `OptionsPanel(master, options, on_change=None)` and a `refresh()` that re-reads the options object (needed after loading a saved session).

- [ ] **Step 3: Build `env_panel.py`**

Two classes:

`EnvListPanel(master, session, on_select, on_change)` — a `tk.Listbox` of `"{name}  {status}"` rows plus Add / Duplicate / Remove buttons. A `refresh()` re-renders and preserves the selection where possible.

`EnvDetailPanel(master, session, on_change, on_test_connection)` — the right-hand pane:

- name entry (writes `env.name`, then calls `on_change`)
- a `tk.Text` paste box created with `undo=False`; a **Parse** button (and `<<Paste>>` binding) that calls `env.apply_paste(...)`, **clears the box**, shows warnings under it, and refreshes the fields
- read-only-styled entries for access key, secret, token: secret and token use `show="*"` with a Show toggle
- a region combobox seeded from `env.credentials.region or env.remembered_region`
- **Test connection** button — calls `on_test_connection(env)`; disabled while a test or run is in flight
- a status line: `account 1234...5678  expires in 1h47m`, or `verified 14:03`, or the failure detail
- three override checkbuttons (output folder, repositories, policy) each enabling their widgets
- a results list with an **Open folder** button (`os.startfile` on Windows, `subprocess.run(["open", path])` on macOS)

Account IDs are shown masked as `1234...5678` — a full account ID in a screenshot is needless exposure.

- [ ] **Step 4: Build `app.py`**

```python
"""The Tk application: layout, the queue poller, and window lifecycle."""

import queue
import tkinter as tk
from datetime import datetime, timezone
from tkinter import messagebox, ttk

from .. import awsapi
from . import persistence
from .env_panel import EnvDetailPanel, EnvListPanel
from .log_panel import LogPanel
from .options_panel import OptionsPanel
from .redact import Redactor
from .state import SessionState
from .worker import (EVENT_ENV_FINISHED, EVENT_ENV_STARTED, EVENT_PROGRESS,
                     EVENT_RUN_FINISHED, RunWorker)

POLL_MS = 100
MAX_EVENTS_PER_POLL = 200      # bound the work done on the UI thread per tick
STALENESS_POLL_MS = 30000
```

`InspectorReportApp.__init__(root)` builds the session, loads persistence, constructs the three panels, creates the queue, the `Redactor` and the `RunWorker`, then schedules `_poll_queue` and `_poll_staleness`.

Required behaviours:

- `_poll_queue` drains at most `MAX_EVENTS_PER_POLL` items per tick and reschedules itself. `EVENT_PROGRESS` appends to the log; `EVENT_ENV_STARTED`/`EVENT_ENV_FINISHED` refresh the environment list; `EVENT_RUN_FINISHED` re-enables the buttons and logs the summary line `"{succeeded} clean, {with_issues} completed with issues, {failed} failed, {skipped} skipped"`.
- `_poll_staleness` calls `session.refresh_staleness(...)` every 30s, logs each environment that just expired, and refreshes the list.
- **Run all** first calls `session.duplicate_account_output_conflicts()`; if any group is returned, warn through `messagebox.askokcancel` naming the environments and the shared folder, and abort unless confirmed. Then disable Run all / Run this / Test connection, and start the worker over `session.runnable_environments()`.
- **Run this** does the same for the selected environment alone.
- **Cancel** calls `worker.cancel()` and logs that cancellation was requested.
- **Test connection** runs off the UI thread — a one-shot `threading.Thread` that calls `awsapi.make_session` + `awsapi.get_account_id`, then posts its outcome onto the same queue for the poller to apply. It must never call a widget method from that thread. On success call `env.mark_verified(account_id, now)`; on failure set the status detail from `awsapi.describe_error(exc)`.
- Window close (`WM_DELETE_WINDOW`): if the worker is running, ask for confirmation; on confirmation, cancel, wait for the thread with a bounded `join`, then destroy. Never destroy the root while a workbook write is in flight.
- The **File** menu holds *Save settings now*, *Clear saved configuration* (deletes the file after confirmation), and *Exit*. Settings also auto-save on change (debounced through `after_idle`) and on close.

`main(argv=None)` creates the root, sets the title `"Inspector Report"`, sets a minimum size, constructs the app, and enters `mainloop()`, returning 0.

- [ ] **Step 5: Launch it and check the window renders**

Run: `python -m inspector_report.gui` *(this entry point arrives in Task 5; until then run `python -c "from inspector_report.gui.app import main; main()"`)*

Confirm by eye: all three panels are present, adding an environment adds a row, pasting a credential block populates the fields and clears the paste box, and the log pane scrolls.

- [ ] **Step 6: Confirm the engine is still importable without Tk**

Run: `python -c "import sys, inspector_report.cli; print('tkinter' in sys.modules)"`
Expected: `False` — a headless server must still be able to run the CLI.

- [ ] **Step 7: Full suite and commit**

Run: `python -m pytest tests/ -q`
Expected: no failures (the widget modules add no tests)

```bash
git add inspector_report/gui/app.py inspector_report/gui/env_panel.py inspector_report/gui/options_panel.py inspector_report/gui/log_panel.py
git commit -m "feat: add the Tk window"
```

---

### Task 5: Entry point, `--selftest`, and the frozen-app stream shim

**Files:**
- Create: `inspector_report/gui/__main__.py`
- Modify: `inspector_report/cli.py` (the parked finding)
- Create: `gui.py` at the repository root
- Modify: `README.md`

**Interfaces:**
- Produces: `python -m inspector_report.gui`, `python gui.py`, and `--selftest` returning exit 0 without showing a window.

- [ ] **Step 1: Write `__main__.py`**

```python
"""GUI entry point.

A windowed frozen application has sys.stdout is None, so any stray write - a
library deprecation warning, a Tk callback traceback - raises AttributeError on
whichever thread produced it. The shim below makes those writes harmless.
"""

import sys


class _NullStream:
    """Absorbs writes when the process has no console."""

    def write(self, _data):
        return 0

    def flush(self):
        pass

    def isatty(self):
        return False


def install_stream_shim():
    """Give the process usable stdout/stderr objects if it has none."""
    if sys.stdout is None:
        sys.stdout = _NullStream()
    if sys.stderr is None:
        sys.stderr = _NullStream()


def selftest():
    """Construct and destroy a Tk root, then exit.

    The build pipeline runs the frozen binary with --selftest: a bundle missing
    its Tcl/Tk runtime builds cleanly and only fails when a user double-clicks
    it, which is exactly the failure CI should catch instead.
    """
    import tkinter

    root = tkinter.Tk()
    root.withdraw()
    root.update_idletasks()
    root.destroy()
    return 0


def main(argv=None):
    install_stream_shim()
    argv = sys.argv[1:] if argv is None else argv
    if "--selftest" in argv:
        return selftest()
    from .app import main as app_main
    return app_main(argv)


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 2: Create the root launcher**

`gui.py`:

```python
#!/usr/bin/env python3
"""Launch the Inspector Report desktop application."""

import sys

from inspector_report.gui.__main__ import main

if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 3: Wire `Tk.report_callback_exception` into the log**

In `app.py`'s `InspectorReportApp.__init__`, after the log panel exists:

```python
        root.report_callback_exception = self._on_tk_exception
```

```python
    def _on_tk_exception(self, exc_type, exc_value, traceback_obj):
        """Send Tk callback failures to the log rather than the dead stderr."""
        import traceback

        detail = "".join(traceback.format_exception(exc_type, exc_value, traceback_obj))
        self._log.append(self._timestamp(), "", self._redactor.scrub(detail), level="error")
```

- [ ] **Step 4: Fix the parked CLI finding**

Plan 1's final review parked this: `runner.run` can return a fatal `RunResult` whose `error` was never emitted as an event (the "no reports were written" path), and `cli.main` no longer prints `error` — so the run fails with an exit code and no summary line. In `inspector_report/cli.py`, print the error to stderr when the run failed, while keeping the no-double-print behaviour for errors that *were* emitted as events:

```python
def main(argv=None):
    """Run once and return an exit code: 0 clean, 2 completed with issues, 1 failed."""
    args = parse_args(argv)
    config = config_from_args(args)
    seen_error = []

    def report(event):
        stream = sys.stderr if event.level in ("warning", "error") else sys.stdout
        prefix = {"warning": "Warning: ", "error": "Error: "}.get(event.level, "")
        if event.level == "error":
            seen_error.append(event.message)
        print(prefix + event.message, file=stream)

    result = run(config, progress=report)

    if not result.ok:
        if result.error not in seen_error:
            print("Error: {}".format(result.error), file=sys.stderr)
        return 1
    if result.issues:
        print("Completed with {} issue(s); see the 'Run Issues' sheet.".format(len(result.issues)))
        return 2
    return 0
```

Add a test in `tests/test_filename_default.py`:

```python
@patch("inspector_report.runner.awsapi")
def test_main_prints_the_error_when_no_reports_were_written(mock_awsapi, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    mock_awsapi.make_session.return_value = MagicMock()
    mock_awsapi.get_account_id.return_value = "111"
    mock_awsapi.fetch_findings.return_value = []
    mock_awsapi.fetch_all_ecr_repos.return_value = set()
    mock_awsapi.fetch_ecr_images.return_value = {}
    mock_awsapi.describe_error.side_effect = lambda e: str(e)

    with patch("inspector_report.runner.excel.write_report", side_effect=OSError("disk full")), \
         patch("inspector_report.runner.excel.write_ecr_cleanup_report", side_effect=OSError("disk full")):
        code = cli.main([])

    assert code == 1
    assert "Error:" in capsys.readouterr().err
```

- [ ] **Step 5: Verify the entry points**

Run: `python -m inspector_report.gui --selftest`
Expected: exit code 0, no window, no output. Check with `echo $?` (bash) or `$LASTEXITCODE` (PowerShell).

Run: `python gui.py --selftest`
Expected: exit code 0.

Run: `python -m pytest tests/ -q`
Expected: no failures.

- [ ] **Step 6: Document it in `README.md`**

Add after the CLI **Usage** section:

```markdown
## Desktop application

For interactive use across several AWS accounts in one sitting:

```bash
python gui.py
```

Add one environment per AWS account, paste the credentials your SSO portal or
`aws configure export-credentials --format env` gives you into the paste box,
press **Test connection** to confirm the account, then **Run all**.

- Credentials are held in memory only. They are never written to disk and never
  appear in the log.
- Environment names, regions, output folders and report options are remembered
  between sessions; credentials are not, so each session starts with a paste.
- Environments run one at a time. A failure in one does not stop the others.
- Because credentials are short-lived, an environment that has gone stale is
  flagged before you press Run — but the flag is advisory, and an expired-looking
  environment can still be run.

The command line is unchanged and remains the right tool for scheduled runs.
```

- [ ] **Step 7: Commit**

```bash
git add inspector_report/gui/__main__.py gui.py inspector_report/cli.py inspector_report/gui/app.py tests/test_filename_default.py README.md
git commit -m "feat: add the GUI entry point with --selftest and stream shim"
```

---

## Verification

After Task 5:

- [ ] `python -m pytest tests/ -q` — green
- [ ] `python -m inspector_report.gui --selftest` — exit 0
- [ ] `python report.py --help` — unchanged
- [ ] `grep -rn "import tkinter\|from tkinter" inspector_report/ | grep -v "gui/"` — no matches
- [ ] `grep -rn "print(" inspector_report/ | grep -v cli.py` — no matches
- [ ] `python -c "import sys, inspector_report.gui.state, inspector_report.gui.worker; print('tkinter' in sys.modules)"` — `False`
- [ ] Launch `python gui.py`, add two environments, paste credentials into one, and confirm the paste box clears and the fields populate

## Follow-on

**Plan 3 (packaging):** PyInstaller spec, `.gitlab-ci.yml` with `build:macos` commented out, `scripts/build-macos.sh`, `scripts/publish-macos.sh`, `docs/RUNNERS.md`, `.gitattributes` + renormalise commit, `AGENTS.md`, `CLAUDE.md` rewrite, `docs/ARCHITECTURE.md`, the release skill, and the two parked `docs/SPEC.md` self-contradictions.
