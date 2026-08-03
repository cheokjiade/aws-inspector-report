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
