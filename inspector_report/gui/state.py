"""The session model: environments, options, and every decision the UI makes.

Kept free of Tk so the whole model is testable without a display. The widget
modules read and write this and nothing else.
"""

import os
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone

from ..credentials import Credentials, parse_credentials_block
from ..ignore import build_ignore_map
from ..runner import RunConfig

SEVERITY_LEVELS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNTRIAGED"]
STATUS_LEVELS = ["ACTIVE", "SUPPRESSED", "CLOSED"]

# "Untriaged" in the GUI is a display bucket, not a single API value:
# processing.normalize_findings fills its "UNTRIAGED" label from *both*
# findings Inspector itself marks "INFORMATIONAL" and any severity it
# doesn't recognise at all (which comes back as literal "UNTRIAGED" -
# botocore's inspector2 service model enumerates Severity as
# INFORMATIONAL/LOW/MEDIUM/HIGH/CRITICAL/UNTRIAGED, so that is itself a
# value Inspector can hand back, not just this app's invention). A
# selection that includes Untriaged therefore has to request *both* API
# values, or it would silently miss whichever one wasn't asked for. Every
# other level maps to itself.
_API_SEVERITY = {"UNTRIAGED": ["INFORMATIONAL", "UNTRIAGED"]}


def _severities_for_api(levels):
    expanded = []
    for level in levels:
        expanded.extend(_API_SEVERITY.get(level, [level]))
    # De-duplicate while preserving order, in case some future selection
    # already contributed a value another level also expands to.
    return list(dict.fromkeys(expanded))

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

# Below this much known remaining lifetime, the app warns in the log before
# starting a run against the credentials.
LOW_LIFETIME_WARNING = timedelta(minutes=15)

MIN_HISTORY_DAYS = 1
MAX_HISTORY_DAYS = 3650


def parse_csv_list(text):
    """Split a comma-separated field into a clean list, dropping blanks.

    Shared by every widget that edits a comma-separated list (repo overrides,
    ignored CVEs) so the parsing rule lives in one testable place.
    """
    items = [item.strip() for item in (text or "").split(",")]
    return [item for item in items if item]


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
        Inspector omits, which the engine maps to UNTRIAGED. An empty selection
        is rejected by validation_errors() rather than handled here - there is
        no filter value meaning "match nothing", so it would silently widen the
        report instead of narrowing it.
        """
        if set(self.severities) >= set(SEVERITY_LEVELS):
            return []
        return list(self.severities)

    def set_history_days(self, value):
        """Coerce and clamp a history-days value from user input.

        Accepts anything int()/float() can parse; on failure the existing
        value is kept rather than reset to a default - a Spinbox can hand
        back stray text mid-edit. Returns the value actually applied so the
        caller can reflect it back onto the widget.
        """
        try:
            value = int(float(value))
        except (TypeError, ValueError):
            value = self.history_days
        self.history_days = max(MIN_HISTORY_DAYS, min(MAX_HISTORY_DAYS, value))
        return self.history_days

    def set_output_dir(self, value):
        """Blank means 'here' - the CLI's own default, kept consistent in the GUI."""
        self.output_dir = (value or "").strip() or "."
        return self.output_dir


class Environment:
    """One AWS account's credentials, settings and last run outcome."""

    def __init__(self, name):
        self.name = name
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
        self.remembered_region = ""

    def apply_paste(self, text):
        """Parse pasted credentials. Returns the parser's warnings.

        A paste that yields no recognised field leaves the existing credentials
        alone: the pasted block is often the only copy of a short-lived
        credential, so an empty box or a stray Ctrl+V must not destroy it.
        """
        result = parse_credentials_block(text)
        creds = result.credentials
        if not (creds.access_key or creds.secret_key or creds.session_token or creds.region):
            return list(result.warnings) + [
                "Nothing recognisable was pasted; the existing credentials were kept."
            ]
        self.credentials = result.credentials
        self.account_id = ""
        self.status = NOT_CONFIGURED
        self.status_detail = ""
        self.verified_at = None
        if result.credentials.region:
            self.remembered_region = result.credentials.region
        return result.warnings

    def set_region(self, value):
        """Update the region on the current credentials and remember it.

        A blank region is applied to the credentials (clearing it) but does
        not overwrite remembered_region - there is nothing worth remembering
        about "no region".
        """
        value = (value or "").strip()
        self.credentials = replace(self.credentials, region=value)
        if value:
            self.remembered_region = value
        return self.credentials

    def mark_verified(self, account_id, now=None):
        self.account_id = account_id
        self.verified_at = now or datetime.now(timezone.utc)
        self.status = VERIFIED
        self.status_detail = "account {}".format(account_id)

    def mark_expired(self):
        self.status = EXPIRED
        self.status_detail = "credentials look stale - re-paste to be sure"

    def mark_test_failed(self, message):
        """Record that a connection test failed for these credentials.

        Clears any prior verification: a stale VERIFIED status would make
        _format_status()'s account/expiry line outlive a failed re-test.
        credentials.is_complete is untouched, so can_run() stays True - AWS,
        not this test, is the authority on whether the credentials actually work.
        Also clears result_paths/issue_count: otherwise the detail pane would
        show "Reports written: ..." from a previous run next to a failure status.
        """
        self.account_id = ""
        self.verified_at = None
        self.result_paths = []
        self.issue_count = 0
        self.status = FAILED
        self.status_detail = message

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
        """Best known expiry: the pasted value, else verification + 2 hours.

        A pasted expiry may arrive without a timezone; assume UTC rather than
        letting a naive value crash every later comparison.
        """
        expiry = self.credentials.expires_at
        if expiry is not None:
            return expiry if expiry.tzinfo else expiry.replace(tzinfo=timezone.utc)
        if self.verified_at:
            return self.verified_at + ASSUMED_LIFETIME
        return None

    def is_stale(self, now=None):
        expiry = self.expires_at()
        if expiry is None:
            return False
        return (now or datetime.now(timezone.utc)) > expiry

    def remaining_lifetime(self, now=None):
        """Time left before the best known expiry, or None when there is none.

        Can be negative once expiry has passed - "remaining" then just reads
        as time overdue, which is still useful to a caller comparing against
        a warning threshold.
        """
        expiry = self.expires_at()
        if expiry is None:
            return None
        return expiry - (now or datetime.now(timezone.utc))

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

    def rename_environment(self, env, name):
        """Rename env, keeping every environment's name unique.

        Run events are matched back to their environment by name (as well as
        by object identity, belt and suspenders), so two environments sharing
        a name would refresh each other's pane. A blank name is rejected and
        the previous name is kept rather than leaving the environment nameless.
        """
        name = (name or "").strip()
        if not name or name == env.name:
            return env.name
        env.name = self._unique_name(name)
        return env.name

    def enable_output_dir_override(self, env):
        """Turn on this environment's output-folder override, seeded from its
        current value (if any) or the global default - so the box never opens
        empty next to a folder that's actually in effect."""
        env.override_output_dir = self.output_dir_for(env)
        return env.override_output_dir

    def duplicate_environment(self, env):
        """Copy settings, never credentials - a second account needs its own."""
        copy = self.add_environment(self._unique_name("{}-copy".format(env.name)))
        copy.override_output_dir = env.override_output_dir
        copy.override_repos = list(env.override_repos) if env.override_repos else None
        copy.override_policy = (
            replace(env.override_policy,
                   severities=list(env.override_policy.severities),
                   statuses=list(env.override_policy.statuses),
                   ignore_cves=list(env.override_policy.ignore_cves))
            if env.override_policy else None
        )
        return copy

    def _next_name(self):
        taken = {env.name for env in self.environments}
        for i in range(1, 1000):
            candidate = "environment-{}".format(i)
            if candidate not in taken:
                return candidate
        return "environment"

    def _unique_name(self, preferred):
        """Ensure a name is unique by appending -2, -3, etc. as needed."""
        taken = {env.name for env in self.environments}
        if preferred not in taken:
            return preferred
        for i in range(2, 1000):
            candidate = "{}-{}".format(preferred, i)
            if candidate not in taken:
                return candidate
        return preferred

    # --- run planning ---

    def policy_for(self, env):
        return env.override_policy or self.options

    def output_dir_for(self, env):
        return env.override_output_dir or self.options.output_dir

    def validation_errors(self, env):
        """Human-readable reasons this environment cannot be run right now."""
        problems = []
        policy = self.policy_for(env)
        if not policy.severities:
            problems.append("Select at least one severity level.")
        if not policy.statuses:
            problems.append("Select at least one finding status.")
        if not env.credentials.is_complete:
            problems.append("Paste credentials with an access key, secret key and region.")
        return problems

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
            severities=tuple(_severities_for_api(policy.effective_severities())),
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
        return [env for env in self.environments if not self.validation_errors(env)]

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
