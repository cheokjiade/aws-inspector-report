from datetime import datetime, timedelta, timezone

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


def test_empty_paste_onto_a_verified_environment_keeps_its_credentials():
    """An empty box (or a stray Ctrl+V with nothing on the clipboard) must not
    destroy the only in-memory copy of a short-lived credential."""
    session = st.SessionState()
    env = _verified_env(session)
    original_credentials = env.credentials
    original_account_id = env.account_id
    original_verified_at = env.verified_at
    warnings = env.apply_paste("")
    assert env.credentials == original_credentials
    assert env.status == st.VERIFIED
    assert env.account_id == original_account_id
    assert env.verified_at == original_verified_at
    assert len(warnings) == 1
    assert "kept" in warnings[0].lower()


def test_paste_of_pure_noise_onto_a_verified_environment_keeps_its_credentials():
    session = st.SessionState()
    env = _verified_env(session)
    original_credentials = env.credentials
    original_account_id = env.account_id
    original_verified_at = env.verified_at
    warnings = env.apply_paste("just some random text\nanother line\n")
    assert env.credentials == original_credentials
    assert env.status == st.VERIFIED
    assert env.account_id == original_account_id
    assert env.verified_at == original_verified_at
    assert any("kept" in w.lower() for w in warnings)


def test_paste_of_only_a_region_is_applied():
    """A region alone is a recognised field, so it must not be treated as
    "nothing recognisable"."""
    session = st.SessionState()
    env = _verified_env(session)
    env.apply_paste("export AWS_DEFAULT_REGION=eu-west-1\n")
    assert env.credentials.region == "eu-west-1"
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


def test_mark_test_failed_clears_verification():
    session = st.SessionState()
    env = _verified_env(session)
    env.mark_finished(_result(paths=["a.xlsx"], issues=[object()], error=None))
    env.mark_test_failed("access key not valid in this region")
    assert env.status == st.FAILED
    assert env.account_id == ""
    assert env.verified_at is None
    assert "not valid" in env.status_detail
    assert env.can_run() is True      # credentials are still complete; AWS is the authority
    # A stale "Reports written: ..." from the prior run must not linger next
    # to a failure status.
    assert env.result_paths == []
    assert env.issue_count == 0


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


def test_expired_environment_is_still_permitted_to_run():
    """Expiry is advisory - the AWS error is the authority. The model permits
    running an expired-looking environment; confirming with the user is
    app.py's job (it prompts before starting a run that targets one), not
    state.py's."""
    session = st.SessionState()
    env = _verified_env(session)
    session.refresh_staleness(NOW + timedelta(hours=3))
    assert env.status == st.EXPIRED
    assert env.can_run() is True


def test_remaining_lifetime_counts_down_from_a_known_expiry():
    env = st.SessionState().add_environment("dev")
    env.apply_paste(COMPLETE_PASTE + "export AWS_CREDENTIAL_EXPIRATION=2026-08-03T13:00:00Z\n")
    env.mark_verified("111", NOW)
    assert env.remaining_lifetime(NOW + timedelta(minutes=45)) == timedelta(minutes=15)
    # Past expiry: still returns a (negative) value rather than clamping to zero.
    assert env.remaining_lifetime(NOW + timedelta(hours=2)) == timedelta(hours=-1)


def test_remaining_lifetime_is_none_without_a_known_expiry():
    env = st.SessionState().add_environment("dev")
    assert env.remaining_lifetime() is None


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


def test_mark_running_clears_results_from_a_prior_run():
    env = _verified_env(st.SessionState())
    env.mark_finished(_result(paths=["a.xlsx"], issues=[object()], error=None))
    env.mark_running()
    assert env.result_paths == []
    assert env.issue_count == 0
    assert env.status == st.RUNNING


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


def test_effective_severities_returns_no_filter_for_a_superset_selection():
    """A persisted file might carry an unknown extra level (schema drift); as
    long as every known level is present, that is still "no filter", not a
    narrower one."""
    options = st.GlobalOptions(severities=list(st.SEVERITY_LEVELS) + ["SOMETHING_NEW"])
    assert options.effective_severities() == []


def test_config_for_partial_severity_selection_filters():
    session = st.SessionState()
    env = _verified_env(session)
    session.options.severities = ["CRITICAL", "HIGH"]
    assert list(session.config_for(env).severities) == ["CRITICAL", "HIGH"]


def test_config_for_expands_untriaged_to_both_api_values_it_represents():
    """"Untriaged" in the GUI is a display bucket, not a single API value:
    processing.normalize_findings fills it from both findings Inspector marks
    INFORMATIONAL and findings whose severity it doesn't recognise at all,
    which come back from Inspector labeled literally "UNTRIAGED" (see
    botocore's inspector2 Severity enum). Selecting Untriaged must request
    both, or a selection that includes it would silently miss whichever one
    wasn't asked for."""
    session = st.SessionState()
    env = _verified_env(session)
    session.options.severities = ["CRITICAL", "UNTRIAGED"]
    assert list(session.config_for(env).severities) == ["CRITICAL", "INFORMATIONAL", "UNTRIAGED"]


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


# --- validation ---

def test_empty_severity_selection_is_a_validation_error():
    session = st.SessionState()
    env = _verified_env(session)
    session.options.severities = []
    assert any("severity" in p.lower() for p in session.validation_errors(env))
    assert session.runnable_environments() == []


def test_empty_status_selection_is_a_validation_error():
    session = st.SessionState()
    env = _verified_env(session)
    session.options.statuses = []
    assert any("status" in p.lower() for p in session.validation_errors(env))


def test_all_severities_selected_is_valid_and_filters_nothing():
    session = st.SessionState()
    env = _verified_env(session)
    assert session.validation_errors(env) == []


def test_unconfigured_environment_reports_a_credentials_problem():
    session = st.SessionState()
    env = session.add_environment("dev")
    assert any("credential" in p.lower() for p in session.validation_errors(env))


# --- credential expiry ---

def test_naive_pasted_expiry_is_treated_as_utc():
    env = st.SessionState().add_environment("dev")
    env.apply_paste(COMPLETE_PASTE + "export AWS_CREDENTIAL_EXPIRATION=2026-08-03T13:00:00\n")
    env.mark_verified("111", NOW)
    assert env.is_stale(NOW + timedelta(minutes=30)) is False
    assert env.is_stale(NOW + timedelta(minutes=61)) is True


# --- environment lifecycle ---

def test_remove_environment_is_safe_for_missing_and_present():
    session = st.SessionState()
    env = _verified_env(session)
    session.remove_environment(env)
    assert env not in session.environments
    # Removing again must not raise
    session.remove_environment(env)


def test_duplicate_environment_copies_settings_but_not_credentials():
    session = st.SessionState()
    env = _verified_env(session)
    env.override_output_dir = "E:/prod"
    env.override_repos = ["app-a"]
    copy = session.duplicate_environment(env)
    assert copy.override_output_dir == "E:/prod"
    assert copy.override_repos == ["app-a"]
    assert copy.override_repos is not env.override_repos
    assert copy.credentials.is_complete is False
    assert copy.status == st.NOT_CONFIGURED
    assert copy.account_id == ""


def test_duplicate_environment_does_not_share_the_policy_override():
    session = st.SessionState()
    env = _verified_env(session)
    env.override_policy = st.GlobalOptions(history_days=5)
    copy = session.duplicate_environment(env)
    copy.override_policy.history_days = 99
    copy.override_policy.severities.append("EXTRA")
    assert env.override_policy.history_days == 5
    assert "EXTRA" not in env.override_policy.severities


def test_duplicating_twice_produces_distinct_names():
    session = st.SessionState()
    env = _verified_env(session)
    first = session.duplicate_environment(env)
    second = session.duplicate_environment(env)
    assert first.name != second.name


def test_rename_environment_changes_the_name():
    session = st.SessionState()
    env = session.add_environment("prod")
    assert session.rename_environment(env, "production") == "production"
    assert env.name == "production"


def test_rename_environment_rejects_a_blank_name():
    """Run events are matched back to an environment by name (as well as by
    object identity); a blank name is refused rather than accepted and left
    to collide with whatever else is unnamed."""
    session = st.SessionState()
    env = session.add_environment("prod")
    assert session.rename_environment(env, "   ") == "prod"
    assert env.name == "prod"


def test_rename_environment_deduplicates_against_other_environments():
    session = st.SessionState()
    first = session.add_environment("prod")
    second = session.add_environment("dev")
    session.rename_environment(second, "prod")
    assert second.name == "prod-2"
    assert first.name == "prod"


def test_refresh_staleness_leaves_a_running_environment_alone():
    session = st.SessionState()
    env = _verified_env(session)
    env.mark_running()
    assert session.refresh_staleness(NOW + timedelta(hours=3)) == []
    assert env.status == st.RUNNING


# --- widget-facing helpers moved out of the Tk layer ---

def test_parse_csv_list_splits_trims_and_drops_blanks():
    assert st.parse_csv_list("a, b ,, c") == ["a", "b", "c"]


def test_parse_csv_list_of_empty_text_is_empty():
    assert st.parse_csv_list("") == []


def test_set_history_days_clamps_to_the_valid_range():
    options = st.GlobalOptions()
    assert options.set_history_days(99999) == st.MAX_HISTORY_DAYS
    assert options.history_days == st.MAX_HISTORY_DAYS
    assert options.set_history_days(0) == st.MIN_HISTORY_DAYS
    assert options.set_history_days(30) == 30


def test_set_history_days_keeps_the_previous_value_on_bad_input():
    options = st.GlobalOptions(history_days=45)
    assert options.set_history_days("not a number") == 45
    assert options.history_days == 45


def test_set_output_dir_blank_defaults_to_the_current_directory():
    options = st.GlobalOptions()
    assert options.set_output_dir("   ") == "."
    assert options.output_dir == "."


def test_set_output_dir_trims_whitespace():
    options = st.GlobalOptions()
    assert options.set_output_dir("  E:/reports  ") == "E:/reports"


def test_set_region_updates_credentials_and_remembered_region():
    env = st.SessionState().add_environment("dev")
    env.apply_paste(COMPLETE_PASTE)
    env.set_region("eu-west-1")
    assert env.credentials.region == "eu-west-1"
    assert env.remembered_region == "eu-west-1"


def test_set_region_blank_clears_credentials_region_but_keeps_remembered():
    env = st.SessionState().add_environment("dev")
    env.apply_paste(COMPLETE_PASTE)
    env.set_region("")
    assert env.credentials.region == ""
    assert env.remembered_region == "us-east-1"


def test_enable_output_dir_override_seeds_from_the_global_value_when_unset():
    session = st.SessionState()
    session.options.output_dir = "E:/reports"
    env = session.add_environment("prod")
    assert session.enable_output_dir_override(env) == "E:/reports"
    assert env.override_output_dir == "E:/reports"


def test_enable_output_dir_override_keeps_an_existing_value():
    session = st.SessionState()
    session.options.output_dir = "E:/reports"
    env = session.add_environment("prod")
    env.override_output_dir = "E:/prod-only"
    assert session.enable_output_dir_override(env) == "E:/prod-only"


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
