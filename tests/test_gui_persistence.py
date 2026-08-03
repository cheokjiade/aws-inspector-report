import json
import os

import pytest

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


def test_successful_save_leaves_exactly_one_file(tmp_path):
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


def test_load_ignores_keys_that_are_not_option_fields(tmp_path):
    path = tmp_path / "session.json"
    path.write_text(json.dumps({
        "version": 1,
        "options": {"effective_severities": "gotcha", "history_days": 7},
        "environments": [],
    }))
    session = st.SessionState()
    assert persistence.load(session, str(path)) is True
    assert session.options.history_days == 7
    assert callable(session.options.effective_severities)
    assert session.options.effective_severities() == []


def test_load_failure_leaves_an_already_populated_session_intact(tmp_path):
    good = tmp_path / "good.json"
    persistence.save(_session_with_env(), str(good))
    session = st.SessionState()
    persistence.load(session, str(good))
    before = [env.name for env in session.environments]

    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert persistence.load(session, str(bad)) is False
    assert [env.name for env in session.environments] == before


def test_override_policy_round_trips_as_a_options_object(tmp_path):
    session = _session_with_env()
    session.environments[0].override_policy = st.GlobalOptions(history_days=5, severities=["CRITICAL"])
    path = str(tmp_path / "session.json")
    persistence.save(session, path)

    restored = st.SessionState()
    persistence.load(restored, path)
    policy = restored.environments[0].override_policy
    assert isinstance(policy, st.GlobalOptions)
    assert policy.history_days == 5
    assert policy.effective_severities() == ["CRITICAL"]


def test_load_rejects_an_environment_entry_without_a_name(tmp_path):
    path = tmp_path / "session.json"
    path.write_text(json.dumps({"version": 1, "options": {}, "environments": [{"remembered_region": "us-east-1"}]}))
    session = st.SessionState()
    assert persistence.load(session, str(path)) is False


def test_load_rejects_a_top_level_array(tmp_path):
    path = tmp_path / "session.json"
    path.write_text(json.dumps([{"name": "prod"}]))
    session = st.SessionState()
    assert persistence.load(session, str(path)) is False


def test_config_path_on_linux_uses_xdg_config_home():
    path = persistence.config_path(platform="linux", env={"XDG_CONFIG_HOME": "/home/me/.config"})
    assert path.replace("\\", "/") == "/home/me/.config/InspectorReport/session.json"
    fallback = persistence.config_path(platform="linux", env={"HOME": "/home/me"})
    assert fallback.replace("\\", "/") == "/home/me/.config/InspectorReport/session.json"


def test_save_overwrites_an_existing_file(tmp_path):
    path = str(tmp_path / "session.json")
    persistence.save(st.SessionState(), path)
    session = _session_with_env()
    persistence.save(session, path)
    restored = st.SessionState()
    assert persistence.load(restored, path) is True
    assert [env.name for env in restored.environments] == ["prod"]


def test_failed_save_leaves_no_temp_file(tmp_path, monkeypatch):
    path = str(tmp_path / "session.json")

    def boom(*args, **kwargs):
        raise RuntimeError("serialisation failed")

    monkeypatch.setattr(persistence.json, "dump", boom)
    with pytest.raises(RuntimeError):
        persistence.save(st.SessionState(), path)
    assert list(tmp_path.iterdir()) == []
