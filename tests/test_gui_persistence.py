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
