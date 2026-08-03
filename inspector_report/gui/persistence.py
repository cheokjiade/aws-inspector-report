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
