"""The one worker thread and the queue the UI drains.

Tk is not thread-safe: touching a widget from another thread corrupts the event
loop, sometimes only under load. So this module knows nothing about Tk - it puts
(kind, payload) tuples on a queue, and the UI polls that queue from its own
thread via root.after.
"""

import threading

from ..runner import run as default_run
from .redact import Redactor
from .state import FAILED as _FAILED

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
