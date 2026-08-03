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
from .state import LOW_LIFETIME_WARNING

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
        """Begin a run. Returns False if one is already in flight.

        The check-then-launch here is safe because Thread.start() blocks until
        the new thread is alive, and the only caller is the Tk main thread, so
        there is no window for a second start() to race this one.
        """
        if self.is_running():
            return False
        # A Cancel click landing after the previous run already ended would
        # otherwise still be set here and silently skip every environment.
        self._cancel.clear()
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

    def _emit_progress(self, env_name, event, env_obj=None):
        self._post(EVENT_PROGRESS, {
            "env": env_name,
            "env_obj": env_obj,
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
                errors = self._session.validation_errors(env)
                if errors:
                    skipped += 1
                    self._post(EVENT_PROGRESS, {
                        "env": env.name, "env_obj": env, "level": "warning",
                        "message": "Skipped: {}".format(errors[0]),
                    })
                    continue

                remaining = env.remaining_lifetime()
                if remaining is not None and remaining < LOW_LIFETIME_WARNING:
                    self._post(EVENT_PROGRESS, {
                        "env": env.name, "env_obj": env, "level": "warning",
                        "message": "Starting with less than 15 minutes of known "
                                   "credential lifetime remaining.",
                    })

                env.mark_running()
                self._redactor.add_credentials(env.credentials)
                self._post(EVENT_ENV_STARTED, {"env": env.name, "env_obj": env})

                try:
                    result = self._run(
                        self._session.config_for(env),
                        progress=lambda event, name=env.name, obj=env: self._emit_progress(name, event, obj),
                        cancel=self._cancel.is_set,
                    )
                except Exception as exc:                      # unexpected: never leave RUNNING
                    # Data fields first, status flag last - state.mark_finished follows
                    # the same order, and the UI reads these attributes directly.
                    env.result_paths = []
                    env.status_detail = self._redactor.scrub(str(exc))
                    env.status = _FAILED
                    failed += 1
                    self._post(EVENT_PROGRESS, {
                        "env": env.name, "env_obj": env, "level": "error",
                        "message": self._redactor.scrub("Unexpected failure: {}".format(exc)),
                    })
                else:
                    env.mark_finished(result)
                    # RunResult.error is built from str(exc) and may quote request
                    # parameters (e.g. a signed URL, a bad secret), so it must be
                    # scrubbed before it is stored on the environment or shown -
                    # this is the failure path that actually fires, unlike the
                    # except above.
                    env.status_detail = self._redactor.scrub(env.status_detail)
                    if not result.ok:
                        failed += 1
                    elif result.issues:
                        with_issues += 1
                    else:
                        succeeded += 1

                self._post(EVENT_ENV_FINISHED, {
                    "env": env.name, "env_obj": env, "status": env.status,
                    "detail": self._redactor.scrub(env.status_detail),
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
