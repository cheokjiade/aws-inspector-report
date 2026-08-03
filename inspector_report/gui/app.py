"""The Tk application: layout, the queue poller, and window lifecycle."""

import os
import queue
import threading
import time
import traceback
import tkinter as tk
from datetime import datetime, timezone
from tkinter import messagebox, ttk

from .. import awsapi
from . import persistence
from .env_panel import EnvDetailPanel, EnvListPanel, mask_account_id
from .log_panel import LogPanel
from .options_panel import OptionsPanel
from .redact import Redactor
from .state import EXPIRED, SessionState
from .worker import (EVENT_ENV_FINISHED, EVENT_ENV_STARTED, EVENT_PROGRESS,
                     EVENT_RUN_FINISHED, RunWorker)

POLL_MS = 100
MAX_EVENTS_PER_POLL = 200      # bound the work done on the UI thread per tick
STALENESS_POLL_MS = 30000

# How long to wait for the worker thread to finish its current write before
# giving the user the choice to force-quit. Not part of worker.py's contract -
# this is purely how patient the window is willing to be on the way out.
CLOSE_JOIN_TIMEOUT_SECONDS = 30

# app.py-local: Test connection is not part of RunWorker (it must run off the
# UI thread too, but it isn't a report run), so it gets its own event kind on
# the same queue rather than borrowing one of worker.py's.
EVENT_TEST_CONNECTION_RESULT = "test_connection_result"


class InspectorReportApp:
    def __init__(self, root):
        self.root = root
        self.session = SessionState()
        # Loaded before any widget is built: persistence.load() *replaces*
        # session.options wholesale rather than mutating it in place, so an
        # OptionsPanel constructed first would end up bound to an orphaned
        # options object once load() ran.
        persistence.load(self.session)

        self._queue = queue.Queue()
        self._redactor = Redactor()
        self._worker = RunWorker(self.session, self._queue, redactor=self._redactor)
        self._busy = False
        self._closing = False
        self._save_pending = False
        self._selected_env = None

        self._build_menu()
        self._build_layout()
        root.report_callback_exception = self._on_tk_exception

        if self.session.environments:
            first = self.session.environments[0]
            self._env_list.select(first)
            self._on_select_env(first)

        root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._poll_queue_id = self.root.after(POLL_MS, self._poll_queue)
        self._poll_staleness_id = self.root.after(STALENESS_POLL_MS, self._poll_staleness)

    def run(self):
        self.root.mainloop()

    # --- layout ---

    def _build_menu(self):
        menubar = tk.Menu(self.root)

        file_menu = tk.Menu(menubar, tearoff=False)
        file_menu.add_command(label="Save settings now", command=self._save_now)
        file_menu.add_command(label="Clear saved configuration", command=self._clear_saved_configuration)
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=self._on_close)
        menubar.add_cascade(label="File", menu=file_menu)

        help_menu = tk.Menu(menubar, tearoff=False)
        help_menu.add_command(label="About", command=self._show_about)
        menubar.add_cascade(label="Help", menu=help_menu)

        self.root.config(menu=menubar)

    def _build_layout(self):
        main = ttk.Frame(self.root)
        main.pack(fill=tk.BOTH, expand=True)
        main.rowconfigure(0, weight=3)
        main.rowconfigure(1, weight=0)
        main.rowconfigure(2, weight=1)
        main.columnconfigure(0, weight=1)

        top = ttk.PanedWindow(main, orient=tk.HORIZONTAL)
        top.grid(row=0, column=0, sticky="nsew", padx=4, pady=4)

        left = ttk.Frame(top)
        self._env_list = EnvListPanel(left, self.session, self._on_select_env, self._on_session_changed)
        self._env_list.pack(fill=tk.BOTH, expand=True)

        actions = ttk.Frame(left)
        actions.pack(fill=tk.X, pady=(4, 0))
        self._run_all_btn = ttk.Button(actions, text="Run all", command=self._run_all)
        self._run_all_btn.pack(side=tk.LEFT, padx=1)
        self._run_this_btn = ttk.Button(actions, text="Run this", command=self._run_this)
        self._run_this_btn.pack(side=tk.LEFT, padx=1)
        self._cancel_btn = ttk.Button(actions, text="Cancel", command=self._cancel, state=tk.DISABLED)
        self._cancel_btn.pack(side=tk.LEFT, padx=1)
        top.add(left, weight=1)

        right = ttk.Frame(top)
        self._env_detail = EnvDetailPanel(right, self.session, self._on_session_changed,
                                           self._start_test_connection,
                                           register_secrets=self._redactor.add_credentials)
        self._env_detail.pack(fill=tk.BOTH, expand=True)
        top.add(right, weight=3)

        self._options_panel = OptionsPanel(main, self.session.options, on_change=self._on_session_changed)
        self._options_panel.grid(row=1, column=0, sticky="ew", padx=4, pady=(0, 4))

        self._log = LogPanel(main)
        self._log.grid(row=2, column=0, sticky="nsew", padx=4, pady=(0, 4))

    # --- selection ---

    def _on_select_env(self, env):
        self._selected_env = env
        self._env_detail.show_environment(env)

    def _on_session_changed(self):
        self._env_list.refresh()
        self._schedule_save()

    # --- running ---

    def _run_all(self):
        conflicts = self.session.duplicate_account_output_conflicts()
        if conflicts and not self._confirm_conflicts(conflicts):
            return
        if not self.session.runnable_environments():
            self._log_line("", self._nothing_runnable_message(), level="warning")
            return
        # The full list, not just the runnable subset: worker.py is responsible
        # for skipping unconfigured environments with an explicit log line, so
        # they must reach it rather than vanish here.
        self._start_run(self.session.environments)

    def _nothing_runnable_message(self):
        """Explain why Run all found nothing to do, instead of silently
        flashing busy and reporting an all-zeros summary."""
        if not self.session.environments:
            return "Run all: no environments configured yet."
        for env in self.session.environments:
            errors = self.session.validation_errors(env)
            if errors:
                return "Run all: nothing to run - {} ({})".format(env.name, errors[0])
        return "Run all: nothing to run."

    def _run_this(self):
        env = self._selected_env
        if env is None:
            messagebox.showinfo("Run this", "Select an environment first.")
            return
        errors = self.session.validation_errors(env)
        if errors:
            messagebox.showerror("Cannot run {}".format(env.name), "\n".join(errors))
            return
        conflicts = [group for group in self.session.duplicate_account_output_conflicts() if env in group]
        if conflicts and not self._confirm_conflicts(conflicts):
            return
        self._start_run([env])

    def _confirm_conflicts(self, conflicts):
        lines = []
        for group in conflicts:
            names = ", ".join(env.name for env in group)
            folder = self.session.output_dir_for(group[0])
            lines.append("{}  (account {}) -> {}".format(names, mask_account_id(group[0].account_id), folder))
        message = (
            "These environments share an AWS account and output folder. History "
            "matches by account, so first-discovered dates could be attributed to "
            "the wrong environment:\n\n{}\n\nContinue anyway?"
        ).format("\n".join(lines))
        return messagebox.askokcancel("Duplicate account and output folder", message)

    def _confirm_expired(self, expired):
        names = ", ".join(env.name for env in expired)
        message = (
            "These environments look expired based on their known credential "
            "lifetime, but that clock is advisory - the AWS error, not this "
            "heuristic, is the real authority:\n\n{}\n\nRun them anyway?"
        ).format(names)
        return messagebox.askokcancel("Expired-looking environment(s)", message)

    def _start_run(self, targets):
        expired = [env for env in targets if env.status == EXPIRED]
        if expired and not self._confirm_expired(expired):
            return
        self._set_busy(True, cancellable=True)
        self._worker.start(list(targets))

    def _cancel(self):
        self._worker.cancel()
        self._log_line("", "Cancellation requested; finishing the current environment...", level="warning")

    def _set_busy(self, busy, cancellable=False):
        """Disable every control that a background run or test must own
        exclusively. `cancellable` distinguishes the two things busy can mean:
        Cancel actually stops a run, but there is nothing for it to cancel
        during a Test connection, so it stays disabled there.

        Once shutdown is committed (self._closing), never re-enable anything:
        the close-time wait pumps the Tk event loop, so an EVENT_RUN_FINISHED
        or test-connection result arriving mid-wait would otherwise call this
        with busy=False and let a click start new work while the window is on
        its way down.
        """
        if self._closing:
            busy, cancellable = True, False
        self._busy = busy
        state = tk.DISABLED if busy else tk.NORMAL
        self._run_all_btn.configure(state=state)
        self._run_this_btn.configure(state=state)
        self._cancel_btn.configure(state=tk.NORMAL if (busy and cancellable) else tk.DISABLED)
        self._env_list.set_busy(busy)
        self._env_detail.set_busy(busy)
        self._options_panel.set_busy(busy)

    # --- test connection (off the UI thread) ---

    def _start_test_connection(self, env):
        if env is None or self._busy:
            return
        credentials = env.credentials  # snapshot on the UI thread; the background
                                        # thread never touches env itself
        self._redactor.add_credentials(credentials)
        self._set_busy(True)
        self._log_line(env.name, "Testing connection...")
        thread = threading.Thread(
            target=self._test_connection_worker, args=(env, credentials),
            name="inspector-report-test-connection", daemon=True,
        )
        thread.start()

    def _test_connection_worker(self, env, credentials):
        """Runs off the UI thread. Touches no widget - only posts to the queue.

        The credentials snapshot travels in the payload too, so the poller can
        tell a fresh result from a stale one once it's back on the UI thread.
        Wrapped in try/finally, mirroring RunWorker._run_all: an exception
        anywhere in here - including inside describe_error/scrub - must still
        post something, or the UI is left busy forever with nothing to unstick it.
        """
        now = datetime.now(timezone.utc)
        payload = {"env": env, "credentials": credentials, "ok": False,
                   "message": "Unexpected error while testing the connection."}
        try:
            session = awsapi.make_session(credentials, credentials.region)
            account_id = awsapi.get_account_id(session)
        except Exception as exc:
            message = self._redactor.scrub(awsapi.describe_error(exc))
            payload = {"env": env, "credentials": credentials, "ok": False, "message": message}
        else:
            payload = {"env": env, "credentials": credentials, "ok": True,
                       "account_id": account_id, "now": now}
        finally:
            self._queue.put((EVENT_TEST_CONNECTION_RESULT, payload))

    # --- queue polling (UI thread only) ---

    def _poll_queue(self):
        try:
            for _ in range(MAX_EVENTS_PER_POLL):
                try:
                    kind, payload = self._queue.get_nowait()
                except queue.Empty:
                    break
                try:
                    self._handle_event(kind, payload)
                except Exception as exc:            # one bad event must not kill the loop
                    self._log_exception("Error handling a UI event", exc)
        finally:
            # In a finally, not after the loop: if the loop itself somehow
            # raises past the inner guard, the poller must still reschedule
            # itself rather than silently going dead.
            self._poll_queue_id = self.root.after(POLL_MS, self._poll_queue)

    def _handle_event(self, kind, payload):
        if kind == EVENT_PROGRESS:
            self._log_line(payload.get("env", ""), payload["message"], level=payload.get("level", "info"))
        elif kind in (EVENT_ENV_STARTED, EVENT_ENV_FINISHED):
            self._env_list.refresh()
            # Compared by object identity, not name: names are user-editable
            # and (before rename_environment enforced uniqueness) two
            # environments could share one, which would refresh the wrong pane.
            if self._selected_env is not None and self._selected_env is payload.get("env_obj"):
                self._env_detail.refresh()
        elif kind == EVENT_RUN_FINISHED:
            self._set_busy(False)
            self._log_line("", "{} clean, {} completed with issues, {} failed, {} skipped".format(
                payload["succeeded"], payload["with_issues"], payload["failed"], payload["skipped"]))
        elif kind == EVENT_TEST_CONNECTION_RESULT:
            self._apply_test_connection_result(payload)

    def _apply_test_connection_result(self, payload):
        env = payload["env"]
        try:
            # Credentials is a frozen dataclass, so == is a value comparison. If
            # they no longer match what the test actually ran against, a re-paste
            # landed while the test was in flight (or - belt and suspenders - some
            # future path mutated credentials despite the busy-disabled paste box)
            # and applying this result now would overwrite fresher state with a
            # stale outcome.
            if env.credentials != payload["credentials"]:
                self._log_line(env.name,
                                "Ignoring a connection test result for credentials that have since changed.",
                                level="warning")
                return
            if payload["ok"]:
                env.mark_verified(payload["account_id"], payload["now"])
                self._log_line(env.name, "Connection verified (account {}).".format(
                    mask_account_id(payload["account_id"])))
            else:
                env.mark_test_failed(payload["message"])
                self._log_line(env.name, "Connection failed: {}".format(payload["message"]), level="error")
            self._env_list.refresh()
            if self._selected_env is env:
                self._env_detail.refresh()
        finally:
            # In a finally: an exception anywhere above (a refresh() hitting a
            # torn-down widget, for instance) must not leave every control
            # disabled and Cancel wired to a worker that isn't running.
            self._set_busy(False)

    def _poll_staleness(self):
        try:
            changed = self.session.refresh_staleness()
            for env in changed:
                self._log_line(env.name, "Credentials now look stale - re-paste to be sure.", level="warning")
            if changed:
                self._env_list.refresh()
                if self._selected_env in changed:
                    self._env_detail.refresh()
        except Exception as exc:
            self._log_exception("Error checking credential staleness", exc)
        finally:
            self._poll_staleness_id = self.root.after(STALENESS_POLL_MS, self._poll_staleness)

    # --- logging ---

    def _log_line(self, env_name, message, level="info"):
        self._log.append(self._timestamp(), env_name, message, level=level)

    def _log_exception(self, context, exc):
        """Write a handler failure to the log rather than losing it to a dead
        poll loop or a console nobody's watching. Reused by _on_tk_exception
        for Tk callback failures outside the poll loops."""
        detail = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        self._log_line("", "{}: {}".format(context, self._redactor.scrub(detail)), level="error")

    def _on_tk_exception(self, exc_type, exc_value, traceback_obj):
        """Send Tk callback failures to the log rather than the dead stderr.

        Wired to root.report_callback_exception in __init__. Reuses
        _log_exception's formatting rather than duplicating it here. The whole
        body is guarded: _log_exception ends in a live LogPanel.append() call,
        and a handler that itself raises (e.g. TclError from a widget mid-
        teardown) would be worse than the stray callback failure it was meant
        to record."""
        del exc_type, traceback_obj  # exc_value carries both via __traceback__
        try:
            self._log_exception("Unhandled Tk callback exception", exc_value)
        except Exception:
            pass    # a raising exception handler inside Tk is worse than a lost line

    def _timestamp(self):
        return datetime.now().strftime("%H:%M:%S")

    # --- persistence ---

    def _schedule_save(self):
        if self._save_pending:
            return
        self._save_pending = True
        self.root.after_idle(self._save_now)

    def _save_now(self):
        self._save_pending = False
        try:
            persistence.save(self.session)
        except OSError as exc:
            self._log_line("", "Could not save settings: {}".format(exc), level="warning")

    def _clear_saved_configuration(self):
        if not messagebox.askyesno(
            "Clear saved configuration",
            "Delete the saved settings file? This only affects what's remembered "
            "between sessions - the environments and options open right now are unaffected."
        ):
            return
        path = persistence.config_path()
        try:
            if os.path.exists(path):
                os.remove(path)
            self._log_line("", "Saved configuration cleared.")
        except OSError as exc:
            messagebox.showerror("Clear saved configuration", "Could not delete the file: {}".format(exc))

    def _show_about(self):
        messagebox.showinfo(
            "About Inspector Report",
            "Inspector Report\n\nGenerates severity, per-repository and finding "
            "reports from AWS Inspector v2 findings across one or more accounts."
        )

    # --- lifecycle ---

    def _on_close(self):
        # root.update() below re-enters the Tk event loop, including a second
        # WM_DELETE_WINDOW or File>Exit click - both are bound to this same
        # handler. Without this guard the nested call would run to completion
        # and destroy() the root, and the outer call would then resume and
        # call destroy() again on an already-destroyed application.
        if self._closing:
            return
        if self._worker.is_running():
            if not messagebox.askokcancel(
                "Quit",
                "A run is in progress. Cancel it and quit? The current "
                "environment's report will still finish writing before the window closes."
            ):
                return
            # Shutdown is committed from here: the wait loop pumps the event
            # loop, so this flag is what keeps a re-entrant call above a no-op.
            self._closing = True
            self._worker.cancel()
            self._log_line("", "Cancelling before exit...", level="warning")
            # A single 30-second join() blocks this thread - which is also the
            # Tk event loop - so the log line above would never actually paint
            # and the window would report "Not Responding" for the whole wait.
            # Polling with a short join lets root.update() keep pumping events.
            deadline = time.monotonic() + CLOSE_JOIN_TIMEOUT_SECONDS
            while self._worker.is_running() and time.monotonic() < deadline:
                self._worker.join(0.1)
                self.root.update()
            if self._worker.is_running():
                # Bounded wait exceeded: never destroy the root while a workbook
                # write might still be in flight without the user's informed OK.
                if not messagebox.askokcancel(
                    "Still finishing",
                    "The current environment is still writing its report. "
                    "Quit anyway? The write may be interrupted."
                ):
                    # Backing out: the window stays open and keeps running
                    # normally, so un-commit the shutdown - a later close
                    # attempt must prompt again, not silently no-op forever.
                    self._closing = False
                    return
        self._save_now()
        # Cancel the two recurring after() loops before destroying the root:
        # otherwise Tcl still fires the pending timer against the torn-down
        # interpreter and prints "invalid command name ..." to stderr.
        self.root.after_cancel(self._poll_queue_id)
        self.root.after_cancel(self._poll_staleness_id)
        self.root.destroy()


def main(argv=None):
    root = tk.Tk()
    root.title("Inspector Report")
    root.minsize(900, 650)
    app = InspectorReportApp(root)
    app.run()
    return 0
