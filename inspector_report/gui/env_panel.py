"""Environment list and detail panes.

Every field here either displays state.py data verbatim or writes a plain
attribute back onto an Environment/GlobalOptions object. Decisions about what
counts as runnable, what a paste means, or when credentials go stale all stay
in state.py - this module only formats and binds.
"""

import os
import subprocess
import sys
import tkinter as tk
from datetime import datetime, timezone
from tkinter import filedialog, messagebox, ttk

from .options_panel import OptionsPanel
from .state import VERIFIED, GlobalOptions, parse_csv_list

# Not an exhaustive region list - just enough to make the common cases a
# dropdown pick instead of hand typing. The combobox stays editable so an
# unlisted region can still be typed in directly.
_COMMON_REGIONS = [
    "us-east-1", "us-east-2", "us-west-1", "us-west-2",
    "eu-west-1", "eu-west-2", "eu-west-3", "eu-central-1", "eu-north-1",
    "ap-southeast-1", "ap-southeast-2", "ap-northeast-1", "ap-northeast-2",
    "ap-south-1", "sa-east-1", "ca-central-1",
]


def mask_account_id(account_id):
    """Format an account ID as 1234...5678. A full ID in a screenshot is
    needless exposure, so nothing displays it unmasked."""
    if not account_id:
        return ""
    if len(account_id) <= 8:
        return account_id
    return "{}...{}".format(account_id[:4], account_id[-4:])


def _format_duration(delta):
    total_seconds = int(delta.total_seconds())
    if total_seconds <= 0:
        return "0m"
    hours, remainder = divmod(total_seconds, 3600)
    minutes = remainder // 60
    if hours:
        return "{}h{}m".format(hours, minutes)
    return "{}m".format(minutes)


def _format_status(env, now=None):
    """The detail pane's status line.

    Only the VERIFIED case gets special handling: state.py's mark_verified()
    stores the *unmasked* account ID in status_detail (it doesn't know it's
    heading to a screen), so this is where the masking happens. Every other
    status (expired, running, done, failed, ...) already carries a
    human-readable status_detail from state.py and is shown as-is.
    """
    if env.status == VERIFIED and env.account_id:
        text = "account {}".format(mask_account_id(env.account_id))
        expiry = env.expires_at()
        if expiry:
            now = now or datetime.now(timezone.utc)
            text = "{}  expires in {}".format(text, _format_duration(expiry - now))
        elif env.verified_at:
            text = "verified {}".format(env.verified_at.strftime("%H:%M"))
        return text
    return env.status_detail


class EnvListPanel(ttk.Frame):
    """The environment list: Add / Duplicate / Remove plus a listbox of rows."""

    def __init__(self, master, session, on_select, on_change):
        ttk.Frame.__init__(self, master)
        self._session = session
        self._select_cb = on_select
        self._change_cb = on_change
        self._selected_env = None

        self._busy = False

        toolbar = ttk.Frame(self)
        toolbar.pack(fill=tk.X)
        self._add_btn = ttk.Button(toolbar, text="+ Add", command=self._add)
        self._add_btn.pack(side=tk.LEFT, padx=1)
        self._duplicate_btn = ttk.Button(toolbar, text="Duplicate", command=self._duplicate)
        self._duplicate_btn.pack(side=tk.LEFT, padx=1)
        self._remove_btn = ttk.Button(toolbar, text="Remove", command=self._remove)
        self._remove_btn.pack(side=tk.LEFT, padx=1)

        list_frame = ttk.Frame(self)
        list_frame.pack(fill=tk.BOTH, expand=True, pady=(4, 0))
        self._listbox = tk.Listbox(list_frame, exportselection=False, activestyle="dotbox")
        scroll = ttk.Scrollbar(list_frame, orient=tk.VERTICAL, command=self._listbox.yview)
        self._listbox.configure(yscrollcommand=scroll.set)
        self._listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self._listbox.bind("<<ListboxSelect>>", self._on_listbox_select)

        self.refresh()

    def selected_environment(self):
        return self._selected_env

    def set_busy(self, busy):
        """Disable Add/Duplicate/Remove while a run or test is in flight - a
        worker thread may be holding (or about to mutate) one of these
        environments, and mutating the list itself out from under it - by
        removing the very environment it's running - would orphan that
        reference mid-operation."""
        self._busy = busy
        state = tk.DISABLED if busy else tk.NORMAL
        self._add_btn.configure(state=state)
        self._duplicate_btn.configure(state=state)
        self._remove_btn.configure(state=state)

    def select(self, env):
        """Programmatically highlight env without firing on_select."""
        self._selected_env = env
        if env in self._session.environments:
            idx = self._session.environments.index(env)
            self._listbox.selection_clear(0, tk.END)
            self._listbox.selection_set(idx)
            self._listbox.activate(idx)
            self._listbox.see(idx)

    def refresh(self):
        """Re-render rows, preserving the current selection where possible."""
        selected = self._selected_env
        self._listbox.delete(0, tk.END)
        for env in self._session.environments:
            label = "{}  {}".format(env.name, env.status.replace("_", " "))
            self._listbox.insert(tk.END, label)
        if selected in self._session.environments:
            idx = self._session.environments.index(selected)
            self._listbox.selection_set(idx)
            self._listbox.activate(idx)
        else:
            self._selected_env = None

    def _on_listbox_select(self, event):
        selection = self._listbox.curselection()
        if not selection:
            return
        env = self._session.environments[selection[0]]
        self._selected_env = env
        self._select_cb(env)

    def _add(self):
        if self._busy:
            return
        env = self._session.add_environment()
        self._selected_env = env
        self.refresh()
        self._select_cb(env)
        self._change_cb()

    def _duplicate(self):
        if self._busy or self._selected_env is None:
            return
        copy = self._session.duplicate_environment(self._selected_env)
        self._selected_env = copy
        self.refresh()
        self._select_cb(copy)
        self._change_cb()

    def _remove(self):
        env = self._selected_env
        if self._busy or env is None:
            return
        if not messagebox.askyesno("Remove environment",
                                    "Remove '{}'? This cannot be undone.".format(env.name)):
            return
        self._session.remove_environment(env)
        self._selected_env = None
        self.refresh()
        self._select_cb(None)
        self._change_cb()


class EnvDetailPanel(ttk.Frame):
    """The right-hand pane: one environment's name, credentials, options and results."""

    def __init__(self, master, session, on_change, on_test_connection, register_secrets=None):
        ttk.Frame.__init__(self, master)
        self._session = session
        self._on_change = on_change or (lambda: None)
        self._on_test_connection = on_test_connection
        self._register_secrets = register_secrets or (lambda credentials: None)
        self._env = None
        self._busy = False
        self._secret_shown = False
        self._token_shown = False
        self._policy_panel = None

        self._build_name_row()
        self._build_paste_box()
        self._build_credential_fields()
        self._build_test_row()
        self._build_overrides()
        self._build_results()

        self.refresh()

    # --- construction ---

    def _build_name_row(self):
        row = ttk.Frame(self)
        row.pack(fill=tk.X, padx=4, pady=(4, 2))
        ttk.Label(row, text="Name:").pack(side=tk.LEFT)
        self._name_var = tk.StringVar()
        self._name_entry = ttk.Entry(row, textvariable=self._name_var, width=30)
        self._name_entry.pack(side=tk.LEFT, padx=4)
        self._name_entry.bind("<FocusOut>", lambda e: self._write_name())
        self._name_entry.bind("<Return>", lambda e: self._write_name())

    def _build_paste_box(self):
        frame = ttk.LabelFrame(self, text="Paste credentials")
        frame.pack(fill=tk.X, padx=4, pady=2)
        self._paste_text = tk.Text(frame, height=4, undo=False, wrap=tk.WORD)
        self._paste_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(4, 4), pady=4)
        # <<Paste>> is an instance binding, which Tk dispatches before the
        # Text widget's own class binding finishes inserting the clipboard
        # text - after_idle defers the parse until that insertion is done.
        self._paste_text.bind("<<Paste>>", lambda e: self.after_idle(self._parse_paste))

        btns = ttk.Frame(frame)
        btns.pack(side=tk.LEFT, padx=(0, 4), pady=4, fill=tk.Y)
        self._parse_btn = ttk.Button(btns, text="Parse", command=self._parse_paste)
        self._parse_btn.pack()

        self._paste_warnings_var = tk.StringVar()
        ttk.Label(self, textvariable=self._paste_warnings_var, foreground="#a06000",
                  wraplength=520, justify=tk.LEFT).pack(fill=tk.X, padx=6)

    def _build_credential_fields(self):
        frame = ttk.Frame(self)
        frame.pack(fill=tk.X, padx=4, pady=2)

        ttk.Label(frame, text="Access Key:").grid(row=0, column=0, sticky="w", pady=1)
        self._access_key_var = tk.StringVar()
        ttk.Entry(frame, textvariable=self._access_key_var, state="readonly",
                  width=36).grid(row=0, column=1, sticky="w", padx=4)

        ttk.Label(frame, text="Secret:").grid(row=1, column=0, sticky="w", pady=1)
        self._secret_var = tk.StringVar()
        self._secret_entry = ttk.Entry(frame, textvariable=self._secret_var, state="readonly",
                                        show="*", width=36)
        self._secret_entry.grid(row=1, column=1, sticky="w", padx=4)
        self._secret_show_btn = ttk.Button(frame, text="Show", command=self._toggle_secret, width=6)
        self._secret_show_btn.grid(row=1, column=2)

        ttk.Label(frame, text="Token:").grid(row=2, column=0, sticky="w", pady=1)
        self._token_var = tk.StringVar()
        self._token_entry = ttk.Entry(frame, textvariable=self._token_var, state="readonly",
                                       show="*", width=36)
        self._token_entry.grid(row=2, column=1, sticky="w", padx=4)
        self._token_show_btn = ttk.Button(frame, text="Show", command=self._toggle_token, width=6)
        self._token_show_btn.grid(row=2, column=2)

        ttk.Label(frame, text="Region:").grid(row=3, column=0, sticky="w", pady=1)
        self._region_var = tk.StringVar()
        self._region_combo = ttk.Combobox(frame, textvariable=self._region_var,
                                           values=_COMMON_REGIONS, width=33)
        self._region_combo.grid(row=3, column=1, sticky="w", padx=4)
        self._region_combo.bind("<<ComboboxSelected>>", lambda e: self._write_region())
        self._region_combo.bind("<FocusOut>", lambda e: self._write_region())
        self._region_combo.bind("<Return>", lambda e: self._write_region())

    def _build_test_row(self):
        row = ttk.Frame(self)
        row.pack(fill=tk.X, padx=4, pady=4)
        self._test_btn = ttk.Button(row, text="Test connection", command=self._test_connection)
        self._test_btn.pack(side=tk.LEFT)
        self._status_var = tk.StringVar()
        ttk.Label(row, textvariable=self._status_var).pack(side=tk.LEFT, padx=8)

    def _build_overrides(self):
        frame = ttk.LabelFrame(self, text="Overrides for this environment")
        frame.pack(fill=tk.X, padx=4, pady=2)

        self._override_output_var = tk.BooleanVar()
        self._override_output_check = ttk.Checkbutton(
            frame, text="Output folder", variable=self._override_output_var,
            command=self._toggle_output_override)
        self._override_output_check.grid(row=0, column=0, sticky="w", pady=1)
        self._override_output_dir_var = tk.StringVar()
        self._override_output_entry = ttk.Entry(frame, textvariable=self._override_output_dir_var,
                                                  width=32, state=tk.DISABLED)
        self._override_output_entry.grid(row=0, column=1, sticky="w", padx=4)
        self._override_output_entry.bind("<FocusOut>", lambda e: self._write_output_override())
        self._override_output_entry.bind("<Return>", lambda e: self._write_output_override())
        self._override_output_browse = ttk.Button(frame, text="Browse",
                                                    command=self._browse_output_override, state=tk.DISABLED)
        self._override_output_browse.grid(row=0, column=2)

        self._override_repos_var = tk.BooleanVar()
        self._override_repos_check = ttk.Checkbutton(
            frame, text="Repositories", variable=self._override_repos_var,
            command=self._toggle_repos_override)
        self._override_repos_check.grid(row=1, column=0, sticky="w", pady=1)
        self._override_repos_text_var = tk.StringVar()
        self._override_repos_entry = ttk.Entry(frame, textvariable=self._override_repos_text_var,
                                                 width=32, state=tk.DISABLED)
        self._override_repos_entry.grid(row=1, column=1, sticky="w", padx=4, columnspan=2)
        self._override_repos_entry.bind("<FocusOut>", lambda e: self._write_repos_override())
        self._override_repos_entry.bind("<Return>", lambda e: self._write_repos_override())

        self._override_policy_var = tk.BooleanVar()
        self._override_policy_check = ttk.Checkbutton(
            frame, text="Severity / history / ignore file", variable=self._override_policy_var,
            command=self._toggle_policy_override)
        self._override_policy_check.grid(row=2, column=0, sticky="w", pady=1)
        self._policy_panel_container = ttk.Frame(frame)
        self._policy_panel_container.grid(row=3, column=0, columnspan=3, sticky="ew", pady=(2, 0))
        frame.columnconfigure(1, weight=1)

    def _build_results(self):
        frame = ttk.LabelFrame(self, text="Reports written")
        frame.pack(fill=tk.BOTH, expand=True, padx=4, pady=(2, 4))
        self._results_list = tk.Listbox(frame, height=4)
        self._results_list.pack(fill=tk.BOTH, expand=True, padx=4, pady=(4, 0))
        ttk.Button(frame, text="Open folder", command=self._open_folder).pack(anchor="e", padx=4, pady=4)

    # --- external API ---

    def show_environment(self, env):
        """Switch which environment this pane displays."""
        self._env = env
        self._replace_paste_box_text("")
        self._paste_warnings_var.set("")
        self.refresh()

    def set_busy(self, busy):
        """Disable every editable field while a run or test is in flight.

        A background thread may be reading this environment's credentials
        (Test connection) or writing its outcome onto it (a run) - an edit
        landing mid-operation could be silently lost, or a fresher edit could
        be clobbered once the stale operation's result arrives.
        """
        self._busy = busy
        self.refresh()

    def refresh(self):
        # Revealing a secret is a per-environment, per-click decision:
        # re-mask on every refresh (an environment switch, a run/test
        # starting or finishing, ...) so a reveal cannot follow the user to
        # another account or outlive the operation that was in flight.
        self._reset_reveal()

        env = self._env
        editable = env is not None and not self._busy

        if env is None:
            self._name_var.set("")
            self._access_key_var.set("")
            self._secret_var.set("")
            self._token_var.set("")
            self._region_var.set("")
            self._status_var.set("")
            has_output_override = False
            self._override_output_dir_var.set("")
            has_repos_override = False
            self._override_repos_text_var.set("")
            self._override_policy_var.set(False)
            self._hide_policy_panel()
            self._results_list.delete(0, tk.END)
        else:
            self._name_var.set(env.name)
            self._access_key_var.set(env.credentials.access_key)
            self._secret_var.set(env.credentials.secret_key)
            self._token_var.set(env.credentials.session_token)
            self._region_var.set(env.credentials.region or env.remembered_region)
            self._status_var.set(_format_status(env))

            has_output_override = env.override_output_dir is not None
            self._override_output_dir_var.set(env.override_output_dir or "")
            has_repos_override = env.override_repos is not None
            self._override_repos_text_var.set(", ".join(env.override_repos or []))

            has_policy_override = env.override_policy is not None
            self._override_policy_var.set(has_policy_override)
            if has_policy_override:
                self._show_policy_panel()
            else:
                self._hide_policy_panel()

            self._results_list.delete(0, tk.END)
            for path in env.result_paths:
                self._results_list.insert(tk.END, path)

        self._override_output_var.set(has_output_override)
        self._override_repos_var.set(has_repos_override)

        field_state = tk.NORMAL if editable else tk.DISABLED
        self._name_entry.configure(state=field_state)
        self._parse_btn.configure(state=field_state)
        self._set_paste_box_enabled(editable)
        self._region_combo.configure(state=("normal" if editable else tk.DISABLED))
        self._override_output_check.configure(state=field_state)
        self._override_repos_check.configure(state=field_state)
        self._override_policy_check.configure(state=field_state)
        self._override_output_entry.configure(
            state=(tk.NORMAL if (editable and has_output_override) else tk.DISABLED))
        self._override_output_browse.configure(
            state=(tk.NORMAL if (editable and has_output_override) else tk.DISABLED))
        self._override_repos_entry.configure(
            state=(tk.NORMAL if (editable and has_repos_override) else tk.DISABLED))

        # The embedded override-policy panel is its own OptionsPanel with its
        # own widgets - refresh() must (re)apply busy to it too, both when it
        # is freshly created above and when a later refresh happens mid-run
        # (e.g. switching to another environment while a run is in flight).
        if self._policy_panel is not None:
            self._policy_panel.set_busy(self._busy)

        self._update_test_button_state()

    def _reset_reveal(self):
        self._secret_shown = False
        self._token_shown = False
        self._secret_entry.configure(show="*")
        self._token_entry.configure(show="*")
        self._secret_show_btn.configure(text="Show")
        self._token_show_btn.configure(text="Show")

    def _set_paste_box_enabled(self, enabled):
        self._paste_text.configure(state=(tk.NORMAL if enabled else tk.DISABLED))

    def _replace_paste_box_text(self, content):
        """Set the paste box's content, tolerating it being disabled while
        busy - a disabled tk.Text refuses .insert()/.delete() outright, but
        switching which environment is shown must still clear it even mid-run.
        """
        was_disabled = str(self._paste_text.cget("state")) == str(tk.DISABLED)
        if was_disabled:
            self._paste_text.configure(state=tk.NORMAL)
        self._paste_text.delete("1.0", tk.END)
        if content:
            self._paste_text.insert("1.0", content)
        if was_disabled:
            self._paste_text.configure(state=tk.DISABLED)

    def _update_test_button_state(self):
        can_test = self._env is not None and not self._busy
        self._test_btn.configure(state=tk.NORMAL if can_test else tk.DISABLED)

    # --- name ---

    def _write_name(self):
        if self._env is None or self._busy:
            return
        self._session.rename_environment(self._env, self._name_var.get())
        self.refresh()
        self._on_change()

    # --- paste ---

    def _parse_paste(self):
        if self._env is None or self._busy:
            return
        text = self._paste_text.get("1.0", "end-1c")
        warnings = self._env.apply_paste(text)
        self._register_secrets(self._env.credentials)
        self._replace_paste_box_text("")
        self._paste_warnings_var.set("\n".join(warnings))
        self.refresh()
        self._on_change()

    # --- credential display toggles ---
    # Not busy-guarded: revealing text already on screen mutates no state.

    def _toggle_secret(self):
        self._secret_shown = not self._secret_shown
        self._secret_entry.configure(show="" if self._secret_shown else "*")
        self._secret_show_btn.configure(text="Hide" if self._secret_shown else "Show")

    def _toggle_token(self):
        self._token_shown = not self._token_shown
        self._token_entry.configure(show="" if self._token_shown else "*")
        self._token_show_btn.configure(text="Hide" if self._token_shown else "Show")

    def _write_region(self):
        if self._env is None or self._busy:
            return
        self._env.set_region(self._region_var.get())
        self._on_change()

    # --- test connection ---

    def _test_connection(self):
        if self._env is None or self._busy:
            return
        self._on_test_connection(self._env)

    # --- overrides ---

    def _toggle_output_override(self):
        if self._env is None or self._busy:
            return
        if self._override_output_var.get():
            self._override_output_entry.configure(state=tk.NORMAL)
            self._override_output_browse.configure(state=tk.NORMAL)
            value = self._session.enable_output_dir_override(self._env)
            self._override_output_dir_var.set(value)
        else:
            self._override_output_entry.configure(state=tk.DISABLED)
            self._override_output_browse.configure(state=tk.DISABLED)
            self._env.override_output_dir = None
        self._on_change()

    def _write_output_override(self):
        if self._env is None or self._busy or not self._override_output_var.get():
            return
        self._env.override_output_dir = self._override_output_dir_var.get().strip()
        self._on_change()

    def _browse_output_override(self):
        if self._busy:
            return
        path = filedialog.askdirectory(title="Select output folder for this environment")
        if path:
            self._override_output_dir_var.set(path)
            self._write_output_override()

    def _toggle_repos_override(self):
        if self._env is None or self._busy:
            return
        if self._override_repos_var.get():
            self._override_repos_entry.configure(state=tk.NORMAL)
            current = ", ".join(self._env.override_repos or [])
            self._override_repos_text_var.set(current)
            self._env.override_repos = self._env.override_repos or []
        else:
            self._override_repos_entry.configure(state=tk.DISABLED)
            self._env.override_repos = None
        self._on_change()

    def _write_repos_override(self):
        if self._env is None or self._busy or not self._override_repos_var.get():
            return
        self._env.override_repos = parse_csv_list(self._override_repos_text_var.get())
        self._on_change()

    def _toggle_policy_override(self):
        if self._env is None or self._busy:
            return
        if self._override_policy_var.get():
            if self._env.override_policy is None:
                self._env.override_policy = GlobalOptions()
            self._show_policy_panel()
        else:
            self._env.override_policy = None
            self._hide_policy_panel()
        self._on_change()

    def _show_policy_panel(self):
        if self._policy_panel is None:
            self._policy_panel = OptionsPanel(self._policy_panel_container, self._env.override_policy,
                                               on_change=self._on_change, title="Overridden report options")
            self._policy_panel.pack(fill=tk.X)
        else:
            self._policy_panel.rebind(self._env.override_policy)

    def _hide_policy_panel(self):
        if self._policy_panel is not None:
            self._policy_panel.destroy()
            self._policy_panel = None

    # --- results ---

    def _open_folder(self):
        if self._env is None or not self._env.result_paths:
            return
        folder = os.path.dirname(self._env.result_paths[0]) or "."
        if sys.platform == "win32":
            os.startfile(folder)
        elif sys.platform == "darwin":
            subprocess.run(["open", folder])
        else:
            subprocess.run(["xdg-open", folder])
