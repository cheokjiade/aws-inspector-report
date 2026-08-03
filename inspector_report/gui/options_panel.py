"""Report options. Binds widgets straight to a GlobalOptions instance.

Every widget writes back through its own command/binding; the panel keeps no
copy of the data it displays. refresh() re-reads the bound object (needed
after persistence.load() replaces session.options), and rebind() points the
same widgets at a different GlobalOptions instance (used by EnvDetailPanel to
reuse one panel across whichever environment's override policy is showing).
"""

import tkinter as tk
from tkinter import filedialog, ttk

from .state import (MAX_HISTORY_DAYS, MIN_HISTORY_DAYS, SEVERITY_LEVELS,
                    STATUS_LEVELS, parse_csv_list)


class OptionsPanel(ttk.LabelFrame):
    def __init__(self, master, options, on_change=None, title="Global options"):
        ttk.LabelFrame.__init__(self, master, text=title)
        # Named _model, not _options: tkinter.Misc already defines an internal
        # _options() method that grid()/configure() call, and an instance
        # attribute of the same name silently shadows it.
        self._model = options
        self._on_change = on_change or (lambda: None)

        self._severity_vars = {}
        self._status_vars = {}
        # Every widget a user can edit, so set_busy() has one place to disable
        # them all rather than every caller reaching in individually.
        self._widgets = []

        row0 = ttk.Frame(self)
        row0.pack(fill=tk.X, padx=4, pady=2)
        ttk.Label(row0, text="Severity:").pack(side=tk.LEFT)
        for level in SEVERITY_LEVELS:
            var = tk.BooleanVar(value=False)
            cb = ttk.Checkbutton(row0, text=level.title(), variable=var,
                                  command=self._write_severities)
            cb.pack(side=tk.LEFT, padx=2)
            self._severity_vars[level] = var
            self._widgets.append(cb)

        ttk.Label(row0, text="   Status:").pack(side=tk.LEFT)
        for level in STATUS_LEVELS:
            var = tk.BooleanVar(value=False)
            cb = ttk.Checkbutton(row0, text=level.title(), variable=var,
                                  command=self._write_statuses)
            cb.pack(side=tk.LEFT, padx=2)
            self._status_vars[level] = var
            self._widgets.append(cb)

        row1 = ttk.Frame(self)
        row1.pack(fill=tk.X, padx=4, pady=2)
        ttk.Label(row1, text="History (days):").pack(side=tk.LEFT)
        self._history_var = tk.StringVar()
        history_spin = ttk.Spinbox(row1, from_=MIN_HISTORY_DAYS, to=MAX_HISTORY_DAYS, width=6,
                                    textvariable=self._history_var, command=self._write_history_days)
        history_spin.pack(side=tk.LEFT, padx=2)
        history_spin.bind("<FocusOut>", lambda e: self._write_history_days())
        history_spin.bind("<Return>", lambda e: self._write_history_days())
        self._widgets.append(history_spin)

        ttk.Label(row1, text="   Ignore file:").pack(side=tk.LEFT)
        self._ignore_file_var = tk.StringVar()
        ignore_entry = ttk.Entry(row1, textvariable=self._ignore_file_var, width=28)
        ignore_entry.pack(side=tk.LEFT, padx=2)
        ignore_entry.bind("<FocusOut>", lambda e: self._write_ignore_file())
        ignore_entry.bind("<Return>", lambda e: self._write_ignore_file())
        ignore_browse = ttk.Button(row1, text="Browse", command=self._browse_ignore_file)
        ignore_browse.pack(side=tk.LEFT)
        self._widgets.extend([ignore_entry, ignore_browse])

        row2 = ttk.Frame(self)
        row2.pack(fill=tk.X, padx=4, pady=2)
        ttk.Label(row2, text="Ignore CVEs (comma-separated):").pack(side=tk.LEFT)
        self._ignore_cves_var = tk.StringVar()
        cve_entry = ttk.Entry(row2, textvariable=self._ignore_cves_var, width=40)
        cve_entry.pack(side=tk.LEFT, padx=2, fill=tk.X, expand=True)
        cve_entry.bind("<FocusOut>", lambda e: self._write_ignore_cves())
        cve_entry.bind("<Return>", lambda e: self._write_ignore_cves())
        self._widgets.append(cve_entry)

        row3 = ttk.Frame(self)
        row3.pack(fill=tk.X, padx=4, pady=2)
        self._skip_latest_var = tk.BooleanVar()
        skip_latest_cb = ttk.Checkbutton(row3, text="Generate latest-image report", variable=self._skip_latest_var,
                                          command=self._write_skip_latest)
        skip_latest_cb.pack(side=tk.LEFT, padx=2)
        self._skip_cleanup_var = tk.BooleanVar()
        skip_cleanup_cb = ttk.Checkbutton(row3, text="Generate ECR cleanup report", variable=self._skip_cleanup_var,
                                           command=self._write_skip_cleanup)
        skip_cleanup_cb.pack(side=tk.LEFT, padx=2)
        self._widgets.extend([skip_latest_cb, skip_cleanup_cb])

        row4 = ttk.Frame(self)
        row4.pack(fill=tk.X, padx=4, pady=2)
        ttk.Label(row4, text="Output folder:").pack(side=tk.LEFT)
        self._output_dir_var = tk.StringVar()
        out_entry = ttk.Entry(row4, textvariable=self._output_dir_var, width=40)
        out_entry.pack(side=tk.LEFT, padx=2, fill=tk.X, expand=True)
        out_entry.bind("<FocusOut>", lambda e: self._write_output_dir())
        out_entry.bind("<Return>", lambda e: self._write_output_dir())
        out_browse = ttk.Button(row4, text="Browse", command=self._browse_output_dir)
        out_browse.pack(side=tk.LEFT)
        self._widgets.extend([out_entry, out_browse])

        self.refresh()

    def set_busy(self, busy):
        """Disable every option widget while a run or test is in flight - the
        worker re-reads options per environment as it starts each one, so an
        edit landing mid-run could apply to environments the user never saw
        it with (or, if every severity box is unticked, look like no filter
        at all rather than "select nothing")."""
        state = tk.DISABLED if busy else tk.NORMAL
        for widget in self._widgets:
            widget.configure(state=state)

    # --- write-back: each writes straight to self._model, then notifies ---

    def _write_severities(self):
        self._model.severities = [level for level in SEVERITY_LEVELS if self._severity_vars[level].get()]
        self._on_change()

    def _write_statuses(self):
        self._model.statuses = [level for level in STATUS_LEVELS if self._status_vars[level].get()]
        self._on_change()

    def _write_history_days(self):
        value = self._model.set_history_days(self._history_var.get())
        self._history_var.set(str(value))
        self._on_change()

    def _write_ignore_file(self):
        self._model.ignore_file = self._ignore_file_var.get().strip()
        self._on_change()

    def _browse_ignore_file(self):
        path = filedialog.askopenfilename(title="Select ignore-list file")
        if path:
            self._ignore_file_var.set(path)
            self._write_ignore_file()

    def _write_ignore_cves(self):
        self._model.ignore_cves = parse_csv_list(self._ignore_cves_var.get())
        self._on_change()

    def _write_skip_latest(self):
        self._model.skip_latest = not self._skip_latest_var.get()
        self._on_change()

    def _write_skip_cleanup(self):
        self._model.skip_cleanup = not self._skip_cleanup_var.get()
        self._on_change()

    def _write_output_dir(self):
        self._model.set_output_dir(self._output_dir_var.get())
        self._on_change()

    def _browse_output_dir(self):
        path = filedialog.askdirectory(title="Select output folder")
        if path:
            self._output_dir_var.set(path)
            self._write_output_dir()

    # --- reading back in ---

    def refresh(self):
        """Re-read the bound options object (needed after loading a saved session)."""
        for level, var in self._severity_vars.items():
            var.set(level in self._model.severities)
        for level, var in self._status_vars.items():
            var.set(level in self._model.statuses)
        self._history_var.set(str(self._model.history_days))
        self._ignore_file_var.set(self._model.ignore_file)
        self._ignore_cves_var.set(", ".join(self._model.ignore_cves))
        self._skip_latest_var.set(not self._model.skip_latest)
        self._skip_cleanup_var.set(not self._model.skip_cleanup)
        self._output_dir_var.set(self._model.output_dir)

    def rebind(self, options):
        """Point this panel at a different GlobalOptions instance and redraw.

        Used by EnvDetailPanel to reuse a single embedded panel across
        whichever environment's override policy is currently on screen,
        rather than tearing down and rebuilding the widget tree every time
        the selected environment changes.
        """
        self._model = options
        self.refresh()
