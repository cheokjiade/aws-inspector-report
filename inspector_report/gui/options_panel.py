"""Report options. Binds widgets straight to a GlobalOptions instance.

Every widget writes back through its own command/binding; the panel keeps no
copy of the data it displays. refresh() re-reads the bound object (needed
after persistence.load() replaces session.options), and rebind() points the
same widgets at a different GlobalOptions instance (used by EnvDetailPanel to
reuse one panel across whichever environment's override policy is showing).
"""

import tkinter as tk
from tkinter import filedialog, ttk

from .state import SEVERITY_LEVELS, STATUS_LEVELS

MIN_HISTORY_DAYS = 1
MAX_HISTORY_DAYS = 3650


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

        row0 = ttk.Frame(self)
        row0.pack(fill=tk.X, padx=4, pady=2)
        ttk.Label(row0, text="Severity:").pack(side=tk.LEFT)
        for level in SEVERITY_LEVELS:
            var = tk.BooleanVar(value=False)
            ttk.Checkbutton(row0, text=level.title(), variable=var,
                            command=self._write_severities).pack(side=tk.LEFT, padx=2)
            self._severity_vars[level] = var

        ttk.Label(row0, text="   Status:").pack(side=tk.LEFT)
        for level in STATUS_LEVELS:
            var = tk.BooleanVar(value=False)
            ttk.Checkbutton(row0, text=level.title(), variable=var,
                            command=self._write_statuses).pack(side=tk.LEFT, padx=2)
            self._status_vars[level] = var

        row1 = ttk.Frame(self)
        row1.pack(fill=tk.X, padx=4, pady=2)
        ttk.Label(row1, text="History (days):").pack(side=tk.LEFT)
        self._history_var = tk.StringVar()
        history_spin = ttk.Spinbox(row1, from_=MIN_HISTORY_DAYS, to=MAX_HISTORY_DAYS, width=6,
                                    textvariable=self._history_var, command=self._write_history_days)
        history_spin.pack(side=tk.LEFT, padx=2)
        history_spin.bind("<FocusOut>", lambda e: self._write_history_days())
        history_spin.bind("<Return>", lambda e: self._write_history_days())

        ttk.Label(row1, text="   Ignore file:").pack(side=tk.LEFT)
        self._ignore_file_var = tk.StringVar()
        ignore_entry = ttk.Entry(row1, textvariable=self._ignore_file_var, width=28)
        ignore_entry.pack(side=tk.LEFT, padx=2)
        ignore_entry.bind("<FocusOut>", lambda e: self._write_ignore_file())
        ignore_entry.bind("<Return>", lambda e: self._write_ignore_file())
        ttk.Button(row1, text="Browse", command=self._browse_ignore_file).pack(side=tk.LEFT)

        row2 = ttk.Frame(self)
        row2.pack(fill=tk.X, padx=4, pady=2)
        ttk.Label(row2, text="Ignore CVEs (comma-separated):").pack(side=tk.LEFT)
        self._ignore_cves_var = tk.StringVar()
        cve_entry = ttk.Entry(row2, textvariable=self._ignore_cves_var, width=40)
        cve_entry.pack(side=tk.LEFT, padx=2, fill=tk.X, expand=True)
        cve_entry.bind("<FocusOut>", lambda e: self._write_ignore_cves())
        cve_entry.bind("<Return>", lambda e: self._write_ignore_cves())

        row3 = ttk.Frame(self)
        row3.pack(fill=tk.X, padx=4, pady=2)
        self._skip_latest_var = tk.BooleanVar()
        ttk.Checkbutton(row3, text="Generate latest-image report", variable=self._skip_latest_var,
                        command=self._write_skip_latest).pack(side=tk.LEFT, padx=2)
        self._skip_cleanup_var = tk.BooleanVar()
        ttk.Checkbutton(row3, text="Generate ECR cleanup report", variable=self._skip_cleanup_var,
                        command=self._write_skip_cleanup).pack(side=tk.LEFT, padx=2)

        row4 = ttk.Frame(self)
        row4.pack(fill=tk.X, padx=4, pady=2)
        ttk.Label(row4, text="Output folder:").pack(side=tk.LEFT)
        self._output_dir_var = tk.StringVar()
        out_entry = ttk.Entry(row4, textvariable=self._output_dir_var, width=40)
        out_entry.pack(side=tk.LEFT, padx=2, fill=tk.X, expand=True)
        out_entry.bind("<FocusOut>", lambda e: self._write_output_dir())
        out_entry.bind("<Return>", lambda e: self._write_output_dir())
        ttk.Button(row4, text="Browse", command=self._browse_output_dir).pack(side=tk.LEFT)

        self.refresh()

    # --- write-back: each writes straight to self._model, then notifies ---

    def _write_severities(self):
        self._model.severities = [level for level in SEVERITY_LEVELS if self._severity_vars[level].get()]
        self._on_change()

    def _write_statuses(self):
        self._model.statuses = [level for level in STATUS_LEVELS if self._status_vars[level].get()]
        self._on_change()

    def _write_history_days(self):
        try:
            value = int(float(self._history_var.get()))
        except ValueError:
            value = self._model.history_days
        value = max(MIN_HISTORY_DAYS, min(MAX_HISTORY_DAYS, value))
        self._history_var.set(str(value))
        self._model.history_days = value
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
        raw = self._ignore_cves_var.get()
        cves = [item.strip() for item in raw.split(",")]
        self._model.ignore_cves = [item for item in cves if item]
        self._on_change()

    def _write_skip_latest(self):
        self._model.skip_latest = not self._skip_latest_var.get()
        self._on_change()

    def _write_skip_cleanup(self):
        self._model.skip_cleanup = not self._skip_cleanup_var.get()
        self._on_change()

    def _write_output_dir(self):
        self._model.output_dir = self._output_dir_var.get().strip() or "."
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
