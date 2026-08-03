"""The log pane. Renders events; holds no decisions."""

import tkinter as tk
from tkinter import filedialog, ttk

MAX_LINES = 10000
LEVEL_COLOURS = {"warning": "#a06000", "error": "#b00020"}


class LogPanel(ttk.Frame):
    def __init__(self, master):
        ttk.Frame.__init__(self, master)
        header = ttk.Frame(self)
        header.pack(fill=tk.X)
        ttk.Label(header, text="Log").pack(side=tk.LEFT)
        ttk.Button(header, text="Clear", command=self.clear).pack(side=tk.RIGHT)
        ttk.Button(header, text="Save", command=self._save).pack(side=tk.RIGHT)
        ttk.Button(header, text="Copy", command=self._copy).pack(side=tk.RIGHT)

        self._text = tk.Text(self, height=10, wrap=tk.NONE, state=tk.DISABLED, undo=False)
        scroll = ttk.Scrollbar(self, orient=tk.VERTICAL, command=self._text.yview)
        self._text.configure(yscrollcommand=scroll.set)
        self._text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)
        for level, colour in LEVEL_COLOURS.items():
            self._text.tag_configure(level, foreground=colour)

    def append(self, timestamp, env, message, level="info"):
        prefix = "{} [{}] ".format(timestamp, env) if env else "{} ".format(timestamp)
        self._text.configure(state=tk.NORMAL)
        self._text.insert(tk.END, prefix + message + "\n", (level,) if level in LEVEL_COLOURS else ())
        self._trim()
        self._text.see(tk.END)
        self._text.configure(state=tk.DISABLED)

    def _trim(self):
        """Cap the buffer: a multi-hour session would otherwise slow every insert."""
        line_count = int(self._text.index("end-1c").split(".")[0])
        if line_count > MAX_LINES:
            self._text.delete("1.0", "{}.0".format(line_count - MAX_LINES))

    def contents(self):
        return self._text.get("1.0", tk.END)

    def clear(self):
        self._text.configure(state=tk.NORMAL)
        self._text.delete("1.0", tk.END)
        self._text.configure(state=tk.DISABLED)

    def _copy(self):
        self.clipboard_clear()
        self.clipboard_append(self.contents())

    def _save(self):
        path = filedialog.asksaveasfilename(defaultextension=".txt",
                                            filetypes=[("Text files", "*.txt")])
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.contents())
