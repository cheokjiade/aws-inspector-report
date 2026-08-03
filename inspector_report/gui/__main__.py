"""GUI entry point.

A windowed frozen application has sys.stdout is None, so any stray write - a
library deprecation warning, a Tk callback traceback - raises AttributeError on
whichever thread produced it. The shim below makes those writes harmless.
"""

import sys


class _NullStream:
    """Absorbs writes when the process has no console."""

    def write(self, _data):
        return 0

    def flush(self):
        pass

    def isatty(self):
        return False


def install_stream_shim():
    """Give the process usable stdout/stderr objects if it has none."""
    if sys.stdout is None:
        sys.stdout = _NullStream()
    if sys.stderr is None:
        sys.stderr = _NullStream()


def selftest():
    """Construct and destroy a Tk root, then exit.

    The build pipeline runs the frozen binary with --selftest: a bundle missing
    its Tcl/Tk runtime builds cleanly and only fails when a user double-clicks
    it, which is exactly the failure CI should catch instead.
    """
    import tkinter

    root = tkinter.Tk()
    root.withdraw()
    root.update_idletasks()
    root.destroy()
    return 0


def main(argv=None):
    install_stream_shim()
    argv = sys.argv[1:] if argv is None else argv
    if "--selftest" in argv:
        return selftest()
    from .app import main as app_main
    return app_main(argv)


if __name__ == "__main__":
    sys.exit(main())
