"""GUI entry point.

A windowed frozen application has sys.stdout is None, so any stray write - a
library deprecation warning, a Tk callback traceback - raises AttributeError on
whichever thread produced it. The shim below makes those writes harmless.
"""

import io
import sys


class _NullStream:
    """Absorbs writes when the process has no console."""

    encoding = "utf-8"
    errors = "replace"

    def write(self, _data):
        return 0

    def flush(self):
        pass

    def isatty(self):
        return False

    def fileno(self):
        raise io.UnsupportedOperation("_NullStream has no fileno")

    def writable(self):
        return True

    def readable(self):
        return False

    def seekable(self):
        return False


def _is_usable(stream):
    """True when the stream exists and accepts a write.

    A windowed frozen build may hand us either None or a stream object whose
    write() raises; both must be replaced or a stray library write takes down
    whichever thread produced it.
    """
    if stream is None:
        return False
    try:
        stream.write("")
        stream.flush()
    except Exception:
        return False
    return True


def install_stream_shim():
    """Give the process usable stdout/stderr objects if it has none."""
    if not _is_usable(sys.stdout):
        sys.stdout = _NullStream()
    if not _is_usable(sys.stderr):
        sys.stderr = _NullStream()


def selftest():
    """Construct and destroy a Tk root, then exit.

    The build pipeline runs the frozen binary with --selftest: a bundle missing
    its Tcl/Tk runtime builds cleanly and only fails when a user double-clicks
    it, which is exactly the failure CI should catch instead.
    """
    try:
        import tkinter

        root = tkinter.Tk()
        root.withdraw()
        root.update_idletasks()
        root.destroy()
    except Exception as exc:
        sys.stderr.write("selftest failed: Tk is not usable in this build: {}\n".format(exc))
        return 1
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
