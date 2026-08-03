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


def _write_failure_log(message):
    """Best-effort duplicate of a selftest failure onto disk, beside the exe.

    install_stream_shim() runs before selftest() in main() (see below), so in
    a frozen build sys.stderr may be the null-stream shim - the write() below
    still "succeeds" but nothing is ever seen. Worse, a GUI-subsystem binary
    invoked in a way that doesn't wait for it (see .gitlab-ci.yml's
    build:windows job) never gives anyone a chance to read stderr at all. A
    file beside the executable survives after the process exits, so an
    operator - or CI, which prints this file on a non-zero exit code - can
    see why --selftest failed. Falls back to the temp directory when the exe's
    own directory isn't writable (e.g. an unfrozen `python gui.py --selftest`
    run from a read-only install of Python).
    """
    import os
    import tempfile

    exe_dir = os.path.dirname(os.path.abspath(sys.executable))
    for directory in (exe_dir, tempfile.gettempdir()):
        path = os.path.join(directory, "selftest-failure.log")
        try:
            with open(path, "a", encoding="utf-8") as f:
                f.write(message)
            return path
        except OSError:
            continue
    return None


def _fail(message):
    """Report a selftest failure to stderr and to selftest-failure.log."""
    sys.stderr.write(message)
    _write_failure_log(message)
    return 1


def selftest():
    """Verify this build can do the three things a user needs it to do.

    A frozen bundle can be missing a Tcl/Tk runtime, a botocore data file, or
    the openpyxl writer module and still build cleanly - each failing only when
    a user reaches that feature. This is the build pipeline's only check on the
    binary, so it touches all three rather than only the window.
    """
    import os
    import shutil
    import tempfile

    # 1. Excel writing - proves this build can actually produce a report, not
    #    just import the libraries that produce one.
    directory = tempfile.mkdtemp(prefix="inspector-selftest-")
    try:
        from datetime import datetime, timezone

        from .. import excel, processing

        finding = {
            "repo": "selftest",
            "severity": "HIGH",
            "title": "selftest",
            "remediation": "",
            "first_observed": datetime(2026, 1, 1, tzinfo=timezone.utc),
            "age_days": 1,
            "age_bucket": "< 30 days",
            "vulnerability_id": "CVE-0000-0000",
        }
        findings = [finding]
        path = os.path.join(directory, "selftest.xlsx")
        excel.write_report(
            path,
            processing.build_severity_summary(findings),
            processing.build_repo_summary(findings),
            processing.build_repo_findings(findings),
        )
    except Exception as exc:
        return _fail("selftest failed: cannot write a workbook: {}\n".format(exc))
    finally:
        shutil.rmtree(directory, ignore_errors=True)

    # 2. AWS client construction - proves botocore's bundled service models
    #    resolve for the clients this app actually uses. No network call.
    try:
        from .. import awsapi
        from ..credentials import Credentials

        session = awsapi.make_session(
            Credentials("AKIASELFTEST", "selftest-secret", "", "us-east-1")
        )
        session.client("inspector2")
        session.client("ecr")
        session.client("sts")
    except Exception as exc:
        return _fail("selftest failed: cannot build AWS clients: {}\n".format(exc))

    # 3. Tk - proves the Tcl/Tk runtime shipped with this build. A build server
    #    with no interactive desktop session cannot open a display, which says
    #    nothing about the bundle - so a missing or broken Tcl/Tk is a failure,
    #    while an unavailable display is only a warning.
    try:
        import tkinter
    except Exception as exc:
        return _fail("selftest failed: Tk is not in this build: {}\n".format(exc))

    try:
        root = tkinter.Tk()
        root.withdraw()
        root.update_idletasks()
        root.destroy()
    except tkinter.TclError as exc:
        sys.stderr.write(
            "selftest: Tk is present but no display is available ({}); "
            "skipping the window check.\n".format(exc)
        )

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
