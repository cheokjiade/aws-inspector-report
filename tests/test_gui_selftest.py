"""Verify the frozen-binary selftest passes in-process.

The build pipeline's only automated check on the packaged binary is
`--selftest`, so this test exercises the same three stages a CI runner would:
the Excel stage proves a workbook can actually be written by this build, the
AWS stage proves botocore's bundled service models resolve, and the Tk stage
proves the Tcl/Tk runtime shipped.

The Tk step degrades to a warning when no display is available, so this test
does not require one and can run headless in CI.
"""

import os
import sys
import tempfile

from inspector_report.gui.__main__ import selftest


def test_selftest_passes():
    assert selftest() == 0


def _break_workbook_writing(monkeypatch):
    def _raise(*_args, **_kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr("inspector_report.excel.write_report", _raise)


def test_forced_failure_writes_a_log_file_beside_the_executable(tmp_path, monkeypatch, capsys):
    """A frozen GUI-subsystem build has no console for the stderr write in
    selftest() to land in (and .gitlab-ci.yml's build:windows job cannot even
    wait for a windowed process without the fix for that - see the
    Start-Process change there), so selftest() must also leave a file an
    operator or CI can read after the process has already exited."""
    fake_exe = tmp_path / "InspectorReport.exe"
    fake_exe.write_bytes(b"")
    monkeypatch.setattr(sys, "executable", str(fake_exe))
    _break_workbook_writing(monkeypatch)

    result = selftest()

    assert result == 1
    log_path = tmp_path / "selftest-failure.log"
    assert log_path.exists()
    content = log_path.read_text(encoding="utf-8")
    assert "cannot write a workbook" in content
    assert "boom" in content
    # Still written to stderr too - CI and an interactive run both benefit.
    assert "boom" in capsys.readouterr().err


def test_forced_failure_falls_back_to_the_temp_directory(tmp_path, monkeypatch):
    """When the executable's own directory cannot be written to (e.g. an
    unfrozen run from a read-only Python install), the log must still land
    somewhere findable rather than being silently dropped."""
    unwritable_exe = tmp_path / "does-not-exist" / "InspectorReport.exe"
    monkeypatch.setattr(sys, "executable", str(unwritable_exe))
    _break_workbook_writing(monkeypatch)

    result = selftest()

    assert result == 1
    fallback_log = os.path.join(tempfile.gettempdir(), "selftest-failure.log")
    assert os.path.exists(fallback_log)
    with open(fallback_log, encoding="utf-8") as f:
        assert "cannot write a workbook" in f.read()
    os.remove(fallback_log)
