"""Verify the frozen-binary selftest passes in-process.

The build pipeline's only automated check on the packaged binary is
`--selftest`, so this test exercises the same code path a CI runner would:
writing a workbook (openpyxl's writer module is imported lazily by save())
and constructing AWS clients (botocore resolves its docs module and service
models at client-construction time) - both invisible to PyInstaller's static
analysis from the gui.py entry point.

The Tk step degrades to a warning when no display is available, so this test
does not require one and can run headless in CI.
"""

from inspector_report.gui.__main__ import selftest


def test_selftest_passes():
    assert selftest() == 0
