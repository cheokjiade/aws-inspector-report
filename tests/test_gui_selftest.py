"""Verify the frozen-binary selftest passes in-process.

The build pipeline's only automated check on the packaged binary is
`--selftest`, so this test exercises the same three stages a CI runner would:
the Excel stage proves a workbook can actually be written by this build, the
AWS stage proves botocore's bundled service models resolve, and the Tk stage
proves the Tcl/Tk runtime shipped.

The Tk step degrades to a warning when no display is available, so this test
does not require one and can run headless in CI.
"""

from inspector_report.gui.__main__ import selftest


def test_selftest_passes():
    assert selftest() == 0
