# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for the Inspector Report desktop application.

One spec drives both platforms: a one-file executable on Windows, an .app
bundle on macOS. PyInstaller cannot cross-compile, so each platform's artifact
must be built on that platform.
"""

import os
import sys

ROOT = os.path.abspath(os.path.join(SPECPATH, ".."))
sys.path.insert(0, ROOT)

from inspector_report import __version__      # noqa: E402  (needs sys.path first)

APP_NAME = "InspectorReport"

analysis = Analysis(
    [os.path.join(ROOT, "gui.py")],
    pathex=[ROOT],
    binaries=[],
    datas=[],
    # Both modules are imported from code paths PyInstaller's static analysis
    # does not follow from this entry point: botocore.docs is imported at AWS
    # client-construction time (deep inside botocore.client), and
    # openpyxl.cell._writer is imported only when a workbook is saved.
    hiddenimports=["botocore.docs", "openpyxl.cell._writer"],
    hookspath=[],
    runtime_hooks=[],
    excludes=["pytest", "_pytest"],
    noarchive=False,
)
pyz = PYZ(analysis.pure)

if sys.platform == "darwin":
    exe = EXE(
        pyz,
        analysis.scripts,
        [],
        exclude_binaries=True,
        name=APP_NAME,
        console=False,
        argv_emulation=False,
    )
    collect = COLLECT(
        exe,
        analysis.binaries,
        analysis.datas,
        strip=False,
        upx=False,
        name=APP_NAME,
    )
    app = BUNDLE(
        collect,
        name=APP_NAME + ".app",
        bundle_identifier="com.example.inspectorreport",
        version=__version__,
        info_plist={"NSHighResolutionCapable": True},
    )
else:
    # No version_file= here, unlike the macOS BUNDLE()'s version=__version__
    # above: PyInstaller only stamps a Windows version resource from a
    # separately generated version-info .txt file, not from a plain string.
    # The .exe's Properties dialog will show no version until one is added -
    # this is a known gap, not an oversight.
    exe = EXE(
        pyz,
        analysis.scripts,
        analysis.binaries,
        analysis.datas,
        [],
        name=APP_NAME,
        console=False,
        upx=False,
    )
