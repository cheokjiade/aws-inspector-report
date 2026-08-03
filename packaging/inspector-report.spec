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
    # botocore loads its service models lazily by name, so PyInstaller's static
    # analysis does not always see them.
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
