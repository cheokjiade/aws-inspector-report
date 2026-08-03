#!/usr/bin/env bash
# Build the macOS application bundle.
#
# PyInstaller cannot cross-compile, and this GitLab instance has no macOS
# runner, so the Mac artifact is built here and attached to the release by
# scripts/publish-macos.sh.
#
# `rm -rf dist` below means dist/ only ever holds the artifact from the most
# recent run of this script - publish-macos.sh's `dist/InspectorReport-*-
# macos-*.zip` glob (which is how it supports uploading either an x86_64 or
# an arm64 build) will only ever see one arch at a time, from whichever
# machine ran this script last. Building on both an Intel and an Apple
# Silicon Mac means running build.sh then publish.sh once per machine, not
# back-to-back on the same dist/.
set -euo pipefail

cd "$(dirname "$0")/.."

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "This script builds the macOS bundle and must run on macOS." >&2
    exit 1
fi

PYTHON="${PYTHON:-python3}"

# Homebrew Python without python-tk produces a bundle that builds cleanly and
# then launches to nothing. Fail here instead.
if ! "$PYTHON" -c "import tkinter" >/dev/null 2>&1; then
    echo "This Python has no tkinter. Install python-tk (brew install python-tk)" >&2
    echo "or use the python.org build, then re-run." >&2
    exit 1
fi

rm -rf .buildvenv build dist
"$PYTHON" -m venv .buildvenv
.buildvenv/bin/pip install --upgrade pip
.buildvenv/bin/pip install -r requirements.txt -r requirements-build.txt
.buildvenv/bin/pyinstaller --clean --noconfirm packaging/inspector-report.spec

APP="dist/InspectorReport.app"
test -d "$APP" || { echo "Build produced no $APP" >&2; exit 1; }

# The same gate CI applies to the Windows binary.
"$APP/Contents/MacOS/InspectorReport" --selftest

VERSION=$(.buildvenv/bin/python -c "import inspector_report; print(inspector_report.__version__)")
ARCH=$(.buildvenv/bin/python -c "import platform; print(platform.machine())")
ZIP="dist/InspectorReport-${VERSION}-macos-${ARCH}.zip"

# ditto, not zip: zip and Compress-Archive corrupt the symlinks inside a bundle.
ditto -c -k --keepParent "$APP" "$ZIP"
shasum -a 256 "$ZIP" | awk '{print $1}' > "$ZIP.sha256"

echo "Built $ZIP"
echo "  arch:     $ARCH  (x86_64 also runs on Apple Silicon via Rosetta; arm64 does not run on Intel)"
echo "  sha256:   $(cat "$ZIP.sha256")"
echo "Publish it with: ./scripts/publish-macos.sh v${VERSION}"
