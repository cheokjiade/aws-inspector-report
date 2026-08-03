# Packaging, GitLab CI and Agent Guidance Implementation Plan (Plan 3 of 3)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship the tool as an unsigned Windows executable built by GitLab CI and a macOS app built locally and attached to the same release, and leave the repository navigable by agents.

**Architecture:** One PyInstaller spec drives both platforms. The pipeline builds Windows on a self-managed runner; the macOS job ships commented out because no Mac runner exists, and two scripts build and publish the Mac artifact from a developer's machine instead. Documentation lands last, describing what was actually built.

**Tech Stack:** PyInstaller, GitLab CI (self-managed runners), bash and PowerShell.

**Spec:** `docs/superpowers/specs/2026-08-03-inspector-report-gui-design.md` — sections: Packaging, GitLab CI, macOS builds without a runner, Repository migration, Agent-driven development.

**Prerequisite:** Plans 1 and 2 are complete on this branch. `python gui.py` launches the app; `python -m inspector_report.gui --selftest` exits 0; `python report.py` runs the CLI; 329 tests pass.

## Global Constraints

- Python 3.8+ compatible; no new *runtime* dependencies. PyInstaller is a build-time dependency only, pinned in `requirements-build.txt`, never in `requirements.txt`.
- The version is single-sourced from `inspector_report.__version__` (currently `1.0.0`). Nothing else may hard-code it.
- Artifacts are unsigned. No certificates, no CI/CD variables, no secrets in the pipeline.
- `build:macos` ships **commented out**, complete and adjacent to `build:windows`, with a comment stating how to enable it.
- The `checksums` and `release` jobs must not assume a macOS artifact exists.
- Every task ends with `python -m pytest tests/ -q` green. Baseline entering this plan: **329 passed**.
- Commit after every task using Conventional Commits.

## Carried forward

Two `docs/SPEC.md` self-contradictions were parked by Plan 1's final review and are fixed in Task 4:
- The atomic-write rationale (SPEC.md around line 58) claims a half-written `-latest.xlsx` would read "as a legitimate report with zero entries", contradicting the `history-unreadable` handling documented later in the same file.
- The `get_account_id` row claims a fatal `RunResult` and CLI exit 1, contradicting the neighbouring row describing `allow_unknown_account`.

---

## File Structure

| File | Responsibility |
|---|---|
| `packaging/inspector-report.spec` | PyInstaller spec for both platforms |
| `requirements-build.txt` | Pinned build-time dependencies |
| `.gitlab-ci.yml` | test → build → package → release |
| `.gitattributes` | Line-ending normalisation |
| `scripts/build-macos.sh` | Build the `.app` on a developer Mac |
| `scripts/publish-macos.sh` | Upload it and attach it to the GitLab release |
| `docs/RUNNERS.md` | What each runner must have installed |
| `docs/ARCHITECTURE.md` | Module map and data flow |
| `AGENTS.md` | Canonical agent guide |
| `CLAUDE.md` | Short pointer to AGENTS.md (currently wrong: claims no source exists) |
| `.claude/skills/release/SKILL.md` | The release ritual |

---

### Task 1: PyInstaller spec and a working local Windows build

**Files:**
- Create: `packaging/inspector-report.spec`, `requirements-build.txt`
- Modify: `.gitignore`

**Interfaces:**
- Produces: a `dist/InspectorReport.exe` (Windows) or `dist/InspectorReport.app` (macOS) from `pyinstaller packaging/inspector-report.spec`, named with `inspector_report.__version__`.

- [ ] **Step 1: Pin the build dependencies**

Create `requirements-build.txt`:

```
# Build-time only. Never install this in a runtime environment.
pyinstaller==6.11.1
```

- [ ] **Step 2: Write the spec**

Create `packaging/inspector-report.spec`. PyInstaller executes a spec as Python with `SPECPATH` set, so the repository root is one level up:

```python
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
```

- [ ] **Step 3: Ignore build output**

Add to `.gitignore`:

```
build/
dist/
*.spec.bak
```

- [ ] **Step 4: Build it**

```bash
python -m venv .buildvenv
.buildvenv/Scripts/pip install -r requirements.txt -r requirements-build.txt
.buildvenv/Scripts/pyinstaller --clean --noconfirm packaging/inspector-report.spec
```

Expected: `dist/InspectorReport.exe` exists.

- [ ] **Step 5: Verify the frozen binary actually starts**

Run: `dist/InspectorReport.exe --selftest`
Expected: exit code 0, no window, no output. Check with `echo $?` (bash) or `$LASTEXITCODE` (PowerShell).

This is the check the pipeline will run. A bundle missing its Tcl/Tk runtime builds cleanly and fails only when a user double-clicks it, so an exit code here is worth more than a successful build.

- [ ] **Step 6: Launch it once by hand**

Run: `dist/InspectorReport.exe`
Confirm the window opens, add an environment, then close it. Note what you saw in your report — this is the first time the app runs outside a Python checkout.

- [ ] **Step 7: Record the artifact size and commit**

Note the size of `dist/InspectorReport.exe` in your report (expect roughly 30-60 MB with boto3 bundled).

```bash
git add packaging/inspector-report.spec requirements-build.txt .gitignore
git commit -m "build: add PyInstaller spec for the desktop application"
```

---

### Task 2: The GitLab pipeline, runner docs and line-ending normalisation

**Files:**
- Create: `.gitlab-ci.yml`, `.gitattributes`, `docs/RUNNERS.md`
- Modify: `.gitignore`

- [ ] **Step 1: Write `.gitattributes` and normalise**

```
* text=auto
*.py text eol=lf
*.sh text eol=lf
*.yml text eol=lf
*.md text eol=lf
*.bat text eol=crlf
*.xlsx binary
```

Then, as its own commit so the renormalisation does not pollute later diffs:

```bash
git add .gitattributes
git commit -m "chore: add .gitattributes"
git add --renormalize .
git commit -m "chore: renormalise line endings"
```

If `git add --renormalize .` stages nothing, say so in your report and skip the second commit.

- [ ] **Step 2: Write `.gitlab-ci.yml`**

```yaml
# Pipeline for aws-inspector-report.
#
# Runner tags this expects:
#   docker  - a docker-executor runner for tests, checksums and releases
#   windows - a shell-executor runner (PowerShell) with python.org Python 3.11+
#
# There is no macOS runner on this instance, so build:macos below is commented
# out. Mac binaries are built locally with scripts/build-macos.sh and attached
# to the release with scripts/publish-macos.sh. To enable CI builds instead:
# register a runner tagged "macos" per docs/RUNNERS.md, then uncomment the job.

stages:
  - test
  - build
  - package
  - release

variables:
  PIP_CACHE_DIR: "$CI_PROJECT_DIR/.cache/pip"

cache:
  key:
    files:
      - requirements.txt
      - requirements-build.txt
  paths:
    - .cache/pip

test:linux:
  stage: test
  tags: [docker]
  image: python:3.11
  script:
    - pip install -r requirements.txt -r requirements-dev.txt
    - python -m pytest tests/ -q --junitxml=report.xml
  artifacts:
    when: always
    reports:
      junit: report.xml
    expire_in: 30 days

check:version:
  stage: test
  tags: [docker]
  image: python:3.11
  rules:
    - if: $CI_COMMIT_TAG
  script:
    # Fail before anything is built or attached, not after.
    - VERSION=$(python -c "import inspector_report; print(inspector_report.__version__)")
    - echo "tag=$CI_COMMIT_TAG version=$VERSION"
    - test "$CI_COMMIT_TAG" = "v$VERSION"

build:windows:
  stage: build
  tags: [windows]
  rules:
    - if: $CI_COMMIT_TAG
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  script:
    # A shell executor keeps state between jobs, so the venv is always fresh -
    # a reused one silently carries yesterday's dependencies.
    - if (Test-Path .buildvenv) { Remove-Item -Recurse -Force .buildvenv }
    - python -m venv .buildvenv
    - .buildvenv\Scripts\python.exe -m pip install --upgrade pip
    - .buildvenv\Scripts\pip.exe install -r requirements.txt -r requirements-build.txt
    - .buildvenv\Scripts\pyinstaller.exe --clean --noconfirm packaging\inspector-report.spec
    # A bundle missing its Tcl/Tk runtime builds cleanly and fails only when a
    # user double-clicks it. Catch that here.
    - dist\InspectorReport.exe --selftest
    - $version = .buildvenv\Scripts\python.exe -c "import inspector_report; print(inspector_report.__version__)"
    - New-Item -ItemType Directory -Force artifacts | Out-Null
    - Copy-Item dist\InspectorReport.exe "artifacts\InspectorReport-$version-windows-x64.exe"
  artifacts:
    paths:
      - artifacts/
    expire_in: 30 days

# build:macos:
#   stage: build
#   tags: [macos]
#   rules:
#     - if: $CI_COMMIT_TAG
#     - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
#   script:
#     - rm -rf .buildvenv
#     - python3 -m venv .buildvenv
#     - .buildvenv/bin/pip install --upgrade pip
#     - .buildvenv/bin/pip install -r requirements.txt -r requirements-build.txt
#     # Homebrew Python without python-tk builds a bundle that cannot start.
#     - .buildvenv/bin/python -c "import tkinter"
#     - .buildvenv/bin/pyinstaller --clean --noconfirm packaging/inspector-report.spec
#     - dist/InspectorReport.app/Contents/MacOS/InspectorReport --selftest
#     - VERSION=$(.buildvenv/bin/python -c "import inspector_report; print(inspector_report.__version__)")
#     - ARCH=$(.buildvenv/bin/python -c "import platform; print(platform.machine())")
#     - mkdir -p artifacts
#     # ditto, not zip: zip corrupts the symlinks inside an .app bundle.
#     - ditto -c -k --keepParent dist/InspectorReport.app "artifacts/InspectorReport-$VERSION-macos-$ARCH.zip"
#   artifacts:
#     paths:
#       - artifacts/
#     expire_in: 30 days

checksums:
  stage: package
  tags: [docker]
  image: python:3.11
  rules:
    - if: $CI_COMMIT_TAG
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  script:
    # Whatever the pipeline actually produced - there may be no macOS artifact.
    - cd artifacts
    - sha256sum * > SHA256SUMS.txt
    - cat SHA256SUMS.txt
  artifacts:
    paths:
      - artifacts/
    expire_in: 30 days

release:
  stage: release
  tags: [docker]
  image: registry.gitlab.com/gitlab-org/release-cli:latest
  rules:
    - if: $CI_COMMIT_TAG
  script:
    - echo "Releasing $CI_COMMIT_TAG"
  release:
    tag_name: $CI_COMMIT_TAG
    name: "Inspector Report $CI_COMMIT_TAG"
    description: |
      Attached platforms: Windows (built by CI).
      macOS is built locally and attached with scripts/publish-macos.sh -
      if no macOS asset is listed below, it has not been published yet.
```

- [ ] **Step 3: Validate the YAML**

Run: `python -c "import yaml,sys; yaml.safe_load(open('.gitlab-ci.yml')); print('valid')"`
Expected: `valid`. If PyYAML is not installed, `pip install pyyaml` into a scratch venv rather than adding it to any requirements file.

- [ ] **Step 4: Write `docs/RUNNERS.md`**

Cover, for each runner: the tag, the executor type, what must be installed, and how to verify it. Include:

- **`docker`** — docker executor. Used by `test:linux`, `check:version`, `checksums`, `release`. **Verify this runner exists before enabling the pipeline**: without it those jobs sit pending forever and every merge request blocks.
- **`windows`** — shell executor running PowerShell; python.org Python 3.11+ (the installer includes Tcl/Tk); git. Verify with `python -c "import tkinter"` on the runner.
- **`macos`** *(not currently registered)* — shell executor; python.org Python 3.11+ **or** Homebrew Python plus `brew install python-tk`; Xcode command-line tools; git. Until it exists, Mac builds are produced by `scripts/build-macos.sh`.

Add a short "Enabling macOS builds later" section: register the runner, uncomment `build:macos` in `.gitlab-ci.yml`, and remove the manual step from the README's release checklist.

- [ ] **Step 5: Tidy `.gitignore`**

Add `aws-inspector-report.zip` and `*.html` at the repository root (there is a stray generated report there), keeping the existing entries.

- [ ] **Step 6: Confirm nothing broke and commit**

Run: `python -m pytest tests/ -q`
Expected: 329 passed

```bash
git add .gitlab-ci.yml docs/RUNNERS.md .gitignore
git commit -m "ci: add GitLab pipeline with the macOS job disabled"
```

---

### Task 3: macOS build and publish scripts

**Files:**
- Create: `scripts/build-macos.sh`, `scripts/publish-macos.sh`
- Modify: `README.md`

These run on a developer's Mac. They cannot be executed on the Windows development machine, so correctness here comes from careful writing and from `bash -n` syntax checks plus `shellcheck` if available.

- [ ] **Step 1: Write `scripts/build-macos.sh`**

```bash
#!/usr/bin/env bash
# Build the macOS application bundle.
#
# PyInstaller cannot cross-compile, and this GitLab instance has no macOS
# runner, so the Mac artifact is built here and attached to the release by
# scripts/publish-macos.sh.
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
```

- [ ] **Step 2: Write `scripts/publish-macos.sh`**

```bash
#!/usr/bin/env bash
# Upload the locally-built macOS bundle and attach it to a GitLab release.
#
# A GitLab release is metadata plus a list of asset links, so this is two
# steps: upload the file somewhere addressable (the project's Generic Package
# Registry), then attach a link to the release. The release is created if the
# tag pipeline has not made it yet, so the order of the two builds does not
# matter.
set -euo pipefail

cd "$(dirname "$0")/.."

TAG="${1:-}"
if [[ -z "$TAG" ]]; then
    echo "usage: $0 <tag>   (e.g. $0 v1.0.0)" >&2
    exit 1
fi

: "${GITLAB_TOKEN:?Set GITLAB_TOKEN to a personal access token with the api scope}"
GITLAB_HOST="${GITLAB_HOST:-https://gitlab.com}"
PROJECT_PATH="${GITLAB_PROJECT:?Set GITLAB_PROJECT to the project path, e.g. team/aws-inspector-report}"
PROJECT=$(python3 -c "import urllib.parse,os;print(urllib.parse.quote(os.environ['GITLAB_PROJECT'],safe=''))")

VERSION=$(python3 -c "import inspector_report; print(inspector_report.__version__)")
if [[ "$TAG" != "v$VERSION" ]]; then
    # A locally-built artifact bypasses CI's check:version job entirely, so the
    # same guard has to be repeated here.
    echo "Tag $TAG does not match inspector_report.__version__ ($VERSION)." >&2
    exit 1
fi

shopt -s nullglob
ZIPS=(dist/InspectorReport-"${VERSION}"-macos-*.zip)
if [[ ${#ZIPS[@]} -eq 0 ]]; then
    echo "No dist/InspectorReport-${VERSION}-macos-*.zip found. Run ./scripts/build-macos.sh first." >&2
    exit 1
fi

API="$GITLAB_HOST/api/v4/projects/$PROJECT"
PACKAGE="inspector-report"

upload() {
    local file="$1" name
    name=$(basename "$file")
    local url="$API/packages/generic/$PACKAGE/$VERSION/$name"
    local status
    status=$(curl --silent --show-error --output /tmp/publish-macos-body \
        --write-out "%{http_code}" --request PUT \
        --header "PRIVATE-TOKEN: $GITLAB_TOKEN" --upload-file "$file" "$url")
    if [[ "$status" == "404" ]]; then
        echo "The Generic Package Registry rejected the upload (404)." >&2
        echo "It may be disabled on this instance; enable it, or upload via" >&2
        echo "POST $API/uploads and attach the returned URL as an asset link." >&2
        exit 1
    fi
    if [[ "$status" != "200" && "$status" != "201" ]]; then
        echo "Upload of $name failed with HTTP $status:" >&2
        cat /tmp/publish-macos-body >&2
        exit 1
    fi
    echo "$url"
}

# Create the release if the tag pipeline has not yet.
release_status=$(curl --silent --output /dev/null --write-out "%{http_code}" \
    --header "PRIVATE-TOKEN: $GITLAB_TOKEN" "$API/releases/$TAG")
if [[ "$release_status" == "404" ]]; then
    curl --silent --show-error --fail --request POST \
        --header "PRIVATE-TOKEN: $GITLAB_TOKEN" \
        --data "tag_name=$TAG" --data "name=Inspector Report $TAG" \
        --data "description=Attached platforms: macOS (built locally)." \
        "$API/releases" > /dev/null
    echo "Created release $TAG"
fi

for zip in "${ZIPS[@]}"; do
    for file in "$zip" "$zip.sha256"; do
        [[ -f "$file" ]] || continue
        name=$(basename "$file")
        link=$(upload "$file")
        # Re-running for the same tag replaces rather than duplicates.
        existing=$(curl --silent --header "PRIVATE-TOKEN: $GITLAB_TOKEN" \
            "$API/releases/$TAG/assets/links" \
            | python3 -c "import json,sys;print(next((str(l['id']) for l in json.load(sys.stdin) if l['name']=='$name'), ''))")
        if [[ -n "$existing" ]]; then
            curl --silent --show-error --fail --request DELETE \
                --header "PRIVATE-TOKEN: $GITLAB_TOKEN" \
                "$API/releases/$TAG/assets/links/$existing" > /dev/null
        fi
        curl --silent --show-error --fail --request POST \
            --header "PRIVATE-TOKEN: $GITLAB_TOKEN" \
            --data "name=$name" --data "url=$link" --data "link_type=package" \
            "$API/releases/$TAG/assets/links" > /dev/null
        echo "Attached $name"
    done
done

echo "Done. See $GITLAB_HOST/$PROJECT_PATH/-/releases/$TAG"
```

- [ ] **Step 3: Make them executable and syntax-check**

```bash
chmod +x scripts/build-macos.sh scripts/publish-macos.sh
bash -n scripts/build-macos.sh
bash -n scripts/publish-macos.sh
```

Both must produce no output. If `shellcheck` is available, run it and fix anything it reports at warning level or above; note in your report whether it was available.

- [ ] **Step 4: Document releasing in `README.md`**

Add a `## Releasing` section after the desktop-application section:

````markdown
## Releasing

Versions live in one place: `inspector_report/__init__.py`.

1. Bump `__version__`, commit, and tag: `git tag v1.2.0 && git push --tags`
2. The pipeline runs the tests, checks the tag matches `__version__`, builds
   `InspectorReport-1.2.0-windows-x64.exe`, and creates the GitLab release.
3. On a Mac, build and attach the macOS bundle:

   ```bash
   ./scripts/build-macos.sh
   GITLAB_PROJECT=team/aws-inspector-report GITLAB_TOKEN=<pat-with-api-scope> \
     ./scripts/publish-macos.sh v1.2.0
   ```

The macOS step is manual because this GitLab instance has no macOS runner
(see `docs/RUNNERS.md`). The architecture of the Mac binary is whatever the
building machine is: an x86_64 build also runs on Apple Silicon under Rosetta,
while an arm64 build does not run on Intel Macs at all.

### First run on a user's machine

Both artifacts are unsigned:

- **Windows** — SmartScreen shows "Windows protected your PC". Choose
  **More info → Run anyway**.
- **macOS** — Gatekeeper blocks it. Open **System Settings → Privacy &
  Security**, find the blocked app, and choose **Open Anyway**. (The older
  right-click → Open gesture no longer works for unsigned apps on macOS 15.)
  From a terminal: `xattr -dr com.apple.quarantine InspectorReport.app`
````

- [ ] **Step 5: Commit**

```bash
git add scripts/build-macos.sh scripts/publish-macos.sh README.md
git commit -m "build: add macOS build and release-publish scripts"
```

---

### Task 4: Agent guidance and the documentation pass

**Files:**
- Create: `AGENTS.md`, `docs/ARCHITECTURE.md`, `.claude/skills/release/SKILL.md`
- Rewrite: `CLAUDE.md`
- Modify: `docs/SPEC.md`, `README.md`

- [ ] **Step 1: Fix the two parked `docs/SPEC.md` contradictions**

- The atomic-write rationale claims a truncated `-latest.xlsx` would be read "as a legitimate report with zero entries". That is no longer true: an unopenable file raises `history-unreadable` and is skipped. Rewrite the rationale to say what the guarantee actually is — a partially written file never replaces a valid one, so history reads either the previous report or nothing.
- The `sts:GetCallerIdentity` row claims the runner returns a fatal `RunResult` and the CLI exits 1, contradicting the row describing `allow_unknown_account`. Correct it: the CLI sets `allow_unknown_account=True` and continues with account `"unknown"` after recording an issue; a caller that does not set it (the GUI) gets a fatal `RunResult` and writes nothing.

Read the surrounding rows before editing so the corrections match the file's voice.

- [ ] **Step 2: Write `docs/ARCHITECTURE.md`**

Cover: the data flow (`RunConfig → runner.run → RunResult`, events, issues), the module table with one line each, the GUI layering rule (state/worker/redact are Tk-free and tested; widgets hold no logic), and the invariants an agent must not break:

1. All generated names come from `naming.py`.
2. Only `awsapi.py` imports boto3; every function takes an explicit session.
3. No `print()` outside `cli.py`.
4. Credentials are never persisted, logged, or placed in a repr.
5. The Excel writer and the history reader must agree on sheet names — they share `naming.derive_sheet_name` for exactly this reason.
6. Failures before any findings exist are fatal; everything after degrades with a recorded `Issue`; an issue that changes which findings appear sets `history_safe=False`.

Include the module table with current line counts so a reader can judge size at a glance (`wc -l inspector_report/*.py inspector_report/gui/*.py`).

- [ ] **Step 3: Write `AGENTS.md`**

The canonical agent guide. Sections, kept short and specific:

- **What this is** — one paragraph.
- **Commands** — run the CLI, run the GUI, run the tests, run one test file, build the binary, the `--selftest` check.
- **Layout** — point at `docs/ARCHITECTURE.md` rather than duplicating it.
- **Conventions** — Python 3.8 compatibility, Conventional Commits, no new runtime dependencies, tests live in `tests/` and mirror module names.
- **Invariants** — the six from `docs/ARCHITECTURE.md`, stated as rules with a one-line reason each. An agent that breaks one silently breaks a report.
- **Where things go** — a short table: a new report column → `excel.py` + `history.py` (both, or history breaks) + `docs/SPEC.md`; a new CLI flag → `cli.py` + `runner.RunConfig` + README; a new GUI decision → `gui/state.py` (never a widget module); a new AWS call → `awsapi.py` only.
- **Gotchas** — the ones that cost time in this codebase: sheet names are truncated to 31 characters and sanitised, so the writer and reader must move together; report filenames are parsed back as local time; `Credentials` is frozen with `repr=False` on the secrets; the GUI worker must never touch a widget.

- [ ] **Step 4: Rewrite `CLAUDE.md`**

It currently claims "No source code has been committed yet", which is wrong and actively misleading. Replace the whole file with a short pointer:

```markdown
# CLAUDE.md

This project's agent guidance lives in [AGENTS.md](AGENTS.md) — read that first.

Architecture and invariants: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
What the tool does, precisely: [docs/SPEC.md](docs/SPEC.md).
```

Keep the file's original "Initial Instructions" section **only if** it still describes something true; the report structure it describes is now documented properly in `docs/SPEC.md`, so prefer deleting it and say so in your report.

- [ ] **Step 5: Write the release skill**

`.claude/skills/release/SKILL.md` with frontmatter:

```markdown
---
name: release
description: Use when cutting a release of aws-inspector-report - bumps the version, tags, verifies the pipeline, and publishes the macOS artifact
---
```

Body: the ordered ritual, with the reason each step exists.

1. Confirm the working tree is clean and the suite is green.
2. Bump `__version__` in `inspector_report/__init__.py` — the single source; `check:version` fails the pipeline if the tag disagrees.
3. Commit as `chore: release vX.Y.Z`, tag `vX.Y.Z`, push both.
4. Watch the pipeline: `test:linux`, `check:version`, `build:windows`, `checksums`, `release`.
5. On a Mac, `./scripts/build-macos.sh` then `./scripts/publish-macos.sh vX.Y.Z`.
6. Verify the release page lists both artifacts and `SHA256SUMS.txt`.

Include the failure modes worth knowing: a mismatched tag fails in the test stage before anything is built; a missing `docker` runner leaves jobs pending rather than failing; the macOS step is manual and a release with no macOS asset is a release nobody published one for.

- [ ] **Step 6: Cross-check every command in the new docs**

Run each command that appears in `AGENTS.md` and confirm it works as documented. A guide that lists a command with a typo is worse than no guide. List each command and its result in your report.

- [ ] **Step 7: Commit**

```bash
git add AGENTS.md CLAUDE.md docs/ARCHITECTURE.md docs/SPEC.md .claude/skills/release/SKILL.md
git commit -m "docs: add agent guidance and correct the specification"
```

---

## Verification

- [ ] `python -m pytest tests/ -q` — 329 passed
- [ ] `python -c "import yaml; yaml.safe_load(open('.gitlab-ci.yml'))"` — no error
- [ ] `bash -n scripts/build-macos.sh && bash -n scripts/publish-macos.sh` — no output
- [ ] `dist/InspectorReport.exe --selftest` — exit 0
- [ ] `grep -rn "1\.0\.0" --include="*.py" --include="*.yml" --include="*.sh" . | grep -v inspector_report/__init__.py` — no hard-coded version outside the single source
- [ ] `CLAUDE.md` no longer claims the project has no source code

## Hand-off (cannot be verified here)

State these plainly in the final report; they need machines this plan cannot reach:

- `build:windows` has never run on the actual runner — the spec and the `--selftest` gate are verified locally only.
- `scripts/build-macos.sh` and `scripts/publish-macos.sh` have never been executed; they are syntax-checked only.
- The pipeline has never run against a real GitLab instance, and the runner tags are assumed, not confirmed.
