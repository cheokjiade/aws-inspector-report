# GitLab runners

`.gitlab-ci.yml` targets three runner tags. Two must exist before the pipeline
is enabled; the third does not exist yet and is documented for when it does.

## `docker`

- **Executor:** docker.
- **Used by:** `test:linux`, `check:version`, `checksums`, `release`.
- **What must be installed:** nothing beyond the executor itself — every job
  that uses this tag pins its own `image:` (`python:3.11` or
  `registry.gitlab.com/gitlab-org/release-cli:latest`), so the runner just
  needs to be able to pull those images.
- **Verify:** the runner is registered and picking up jobs
  (`Settings > CI/CD > Runners` in the project, or `gitlab-runner verify` on
  the runner host).

**Verify this runner exists before enabling the pipeline.** Without it,
`test:linux`, `check:version`, `checksums`, and `release` all sit pending
forever, and every merge request blocks on a job that never starts.

## `windows`

- **Executor:** shell, running PowerShell.
- **Used by:** `build:windows`.
- **What must be installed:**
  - python.org Python 3.11+ on `PATH` as `python` (the python.org installer
    bundles Tcl/Tk, which the build needs — a Microsoft Store or stripped-down
    Python install may not).
  - git.
- **Verify:** on the runner host, `python -c "import tkinter"` must succeed
  with no error. If it raises `ModuleNotFoundError`, the installed Python is
  missing Tcl/Tk and `build:windows` will produce a binary that builds
  cleanly but fails `--selftest` (or, if the Tk stage were ever made fatal
  unconditionally, fails to launch at all for end users).

### Why `--selftest` doesn't need an interactive session here

`InspectorReport.exe --selftest` (see `inspector_report/gui/__main__.py`)
writes a real workbook, constructs the boto3/inspector2/ecr/sts clients, and
then checks Tk. That last stage tries to construct a hidden `Tk()` root: if
it raises `TclError` because there's no display, the selftest logs a warning
to stderr and continues rather than failing. This matters specifically for
this runner, because a Windows runner registered as a service typically runs
with no interactive desktop session, so `tkinter.Tk()` may not have a display
to attach to. That degrade-to-warning behavior is intentional, not a gap —
don't "fix" it by making the Windows runner service log on interactively or
by making the Tk stage fatal. The workbook-write and AWS-client stages, which
run unconditionally and are what would actually catch a missing hidden
import, stay fatal either way.

## `macos` *(not currently registered)*

- **Executor:** shell.
- **Used by:** `build:macos`, which is present in `.gitlab-ci.yml` but
  commented out until this runner exists.
- **What must be installed:**
  - python.org Python 3.11+ (bundles Tcl/Tk), **or** Homebrew Python plus
    `brew install python-tk`.
  - Xcode command-line tools (`xcode-select --install`).
  - git.
- **Verify:** `python3 -c "import tkinter"` must succeed on the runner host,
  same reasoning as the Windows runner above.

Until this runner is registered, macOS binaries are produced by
`scripts/build-macos.sh` run manually on a developer's Mac, and published to
the GitLab release with `scripts/publish-macos.sh`.

## Enabling macOS builds later

1. Register a shell-executor runner tagged `macos` meeting the requirements
   above, and confirm `python3 -c "import tkinter"` succeeds on it.
2. Uncomment the `build:macos` job in `.gitlab-ci.yml`.
3. Remove the manual macOS step from the release process documented in
   `README.md`'s "Releasing" section, since CI now produces that artifact
   too.
