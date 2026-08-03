# GitLab runners

`.gitlab-ci.yml` targets three runner tags. Two must exist before the pipeline
is enabled; the third does not exist yet and is documented for when it does.

## `docker`

- **Executor:** docker.
- **Used by:** `test:linux`, `check:invariants`, `check:version`, `checksums`,
  `publish:windows`, `release`.
- **What must be installed:** nothing beyond the executor itself — every job
  that uses this tag pins its own `image:` (`python:3.11` or
  `registry.gitlab.com/gitlab-org/release-cli:latest`), so the runner just
  needs to be able to pull those images.
- **Verify:** the runner is registered and picking up jobs
  (`Settings > CI/CD > Runners` in the project, or `gitlab-runner verify` on
  the runner host).

**Verify this runner exists before enabling the pipeline.** Every job above uses
this tag, but not every pipeline runs all of them - a missing runner's actual
effect depends on which pipeline type is running:

| Pipeline type | Jobs that sit pending without this runner |
|---|---|
| Merge request | `test:linux`, `check:invariants` |
| Branch push (no open MR) | `test:linux`, `check:invariants` |
| Default branch push | `test:linux`, `check:invariants`, `checksums` |
| Tag push | `test:linux`, `check:invariants`, `check:version`, `checksums`, `publish:windows`, `release` |

`test:linux` and `check:invariants` have no `rules:` restricting them, so they run -
and block - on every pipeline type. `check:version`, `publish:windows`, and `release`
are gated to `if: $CI_COMMIT_TAG` (see `.gitlab-ci.yml`), so they never even start on
a merge request; a missing runner only blocks them when a tag is pushed. `checksums`
additionally runs on default-branch pushes (it shares `build:windows`'s rules, which
also include `$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH`), but not on a merge request or
an ordinary branch push either.

### Generic Package Registry must be enabled

`publish:windows` uploads the Windows `.exe` and `SHA256SUMS.txt` to the
project's Generic Package Registry using `CI_JOB_TOKEN` (Settings > General >
Visibility, project features, permissions > Packages). The `release` job then
links to those uploaded files rather than to the job's own (expiring) CI
artifacts, because `expire_in: 30 days` on job artifacts would otherwise make
even a freshly-created release's assets disappear within a month.

If the Generic Package Registry is disabled on this instance, `publish:windows`
fails with an HTTP 404 on the first upload, and `release` never runs (it
`needs: [publish:windows]`) — so a tag pipeline goes red at the package stage
instead of silently shipping a release with no attached binary. Enable the
package registry before pushing the first release tag.

`scripts/publish-macos.sh` has the same Generic Package Registry dependency
for the macOS asset, and already has its own documented fallback for a 404:
it prints the alternative upload path (`POST /uploads`, then attach the
returned URL as an asset link) instead of failing silently.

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

## Migrating to GitLab

The one-time checklist for standing this project up on a GitLab instance for the
first time. Order matters: confirming the runners resolve **before** enabling the
pipeline is what stops a merge request from blocking forever on a job that has
nowhere to run (see the `docker` runner table above).

1. **Create the GitLab project.**
2. **Add GitLab as a remote** (keep the existing remote, if any, and add this one
   alongside it rather than replacing it): `git remote add gitlab <url>`.
3. **Push all branches and tags:** `git push gitlab --all && git push gitlab --tags`.
4. **Confirm the `docker` and `windows` runner tags resolve** before doing anything
   else below - register them if they don't (see the `docker` and `windows` sections
   above for what each needs installed), and verify with `Settings > CI/CD > Runners`
   or `gitlab-runner verify` on each runner host. Skipping this step is exactly what
   leaves a pipeline's jobs sitting pending forever once it's enabled.
5. **Enable the Package Registry** (`Settings > General > Visibility, project
   features, permissions > Packages`) - `publish:windows` and `scripts/publish-macos.sh`
   both depend on it (see "Generic Package Registry must be enabled" above); without
   it, a tag pipeline goes red at the package stage instead of silently shipping a
   release with no attached binary.
6. **Run a trial pipeline on a branch** (a normal push, not yet the default branch)
   and confirm `test:linux` and `check:invariants` go green, before trusting the
   pipeline with real work.
7. **Enable the pipeline on the default branch** once step 6 is green - this is what
   first triggers `build:windows` and `checksums` on every push to it (see the
   `docker` runner table above for exactly which jobs run on which pipeline type).

## Enabling macOS builds later

1. Register a shell-executor runner tagged `macos` meeting the requirements
   above, and confirm `python3 -c "import tkinter"` succeeds on it.
2. Uncomment the `build:macos` job in `.gitlab-ci.yml`.
3. Update the `release` job's `--description` text in `.gitlab-ci.yml` — it
   currently says "macOS is built locally and attached with
   scripts/publish-macos.sh," which becomes wrong once CI builds it too.
   Either point at a new `publish:macos` job that mirrors `publish:windows`
   (upload to the Generic Package Registry, then add its `--assets-link`
   here), or otherwise adjust the wording so releases stop telling users a
   manual step is still required.
4. Remove the manual macOS step from the release process documented in
   `README.md`'s "Releasing" section, since CI now produces that artifact
   too.
