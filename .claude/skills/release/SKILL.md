---
name: release
description: Use when cutting a release of aws-inspector-report - bumps the version, tags, verifies the pipeline, and publishes the macOS artifact
---

# Releasing aws-inspector-report

The ordered ritual for cutting a release. Do the steps in order — several of them
exist specifically to fail fast, before a broken build gets tagged or a release goes
out with only one platform attached.

1. **Confirm the working tree is clean and the suite is green.**
   `git status` shows nothing pending; `python -m pytest tests/ -q` passes. Tagging
   from a dirty tree or a red suite ships whatever happened to be on disk, not what
   was tested.

2. **Bump `__version__` in `inspector_report/__init__.py`.**
   This is the single source of the version — `packaging/inspector-report.spec` reads
   it for the macOS bundle version, `scripts/build-macos.sh` and
   `scripts/publish-macos.sh` read it to name the zip, and the pipeline's
   `check:version` job fails the build before anything is compiled if the git tag and
   `__version__` disagree. Bump it here and nowhere else needs editing.

3. **Commit and tag, then push both.**
   ```
   git commit -am "chore: release vX.Y.Z"
   git tag vX.Y.Z
   git push && git push --tags
   ```
   The tag is what triggers the release-shaped jobs in `.gitlab-ci.yml`
   (`check:version`, `build:windows`, `checksums`, `release` all gate on
   `$CI_COMMIT_TAG`) — pushing the commit without the tag runs tests only.

4. **Watch the pipeline: `test:linux`, `check:version`, `build:windows`, `checksums`,
   `release`.**
   In that order. `check:version` runs before `build:windows` on purpose — a
   mismatched tag fails in the test stage, before a Windows binary is ever built.
   `build:windows` runs `--selftest` on the fresh `.exe` as part of the job; a bundle
   missing its Tcl/Tk runtime fails there instead of shipping. `checksums` produces
   `SHA256SUMS.txt` from whatever `artifacts/` actually contains. `release` creates
   the GitLab release and attaches the Windows exe plus the checksums file.

5. **On a Mac, build and publish the macOS artifact.**
   ```
   ./scripts/build-macos.sh
   ./scripts/publish-macos.sh vX.Y.Z
   ```
   This step is manual because this GitLab instance has no macOS runner (see
   `docs/RUNNERS.md`). It is order-independent with respect to the pipeline: whichever
   side — the tag pipeline's `release` job or `publish-macos.sh` — creates the GitLab
   release first, the other one just adds its own asset links to the existing release
   instead of failing on a 409.

6. **Verify the release page lists both artifacts and `SHA256SUMS.txt`.**
   Nothing upstream of this step checks that both platforms actually landed on the
   same release — that's what this step is for.

## Failure modes worth knowing

- **A mismatched tag fails in the test stage, before anything is built or attached.**
  `check:version` compares `$CI_COMMIT_TAG` against `inspector_report.__version__` and
  fails immediately if they disagree, specifically so a bad tag doesn't waste a
  Windows build or partially publish a release.
- **A missing `docker` or `windows` runner leaves jobs pending, not failing.** If the
  registered runners for either tag go away, the pipeline just sits there waiting for
  a runner that will never pick up the job — check `docs/RUNNERS.md` and the project's
  `Settings > CI/CD > Runners` if a tag pipeline looks stuck rather than red.
- **The macOS step is manual, and a release with no macOS asset is a release nobody
  published one for.** Nothing in the pipeline blocks on it or reminds you it's
  missing — the GitLab release page will happily show only the Windows exe forever
  unless step 5 above actually gets run.
