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
   `build:windows` and `checksums` already run on every push to the default branch
   (see their `rules` in `.gitlab-ci.yml`), so pushing the commit without the tag
   still runs the tests and builds the Windows binary. The tag additionally triggers
   `check:version`, `publish:windows`, and `release` — those three are tag-only, and
   nothing gets version-checked, uploaded to the package registry, or turned into a
   GitLab release without one.

4. **Watch the pipeline: `test:linux`, `check:invariants`, `check:version`,
   `build:windows`, `checksums`, `publish:windows`, `release`.**
   The first three run in parallel in the test stage; the rest run in that order.
   `check:invariants` greps for a stray `print()` outside `cli.py` or a stray `boto3`
   import outside `awsapi.py` (AGENTS.md invariants 2 and 3) and fails the pipeline on
   a hit. `check:version` runs before `build:windows` on purpose — a
   mismatched tag fails in the test stage, before a Windows binary is ever built.
   `build:windows` runs `--selftest` on the fresh `.exe` as part of the job; a bundle
   missing its Tcl/Tk runtime fails there instead of shipping. `checksums` produces
   `SHA256SUMS.txt` from whatever `artifacts/` actually contains. `publish:windows`
   uploads the exe and `SHA256SUMS.txt` to the project's Generic Package Registry.
   `release` `needs: [publish:windows]` and links to those uploaded files (CI job
   artifacts expire in 30 days; the package registry doesn't) — it creates the GitLab
   release and attaches the Windows exe plus the checksums file.

5. **On a Mac, build and publish the macOS artifact.**
   `publish-macos.sh` hard-exits immediately if any of these are unset, so export all
   three first:
   ```bash
   export GITLAB_PROJECT=team/aws-inspector-report
   export GITLAB_HOST=https://gitlab.example.com   # no default - this instance is self-hosted
    export GITLAB_TOKEN=<pat-with-api-scope>
   ./scripts/build-macos.sh
   ./scripts/publish-macos.sh vX.Y.Z
   ```
   The leading space before `GITLAB_TOKEN`'s export keeps the token out of shell
   history when `HISTCONTROL=ignorespace` (bash) or `setopt HIST_IGNORE_SPACE` (zsh)
   is set.

   This step is manual because this GitLab instance has no macOS runner (see
   `docs/RUNNERS.md`). It is order-independent with respect to the pipeline, and safe
   to re-run on either side: whichever side — the tag pipeline's `release` job or
   `publish-macos.sh` — creates the GitLab release first, the other one just adds its
   own asset links to the existing release. Both sides tell a real 404 (create) apart
   from a real 200 (attach) apart from anything else (fail loudly, naming the status,
   rather than guessing), and both delete an existing link with the same name before
   re-creating it — so re-running either side after a partial failure doesn't 409/400
   instead of self-healing.

6. **Verify the release page lists all four assets: the Windows `.exe`,
   `SHA256SUMS.txt`, the macOS `.zip`, and the macOS zip's own `.sha256` file.**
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
- **A disabled Generic Package Registry fails `publish:windows` with an HTTP 404, and
  `release` never runs.** `release` `needs: [publish:windows]`, so a tag pipeline goes
  red at the package stage instead of silently shipping a release with no attached
  binary — enable the package registry before pushing the first release tag (see
  `docs/RUNNERS.md`). `scripts/publish-macos.sh` fails the same way, for the same
  reason, on the manual macOS upload.
- **The macOS step is manual, and a release with no macOS asset is a release nobody
  published one for.** Nothing in the pipeline blocks on it or reminds you it's
  missing — the GitLab release page will happily show only the Windows exe forever
  unless step 5 above actually gets run.
