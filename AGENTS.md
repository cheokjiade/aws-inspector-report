# AGENTS.md

The agent guide for aws-inspector-report: a Python CLI that pulls AWS Inspector v2
findings for ECR container images and writes them to Excel workbooks.

## Using the tool

From the repository root, ideally in a virtual environment (Python 3.8+):

```bash
python -m pip install -r requirements.txt
python report.py --region us-east-1
```

- **Credentials** come from the standard AWS chain (environment, `AWS_PROFILE`, role).
  Never ask the user to paste keys into chat; have them sign in or name a profile. The
  required IAM permissions, all read-only, are in [README.md](README.md#aws-credentials).
- **Confirm the account and region with the user** before the first run. A region must
  come from `--region`, `AWS_DEFAULT_REGION`, or the profile.
- **Exit code 0 does not prove the reports are complete.** A failed findings fetch
  crashes with a traceback, but STS and ECR errors are swallowed. Warning signs: a
  filename starting with `unknown-` (account lookup failed, so no history either), or
  fewer repositories in the "ECR cleanup report written" line than in the
  "Querying ECR" line. Tell the user if you see either.
- **Output** is up to three `.xlsx` files in the current directory, with their paths
  printed on stdout. Keep the default names and directory between runs: a custom
  `--output` name isn't picked up as history, so first-discovered dates are lost.
- **Never run the delete commands in the cleanup report without the user's explicit
  approval.** **Images to Delete** lists every image except the latest in each
  repository, *including images that are still running*. Check that an image is idle
  before deleting it.

All flags: `python report.py --help`, or [README.md](README.md#options).

## Developing

```bash
python -m pip install -r requirements-dev.txt
python -m pytest tests/ -q                   # no AWS credentials needed
python -m pytest tests/test_history.py -q    # one file
```

All the code is in `report.py`; tests are in `tests/`, grouped by behavior. What the
tool must do is specified in [docs/SPEC.md](docs/SPEC.md).

- Keep the source compatible with Python 3.8, and don't add runtime dependencies
  beyond boto3 and openpyxl without asking.
- Use Conventional Commits (`feat:`, `fix:`, `docs:`).
- When a flag or report column changes, update `README.md` and `docs/SPEC.md` too.
- **Reports are also input.** `read_history_from_report` parses past `-latest.xlsx`
  files, so changes to sheet names, column headers or filenames in `write_report` or
  `main` must be matched there, or first-discovered dates are silently lost.
- The Inspector API ANDs multiple repository filters, so `fetch_findings` filters
  client-side when more than one `--repo` is given.
