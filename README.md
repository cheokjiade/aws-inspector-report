# aws-inspector-report

Generates Excel reports from AWS Inspector v2 ECR container vulnerability findings.

**Using an AI agent?** Paste this into it:

```text
Clone https://github.com/cheokjiade/aws-inspector-report, then follow "Using the tool" in its AGENTS.md to install it and generate my ECR vulnerability report.
```

## Prerequisites

### Python 3.8+

**Windows:**

1. Download the installer from https://www.python.org/downloads/
2. Run the installer — check **"Add Python to PATH"** during setup
3. Verify the installation:
   ```
   python --version
   ```

**macOS:**

```bash
# Using Homebrew
brew install python
python3 --version
```

**Linux (Debian/Ubuntu):**

```bash
sudo apt update
sudo apt install python3 python3-pip python3-venv
python3 --version
```

### pip

pip is included with Python 3.4+. Verify it is available:

```bash
pip --version
# or
pip3 --version
```

If pip is missing, install it:

```bash
# Windows / macOS / Linux
python -m ensurepip --upgrade
```

### AWS credentials

You need an AWS IAM identity with permissions for:

- `inspector2:ListFindings` — fetch vulnerability findings
- `ecr:DescribeRepositories` — enumerate repositories so clean repos appear as 0-rows in the latest-image report
- `ecr:DescribeImages` — query ECR image metadata (used for latest-image filtering and the cleanup report)
- `sts:GetCallerIdentity` — resolve the AWS account ID for the default output filename

Configure credentials via environment variables, AWS CLI profiles, or IAM roles:

```bash
export AWS_ACCESS_KEY_ID=...
export AWS_SECRET_ACCESS_KEY=...
export AWS_DEFAULT_REGION=us-east-1
```

Or if using a named profile:

```bash
export AWS_PROFILE=my-profile
export AWS_DEFAULT_REGION=us-east-1
```

## Setup

```bash
# (Optional) Create a virtual environment
python -m venv venv
source venv/bin/activate   # Linux/macOS
venv\Scripts\activate      # Windows

# Install dependencies
pip install -r requirements.txt
```

## Usage

```bash
python report.py
```

### Options

| Flag | Description | Default |
|------|-------------|---------|
| `--output FILE` | Output filename. If omitted (the default name is used), a same-minute re-run gets a `-2`, `-3`, ... suffix instead of overwriting the previous run's files. An explicit `--output` always overwrites on every run. | `<account_id>-inspector-report-<YYMMDD-HHmm>.xlsx` |
| `--severity LEVEL` | Filter by severity (repeatable): CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL, UNTRIAGED. Reports display both INFORMATIONAL and UNTRIAGED findings as "Untriaged" — pass both to catch every finding in that bucket. | all severities |
| `--repo NAME` | Filter by ECR repo name (repeatable) | all repos |
| `--status STATUS` | Finding status filter (repeatable): ACTIVE, SUPPRESSED, CLOSED | `ACTIVE` |
| `--region REGION` | AWS region | `AWS_DEFAULT_REGION` env var |
| `--history-days DAYS` | Look back N days of past `-latest.xlsx` reports to preserve first-discovered dates (0 to disable) | `60` |
| `--ignore-cve CVE_ID` | Ignore a CVE in the summaries; still listed on the **Ignored Findings** sheet (repeatable) | none |
| `--ignore-file PATH` | Path to a file with one CVE per line (`# reason` allowed for trailing notes) | none |
| `--skip-latest` | Skip generating the latest-image-only report | |
| `--skip-cleanup` | Skip generating the ECR image cleanup report | |

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Completed with no issues |
| 2 | Reports were written, but some data was missing — see the **Run Issues** sheet |
| 1 | The run failed before any report could be written |

Exit code 2 is new: runs that previously reported success while silently producing a
partial report are now visible to schedulers.

### Examples

```bash
# All active findings — generates the full report, latest-image report, and cleanup report
python report.py

# Only Critical and High findings
python report.py --severity CRITICAL --severity HIGH --output critical.xlsx

# Specific repositories
python report.py --repo my-app --repo another-service

# Full report only, no latest-image or cleanup reports
python report.py --skip-latest --skip-cleanup

# Specify a region explicitly
python report.py --region us-west-2

# Disable first-discovered preservation (skip scanning past -latest.xlsx reports)
python report.py --history-days 0

# Look back 90 days for past reports instead of the 60-day default
python report.py --history-days 90

# Ignore one or more CVEs (still appear on the Ignored Findings sheet)
python report.py --ignore-cve CVE-2024-1234 --ignore-cve CVE-2024-5678

# Ignore CVEs listed in a file
python report.py --ignore-file ignored-cves.txt
```

**Ignore-file format** — one CVE per line; lines starting with `#` are comments; anything after `#` on a CVE line is captured as the ignore reason and shown on the Ignored Findings sheet:

```
# Accepted risks - reviewed 2026-04
CVE-2024-1234  # mitigated by WAF rule, see SEC-501
CVE-2024-5678  # false positive on alpine-3.18

# Pending vendor patch
CVE-2024-9999
```

## Desktop application

For interactive use across several AWS accounts in one sitting:

```bash
python gui.py
```

Add one environment per AWS account, paste the credentials your SSO portal or
`aws configure export-credentials --format env` gives you into the paste box,
press **Test connection** to confirm the account, then **Run all**.

- Credentials are held in memory only and never written to disk. The secret key and
  session token specifically never appear in a repr, a log line, or the saved session
  file either — they're scrubbed by exact match before any log text is shown or saved.
  The access key ID and region are not secret and may appear in the log (for example,
  inside an AWS error message that echoes the access key back). Windows clipboard
  history (Win+V) retains the pasted block outside the application entirely, though -
  clear it separately if that matters to you.
- Environment names, regions, output folders and report options are remembered
  between sessions; credentials are not, so each session starts with a paste.
- Environments run one at a time. A failure in one does not stop the others.
- Because credentials are short-lived, an environment that has gone stale is
  flagged before you press Run — but the flag is advisory, and an expired-looking
  environment can still be run.

The command line is unchanged and remains the right tool for scheduled runs.

## Releasing

Versions live in one place: `inspector_report/__init__.py`.

1. Bump `__version__`, commit, tag, and push both the commit and the tag:
   `git tag v1.2.0 && git push && git push --tags`. Pushing only the tag
   (`git push --tags` alone) never advances the branch, so the default-branch
   pipeline rules never fire and the default branch is left behind the release.
2. The pipeline runs the tests, checks the tag matches `__version__`, builds
   `InspectorReport-1.2.0-windows-x64.exe`, and creates the GitLab release.
3. On a Mac, build and attach the macOS bundle. This step is order-independent
   with respect to the pipeline — run it before or after the tag pipeline
   finishes; whichever side creates the release first, the other just adds
   its own asset links to it:

   ```bash
   export GITLAB_PROJECT=team/aws-inspector-report
   export GITLAB_HOST=https://gitlab.example.com   # your self-hosted GitLab; no default
    export GITLAB_TOKEN=<pat-with-api-scope>
   ./scripts/build-macos.sh
   ./scripts/publish-macos.sh v1.2.0
   ```

   `GITLAB_HOST` has no default because this design is self-hosted everywhere
   else it's configured — omitting it doesn't fall back to a sensible default,
   it's a required variable and the script refuses to run without it.

   The leading space before the third `export` keeps the token out of shell
   history when `HISTCONTROL=ignorespace` (bash) or `setopt HIST_IGNORE_SPACE`
   (zsh) is set.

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

## Output

A single run produces up to three Excel workbooks. All of them are written at the end of the run, after every AWS call has finished — a run killed partway through leaves either the previous run's files untouched or nothing at all, never a partially-populated report.

### 1. Main report (`*-inspector-report-*.xlsx`)

- **Severity Summary** — vulnerability counts by severity level and age bracket (< 30 days, 30-60, 60-90, > 90 days)
- **Repository Summary** — vulnerability counts by ECR repository and severity level
- **Per-repo sheets** — detailed findings for each repository. Columns: S/N, Title, Remediation, Severity, First Discovered, Vulnerability ID, Tags, In Use
- **Ignored Findings** *(only when `--ignore-cve` or `--ignore-file` matches at least one finding)* — flat list of every finding suppressed by the ignore list. Columns: S/N, Repository, Title, Severity, First Discovered, Vulnerability ID, Ignore Reason

### 2. Latest-image report (`*-inspector-report-*-latest.xlsx`)

Same structure as the main report, but filtered to only include findings from the latest (most recently pushed) image per repository. Repositories whose latest image has no Inspector findings still appear as a 0-row in the **Repository Summary** sheet (so patched repos remain visible rather than silently disappearing). Repository discovery uses `ecr:DescribeRepositories` so even repos that have never had findings are listed.

**First-discovered preservation:** AWS Inspector resets `firstObservedAt` when a new image digest replaces the previous latest image — even if the underlying CVE is unchanged. To preserve the true first-observed date, this tool scans the output directory for past `-latest.xlsx` reports (by default within the last 60 days, matching the current AWS account). When a finding's `(repository, title)` matches an entry in a past report (in either a per-repo sheet or the **Ignored Findings** sheet), the earliest historical date is used instead. Disable with `--history-days 0`. Reports generated with a custom `--output` name that doesn't match the default pattern are not picked up as history.

Skip with `--skip-latest`.

### 3. ECR cleanup report (`*-inspector-report-*-ecr-cleanup.xlsx`)

Identifies old ECR images that can be deleted to keep Inspector findings current:

- **Images to Delete** — every image that is neither the latest nor currently in use, with repository name, image tags, image digest, date pushed, date last pulled, and the `aws ecr batch-delete-image` CLI command to delete it
- **Retained Images** — images kept because they are the latest and/or in use, with the reason

Skip with `--skip-cleanup`.

## Running tests

```bash
pip install -r requirements-dev.txt
python -m pytest tests/ -q
```
