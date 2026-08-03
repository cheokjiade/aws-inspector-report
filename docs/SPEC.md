# aws-inspector-report — Specification

Functional specification for the aws-inspector-report CLI. Describes *what* the tool does, independent of implementation. For *how* to use it, see the [README](../README.md). For *how* it was built, see [docs/superpowers/plans/](superpowers/plans/) — `docs/plans/` is the historical record of the pre-refactor monolith and no longer describes the current codebase.

## Purpose

Generate Excel workbooks summarizing ECR container image vulnerability findings from AWS Inspector v2. One run produces up to three reports: a full findings report, a latest-image-only report, and an ECR cleanup report.

## Scope

**In scope**
- AWS Inspector v2 findings for ECR container images.
- Filtering by severity, ECR repository, finding status, AWS region.
- Preservation of historical first-discovered dates across runs via past `-latest.xlsx` reports.
- Suppression of specific CVEs from summaries while still recording them on a dedicated `Ignored Findings` sheet.
- Visibility of repositories whose latest image is clean (zero-row in the latest-image report).

**Out of scope**
- Inspector findings for non-ECR targets (EC2, Lambda).
- Inspector v1.
- Non-Excel output formats.
- Incremental/delta reports (each run is a full snapshot).
- ECR image deletion (cleanup report only generates delete commands).

## Inputs

### AWS APIs

| API call | Purpose |
|---|---|
| `inspector2:ListFindings` | Fetch vulnerability findings |
| `ecr:DescribeRepositories` | Enumerate all ECR repositories so clean repos surface as 0-rows in the latest-image report |
| `ecr:DescribeImages` | Resolve latest image per repo (for latest-image filtering and cleanup report) |
| `sts:GetCallerIdentity` | Resolve AWS account ID for the default output filename and history lookup |

### CLI

| Flag | Type | Default | Effect |
|---|---|---|---|
| `--output FILE` | string | `{account_id}-inspector-report-{YYMMDD}-{HHmm}.xlsx` | Main report filename. `-latest.xlsx` and `-ecr-cleanup.xlsx` variants are derived from this. |
| `--severity LEVEL` | repeatable | (all) | Filter by severity: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`, `UNTRIAGED` |
| `--repo NAME` | repeatable | (all) | Filter by ECR repository name |
| `--status STATUS` | repeatable | `ACTIVE` | Filter by finding status: `ACTIVE`, `SUPPRESSED`, `CLOSED` |
| `--region REGION` | string | `$AWS_DEFAULT_REGION` | AWS region |
| `--history-days DAYS` | int | `60` | Lookback window for inheriting first-discovered dates from past `-latest.xlsx` reports. `0` disables. |
| `--ignore-cve CVE_ID` | repeatable | (none) | CVE ID to suppress from summaries; still recorded on the `Ignored Findings` sheet |
| `--ignore-file PATH` | string | (none) | Path to a file with one CVE per line; lines starting with `#` are comments; trailing `# reason` is captured per CVE |
| `--skip-latest` | bool | false | Skip generating the latest-image report |
| `--skip-cleanup` | bool | false | Skip generating the ECR cleanup report |

## Outputs

All three reports for a run are written at the end, only after every AWS call has
completed (findings, then the ECR sweep). Nothing is written incrementally as data
arrives, so a hard kill mid-run leaves either the previous run's files untouched or
nothing at all — never a main report reflecting only part of a run.

Each workbook is saved atomically: it is written to a temporary file in the target
directory first, then moved into place. A save interrupted partway (crash, disk full)
never replaces a valid report with a truncated one — the rename is the only operation
that can make the final report name point at the new file, and it only happens after
the save completes. History lookup for a given account therefore always finds either
the previous run's complete report or no report at all. A `-latest.xlsx` it does
encounter that is nonetheless corrupt or truncated (for some other reason, e.g. a
locked or partially-copied file) fails to open and is skipped as `history-unreadable`
(see [Error Handling](#error-handling)) — it is never silently read as a legitimate
report with zero entries.

### 1. Main report — `{account_id}-inspector-report-{YYMMDD}-{HHmm}.xlsx`

All findings matching the filters.

When `--output` is not given, the default filename is de-duplicated: if a report set
with that name already exists (a same-minute re-run), a `-2`, `-3`, ... suffix is
appended before the extension so the previous run's files — including the
`-latest.xlsx` history depends on — are never overwritten. An explicit `--output`
is never de-duplicated and overwrites on every run, as it always did; anything
downstream reading a fixed filename must keep seeing the same path.

**Sheets**
- `Severity Summary` — counts by severity × age bucket, with Total columns
- `Repository Summary` — counts by repository × severity, with Total columns and a `Total` row
- One sheet per repository named after the repo (truncated to 31 chars; see [Sheet name collisions](#sheet-name-collisions))
- `Ignored Findings` — present only when at least one finding matches the ignore list (see [CVE ignore list](#cve-ignore-list))

**Per-repository sheet columns**
1. S/N — sequential row number
2. Title — Inspector-provided finding title (typically includes CVE ID and package)
3. Remediation — recommended fix text from Inspector, or empty
4. Severity — `Critical` / `High` / `Medium` / `Low` / `Untriaged` (title case; the internal severity order used throughout this document is `CRITICAL`/`HIGH`/`MEDIUM`/`LOW`/`UNTRIAGED`, but cells themselves are written capitalized)
5. First Discovered — date string `YYYY-MM-DD`
6. Vulnerability ID — CVE ID (e.g., `CVE-2024-1234`) or empty string
7. Tags — comma-separated image tags for the finding's image, or empty
8. In Use — `Yes` when Inspector reports `inUseCount > 0`, otherwise `No`

**Ignored Findings sheet columns**
1. S/N — sequential row number
2. Repository — ECR repository name
3. Title — Inspector-provided finding title
4. Severity
5. First Discovered — date string `YYYY-MM-DD`. On the main report this is always the live `firstObservedAt` — the main report has no history step to correct it. On the latest-image report, this reflects history preservation when applicable (see "First-discovered preservation" under the latest-image report below, and [CVE ignore list](#cve-ignore-list)).
6. Vulnerability ID — CVE ID
7. Ignore Reason — free-form text from the ignore-file `# reason` annotation, or empty

### 2. Latest-image report — `{main}-latest.xlsx`

Same structure as the main report, but scoped to findings whose image is the latest-pushed image per repository.

**Latest-image filtering rules**
- For each repository, the latest image is determined by `imagePushedAt` (DESC) from `ecr:DescribeImages`.
- A finding is included if its image digest equals the latest image's digest, **or** if Inspector reports the image as currently in use (`inUseCount > 0`). In-use images are included even when a newer image has been pushed, because a running workload is still exposed to their findings.
- If the latest image in ECR has no Inspector findings (e.g., it was patched and is now clean, or has not yet been scanned), the repository still appears in the `Repository Summary` sheet with a 0 count for every severity. The repository's per-finding sheet is omitted (nothing to list).
- Repository discovery uses `ecr:DescribeRepositories` to surface even repos that have never had findings; the repo set is the union of `DescribeRepositories` and repositories observed in current Inspector findings (so a `DescribeRepositories` denial degrades to the prior "findings-derived" view rather than crashing).
- When `--repo` is passed, the explicit list overrides repository discovery — `DescribeRepositories` is not called.

**First-discovered preservation**
- If `--history-days > 0`, the output directory is scanned for past reports matching the pattern `{account_id}-inspector-report-{YYMMDD}-{HHmm}-latest.xlsx`.
- Only files within the lookback window (default 60 days) whose account ID matches the current run are considered.
- For each past report, per-repo sheets are read and entries keyed on `(repository, title)` are collected. Repository names come from the `Repository Summary` sheet (not sheet names, which may be truncated). The `Ignored Findings` sheet is also scanned, so an ignore → un-ignore cycle preserves the original first-discovered date.
- Merge rule: across all past reports, the **earliest** recorded first-discovered date wins per `(repository, title)` key.
- For each current finding, if a history entry exists with a date earlier than the finding's `firstObservedAt`, the finding's first-discovered date, age in days, and age bucket are recomputed from the historical date.
- The current finding's first-discovered date is never moved forward; only backward.
- Reports generated with a custom `--output` name that does not match the default pattern are not picked up as history.

### 3. ECR cleanup report — `{main}-ecr-cleanup.xlsx`

Identifies non-latest ECR images that can be deleted to reduce Inspector findings churn.

**Sheets**
- `Images to Delete` — one row per image that is neither the latest nor in use. Columns:
  Repository, Image Tags, Image Digest, Date Pushed, Date Last Pulled, Delete Command.
- `Retained Images` — one row per image that is kept. Columns: Repository, Image Tags,
  Image Digest, Date Pushed, Date Last Pulled, Reason. Reason is `Latest`, `In Use`, or
  `Latest & In Use`.

**Delete command format**
```
aws ecr batch-delete-image --repository-name {repo} --image-ids imageDigest={digest} --region {region}
```
The `--region` flag is omitted entirely when no region is configured.

### Run Issues sheet

Present in every workbook a run writes when that run recorded at least one issue.

- Cell A1: `PARTIAL REPORT - N issue(s); see below`
- Cell A2: `Trustworthy for history: Yes|No`
- Row 4 headers: S/N, Time (UTC), Phase, Scope, Message, Effect on this report

A `-latest.xlsx` report marked `Trustworthy for history: No` is skipped by history
lookup, because missing ECR data changes which findings the report lists.

## Behavior Rules

### Severity ordering

Fixed order throughout all reports: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNTRIAGED`.

`UNTRIAGED` in output is a display bucket, not solely Inspector's own `UNTRIAGED` severity: it also catches findings Inspector marks `INFORMATIONAL`. Both `INFORMATIONAL` and `UNTRIAGED` are accepted as filter inputs — pass both to catch every finding that would display as `Untriaged`.

### Age buckets

Days between run time and `firstObservedAt` (or historical date, if preserved):

- `< 30 days`
- `30-60 days`
- `60-90 days`
- `> 90 days`

### CVE ignore list

When `--ignore-cve` and/or `--ignore-file` are supplied, every normalized finding whose `Vulnerability ID` matches an entry in the merged ignore set is removed from all summary calculations (severity summary, repository summary, per-repo sheets) and instead written to a single flat `Ignored Findings` sheet.

**Rules**
- Comparison is case-insensitive (Inspector returns uppercase; users may type lowercase).
- A finding without a `Vulnerability ID` (e.g., a generic "Untriaged" entry) is never matched, even if the ignore list contains an empty string.
- **This only applies to the latest-image report.** For the latest-image report, the ignore step runs **after** historical first-discovered preservation, so the `First Discovered` column on its `Ignored Findings` sheet reflects the corrected (oldest known) date, not the live `firstObservedAt`. The main report has no history step at all: its findings (including the ones that end up on its `Ignored Findings` sheet) are partitioned by the ignore set immediately after normalizing, so its `First Discovered` column always shows the live `firstObservedAt`.
- The ignore step runs **before** repository summary construction, so a repo whose only findings are all ignored will appear with 0 counts (consistent with how truly clean repos are surfaced).
- The ignore set applies identically to both the main report and the latest-image report.
- Ignore-file format: blank lines and lines starting with `#` are skipped; on a CVE line, anything after `#` is captured as a free-form ignore reason.
- Inline `--ignore-cve` entries that duplicate file entries do not override the file's reason (file entries take precedence).

### Sheet name collisions

Excel sheet names are limited to 31 characters and reject the characters `\ / * ? : [ ]` (ECR repositories may be namespaced, e.g. `team/app`, which would otherwise raise when creating the sheet). Per-repo sheet names first have those characters replaced with `-`, then are truncated to 31 chars. On collision, a `_2`, `_3`, etc. suffix is appended, with the base further truncated to keep total length ≤ 31.

The write order and collision-resolution algorithm must remain synchronized between writing sheets and reading them back for history lookup — repository names in the `Repository Summary` sheet are the source of truth for reconstructing sheet names during reads.

## Error Handling

| Condition | Behavior |
|---|---|
| `sts:GetCallerIdentity` fails (credentials are complete but invalid, expired, or lack permission) | The CLI sets `allow_unknown_account=True`: the run continues with account ID `"unknown"` after recording an `identity-unresolved` issue (filename uses "unknown"; history lookup is disabled for this run). A caller that does not set `allow_unknown_account` — the GUI — gets a fatal `RunResult` and nothing is written |
| `ecr:DescribeRepositories` fails | Repository set falls back to repos derived from current findings; an issue is recorded. History remains trustworthy — only zero-finding repos are dropped, so no finding reaching `-latest.xlsx` is affected |
| `ecr:DescribeImages` fails for a specific repo | That repo's cleanup data is empty, an issue names the repo, and the report is marked untrustworthy for history. A credential failure stops the sweep instead of repeating for every remaining repo |
| `--ignore-file` path does not exist or is unreadable | Underlying `OSError` propagates and aborts the run before any report is written |
| Past history xlsx is corrupt, truncated, or locked | Skipped; recorded as issue `history-unreadable`. Nothing in the package prints — a frozen windowed app has no stdout |
| Past history xlsx is marked `Trustworthy for history: No` (or its marker is blank or unparseable) | Skipped; recorded as issue `history-untrusted`. A blank/malformed marker is treated as untrusted, not assumed safe |
| Past history xlsx opens cleanly but contributes no entries (e.g. a prior run that legitimately found nothing, or has no `Repository Summary` sheet) | Skipped; **no issue recorded**. A clean, empty history report is not evidence that the current run is partial |
| An explicit but incomplete `Credentials` (GUI paste missing access key, secret key, or region) | `make_session` raises a `ValueError` before any AWS call is attempted; `runner.run` returns a fatal `RunResult` with a translated, traceback-free message. Nothing is written. This path is GUI-only — the CLI always passes `credentials=None` and resolves ambiently. Rejected up front rather than silently falling back to the machine's ambient AWS identity |
| Every report write fails (e.g. destination directory does not exist, or a file is open in another program) | `RunResult.error` is set (`ok` is `False`) since no `Run Issues` sheet exists anywhere to report through — exit 1, not 2. A run that wrote at least one report keeps the degraded exit-2 path |

## Non-goals

- No incremental reports: each run is a full snapshot.
- No automated ECR deletion: the cleanup report is advisory.
- No deduplication of a single CVE across multiple packages in one finding.
- No matching of findings by CVE ID when the Inspector title changes (today's matching is `(repo, title)` exact). The `Vulnerability ID` column is written for future robustness but is not used in the v1 history match.
