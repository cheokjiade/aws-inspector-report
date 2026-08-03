"""Run one environment end to end.

Reports are written at the end, after every fetch, so the Run Issues sheet can list
everything that went wrong - including failures during the ECR sweep, which happens
after the findings the main report is built from.
"""

import os
from dataclasses import dataclass, field

from . import awsapi, excel, history as history_mod, processing
from .awsapi import PartialEcrImagesError, PartialFindingsError
from .ignore import partition_by_ignore
from .issues import Issue
from .naming import default_basename, derive_output_paths, unique_main_path


@dataclass(frozen=True)
class Event:
    env: str
    phase: str
    level: str
    message: str


@dataclass(frozen=True)
class RunConfig:
    name: str = ""
    credentials: object = field(default=None, repr=False)
    region: str = None
    output_dir: str = "."
    output_name: str = None
    severities: tuple = ()
    repos: tuple = ()
    statuses: tuple = ("ACTIVE",)
    history_days: int = 60
    ignore_map: dict = None
    skip_latest: bool = False
    skip_cleanup: bool = False
    allow_unknown_account: bool = False


@dataclass(frozen=True)
class RunResult:
    paths: list
    counts: dict
    issues: list
    error: str = None

    @property
    def ok(self):
        return self.error is None


def run(config, progress=None, cancel=None):
    """Execute one environment's reporting run. Never raises for AWS problems."""
    issues = []
    counts = {}
    cancelled_mid_run = False

    def emit(message, level="info", phase="run"):
        if progress:
            progress(Event(env=config.name, phase=phase, level=level, message=message))

    def add_issue(issue):
        issues.append(issue)
        emit(
            "{}: {} ({})".format(issue.scope, issue.message, issue.effect),
            level="warning",
            phase=issue.phase,
        )

    def cancelled():
        return bool(cancel and cancel())

    if cancelled():
        return RunResult([], counts, issues, error="Run cancelled before it started")

    try:
        session = awsapi.make_session(config.credentials, config.region)
    except Exception as exc:
        message = awsapi.describe_error(exc)
        emit("Could not create AWS session: {}".format(message), level="error", phase="identity")
        return RunResult([], counts, issues, error=message)

    # --- Identity: fatal, because nothing has been gathered yet and an unknown
    # account both disables history and risks overwriting another account's file.
    try:
        account_id = awsapi.get_account_id(session)
    except Exception as exc:
        if not config.allow_unknown_account:
            message = awsapi.describe_error(exc)
            emit("Could not resolve AWS account: {}".format(message), level="error", phase="identity")
            return RunResult([], counts, issues, error=message)
        account_id = "unknown"
        add_issue(Issue(
            phase="identity", scope="sts", code="identity-unresolved",
            message=awsapi.describe_error(exc),
            effect="Filename uses 'unknown' and history lookup is disabled.",
        ))

    base = config.output_name or default_basename(account_id)
    if not os.path.isabs(base):
        base = os.path.normpath(os.path.join(config.output_dir, base))
    # The uniquifier only applies to a default-named report: it exists to stop a
    # same-minute GUI re-run from clobbering the previous set. An explicit --output
    # overwrites, as it always did - anything downstream reading a fixed filename
    # must keep seeing the same path.
    main_path = base if config.output_name is not None else unique_main_path(base)
    paths = derive_output_paths(main_path)

    # --- Findings: fatal only when nothing at all was retrieved.
    emit("Fetching findings from AWS Inspector v2...", phase="findings")
    try:
        raw_findings = awsapi.fetch_findings(
            session,
            severities=list(config.severities),
            repos=list(config.repos),
            statuses=list(config.statuses),
            cancel=cancel,
        )
    except PartialFindingsError as partial:  # imported directly: tests stub the awsapi
                                             # module, and "except <Mock>" is a TypeError
        raw_findings = partial.findings
        add_issue(Issue(
            phase="findings", scope="inspector2:ListFindings", code="findings-truncated",
            message=awsapi.describe_error(partial.cause),
            effect="Findings are incomplete; counts understate the true totals.",
            history_safe=False,
        ))
    except Exception as exc:
        message = awsapi.describe_error(exc)
        emit("Failed to fetch findings: {}".format(message), level="error", phase="findings")
        return RunResult([], counts, issues, error=message)

    emit("Retrieved {} findings.".format(len(raw_findings)), phase="findings")

    # fetch_findings swallows a mid-pagination cancellation and returns normally
    # (it just stops reading further pages), so the caller must ask explicitly to
    # learn a page loop was cut short and mark the result untrustworthy.
    if cancelled():
        cancelled_mid_run = True
        add_issue(Issue(
            phase="findings", scope="inspector2:ListFindings", code="cancelled",
            message="Run cancelled during findings retrieval.",
            effect="Findings are incomplete; counts understate the true totals.",
            history_safe=False,
        ))

    ignore_map = config.ignore_map or {}
    if ignore_map:
        emit("Ignore list: {} CVE ID(s) will be moved to 'Ignored Findings' sheet.".format(len(ignore_map)))

    findings = processing.normalize_findings(raw_findings)
    findings, ignored = partition_by_ignore(findings, ignore_map)
    counts["active"] = len(findings)
    counts["ignored"] = len(ignored)

    # --- ECR: degrading from here on; whatever is missing is recorded. Skipped
    # entirely once cancellation was already observed after the findings fetch -
    # a cancelled run should not start a fresh round of AWS calls.
    ecr_images = {}
    ecr_latest = {}
    if (not config.skip_latest or not config.skip_cleanup) and not cancelled_mid_run:
        repos_in_findings = {
            processing.get_image_details(f).get("repositoryName")
            for f in raw_findings
        }
        repos_in_findings.discard(None)
        if config.repos:
            repo_set = set(config.repos)
        else:
            try:
                repo_set = awsapi.fetch_all_ecr_repos(session) | repos_in_findings
            except Exception as exc:
                repo_set = set(repos_in_findings)
                add_issue(Issue(
                    phase="ecr", scope="ecr:DescribeRepositories", code="repos-undiscoverable",
                    message=awsapi.describe_error(exc),
                    effect="Repositories with no findings are missing from the summary.",
                    # A DescribeRepositories failure only drops repos with zero
                    # findings: repo_set still includes every repo in raw_findings via
                    # repos_in_findings, so no finding reaching -latest.xlsx is
                    # affected, and a zero-row repo has no per-repo sheet for history
                    # to read. Do not flip this back to False.
                    history_safe=True,
                ))
        emit("Querying ECR for image details across {} repos...".format(len(repo_set)), phase="ecr")
        try:
            ecr_images = awsapi.fetch_ecr_images(
                session, repo_set, cancel=cancel,
                on_error=lambda repo, exc: add_issue(Issue(
                    phase="ecr", scope=repo, code="describe-images-failed",
                    message=awsapi.describe_error(exc),
                    effect="This repository's images are missing from the cleanup report.",
                    history_safe=False,
                )),
            )
        except PartialEcrImagesError as partial:  # imported directly: same reason as
                                                  # PartialFindingsError above
            ecr_images = partial.images
            add_issue(Issue(
                phase="ecr", scope="ecr:DescribeImages", code="ecr-sweep-aborted",
                message=awsapi.describe_error(partial.cause),
                effect="Latest-image filtering is unverified and the cleanup report is incomplete.",
                history_safe=False,
            ))
        except Exception as exc:
            add_issue(Issue(
                phase="ecr", scope="ecr:DescribeImages", code="ecr-sweep-aborted",
                message=awsapi.describe_error(exc),
                effect="Latest-image filtering is unverified and the cleanup report is incomplete.",
                history_safe=False,
            ))
        ecr_latest = processing.latest_digests_from_images(ecr_images)

        if cancelled():
            cancelled_mid_run = True
            add_issue(Issue(
                phase="ecr", scope="ecr:DescribeImages", code="cancelled",
                message="Run cancelled during ECR image retrieval.",
                effect="ECR data is incomplete; latest-image filtering is unverified.",
                history_safe=False,
            ))

    written = []
    write_failures = []

    def _write(path, write_callable, description):
        """Write one workbook; a failure here must not abort the other two."""
        try:
            write_callable()
            written.append(path)
            return True
        except Exception as exc:
            message = awsapi.describe_error(exc)
            write_failures.append("{}: {}".format(path, message))
            add_issue(Issue(
                phase="write", scope=path, code="write-failed",
                message=message,
                effect="{} was not written.".format(description),
                history_safe=True,
            ))
            return False

    severity_summary = processing.build_severity_summary(findings)
    repo_summary = processing.build_repo_summary(findings)
    repo_findings = processing.build_repo_findings(findings)

    latest_payload = None
    if not config.skip_latest:
        latest_raw = processing.filter_latest_image_findings(raw_findings, ecr_latest)
        emit("Filtered to {} findings for latest images.".format(len(latest_raw)), phase="latest")
        latest_findings = processing.normalize_findings(latest_raw)

        if config.history_days > 0 and account_id != "unknown":
            history_dir = os.path.dirname(os.path.abspath(paths.main)) or "."
            try:
                past = history_mod.load_history(
                    history_dir, account_id, config.history_days, on_issue=add_issue
                )
            except Exception as exc:
                past = {}
                add_issue(Issue(
                    phase="history", scope=history_dir, code="history-unavailable",
                    message=awsapi.describe_error(exc),
                    effect="First-discovered dates were not preserved for this run.",
                    history_safe=True,
                ))
            if past:
                matched = history_mod.apply_history(latest_findings, past)
                emit("Applied {} first-discovered dates from {} historical entries.".format(matched, len(past)), phase="history")

        latest_findings, latest_ignored = partition_by_ignore(latest_findings, ignore_map)
        counts["latest_active"] = len(latest_findings)
        counts["latest_ignored"] = len(latest_ignored)
        latest_payload = (
            processing.build_severity_summary(latest_findings),
            processing.build_repo_summary(latest_findings, repos=ecr_latest.keys()),
            processing.build_repo_findings(latest_findings),
            latest_ignored,
        )

    if _write(
        paths.main,
        lambda: excel.write_report(paths.main, severity_summary, repo_summary, repo_findings,
                                    ignored_findings=ignored, issues=issues),
        "Main report",
    ):
        emit("Report written to: {} ({} active, {} ignored)".format(paths.main, len(findings), len(ignored)), phase="write")

    if latest_payload is not None:
        if _write(
            paths.latest,
            lambda: excel.write_report(paths.latest, latest_payload[0], latest_payload[1],
                                        latest_payload[2], ignored_findings=latest_payload[3], issues=issues),
            "Latest-image report",
        ):
            emit("Latest-image report written to: {} ({} active, {} ignored)".format(
                paths.latest, counts["latest_active"], counts["latest_ignored"]), phase="write")

    if not config.skip_cleanup:
        in_use_digests = set()
        for finding in raw_findings:
            details = processing.get_image_details(finding)
            if details.get("inUseCount", 0) > 0 and details.get("imageHash"):
                in_use_digests.add(details["imageHash"])
        if _write(
            paths.cleanup,
            lambda: excel.write_ecr_cleanup_report(paths.cleanup, ecr_images, ecr_latest,
                                                    in_use_digests, config.region, issues=issues),
            "ECR cleanup report",
        ):
            old_images = sum(
                sum(1 for img in imgs
                    if processing.is_deletable_image(img["digest"], ecr_latest.get(repo), in_use_digests))
                for repo, imgs in ecr_images.items()
            )
            counts["old_images"] = old_images
            emit("ECR cleanup report written to: {} ({} old/idle images across {} repos)".format(
                paths.cleanup, old_images, len(ecr_images)), phase="write")

    if cancelled_mid_run:
        return RunResult(written, counts, issues, error="Run cancelled")

    if not written and write_failures:
        # Every report failed to write: there is no "Run Issues" sheet anywhere for the
        # caller to consult, so this cannot be reported as merely-degraded (exit 2). It
        # must be fatal (exit 1), naming the write failure(s) that caused it.
        return RunResult(written, counts, issues,
                          error="No reports were written: {}".format("; ".join(write_failures)))

    return RunResult(written, counts, issues)
