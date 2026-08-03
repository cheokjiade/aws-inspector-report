"""Pure transformations over Inspector findings."""

from datetime import datetime, timezone


SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNTRIAGED"]
AGE_BUCKETS = ["< 30 days", "30-60 days", "60-90 days", "> 90 days"]


def get_image_details(finding):
    """Extract ECR image details from a finding's resources."""
    for resource in finding.get("resources", []):
        details = resource.get("details", {}).get("awsEcrContainerImage", {})
        if details.get("repositoryName"):
            return details
    return {}


def latest_digests_from_images(all_images):
    """Derive the latest image digest per repo from fetch_ecr_images output."""
    latest = {}
    for repo, images in all_images.items():
        best = None
        for img in images:
            if best is None or img["pushed_at"] > best["pushed_at"]:
                best = img
        if best:
            latest[repo] = best["digest"]
    return latest


def filter_latest_image_findings(raw_findings, ecr_latest=None):
    """Return findings for the latest (most recent) OR currently in-use images.

    If ecr_latest is provided (dict of repo -> imageDigest), only include
    'latest' findings for repos where the latest Inspector image matches the
    latest ECR image. In-use images are always included regardless of push order.
    """
    # Track the latest pushedAt per repo
    latest_by_repo = {}  # repo -> (pushedAt, imageHash)
    for f in raw_findings:
        details = get_image_details(f)
        repo = details.get("repositoryName")
        image_hash = details.get("imageHash")
        pushed_at = details.get("pushedAt")
        if not repo or not image_hash or not pushed_at:
            continue
        if isinstance(pushed_at, str):
            pushed_at = datetime.fromisoformat(pushed_at.replace("Z", "+00:00"))
        current = latest_by_repo.get(repo)
        if current is None or pushed_at > current[0]:
            latest_by_repo[repo] = (pushed_at, image_hash)

    # Exclude latest-image entries where Inspector's latest differs from ECR's
    if ecr_latest:
        for repo in list(latest_by_repo.keys()):
            ecr_digest = ecr_latest.get(repo)
            if ecr_digest and latest_by_repo[repo][1] != ecr_digest:
                del latest_by_repo[repo]

    # Filter findings: keep if it's the valid latest image OR it's currently in use
    result = []
    for f in raw_findings:
        details = get_image_details(f)
        repo = details.get("repositoryName")
        image_hash = details.get("imageHash")
        in_use = details.get("inUseCount", 0) > 0

        is_latest = repo in latest_by_repo and latest_by_repo[repo][1] == image_hash
        if is_latest or in_use:
            result.append(f)
    return result


def is_deletable_image(digest, latest_digest, in_use_digests):
    """True when an ECR image is neither the latest push nor currently in use.

    Shared by the cleanup report writer (which lists these images on "Images to
    Delete") and the runner (which counts them for its summary line), so the logged
    count can never disagree with the sheet it describes.
    """
    return digest != latest_digest and digest not in in_use_digests


def filter_findings_by_repo(raw_findings, repos):
    """Keep only findings whose ECR repository is in repos.

    The Inspector API ANDs multiple ecrImageRepositoryName filter values, which would
    match nothing, so more than one repository is filtered here instead. Matching is
    across all of a finding's resources, not only the first, to preserve the behaviour
    of the inline filter this replaced.
    """
    repo_set = set(repos)
    return [
        f for f in raw_findings
        if any(
            resource.get("details", {}).get("awsEcrContainerImage", {}).get("repositoryName") in repo_set
            for resource in f.get("resources", [])
        )
    ]


def age_bucket(days: int) -> str:
    """Return the age bucket label for a given number of days."""
    if days < 30:
        return "< 30 days"
    elif days <= 60:
        return "30-60 days"
    elif days <= 90:
        return "60-90 days"
    else:
        return "> 90 days"


def normalize_findings(raw_findings: list) -> list:
    """Normalize raw Inspector findings into a flat list of dicts."""
    now = datetime.now(timezone.utc)
    results = []
    for f in raw_findings:
        severity_raw = f.get("severity", {})
        if isinstance(severity_raw, dict):
            severity_label = severity_raw.get("label", "")
        else:
            severity_label = str(severity_raw) if severity_raw else ""
        if severity_label not in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            severity_label = "UNTRIAGED"

        first_observed_raw = f.get("firstObservedAt", "")
        try:
            if isinstance(first_observed_raw, datetime):
                first_observed = first_observed_raw
                if first_observed.tzinfo is None:
                    first_observed = first_observed.replace(tzinfo=timezone.utc)
            else:
                first_observed = datetime.fromisoformat(
                    str(first_observed_raw).replace("Z", "+00:00")
                )
        except (ValueError, AttributeError):
            first_observed = now

        days_old = (now - first_observed).days
        vulnerable_packages = f.get("packageVulnerabilityDetails", {}).get("vulnerablePackages", [])
        has_fixed_version = any(pkg.get("fixedInVersion") for pkg in vulnerable_packages)
        remediation_parts = []
        if has_fixed_version:
            remediation_parts.append(
                "Upgrade your installed software packages to the proposed fixed in version and release."
            )
            for pkg in vulnerable_packages:
                pkg_fix = (pkg.get("remediation", "") or "").strip()
                if pkg_fix and pkg_fix not in remediation_parts:
                    remediation_parts.append(pkg_fix)
        else:
            rec_text = (f.get("remediation", {}).get("recommendation", {}).get("text", "") or "").strip()
            if rec_text and rec_text.lower() != "none provided":
                remediation_parts.append(rec_text)
        remediation = "\n".join(remediation_parts)

        repo = ""
        details = {}
        for resource in f.get("resources", []):
            d = resource.get("details", {}).get("awsEcrContainerImage", {})
            if d.get("repositoryName"):
                repo = d["repositoryName"]
                details = d
                break
        if not repo:
            repo = "(unknown)"

        vulnerability_id = (
            f.get("packageVulnerabilityDetails", {}).get("vulnerabilityId", "") or ""
        )

        results.append({
            "repo": repo,
            "severity": severity_label,
            "title": f.get("title", ""),
            "remediation": remediation,
            "first_observed": first_observed,
            "age_days": days_old,
            "age_bucket": age_bucket(days_old),
            "vulnerability_id": vulnerability_id,
            "in_use": details.get("inUseCount", 0) > 0,
            "tags": details.get("imageTags", []),
        })
    return results


def build_severity_summary(findings: list) -> dict:
    """Build severity-by-age-bucket summary counts."""
    summary = {
        sev: {"total": 0, **{bucket: 0 for bucket in AGE_BUCKETS}}
        for sev in SEVERITY_ORDER
    }
    for f in findings:
        sev = f["severity"]
        summary[sev]["total"] += 1
        summary[sev][f["age_bucket"]] += 1
    return summary


def build_repo_summary(findings: list, repos=None) -> dict:
    """Build per-repository severity counts.

    When repos is provided, every repo in it is pre-seeded with zero counts so
    repos with no findings still appear as 0-rows in the Repository Summary.
    """
    summary = {}
    if repos:
        for repo in repos:
            summary[repo] = {sev: 0 for sev in SEVERITY_ORDER}
            summary[repo]["total"] = 0
    for f in findings:
        repo = f["repo"]
        if repo not in summary:
            summary[repo] = {sev: 0 for sev in SEVERITY_ORDER}
            summary[repo]["total"] = 0
        summary[repo][f["severity"]] += 1
        summary[repo]["total"] += 1
    return summary


def build_repo_findings(findings: list) -> dict:
    """Group findings by repository, sorted by severity then first observed date."""
    severity_rank = {sev: i for i, sev in enumerate(SEVERITY_ORDER)}
    grouped = {}
    for f in findings:
        repo = f["repo"]
        grouped.setdefault(repo, []).append(f)
    for repo in grouped:
        grouped[repo].sort(
            key=lambda item: (severity_rank.get(item["severity"], 99), item["first_observed"])
        )
    return grouped
