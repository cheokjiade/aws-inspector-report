from datetime import datetime, timezone
from inspector_report.processing import (
    filter_latest_image_findings,
    latest_digests_from_images,
)


def _make_finding(repo, image_hash, pushed_at, severity="HIGH", in_use_count=0, tags=None):
    """Create a minimal raw Inspector finding with ECR image details."""
    return {
        "severity": severity,
        "title": f"Vuln in {repo}",
        "firstObservedAt": datetime(2024, 6, 1, tzinfo=timezone.utc),
        "resources": [{
            "details": {
                "awsEcrContainerImage": {
                    "repositoryName": repo,
                    "imageHash": image_hash,
                    "pushedAt": pushed_at,
                    "inUseCount": in_use_count,
                    "imageTags": tags or [],
                }
            }
        }],
    }


def test_selects_latest_image_per_repo():
    old = datetime(2024, 1, 1, tzinfo=timezone.utc)
    new = datetime(2024, 6, 1, tzinfo=timezone.utc)

    findings = [
        _make_finding("app-a", "sha256:old111", old),
        _make_finding("app-a", "sha256:new222", new),
        _make_finding("app-b", "sha256:only33", old),
    ]
    result = filter_latest_image_findings(findings)

    repos_and_hashes = [
        (_get_repo(f), _get_hash(f)) for f in result
    ]
    assert ("app-a", "sha256:new222") in repos_and_hashes
    assert ("app-a", "sha256:old111") not in repos_and_hashes
    assert ("app-b", "sha256:only33") in repos_and_hashes


def test_multiple_findings_same_latest_image():
    pushed = datetime(2024, 6, 1, tzinfo=timezone.utc)
    findings = [
        _make_finding("app-a", "sha256:aaa", pushed, "HIGH"),
        _make_finding("app-a", "sha256:aaa", pushed, "CRITICAL"),
    ]
    result = filter_latest_image_findings(findings)
    assert len(result) == 2


def test_skips_findings_without_image_details():
    finding_no_details = {
        "severity": "HIGH",
        "title": "No image",
        "firstObservedAt": datetime(2024, 6, 1, tzinfo=timezone.utc),
        "resources": [{"details": {}}],
    }
    findings = [
        finding_no_details,
        _make_finding("app-a", "sha256:aaa", datetime(2024, 6, 1, tzinfo=timezone.utc)),
    ]
    result = filter_latest_image_findings(findings)
    assert len(result) == 1


def test_handles_pushed_at_as_string():
    findings = [
        _make_finding("app-a", "sha256:old", "2024-01-01T00:00:00Z"),
        _make_finding("app-a", "sha256:new", "2024-06-01T00:00:00Z"),
    ]
    result = filter_latest_image_findings(findings)
    assert len(result) == 1
    assert _get_hash(result[0]) == "sha256:new"


def test_excludes_repo_when_inspector_latest_differs_from_ecr():
    """If ECR's latest image differs from Inspector's latest, exclude that repo."""
    pushed = datetime(2024, 6, 1, tzinfo=timezone.utc)
    findings = [
        _make_finding("app-a", "sha256:inspector_latest", pushed),
        _make_finding("app-b", "sha256:matches_ecr", pushed),
    ]
    ecr_latest = {
        "app-a": "sha256:ecr_newest_image",   # different → exclude app-a
        "app-b": "sha256:matches_ecr",         # same → keep app-b
    }
    result = filter_latest_image_findings(findings, ecr_latest)
    repos = [_get_repo(f) for f in result]
    assert "app-a" not in repos
    assert "app-b" in repos
    assert len(result) == 1


def test_keeps_repo_when_ecr_latest_not_available():
    """If ECR lookup didn't return a digest for a repo, keep its findings."""
    pushed = datetime(2024, 6, 1, tzinfo=timezone.utc)
    findings = [
        _make_finding("app-a", "sha256:aaa", pushed),
    ]
    ecr_latest = {}  # no ECR info for app-a
    result = filter_latest_image_findings(findings, ecr_latest)
    assert len(result) == 1


def test_ecr_latest_none_behaves_as_before():
    """When ecr_latest is None (not provided), all latest-per-repo findings are kept."""
    old = datetime(2024, 1, 1, tzinfo=timezone.utc)
    new = datetime(2024, 6, 1, tzinfo=timezone.utc)
    findings = [
        _make_finding("app-a", "sha256:old111", old),
        _make_finding("app-a", "sha256:new222", new),
    ]
    result = filter_latest_image_findings(findings, ecr_latest=None)
    assert len(result) == 1
    assert _get_hash(result[0]) == "sha256:new222"


def test_latest_digests_from_images():
    all_images = {
        "app-a": [
            {"digest": "sha256:old", "tags": ["v1"], "pushed_at": datetime(2024, 1, 1, tzinfo=timezone.utc), "last_pulled": None},
            {"digest": "sha256:new", "tags": ["v2"], "pushed_at": datetime(2024, 6, 1, tzinfo=timezone.utc), "last_pulled": None},
        ],
        "app-b": [
            {"digest": "sha256:only", "tags": [], "pushed_at": datetime(2024, 3, 1, tzinfo=timezone.utc), "last_pulled": None},
        ],
    }
    result = latest_digests_from_images(all_images)
    assert result == {"app-a": "sha256:new", "app-b": "sha256:only"}


def test_latest_digests_from_images_empty():
    assert latest_digests_from_images({}) == {}
    assert latest_digests_from_images({"app-a": []}) == {}


def test_includes_in_use_image_even_when_not_latest():
    """In-use images should be reported even if a newer image has been pushed."""
    old = datetime(2024, 1, 1, tzinfo=timezone.utc)
    new = datetime(2024, 6, 1, tzinfo=timezone.utc)
    findings = [
        _make_finding("app-a", "sha256:running", old, in_use_count=3),
        _make_finding("app-a", "sha256:newest", new),
    ]
    ecr_latest = {"app-a": "sha256:newest"}
    result = filter_latest_image_findings(findings, ecr_latest)
    hashes = {_get_hash(f) for f in result}
    assert "sha256:running" in hashes
    assert "sha256:newest" in hashes


def test_includes_in_use_image_when_repo_excluded_by_ecr_mismatch():
    """Even when the repo's Inspector-latest differs from ECR-latest, an in-use
    image in that repo should still be reported."""
    pushed = datetime(2024, 6, 1, tzinfo=timezone.utc)
    findings = [
        _make_finding("app-a", "sha256:inspector_latest", pushed),
        _make_finding("app-a", "sha256:still_running", pushed, in_use_count=1),
    ]
    ecr_latest = {"app-a": "sha256:something_newer"}
    result = filter_latest_image_findings(findings, ecr_latest)
    hashes = {_get_hash(f) for f in result}
    assert "sha256:still_running" in hashes
    assert "sha256:inspector_latest" not in hashes


def _get_repo(finding):
    return finding["resources"][0]["details"]["awsEcrContainerImage"]["repositoryName"]


def _get_hash(finding):
    return finding["resources"][0]["details"]["awsEcrContainerImage"]["imageHash"]
