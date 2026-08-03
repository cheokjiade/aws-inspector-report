from datetime import datetime, timezone, timedelta
import pytest
from inspector_report.processing import (
    normalize_findings,
    age_bucket,
    filter_findings_by_repo,
    is_deletable_image,
)


def make_finding(severity="HIGH", repo="my-app", days_ago=10, remediation_text=None):
    first_observed = datetime.now(timezone.utc) - timedelta(days=days_ago)
    finding = {
        "title": "CVE-2023-1234 - libssl",
        "description": "A buffer overflow in libssl.",
        "severity": {"label": severity},
        "firstObservedAt": first_observed.isoformat(),
        "remediation": {},
        "resources": [{
            "type": "AWS_ECR_CONTAINER_IMAGE",
            "details": {
                "awsEcrContainerImage": {"repositoryName": repo}
            }
        }],
    }
    if remediation_text:
        finding["remediation"] = {"recommendation": {"text": remediation_text}}
    return finding


# --- age_bucket tests ---

def test_age_bucket_under_30():
    assert age_bucket(29) == "< 30 days"

def test_age_bucket_30_to_60():
    assert age_bucket(30) == "30-60 days"
    assert age_bucket(60) == "30-60 days"

def test_age_bucket_60_to_90():
    assert age_bucket(61) == "60-90 days"
    assert age_bucket(90) == "60-90 days"

def test_age_bucket_over_90():
    assert age_bucket(91) == "> 90 days"


# --- normalize_findings tests ---

def test_normalize_basic_fields():
    raw = [make_finding(severity="HIGH", repo="my-app", days_ago=10)]
    result = normalize_findings(raw)
    assert len(result) == 1
    f = result[0]
    assert f["repo"] == "my-app"
    assert f["severity"] == "HIGH"
    assert f["age_bucket"] == "< 30 days"
    assert f["title"] == "CVE-2023-1234 - libssl"


def test_normalize_severity_as_plain_string():
    """Real AWS API sometimes returns severity as a plain string, not a dict."""
    raw = [make_finding(severity="HIGH")]
    raw[0]["severity"] = "HIGH"  # plain string instead of {"label": "HIGH"}
    result = normalize_findings(raw)
    assert result[0]["severity"] == "HIGH"


def test_normalize_first_observed_as_datetime_object():
    """boto3 deserializes firstObservedAt as a datetime object, not a string."""
    raw = [make_finding(days_ago=10)]
    raw[0]["firstObservedAt"] = datetime.now(timezone.utc) - timedelta(days=10)
    result = normalize_findings(raw)
    assert result[0]["age_bucket"] == "< 30 days"


def test_normalize_informational_becomes_untriaged():
    raw = [make_finding(severity="INFORMATIONAL")]
    result = normalize_findings(raw)
    assert result[0]["severity"] == "UNTRIAGED"


def test_normalize_missing_severity_becomes_untriaged():
    raw = [make_finding()]
    raw[0]["severity"] = {}
    result = normalize_findings(raw)
    assert result[0]["severity"] == "UNTRIAGED"


UPGRADE_MSG = "Upgrade your installed software packages to the proposed fixed in version and release."


def test_normalize_remediation_fixed_version_uses_upgrade_message():
    raw = [make_finding()]
    raw[0]["packageVulnerabilityDetails"] = {
        "vulnerablePackages": [{"fixedInVersion": "3.0.9", "remediation": "Update to 3.0.9"}]
    }
    result = normalize_findings(raw)
    assert result[0]["remediation"].startswith(UPGRADE_MSG)
    assert "Update to 3.0.9" in result[0]["remediation"]


def test_normalize_remediation_fixed_version_deduplicates_package_fixes():
    raw = [make_finding()]
    raw[0]["packageVulnerabilityDetails"] = {
        "vulnerablePackages": [
            {"fixedInVersion": "3.0.9", "remediation": "Update to 3.0.9"},
            {"fixedInVersion": "3.0.9", "remediation": "Update to 3.0.9"},
        ]
    }
    result = normalize_findings(raw)
    assert result[0]["remediation"].count("Update to 3.0.9") == 1


def test_normalize_remediation_no_fixed_version_uses_recommendation_text():
    raw = [make_finding(remediation_text="Apply the vendor patch manually.")]
    result = normalize_findings(raw)
    assert result[0]["remediation"] == "Apply the vendor patch manually."
    assert UPGRADE_MSG not in result[0]["remediation"]


def test_normalize_remediation_none_provided_excluded():
    raw = [make_finding(remediation_text="None provided")]
    result = normalize_findings(raw)
    assert "None provided" not in result[0]["remediation"]


def test_normalize_empty_remediation():
    raw = [make_finding()]
    result = normalize_findings(raw)
    assert result[0]["remediation"] == ""


def test_normalize_age_over_90():
    raw = [make_finding(days_ago=100)]
    result = normalize_findings(raw)
    assert result[0]["age_bucket"] == "> 90 days"


def test_normalize_missing_repo_becomes_unknown():
    raw = [{
        "title": "CVE-2023-1234",
        "description": "A vulnerability.",
        "severity": {"label": "HIGH"},
        "firstObservedAt": (datetime.now(timezone.utc) - timedelta(days=5)).isoformat(),
        "remediation": {},
        "resources": [],
    }]
    result = normalize_findings(raw)
    assert result[0]["repo"] == "(unknown)"


# --- vulnerability_id extraction tests ---

def test_normalize_extracts_vulnerability_id():
    raw = [make_finding()]
    raw[0]["packageVulnerabilityDetails"] = {"vulnerabilityId": "CVE-2024-9999"}
    result = normalize_findings(raw)
    assert result[0]["vulnerability_id"] == "CVE-2024-9999"


def test_normalize_vulnerability_id_null_becomes_empty_string():
    raw = [make_finding()]
    raw[0]["packageVulnerabilityDetails"] = {"vulnerabilityId": None}
    result = normalize_findings(raw)
    assert result[0]["vulnerability_id"] == ""


def test_normalize_vulnerability_id_missing_field_becomes_empty_string():
    raw = [make_finding()]
    # No packageVulnerabilityDetails at all
    result = normalize_findings(raw)
    assert result[0]["vulnerability_id"] == ""


def test_normalize_in_use_and_tags_populated():
    raw = [make_finding()]
    raw[0]["resources"][0]["details"]["awsEcrContainerImage"].update({
        "inUseCount": 5,
        "imageTags": ["v1.2.3", "prod"],
    })
    result = normalize_findings(raw)
    assert result[0]["in_use"] is True
    assert result[0]["tags"] == ["v1.2.3", "prod"]


def test_normalize_in_use_defaults_to_false():
    raw = [make_finding()]  # no inUseCount, no imageTags
    result = normalize_findings(raw)
    assert result[0]["in_use"] is False
    assert result[0]["tags"] == []


def test_normalize_in_use_unaffected_by_trailing_non_ecr_resource():
    """Regression: a trailing non-ECR resource must not shadow the ECR details
    that populate in_use/tags."""
    raw = [make_finding()]
    raw[0]["resources"][0]["details"]["awsEcrContainerImage"].update({
        "inUseCount": 2,
        "imageTags": ["live"],
    })
    # Add a second resource with no awsEcrContainerImage block at all
    raw[0]["resources"].append({"type": "OTHER", "details": {}})
    result = normalize_findings(raw)
    assert result[0]["in_use"] is True
    assert result[0]["tags"] == ["live"]


# --- filter_findings_by_repo ---

def test_filter_findings_by_repo_matches_any_resource():
    finding = {
        "findingArn": "arn:multi",
        "resources": [
            {"details": {"awsEcrContainerImage": {"repositoryName": "other"}}},
            {"details": {"awsEcrContainerImage": {"repositoryName": "app-a"}}},
        ],
    }
    assert filter_findings_by_repo([finding], ["app-a"]) == [finding]


def test_filter_findings_by_repo_excludes_non_matching():
    finding = {
        "findingArn": "arn:none",
        "resources": [{"details": {"awsEcrContainerImage": {"repositoryName": "other"}}}],
    }
    assert filter_findings_by_repo([finding], ["app-a"]) == []


# --- is_deletable_image ---
# Shared by excel.write_ecr_cleanup_report (the "Images to Delete" sheet) and
# runner.run (the "N old/idle images" summary count) - a single source of truth so
# the logged count can never disagree with the sheet describing it.

def test_is_deletable_image_true_when_neither_latest_nor_in_use():
    assert is_deletable_image("sha256:old", "sha256:new", {"sha256:running"}) is True


def test_is_deletable_image_false_when_latest():
    assert is_deletable_image("sha256:new", "sha256:new", set()) is False


def test_is_deletable_image_false_when_in_use():
    assert is_deletable_image("sha256:old", "sha256:new", {"sha256:old"}) is False


def test_is_deletable_image_true_when_no_latest_known():
    assert is_deletable_image("sha256:old", None, set()) is True
