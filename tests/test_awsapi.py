from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from inspector_report import awsapi
from inspector_report.credentials import Credentials

SAMPLE_FINDING = {
    "findingArn": "arn:1",
    "title": "CVE-2023-1234 - libssl",
    "severity": {"label": "HIGH"},
    "firstObservedAt": "2024-01-01T00:00:00Z",
    "resources": [{
        "type": "AWS_ECR_CONTAINER_IMAGE",
        "details": {"awsEcrContainerImage": {"repositoryName": "my-app"}},
    }],
}


def _client_error(code):
    return ClientError({"Error": {"Code": code, "Message": code}}, "Operation")


def _session_with_pages(pages):
    session = MagicMock()
    client = MagicMock()
    paginator = MagicMock()
    session.client.return_value = client
    client.get_paginator.return_value = paginator
    paginator.paginate.return_value = pages
    return session, paginator


# --- make_session ---

def test_make_session_uses_explicit_credentials():
    creds = Credentials("AKIA1", "secret", "token", "us-west-2")
    session = awsapi.make_session(creds)
    assert session.region_name == "us-west-2"
    resolved = session.get_credentials()
    assert resolved.access_key == "AKIA1"
    assert resolved.token == "token"


def test_make_session_without_credentials_is_ambient():
    session = awsapi.make_session(None, region="eu-west-1")
    assert session.region_name == "eu-west-1"


def test_make_session_without_credentials_resolves_ambient_identity(monkeypatch):
    """None must actually inherit the environment's credentials, not merely accept
    a region - a session built with no keys at all would also pass a region-only
    assertion without proving ambience was used."""
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AMBIENTKEY")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "ambientsecret")
    monkeypatch.delenv("AWS_SESSION_TOKEN", raising=False)
    session = awsapi.make_session(None, region="eu-west-1")
    resolved = session.get_credentials()
    assert resolved.access_key == "AMBIENTKEY"
    assert resolved.secret_key == "ambientsecret"


@pytest.mark.parametrize("creds", [
    Credentials(access_key="", secret_key="secret", region="us-east-1"),
    Credentials(access_key="AKIA1", secret_key="", region="us-east-1"),
    Credentials(access_key="AKIA1", secret_key="secret", region=""),
])
def test_make_session_raises_for_incomplete_credentials(creds):
    with pytest.raises(ValueError, match="access key, secret key and region"):
        awsapi.make_session(creds)


def test_make_session_works_for_complete_credentials():
    creds = Credentials("AKIA1", "secret", "", "us-east-1")
    session = awsapi.make_session(creds)
    assert session.region_name == "us-east-1"
    resolved = session.get_credentials()
    assert resolved.access_key == "AKIA1"


# --- get_account_id ---

def test_get_account_id_returns_the_account():
    session = MagicMock()
    session.client.return_value.get_caller_identity.return_value = {"Account": "111222333444"}
    assert awsapi.get_account_id(session) == "111222333444"
    session.client.assert_called_once_with("sts")


def test_get_account_id_raises_instead_of_returning_unknown():
    session = MagicMock()
    session.client.return_value.get_caller_identity.side_effect = _client_error("ExpiredTokenException")
    with pytest.raises(ClientError):
        awsapi.get_account_id(session)


# --- fetch_findings ---

def test_fetch_findings_returns_findings():
    session, _ = _session_with_pages([{"findings": [SAMPLE_FINDING]}])
    assert awsapi.fetch_findings(session) == [SAMPLE_FINDING]


def test_fetch_findings_builds_severity_filter():
    session, paginator = _session_with_pages([{"findings": []}])
    awsapi.fetch_findings(session, severities=["CRITICAL", "HIGH"])
    criteria = paginator.paginate.call_args[1]["filterCriteria"]
    assert [s["value"] for s in criteria["severity"]] == ["CRITICAL", "HIGH"]


def test_fetch_findings_omits_severity_filter_when_empty():
    session, paginator = _session_with_pages([{"findings": []}])
    awsapi.fetch_findings(session)
    assert "severity" not in paginator.paginate.call_args[1]["filterCriteria"]


def test_fetch_findings_single_repo_uses_api_filter():
    session, paginator = _session_with_pages([{"findings": []}])
    awsapi.fetch_findings(session, repos=["my-app"])
    criteria = paginator.paginate.call_args[1]["filterCriteria"]
    assert criteria["ecrImageRepositoryName"][0]["value"] == "my-app"


def test_fetch_findings_multi_repo_filters_client_side():
    other = dict(SAMPLE_FINDING, findingArn="arn:2", resources=[{
        "details": {"awsEcrContainerImage": {"repositoryName": "other"}}}])
    session, paginator = _session_with_pages([{"findings": [SAMPLE_FINDING, other]}])
    result = awsapi.fetch_findings(session, repos=["my-app", "app-b"])
    assert [f["findingArn"] for f in result] == ["arn:1"]
    assert "ecrImageRepositoryName" not in paginator.paginate.call_args[1]["filterCriteria"]


def test_fetch_findings_paginates_across_pages():
    """Two successful pages, no cancel/error: findings from both are accumulated.

    Covers the same ground as the old (deleted) test_fetcher.py::test_fetch_findings_paginates.
    """
    page2 = dict(SAMPLE_FINDING, findingArn="arn:2")
    session, _ = _session_with_pages([
        {"findings": [SAMPLE_FINDING]},
        {"findings": [page2]},
    ])
    result = awsapi.fetch_findings(session)
    assert [f["findingArn"] for f in result] == ["arn:1", "arn:2"]


def test_fetch_findings_raises_when_first_page_fails():
    session, paginator = _session_with_pages(None)
    paginator.paginate.side_effect = _client_error("ExpiredTokenException")
    with pytest.raises(ClientError):
        awsapi.fetch_findings(session)


def test_fetch_findings_raises_partial_after_first_page():
    def pages():
        yield {"findings": [SAMPLE_FINDING]}
        raise _client_error("ExpiredTokenException")

    session, paginator = _session_with_pages(pages())
    with pytest.raises(awsapi.PartialFindingsError) as excinfo:
        awsapi.fetch_findings(session)
    assert excinfo.value.findings == [SAMPLE_FINDING]


def test_fetch_findings_raises_partial_when_first_page_was_empty():
    """A page was read even though it happened to carry zero findings - the caller
    must still learn that partial data was retrieved rather than none at all."""
    def pages():
        yield {"findings": []}
        raise _client_error("ExpiredTokenException")

    session, _ = _session_with_pages(pages())
    with pytest.raises(awsapi.PartialFindingsError) as excinfo:
        awsapi.fetch_findings(session)
    assert excinfo.value.findings == []


def test_partial_findings_respect_the_repo_filter():
    """A PartialFindingsError raised with a multi-repo filter configured must not
    leak findings from repos the caller never asked for."""
    other = dict(SAMPLE_FINDING, findingArn="arn:2", resources=[{
        "details": {"awsEcrContainerImage": {"repositoryName": "other"}}}])

    def pages():
        yield {"findings": [SAMPLE_FINDING, other]}
        raise _client_error("ExpiredTokenException")

    session, _ = _session_with_pages(pages())
    with pytest.raises(awsapi.PartialFindingsError) as excinfo:
        awsapi.fetch_findings(session, repos=["my-app", "app-b"])
    assert [f["findingArn"] for f in excinfo.value.findings] == ["arn:1"]


def test_fetch_findings_stops_when_cancelled():
    session, _ = _session_with_pages([{"findings": [SAMPLE_FINDING]}, {"findings": [SAMPLE_FINDING]}])
    calls = []

    def cancel():
        calls.append(1)
        return len(calls) > 1

    assert len(awsapi.fetch_findings(session, cancel=cancel)) == 1


# --- fetch_all_ecr_repos ---

def test_fetch_all_ecr_repos_returns_repo_names():
    session, paginator = _session_with_pages([
        {"repositories": [{"repositoryName": "app-a"}, {"repositoryName": "app-b"}]},
        {"repositories": [{"repositoryName": "app-c"}]},
    ])
    assert awsapi.fetch_all_ecr_repos(session) == {"app-a", "app-b", "app-c"}


def test_fetch_all_ecr_repos_raises_on_error():
    """Unlike the old report.py version, this no longer swallows errors and
    return an empty set - the caller decides what a failure means."""
    session, paginator = _session_with_pages(None)
    paginator.paginate.side_effect = _client_error("AccessDeniedException")
    with pytest.raises(ClientError):
        awsapi.fetch_all_ecr_repos(session)


# --- fetch_ecr_images ---

def test_fetch_ecr_images_collects_image_details():
    session = MagicMock()
    client = MagicMock()
    paginator = MagicMock()
    session.client.return_value = client
    client.get_paginator.return_value = paginator
    paginator.paginate.return_value = [{"imageDetails": [
        {"imageDigest": "sha256:a", "imagePushedAt": "PUSHED", "imageTags": ["v1"]},
    ]}]

    result = awsapi.fetch_ecr_images(session, ["my-app"])
    assert result["my-app"][0]["digest"] == "sha256:a"
    assert result["my-app"][0]["tags"] == ["v1"]


def test_fetch_ecr_images_includes_last_pulled_and_multiple_images():
    """Covers multi-image-per-repo and last_pulled fields, lost when the old
    (deleted) test_latest_image.py::test_fetch_ecr_images was removed."""
    session = MagicMock()
    client = MagicMock()
    paginator = MagicMock()
    session.client.return_value = client
    client.get_paginator.return_value = paginator
    paginator.paginate.return_value = [{"imageDetails": [
        {
            "imageDigest": "sha256:older",
            "imagePushedAt": datetime(2024, 1, 1, tzinfo=timezone.utc),
            "imageTags": ["v1.0"],
            "lastRecordedPullTime": datetime(2024, 2, 1, tzinfo=timezone.utc),
        },
        {
            "imageDigest": "sha256:newest",
            "imagePushedAt": datetime(2024, 6, 1, tzinfo=timezone.utc),
            "imageTags": ["v2.0", "latest"],
        },
    ]}]

    result = awsapi.fetch_ecr_images(session, ["my-repo"])
    assert len(result["my-repo"]) == 2
    assert result["my-repo"][0]["digest"] == "sha256:older"
    assert result["my-repo"][0]["last_pulled"] == datetime(2024, 2, 1, tzinfo=timezone.utc)
    assert result["my-repo"][1]["digest"] == "sha256:newest"
    assert result["my-repo"][1]["last_pulled"] is None


def test_fetch_ecr_images_reports_per_repo_errors_and_continues():
    session = MagicMock()
    client = MagicMock()
    paginator = MagicMock()
    session.client.return_value = client
    client.get_paginator.return_value = paginator
    paginator.paginate.side_effect = [
        _client_error("RepositoryNotFoundException"),
        [{"imageDetails": [{"imageDigest": "sha256:b", "imagePushedAt": "PUSHED"}]}],
    ]
    seen = []

    result = awsapi.fetch_ecr_images(session, ["gone", "present"], on_error=lambda r, e: seen.append(r))
    assert [r for r in seen] == ["gone"]
    assert result["present"][0]["digest"] == "sha256:b"


def test_fetch_ecr_images_stops_when_cancelled_between_repositories():
    """cancel is checked once per repository, before that repository's pages are
    fetched (awsapi.py:181-183) - a repository already in progress finishes, but no
    further repository is started once cancellation is observed."""
    session = MagicMock()
    client = MagicMock()
    paginator = MagicMock()
    session.client.return_value = client
    client.get_paginator.return_value = paginator
    paginator.paginate.return_value = [{"imageDetails": [
        {"imageDigest": "sha256:a", "imagePushedAt": "PUSHED"},
    ]}]
    calls = []

    def cancel():
        calls.append(1)
        return len(calls) > 1  # False before "first", True before "second"

    result = awsapi.fetch_ecr_images(session, ["first", "second", "third"], cancel=cancel)
    assert "first" in result
    assert "second" not in result
    assert "third" not in result


def test_fetch_ecr_images_stops_on_credential_error():
    session = MagicMock()
    client = MagicMock()
    paginator = MagicMock()
    session.client.return_value = client
    client.get_paginator.return_value = paginator
    paginator.paginate.side_effect = _client_error("ExpiredTokenException")

    with pytest.raises(ClientError):
        awsapi.fetch_ecr_images(session, ["a", "b", "c"])


def test_fetch_ecr_images_raises_partial_on_credential_error_mid_sweep():
    """A credential error after at least one repository succeeded must carry what
    was already gathered, so the caller can still write a partial cleanup report."""
    session = MagicMock()
    client = MagicMock()
    paginator = MagicMock()
    session.client.return_value = client
    client.get_paginator.return_value = paginator
    paginator.paginate.side_effect = [
        [{"imageDetails": [{"imageDigest": "sha256:a", "imagePushedAt": "PUSHED"}]}],
        _client_error("ExpiredTokenException"),
    ]

    with pytest.raises(awsapi.PartialEcrImagesError) as excinfo:
        awsapi.fetch_ecr_images(session, ["first", "second"])
    assert excinfo.value.images["first"][0]["digest"] == "sha256:a"


# --- error helpers ---

@pytest.mark.parametrize("code", ["ExpiredTokenException", "ExpiredToken", "UnrecognizedClientException", "InvalidClientTokenId"])
def test_is_credential_error_true(code):
    assert awsapi.is_credential_error(_client_error(code)) is True


def test_is_credential_error_false_for_repo_missing():
    assert awsapi.is_credential_error(_client_error("RepositoryNotFoundException")) is False


def test_describe_error_translates_expiry():
    assert "expired" in awsapi.describe_error(_client_error("ExpiredTokenException")).lower()


def test_describe_error_translates_permission_error_with_path():
    exc = PermissionError(13, "Permission denied")
    exc.filename = r"C:\reports\report.xlsx"
    message = awsapi.describe_error(exc)
    assert r"C:\reports\report.xlsx" in message
    assert "close it and re-run" in message


def test_describe_error_translates_permission_error_without_path():
    exc = PermissionError(13, "Permission denied")
    message = awsapi.describe_error(exc)
    assert "open in another program" in message
    assert "close it and re-run" in message
