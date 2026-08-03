"""Every AWS call, and nothing else.

Each function takes an explicit boto3.Session. Constructing clients from ambient
credentials would let one environment silently inherit another's - or the developer
machine's - identity when several accounts are processed in one process.

Nothing here is swallowed. The same ExpiredTokenException is fatal while resolving
identity and merely degrading during the ECR sweep, so the caller decides.
"""

import boto3

from .processing import filter_findings_by_repo

CREDENTIAL_ERROR_CODES = {
    "ExpiredToken",
    "ExpiredTokenException",
    "InvalidClientTokenId",
    "UnrecognizedClientException",
    "RequestExpired",
    "AuthFailure",
}

_MESSAGES = {
    "ExpiredToken": "credentials expired - paste fresh ones and re-run this environment",
    "ExpiredTokenException": "credentials expired - paste fresh ones and re-run this environment",
    "RequestExpired": "credentials expired - paste fresh ones and re-run this environment",
    "UnrecognizedClientException": "access key not valid in this region",
    "InvalidClientTokenId": "access key not valid in this region",
    "AccessDenied": "access denied - the credentials lack the required permission",
    "AccessDeniedException": "access denied - the credentials lack the required permission",
    "UnauthorizedException": "access denied - the credentials lack the required permission",
}


class PartialFindingsError(Exception):
    """Raised when findings pagination fails after at least one page was read.

    Carries what was retrieved so the caller can still write a (marked) report.
    """

    def __init__(self, findings, cause):
        super().__init__(str(cause))
        self.findings = findings
        self.cause = cause


class PartialEcrImagesError(Exception):
    """Raised when the ECR sweep aborts after at least one repository succeeded.

    Carries what was gathered so a partial cleanup report can still be written.
    """

    def __init__(self, images, cause):
        super().__init__(str(cause))
        self.images = images
        self.cause = cause


def error_code(exc):
    """Return the AWS error code for a botocore ClientError, else ''."""
    response = getattr(exc, "response", None) or {}
    return response.get("Error", {}).get("Code", "")


def is_credential_error(exc):
    return error_code(exc) in CREDENTIAL_ERROR_CODES


def describe_error(exc):
    """Translate an AWS exception into something a user can act on."""
    code = error_code(exc)
    if code in _MESSAGES:
        return _MESSAGES[code]
    if type(exc).__name__ == "EndpointConnectionError":
        return "cannot reach AWS - check the region and network"
    if isinstance(exc, PermissionError):
        path = getattr(exc, "filename2", None) or getattr(exc, "filename", None)
        if path:
            return "{} is open in another program - close it and re-run".format(path)
        return "the file is open in another program - close it and re-run"
    return str(exc)


def make_session(credentials=None, region=None):
    """Build a session. credentials=None resolves ambiently (CLI only).

    An explicit but incomplete Credentials is refused rather than silently falling back
    to ambient credentials: a mis-parsed paste that yielded only, say, a region must not
    produce a session that reports on the machine's own AWS identity under a label the
    user believes is a different account.
    """
    if credentials is None:
        return boto3.Session(region_name=region) if region else boto3.Session()
    if not credentials.is_complete:
        raise ValueError("access key, secret key and region are all required")
    return boto3.Session(
        aws_access_key_id=credentials.access_key,
        aws_secret_access_key=credentials.secret_key,
        aws_session_token=credentials.session_token or None,
        region_name=region or credentials.region,
    )


def get_account_id(session):
    """Resolve the AWS account ID. Raises - the caller decides what that means."""
    return session.client("sts").get_caller_identity()["Account"]


def _apply_repo_filter(findings, repos):
    """Apply the client-side repository filter used when more than one repo is requested.

    Applied on both the success and the partial-failure path: a partial report must
    still respect the repository filter the caller asked for.
    """
    if len(repos) > 1:
        return filter_findings_by_repo(findings, repos)
    return findings


def fetch_findings(session, severities=(), repos=(), statuses=("ACTIVE",), cancel=None):
    """Fetch ECR package-vulnerability findings.

    Raises PartialFindingsError if pagination fails after at least one page was read -
    tracked explicitly by a page counter, not by whether any findings were collected, so
    a first page that legitimately contains zero findings still counts as "read" and a
    later failure is reported as partial rather than total. A run that loses access
    mid-fetch can still report what it has.

    cancel, if given, is checked before each page's findings are merged in: a page
    already retrieved from the API is discarded, not partially merged, when
    cancellation is observed.
    """
    client = session.client("inspector2")
    paginator = client.get_paginator("list_findings")

    filter_criteria = {
        "findingType": [{"comparison": "EQUALS", "value": "PACKAGE_VULNERABILITY"}],
        "resourceType": [{"comparison": "EQUALS", "value": "AWS_ECR_CONTAINER_IMAGE"}],
        "findingStatus": [{"comparison": "EQUALS", "value": s} for s in statuses],
    }
    if severities:
        filter_criteria["severity"] = [
            {"comparison": "EQUALS", "value": s} for s in severities
        ]
    # The API ANDs multiple repository values, so only a single repo can be filtered
    # server-side; more than one is filtered client-side below.
    if len(repos) == 1:
        filter_criteria["ecrImageRepositoryName"] = [
            {"comparison": "EQUALS", "value": repos[0]}
        ]

    findings = []
    pages_read = 0
    pages = paginator.paginate(filterCriteria=filter_criteria)
    try:
        for page in pages:
            if cancel and cancel():
                break
            findings.extend(page.get("findings", []))
            pages_read += 1
    except Exception as exc:
        if pages_read:
            raise PartialFindingsError(_apply_repo_filter(findings, repos), exc)
        raise

    return _apply_repo_filter(findings, repos)


def fetch_all_ecr_repos(session):
    """Return every ECR repository name in the account/region. Raises on failure."""
    paginator = session.client("ecr").get_paginator("describe_repositories")
    names = set()
    for page in paginator.paginate():
        for repo in page.get("repositories", []):
            name = repo.get("repositoryName")
            if name:
                names.add(name)
    return names


def fetch_ecr_images(session, repo_names, cancel=None, on_error=None):
    """Fetch image details per repository.

    Per-repository failures are reported through on_error(repo, exc) and skipped, which
    is what the old bare "except Exception: continue" did - except that a credential
    failure is re-raised instead of quietly emptying the rest of the report.

    cancel, if given, is checked once per repository, before that repository's pages are
    fetched - not mid-pagination within a single repository's describe_images calls.
    """
    client = session.client("ecr")
    all_images = {}
    for repo in repo_names:
        if cancel and cancel():
            break
        try:
            paginator = client.get_paginator("describe_images")
            images = []
            for page in paginator.paginate(repositoryName=repo):
                for img in page.get("imageDetails", []):
                    digest = img.get("imageDigest")
                    pushed = img.get("imagePushedAt")
                    if digest and pushed:
                        images.append({
                            "digest": digest,
                            "tags": img.get("imageTags", []),
                            "pushed_at": pushed,
                            "last_pulled": img.get("lastRecordedPullTime"),
                        })
            all_images[repo] = images
        except Exception as exc:
            if is_credential_error(exc):
                if all_images:
                    raise PartialEcrImagesError(all_images, exc)
                raise
            if on_error:
                on_error(repo, exc)
    return all_images
