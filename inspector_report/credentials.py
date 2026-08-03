"""Parse a pasted AWS credential block into structured credentials.

Users copy short-lived credentials out of an SSO portal or a terminal in whatever form
that tool emits. Accepting every common dialect in one text box is the whole point: the
alternative is the user hand-editing four fields under time pressure.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

_KEY_ALIASES = {
    "AWS_ACCESS_KEY_ID": "access_key",
    "AWS_SECRET_ACCESS_KEY": "secret_key",
    "AWS_SESSION_TOKEN": "session_token",
    "AWS_SECURITY_TOKEN": "session_token",
    "AWS_REGION": "region",
    "AWS_DEFAULT_REGION": "region",
    "AWS_CREDENTIAL_EXPIRATION": "expires_at",
    "AWS_SESSION_EXPIRATION": "expires_at",
    # ini-style keys, upper-cased before lookup
    "AWS_ACCESS_KEY": "access_key",
    "AWS_SECRET_KEY": "secret_key",
    "REGION": "region",
}

# "export K=V", "set K=V", "$env:K = V", "K=V", "k = v"
_ASSIGNMENT_RE = re.compile(
    r"""^\s*
    (?:export\s+|set\s+|\$env:)?      # optional shell prefix
    (?P<key>[A-Za-z_][A-Za-z0-9_]*)
    \s*=\s*
    (?P<value>.*?)
    \s*;?\s*$
    """,
    re.VERBOSE,
)

_INI_HEADER_RE = re.compile(r"^\s*\[[^\]]*\]\s*$")


@dataclass(frozen=True)
class Credentials:
    """One environment's AWS credentials. Secrets are kept out of the repr."""

    access_key: str = ""
    secret_key: str = field(default="", repr=False)
    session_token: str = field(default="", repr=False)
    region: str = ""
    expires_at: Optional[datetime] = None

    @property
    def is_complete(self):
        """True when a run can be attempted.

        A partial set does not fail cleanly: botocore signs the request with whatever it
        has and dies somewhere unrecognisable, so callers check this first.
        """
        return bool(self.access_key and self.secret_key and self.region)


@dataclass(frozen=True)
class ParseResult:
    credentials: Credentials
    warnings: list


def _strip_value(raw):
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    return value.strip()


def _parse_expiration(value):
    """Parse an ISO-8601 expiry. Returns None when unparseable — expiry is advisory."""
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def parse_credentials_block(text):
    """Parse pasted credentials. Never raises: unknown lines become warnings."""
    fields = {}
    warnings = []

    # Strip BOM if present
    text_clean = (text or "").lstrip('﻿')

    for lineno, line in enumerate(text_clean.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or _INI_HEADER_RE.match(stripped):
            continue

        match = _ASSIGNMENT_RE.match(stripped)
        if not match:
            warnings.append("Ignored line {}: not in KEY=value form".format(lineno))
            continue

        key = match.group("key").upper()
        value = _strip_value(match.group("value"))

        if key == "AWS_PROFILE":
            warnings.append(
                "AWS_PROFILE is CLI-only; paste the access key, secret and session token instead."
            )
            continue

        target = _KEY_ALIASES.get(key)
        if target is None:
            warnings.append("Ignored unrecognised variable: {}".format(key))
            continue

        if target == "expires_at":
            parsed = _parse_expiration(value)
            if parsed is None:
                warnings.append("Could not read the credential expiry time; expiry countdown disabled.")
            else:
                fields[target] = parsed
        else:
            fields[target] = value

    return ParseResult(credentials=Credentials(**fields), warnings=warnings)
