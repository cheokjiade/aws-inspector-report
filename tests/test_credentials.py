from datetime import datetime

from inspector_report.credentials import Credentials, parse_credentials_block

EXPORT_BLOCK = """
export AWS_ACCESS_KEY_ID=ASIAEXAMPLE123
export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
export AWS_SESSION_TOKEN=IQoJb3JpZ2luX2VjEXAMPLE
export AWS_DEFAULT_REGION=us-east-1
"""


def test_parses_export_block():
    result = parse_credentials_block(EXPORT_BLOCK)
    creds = result.credentials
    assert creds.access_key == "ASIAEXAMPLE123"
    assert creds.secret_key == "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    assert creds.session_token == "IQoJb3JpZ2luX2VjEXAMPLE"
    assert creds.region == "us-east-1"
    assert result.warnings == []


def test_parses_bare_key_value_lines():
    result = parse_credentials_block("AWS_ACCESS_KEY_ID=AKIA1\nAWS_SECRET_ACCESS_KEY=s3cret\n")
    assert result.credentials.access_key == "AKIA1"
    assert result.credentials.secret_key == "s3cret"


def test_parses_windows_set_syntax():
    result = parse_credentials_block("set AWS_ACCESS_KEY_ID=AKIA2\nset AWS_REGION=eu-west-1\n")
    assert result.credentials.access_key == "AKIA2"
    assert result.credentials.region == "eu-west-1"


def test_parses_powershell_syntax():
    text = '$env:AWS_ACCESS_KEY_ID = "AKIA3"\n$env:AWS_SECRET_ACCESS_KEY="sec3"\n'
    result = parse_credentials_block(text)
    assert result.credentials.access_key == "AKIA3"
    assert result.credentials.secret_key == "sec3"


def test_parses_ini_block_with_profile_header():
    text = "[prod]\naws_access_key_id = AKIA4\naws_secret_access_key = sec4\nregion = ap-southeast-1\n"
    result = parse_credentials_block(text)
    assert result.credentials.access_key == "AKIA4"
    assert result.credentials.secret_key == "sec4"
    assert result.credentials.region == "ap-southeast-1"


def test_strips_quotes_semicolons_and_crlf():
    text = 'export AWS_ACCESS_KEY_ID="AKIA5";\r\nexport AWS_SECRET_ACCESS_KEY=\'sec5\';\r\n'
    result = parse_credentials_block(text)
    assert result.credentials.access_key == "AKIA5"
    assert result.credentials.secret_key == "sec5"


def test_parses_expiration():
    result = parse_credentials_block("export AWS_CREDENTIAL_EXPIRATION=2026-08-03T14:30:00Z\n")
    expires = result.credentials.expires_at
    assert (expires.year, expires.month, expires.day, expires.hour, expires.minute) == (2026, 8, 3, 14, 30)
    assert expires.utcoffset().total_seconds() == 0


def test_unparseable_expiration_warns_without_losing_the_credentials():
    result = parse_credentials_block(
        "export AWS_ACCESS_KEY_ID=AKIA9\nexport AWS_CREDENTIAL_EXPIRATION=soon\n"
    )
    assert result.credentials.access_key == "AKIA9"
    assert result.credentials.expires_at is None
    assert any("expiry" in w.lower() or "credential expiry time" in w.lower() for w in result.warnings)


def test_unrecognised_lines_become_warnings_without_aborting():
    text = "export AWS_ACCESS_KEY_ID=AKIA6\nsome noise here\n"
    result = parse_credentials_block(text)
    assert result.credentials.access_key == "AKIA6"
    assert len(result.warnings) == 1
    assert "line 2" in result.warnings[0]
    assert "some noise here" not in result.warnings[0]


def test_aws_profile_gets_a_targeted_warning():
    result = parse_credentials_block("export AWS_PROFILE=prod\n")
    assert any("profile" in w.lower() and "CLI" in w for w in result.warnings)


def test_empty_text_yields_empty_credentials():
    result = parse_credentials_block("")
    assert result.credentials.access_key == ""
    assert result.credentials.is_complete is False


def test_is_complete_requires_key_secret_and_region():
    assert Credentials("k", "s", "", "us-east-1").is_complete is True
    assert Credentials("k", "s", "", "").is_complete is False
    assert Credentials("k", "", "", "us-east-1").is_complete is False


def test_repr_does_not_leak_secrets():
    creds = Credentials("AKIA7", "SUPERSECRET", "TOKENVALUE", "us-east-1")
    text = repr(creds)
    assert "SUPERSECRET" not in text
    assert "TOKENVALUE" not in text
    assert "AKIA7" in text


def test_warnings_never_echo_unparsed_line_content():
    text = '{"AccessKeyId": "ASIAEXAMPLE", "SecretAccessKey": "SUPERSECRETVALUE", "SessionToken": "TOKENVALUE123"}\n'
    result = parse_credentials_block(text)
    joined = " ".join(result.warnings)
    assert "SUPERSECRETVALUE" not in joined
    assert "TOKENVALUE123" not in joined
    assert result.warnings  # the line is still reported, just not quoted


def test_expiry_warning_does_not_echo_the_value():
    result = parse_credentials_block("export AWS_CREDENTIAL_EXPIRATION=notatime\n")
    assert result.credentials.expires_at is None
    assert "notatime" not in " ".join(result.warnings)


def test_leading_bom_does_not_break_parsing():
    result = parse_credentials_block("﻿export AWS_ACCESS_KEY_ID=AKIABOM\n")
    assert result.credentials.access_key == "AKIABOM"
    assert result.warnings == []


def test_parses_ini_block_without_profile_header():
    text = "aws_access_key_id = AKIA8\naws_secret_access_key = sec8\n"
    result = parse_credentials_block(text)
    assert result.credentials.access_key == "AKIA8"
    assert result.credentials.secret_key == "sec8"
