"""Unit tests for gui/redact.py.

docs/ARCHITECTURE.md invariant 4 leans on this module to scrub secret values
out of log/status text before they can reach a widget or a saved log file, but
until this file existed nothing directly exercised Redactor.scrub, its
longest-first masking order, the MIN_LENGTH floor, or its thread safety
(add() runs on the UI thread while scrub() runs on the worker thread as
progress events stream in - see the module docstring).
"""

import threading

from inspector_report.credentials import Credentials
from inspector_report.gui.redact import MASK, MIN_LENGTH, Redactor


# --- scrub() ---

def test_scrub_replaces_a_registered_secret():
    r = Redactor()
    r.add("supersecretvalue123")
    assert r.scrub("token=supersecretvalue123 end") == "token={} end".format(MASK)


def test_scrub_replaces_every_occurrence():
    r = Redactor()
    r.add("supersecretvalue123")
    text = "supersecretvalue123 and again supersecretvalue123"
    assert r.scrub(text) == "{} and again {}".format(MASK, MASK)


def test_scrub_leaves_text_with_no_registered_secret_unchanged():
    r = Redactor()
    r.add("supersecretvalue123")
    assert r.scrub("nothing secret here") == "nothing secret here"


def test_scrub_handles_falsy_text_without_erroring():
    r = Redactor()
    r.add("supersecretvalue123")
    assert r.scrub("") == ""
    assert r.scrub(None) is None


def test_clear_removes_previously_registered_secrets():
    r = Redactor()
    r.add("supersecretvalue123")
    r.clear()
    text = "token=supersecretvalue123"
    assert r.scrub(text) == text


# --- longest-first ordering ---

def test_scrub_masks_the_longest_match_first_when_one_secret_contains_another():
    r = Redactor()
    short = "AAAAAAAA"        # 8 chars - exactly MIN_LENGTH
    long_ = "AAAAAAAABBBB"    # contains `short` as a prefix
    r.add(short)
    r.add(long_)

    result = r.scrub("prefix AAAAAAAABBBB suffix")

    # If the shorter secret were masked first, "BBBB" would survive next to a
    # mask instead of the whole longer secret being masked as one unit.
    assert result == "prefix {} suffix".format(MASK)
    assert "BBBB" not in result


def test_scrub_still_masks_the_shorter_secret_when_it_appears_alone():
    r = Redactor()
    r.add("AAAAAAAA")
    r.add("AAAAAAAABBBB")

    assert r.scrub("only AAAAAAAA here") == "only {} here".format(MASK)


# --- MIN_LENGTH ---

def test_add_ignores_a_value_shorter_than_min_length():
    r = Redactor()
    short_secret = "a" * (MIN_LENGTH - 1)
    r.add(short_secret)

    text = "value={} end".format(short_secret)
    assert r.scrub(text) == text  # left unmasked: too short to trust as a secret


def test_add_accepts_a_value_exactly_at_min_length():
    r = Redactor()
    secret = "a" * MIN_LENGTH
    r.add(secret)

    assert r.scrub("value={} end".format(secret)) == "value={} end".format(MASK)


def test_add_ignores_empty_and_none():
    r = Redactor()
    r.add("")
    r.add(None)
    assert r.scrub("value=anything") == "value=anything"


def test_add_credentials_registers_only_the_secret_key_and_session_token():
    """See AGENTS.md invariant 4: the secret key and session token never
    appear in a repr, log line, or session file; the access key ID and region
    are not secret and may appear."""
    r = Redactor()
    creds = Credentials(
        access_key="AKIAEXAMPLE1234567",
        secret_key="thesecretkeyvalue1234",
        session_token="thesessiontokenvalue5678",
        region="us-east-1",
    )
    r.add_credentials(creds)

    scrubbed = r.scrub("access={} secret={} token={} region={}".format(
        creds.access_key, creds.secret_key, creds.session_token, creds.region))

    assert creds.access_key in scrubbed
    assert creds.region in scrubbed
    assert creds.secret_key not in scrubbed
    assert creds.session_token not in scrubbed


# --- thread safety ---

def test_scrub_is_thread_safe_under_concurrent_add_and_scrub():
    """add() (UI thread) and scrub() (worker thread) touch the same
    underlying set concurrently in real use; this drives both at once across
    several threads and requires no exception and a fully-masked result once
    every writer has finished."""
    r = Redactor()
    secrets = ["secret-value-{:03d}-XXXXXXXX".format(i) for i in range(50)]
    errors = []

    def add_all():
        try:
            for s in secrets:
                r.add(s)
        except Exception as exc:  # pragma: no cover - failure path only
            errors.append(exc)

    def scrub_repeatedly():
        try:
            for _ in range(200):
                r.scrub(" ".join(secrets))
        except Exception as exc:  # pragma: no cover - failure path only
            errors.append(exc)

    threads = (
        [threading.Thread(target=add_all) for _ in range(4)]
        + [threading.Thread(target=scrub_repeatedly) for _ in range(4)]
    )
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    final = r.scrub(" ".join(secrets))
    assert all(secret not in final for secret in secrets)
