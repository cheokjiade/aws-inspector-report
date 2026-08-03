"""Redact secrets from log text by exact value.

Shape-based masking cannot work here: an AWS secret key is 40 characters of
[A-Za-z0-9/+] with no distinguishing prefix, so a pattern either misses it or
masks arbitrary report content. Matching the actual strings held in memory is
both precise and complete.
"""

import threading

MASK = "***"
MIN_LENGTH = 8


class Redactor:
    """Holds the secret values currently in memory and scrubs them from text.

    add() runs on the UI thread (paste, test-connection start) while scrub()
    runs on the worker thread as progress events stream in - both touch
    self._secrets, so a lock guards every access rather than letting the two
    threads mutate/iterate the same set concurrently.
    """

    def __init__(self):
        self._secrets = set()
        self._lock = threading.Lock()

    def add(self, secret):
        """Register a secret. Short or empty values are ignored as unmaskable."""
        if secret and len(secret) >= MIN_LENGTH:
            with self._lock:
                self._secrets.add(secret)

    def add_credentials(self, credentials):
        self.add(credentials.secret_key)
        self.add(credentials.session_token)

    def clear(self):
        with self._lock:
            self._secrets.clear()

    def scrub(self, text):
        if not text:
            return text
        result = str(text)
        with self._lock:
            # Snapshot under the lock so the replace loop below never iterates
            # a set another thread is concurrently adding to.
            secrets = sorted(self._secrets, key=len, reverse=True)
        # Longest first, so a secret containing another is masked whole.
        for secret in secrets:
            result = result.replace(secret, MASK)
        return result
