"""Redact secrets from log text by exact value.

Shape-based masking cannot work here: an AWS secret key is 40 characters of
[A-Za-z0-9/+] with no distinguishing prefix, so a pattern either misses it or
masks arbitrary report content. Matching the actual strings held in memory is
both precise and complete.
"""

MASK = "***"
MIN_LENGTH = 8


class Redactor:
    """Holds the secret values currently in memory and scrubs them from text."""

    def __init__(self):
        self._secrets = set()

    def add(self, secret):
        """Register a secret. Short or empty values are ignored as unmaskable."""
        if secret and len(secret) >= MIN_LENGTH:
            self._secrets.add(secret)

    def add_credentials(self, credentials):
        self.add(credentials.secret_key)
        self.add(credentials.session_token)

    def clear(self):
        self._secrets.clear()

    def scrub(self, text):
        if not text:
            return text
        result = str(text)
        # Longest first, so a secret containing another is masked whole.
        for secret in sorted(self._secrets, key=len, reverse=True):
            result = result.replace(secret, MASK)
        return result
