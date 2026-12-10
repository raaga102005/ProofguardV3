"""Secret redaction. Scanner output must never contain a raw secret value."""

from __future__ import annotations

import hashlib

_MIN_PARTIAL_LEN = 16


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def redact_secret(value: str) -> str:
    """Keep just enough to recognise a key: a 4-char prefix and 4-char suffix.

    Short values are fully masked, since a prefix and suffix would reveal too much.
    """
    if len(value) < _MIN_PARTIAL_LEN:
        return "[REDACTED]"
    return f"{value[:4]}…{value[-4:]}[REDACTED:{len(value)}]"


def redact_in_text(text: str, secrets: list[str]) -> str:
    """Replace every occurrence of each known secret value in `text`."""
    out = text
    for secret in sorted(set(secrets), key=len, reverse=True):
        if secret:
            out = out.replace(secret, redact_secret(secret))
    return out
