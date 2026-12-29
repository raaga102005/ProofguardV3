"""Recognising secrets by value, and making sure they are never echoed.

Every pattern starts with a "not preceded by a token character" guard. Without it a
hostile file of repeated prefixes makes matching quadratic.
"""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass

from proofguard.redact import redact_secret

_START = r"(?<![A-Za-z0-9_-])"
_JWT = re.compile(_START + r"eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}")
_SHAPES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (kind, re.compile(_START + pattern))
    for kind, pattern in (
        ("Supabase secret key", r"sb_secret_[A-Za-z0-9_-]{20,}"),
        ("Stripe live key", r"(?:sk|rk)_live_[A-Za-z0-9]{20,}"),
        ("Stripe webhook secret", r"whsec_[A-Za-z0-9]{24,}"),
        ("AWS access key id", r"AKIA[0-9A-Z]{16}(?![A-Za-z0-9])"),
        ("GitHub token", r"gh[pousr]_[A-Za-z0-9]{36,}"),
        ("GitHub token", r"github_pat_[A-Za-z0-9_]{50,}"),
        ("Anthropic API key", r"sk-ant-[A-Za-z0-9_-]{32,}"),
        ("OpenAI API key", r"sk-(?:proj-|svcacct-)?(?!ant-)[A-Za-z0-9_-]{32,}"),
        ("private key", r"-----BEGIN [A-Z ]{0,20}PRIVATE KEY-----"),
    )
)
_PLACEHOLDER = re.compile(
    r"x{4,}|\*{3,}|\.{3}|<|>|example|placeholder|your[-_]|dummy|changeme|replace[-_]?me|fake",
    re.IGNORECASE,
)
PRIVILEGED_KINDS = frozenset({"Supabase service-role JWT", "Supabase secret key"})


@dataclass(frozen=True)
class Secret:
    kind: str
    value: str
    line: int

    @property
    def privileged(self) -> bool:
        """A key that bypasses row-level security."""
        return self.kind in PRIVILEGED_KINDS


def jwt_claims(token: str) -> dict[str, object]:
    """Decode a JWT payload. No signature check and no network: the key is never used."""
    try:
        payload = token.split(".")[1]
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (ValueError, IndexError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER.search(value)) or len(set(value[-16:])) <= 3


def find_secrets(text: str) -> list[Secret]:
    found: list[Secret] = []
    for number, line in enumerate(text.split("\n"), start=1):
        for match in _JWT.finditer(line):
            claims = jwt_claims(match[0])
            # "supabase-demo" keys ship with the local dev stack and are public.
            if claims.get("role") == "service_role" and claims.get("iss") != "supabase-demo":
                found.append(Secret("Supabase service-role JWT", match[0], number))
        for kind, pattern in _SHAPES:
            for match in pattern.finditer(line):
                if kind == "private key" or not is_placeholder(match[0]):
                    found.append(Secret(kind, match[0], number))
    return found


def mask(text: str) -> str:
    """Hide recognised secrets, every JWT and long opaque literals. Line count is kept."""
    for pattern in (_JWT, *(p for _, p in _SHAPES)):
        text = pattern.sub(lambda m: redact_secret(m[0]), text)
    # Any remaining long opaque string literal might be a secret we do not recognise.
    return re.sub(r"""(["'`])[A-Za-z0-9+/=_-]{24,}\1""", r"\1[REDACTED]\1", text)


def redact_line(line: str, limit: int = 160) -> str:
    """A source line that is safe to show."""
    line = mask(line).strip()
    return line if len(line) <= limit else line[:limit] + " [truncated]"
