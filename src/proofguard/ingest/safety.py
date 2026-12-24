"""Validation of the two attacker-controlled strings: the repo URL and file paths."""

from __future__ import annotations

import re

from proofguard.ingest.errors import IngestError

_URL = re.compile(
    r"https://github\.com/"
    r"(?P<owner>[A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/"
    r"(?P<repo>[A-Za-z0-9._-]{1,100}?)"
    r"(?:\.git)?/?"
)

_WINDOWS_RESERVED = frozenset(
    {"con", "prn", "aux", "nul", "conin$", "conout$"}
    | {f"{stem}{n}" for stem in ("com", "lpt") for n in "0123456789¹²³"}
)
_SHORT_NAME = re.compile(r"~\d")  # Windows 8.3 aliases such as GIT~1
_FORBIDDEN_CHARS = frozenset('\\:*?"<>|')


def parse_github_url(url: str) -> tuple[str, str]:
    """Return (owner, repo) or raise. Only plain public GitHub HTTPS URLs are accepted.

    This rejects file://, ssh, git://, ext:: transport helpers, other hosts,
    embedded credentials, ports, query strings and fragments.
    """
    match = _URL.fullmatch(url)
    if match is None or match["repo"] in {".", ".."}:
        raise IngestError("only https://github.com/<owner>/<repo> URLs are accepted")
    return match["owner"], match["repo"]


def unsafe_path_reason(path: str) -> str | None:
    """Why a repository path must not be written to disk, or None if it is safe.

    Rules apply on every OS so a scan gives the same result everywhere.
    """
    if not path or len(path) > 1024:
        return "empty or overlong path"
    for part in path.split("/"):
        if part in {"", ".", ".."}:
            return "path traversal or empty component"
        if len(part.encode("utf-8", "surrogateescape")) > 255:
            return "overlong component"
        if any(c in _FORBIDDEN_CHARS or ord(c) < 32 for c in part):
            return "forbidden character"
        if any(0xD800 <= ord(c) <= 0xDFFF for c in part):
            return "name is not valid UTF-8"
        if not part.isprintable():  # e.g. right-to-left override used to disguise names
            return "non-printable character"
        if part[-1] in ". ":
            return "trailing dot or space"
        if part.split(".")[0].rstrip().casefold() in _WINDOWS_RESERVED:
            return "reserved device name"
        if _SHORT_NAME.search(part):
            return "8.3 short-name pattern"
        if part.casefold() == ".git":
            return "git metadata directory"
    return None
