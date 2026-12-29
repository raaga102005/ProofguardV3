"""GIT-002: a secret that was committed in the past and is still in history."""

from __future__ import annotations

from proofguard.detectors.base import Context, Detection, candidate
from proofguard.detectors.dotenv import assignments, is_env_file
from proofguard.detectors.secrets import find_secrets
from proofguard.models import NotChecked


def _secrets(path: str, text: str) -> list[tuple[str, int, str]]:
    """(value, line, safe description) for each secret in one version of a file."""
    found = [(s.value, s.line, f"{s.kind} [REDACTED]") for s in find_secrets(text)]
    if is_env_file(path):
        found += [(a.value, a.line, a.masked) for a in assignments(text) if a.looks_secret]
    return found


def detect_history(context: Context) -> Detection:
    detection = Detection()
    history = context.history
    if history is None:
        detection.not_checked.append(
            NotChecked(check_id="GIT-002", reason="needs --history, which fetches every commit")
        )
        return detection

    seen: set[tuple[str, str]] = set()
    for version in history.versions:  # newest first
        current = context.texts.get(version.path, "")
        for value, line, shown in _secrets(version.path, version.text):
            # Secrets still in the latest commit belong to GIT-001 and ENV.
            if value in current or (version.path, value) in seen:
                continue
            seen.add((version.path, value))
            detection.candidates.append(
                candidate(
                    context,
                    "GIT-002",
                    version.path,
                    line,
                    "certain",
                    f"in commit {version.commit[:10]}: {shown}",
                )
            )
    detection.conclude(
        "GIT-002",
        f"no removed secret found in {history.commits} commit(s) of env and key files",
        history.gap,
    )
    return detection
