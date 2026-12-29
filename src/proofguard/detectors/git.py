"""GIT-001: an environment file with secrets is committed."""

from __future__ import annotations

from proofguard.detectors.base import Context, Detection, candidate
from proofguard.detectors.dotenv import assignments, is_env_file, is_example_file


def detect_git(context: Context) -> Detection:
    detection = Detection()
    harmless: list[str] = []
    for path in context.inventory.tracked_files:
        if not is_env_file(path) or is_example_file(path) or "node_modules/" in path:
            continue
        if path not in context.texts:
            detection.candidates.append(
                candidate(context, "GIT-001", path, 1, "high", "[file not read]")
            )
            continue
        secret = next((a for a in assignments(context.texts[path]) if a.looks_secret), None)
        if secret is None:
            harmless.append(path)
        else:
            detection.candidates.append(candidate(context, "GIT-001", path, secret.line, "certain"))
    detail = "no environment file with secrets is tracked"
    if harmless:
        detail += f" ({', '.join(harmless)} holds only public or placeholder values)"
    detection.conclude("GIT-001", detail)
    return detection
