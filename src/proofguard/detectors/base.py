"""What every detector receives and returns."""

from __future__ import annotations

from dataclasses import dataclass, field

from proofguard.detectors.dotenv import assignments, is_env_file
from proofguard.detectors.secrets import redact_line
from proofguard.ingest.history import History
from proofguard.models import Candidate, Confidence, Inventory, NotChecked, Passed
from proofguard.redact import sha256_hex


@dataclass(frozen=True)
class Context:
    inventory: Inventory
    texts: dict[str, str]  # vetted file contents (untrusted)
    history: History | None = None


@dataclass
class Detection:
    candidates: list[Candidate] = field(default_factory=list)
    passed: list[Passed] = field(default_factory=list)
    not_checked: list[NotChecked] = field(default_factory=list)

    def merge(self, other: Detection) -> None:
        self.candidates += other.candidates
        self.passed += other.passed
        self.not_checked += other.not_checked

    def conclude(self, check_id: str, passed: str, gaps: str = "") -> None:
        """A check with gaps is never reported as passed, even with no findings."""
        if gaps:
            self.not_checked.append(NotChecked(check_id=check_id, reason=gaps))
        elif not any(c.check_id == check_id for c in self.candidates):
            self.passed.append(Passed(check_id=check_id, detail=passed))


def safe_snippet(context: Context, path: str, line: int) -> str:
    lines = context.texts.get(path, "").split("\n")
    if not 0 < line <= len(lines):
        return ""
    if is_env_file(path):  # never show any value from an env file
        found = assignments(lines[line - 1])
        return found[0].masked if found else "[REDACTED]"
    return redact_line(lines[line - 1])


def candidate(
    context: Context,
    check_id: str,
    path: str,
    line: int,
    confidence: Confidence,
    snippet: str | None = None,
) -> Candidate:
    shown = safe_snippet(context, path, line) if snippet is None else snippet
    return Candidate(
        check_id=check_id,
        detector="deterministic",
        file=path,
        line=line,
        snippet_redacted=shown,
        snippet_hash=sha256_hex(shown),  # of the redacted text: not a password oracle
        confidence=confidence,
    )
