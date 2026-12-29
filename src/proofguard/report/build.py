"""Verdict tiers and coverage. Deterministic: no model is involved."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence

from proofguard.detectors import Detection
from proofguard.models import (
    Coverage,
    Finding,
    NotChecked,
    Report,
    RepoSnapshot,
    Verdict,
)
from proofguard.registry import Registry

# Reasons a file that might matter was never read.
_GAP_REASONS = frozenset({"too_large", "file_cap", "total_cap", "undecodable", "unsafe_name"})
# Generated lock files are routinely huge and are not where secrets get written.
_LOCK_FILES = frozenset(
    {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "composer.lock"}
)
_CONTENT_CHECKS = ("ENV-001", "ENV-002")  # these claim something about every file


def verdict_for(findings: Sequence[Finding], not_checked: Sequence[NotChecked]) -> Verdict:
    if any(
        f.severity == "critical" or (f.severity == "high" and f.confidence == "certain")
        for f in findings
    ):
        return "FAIL"
    if findings:
        return "WARN"
    return "PASS-WITH-GAPS" if not_checked else "PASS"


def build_report(
    snapshot: RepoSnapshot,
    detection: Detection,
    findings: Sequence[Finding],
    registry: Registry,
) -> Report:
    passed = list(detection.passed)
    not_checked = list(detection.not_checked)

    unread = [
        s
        for s in snapshot.skipped
        if s.reason in _GAP_REASONS and s.path.rsplit("/", 1)[-1] not in _LOCK_FILES
    ]
    if unread:
        already = {n.check_id for n in not_checked}
        passed = [p for p in passed if p.check_id not in _CONTENT_CHECKS]
        not_checked += [
            NotChecked(check_id=c, reason=f"{len(unread)} file(s) were not read")
            for c in _CONTENT_CHECKS
            if c not in already
        ]

    incomplete = {n.check_id for n in not_checked}
    counts = Counter(s.reason for s in snapshot.skipped)
    return Report(
        repo_url=snapshot.repo_url,
        commit=snapshot.commit,
        verdict=verdict_for(findings, not_checked),
        findings=tuple(findings),
        passed=tuple(passed),
        not_checked=tuple(not_checked),
        coverage=Coverage(ran=len(registry) - len(incomplete), total=len(registry)),
        notes=tuple(
            f"{count} file(s) skipped: {reason}" for reason, count in sorted(counts.items())
        ),
    )
