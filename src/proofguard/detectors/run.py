"""Run every implemented detector and turn their candidates into findings."""

from __future__ import annotations

from proofguard.detectors.base import Context, Detection
from proofguard.detectors.client import detect_client
from proofguard.detectors.env import detect_env
from proofguard.detectors.git import detect_git
from proofguard.detectors.history import detect_history
from proofguard.detectors.rls import detect_rls
from proofguard.ingest.history import History
from proofguard.models import SEVERITY_WEIGHT, Finding, Inventory, NotChecked
from proofguard.registry import Registry

IMPLEMENTED = (
    "ENV-001",
    "ENV-002",
    "GIT-001",
    "GIT-002",
    "RLS-001",
    "RLS-002",
    "RLS-003",
    "CLI-001",
)


def run_detectors(
    inventory: Inventory,
    texts: dict[str, str],
    registry: Registry,
    history: History | None = None,
) -> Detection:
    context = Context(inventory, texts, history)
    result = Detection()
    for detector in (detect_env, detect_git, detect_history, detect_rls, detect_client):
        result.merge(detector(context))
    # Checks that exist but are not built yet must never look like a pass.
    result.not_checked += [
        NotChecked(check_id=c, reason="not implemented yet")
        for c in registry.ids()
        if c not in IMPLEMENTED
    ]
    return result


def to_findings(detection: Detection, registry: Registry) -> list[Finding]:
    """Deterministic candidates need no verification; severity comes from the registry."""
    findings = []
    for item in detection.candidates:
        finding = Finding(
            check_id=item.check_id,
            severity=registry.get(item.check_id).severity,
            file=item.file,
            line=item.line or 1,
            snippet_redacted=item.snippet_redacted,
            snippet_hash=item.snippet_hash,
            explanation_template_id=item.check_id,
            fix_template_id=item.check_id,
            detector="deterministic",
            gates_passed=("deterministic",),
            confidence=item.confidence,
        )
        registry.validate_finding(finding)
        findings.append(finding)
    return sort_findings(findings)


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_WEIGHT[f.severity], f.check_id, f.file, f.line),
    )
