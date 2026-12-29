"""The whole pipeline: ingest, inventory, detect, report."""

from __future__ import annotations

import tempfile
from pathlib import Path

from proofguard.detectors import run_detectors, sort_findings, to_findings
from proofguard.ingest import IngestResult, ingest
from proofguard.inventory import build_inventory, load_texts
from proofguard.llm import Judge, detect_idor
from proofguard.llm.idor import CHECK_ID
from proofguard.llm.tools import InProcessTools
from proofguard.models import NotChecked, Report
from proofguard.registry import Registry
from proofguard.report import build_report


def scan_ingested(result: IngestResult, registry: Registry, judge: Judge | None = None) -> Report:
    texts = load_texts(result)
    inventory = build_inventory(result, texts)
    detection = run_detectors(inventory, texts, registry, result.history)
    findings = to_findings(detection, registry)

    # The model check replaces the generic "not implemented" entry either way.
    detection.not_checked = [n for n in detection.not_checked if n.check_id != CHECK_ID]
    notes: tuple[str, ...] = ()
    if judge is None:
        reason = "needs --llm, which sends code to a model provider"
        detection.not_checked.append(NotChecked(check_id=CHECK_ID, reason=reason))
    else:
        tools = InProcessTools(inventory, texts)
        llm = detect_idor(inventory, texts, tools, judge, registry)
        findings = sort_findings([*findings, *llm.findings])
        detection.passed += llm.passed
        detection.not_checked += llm.not_checked
        notes = (
            f"model calls: {llm.usage.calls}, estimated cost ${llm.usage.estimated_usd:.2f}",
            "model-reported findings are a model's judgement, not proof; check each one",
            *(f"model claim dropped by the {why} gate: {label}" for label, why in llm.dropped),
        )
    report = build_report(result.snapshot, detection, findings, registry)
    return report.model_copy(update={"notes": report.notes + notes})


def scan(
    url: str, registry: Registry, judge: Judge | None = None, *, history: bool = False
) -> Report:
    with tempfile.TemporaryDirectory(prefix="proofguard-") as tmp:
        return scan_ingested(ingest(url, Path(tmp), history=history), registry, judge)
