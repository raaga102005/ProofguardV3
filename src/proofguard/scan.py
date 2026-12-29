"""The whole pipeline: ingest, inventory, detect, report."""

from __future__ import annotations

import tempfile
from pathlib import Path

from proofguard.detectors import run_detectors, to_findings
from proofguard.ingest import IngestResult, ingest
from proofguard.inventory import build_inventory, load_texts
from proofguard.models import Report
from proofguard.registry import Registry
from proofguard.report import build_report


def scan_ingested(result: IngestResult, registry: Registry) -> Report:
    texts = load_texts(result)
    detection = run_detectors(build_inventory(result, texts), texts, registry)
    findings = to_findings(detection, registry)
    return build_report(result.snapshot, detection, findings, registry)


def scan(url: str, registry: Registry) -> Report:
    with tempfile.TemporaryDirectory(prefix="proofguard-") as tmp:
        return scan_ingested(ingest(url, Path(tmp)), registry)
