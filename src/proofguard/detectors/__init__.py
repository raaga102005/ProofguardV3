"""Stage 3a: deterministic detectors. They report only what the text can prove."""

from proofguard.detectors.base import Detection
from proofguard.detectors.run import IMPLEMENTED, run_detectors, sort_findings, to_findings

__all__ = ["IMPLEMENTED", "Detection", "run_detectors", "sort_findings", "to_findings"]
