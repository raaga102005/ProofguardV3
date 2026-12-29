"""Stage 5: turn detector output into a verdict and render it safely."""

from proofguard.report.build import build_report, verdict_for
from proofguard.report.render import FORMATS, render

__all__ = ["FORMATS", "build_report", "render", "verdict_for"]
