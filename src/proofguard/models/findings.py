"""Stages 3-5 contracts: candidates, verified findings, and the report.

Snippets are redacted before they are stored in any of these models. Raw secret
values never leave the untrusted (sandbox) zone.
"""

from __future__ import annotations

from typing import Literal

from pydantic import Field, model_validator

from proofguard.models.common import Confidence, DetectorKind, Gate, Severity, StrictModel

Verdict = Literal["FAIL", "WARN", "PASS-WITH-GAPS", "PASS"]


class Candidate(StrictModel):
    """A claim from a detector, not yet verified (deterministic ones are pre-certain)."""

    check_id: str
    detector: DetectorKind
    file: str
    snippet_redacted: str
    snippet_hash: str = Field(min_length=64, max_length=64)
    line: int | None = Field(default=None, ge=1)
    cited_range: tuple[int, int] | None = None  # LLM hint only; verifier recomputes the line
    claim: str | None = None  # one sentence, LLM detector only
    confidence: Confidence = "medium"

    @model_validator(mode="after")
    def _range_ordered(self) -> Candidate:
        if self.cited_range and self.cited_range[0] > self.cited_range[1]:
            raise ValueError("cited_range start must not exceed end")
        return self


class Finding(StrictModel):
    check_id: str
    severity: Severity
    file: str
    line: int = Field(ge=1)  # computed by code, never taken from a model
    snippet_redacted: str
    snippet_hash: str = Field(min_length=64, max_length=64)
    explanation_template_id: str
    fix_template_id: str
    detector: DetectorKind
    gates_passed: tuple[Gate, ...]
    confidence: Confidence
    # Model-authored free text, if any. Always rendered as escaped plain text.
    model_note: str | None = Field(default=None, max_length=500)

    @model_validator(mode="after")
    def _provenance_matches_detector(self) -> Finding:
        if self.detector == "deterministic" and self.gates_passed != ("deterministic",):
            raise ValueError("deterministic findings must carry gates_passed == ('deterministic',)")
        if self.detector == "llm" and not {"schema", "anchor"} <= set(self.gates_passed):
            raise ValueError("llm findings must pass at least the schema and anchor gates")
        return self


class Passed(StrictModel):
    check_id: str
    detail: str


class NotChecked(StrictModel):
    check_id: str
    reason: str  # e.g. "no migrations found", "dynamic imports: reachability uncertain"


class Coverage(StrictModel):
    ran: int = Field(ge=0)
    total: int = Field(ge=0)

    @model_validator(mode="after")
    def _ran_within_total(self) -> Coverage:
        if self.ran > self.total:
            raise ValueError("ran cannot exceed total")
        return self


class Report(StrictModel):
    repo_url: str
    commit: str | None = None
    verdict: Verdict
    findings: tuple[Finding, ...] = ()
    passed: tuple[Passed, ...] = ()
    not_checked: tuple[NotChecked, ...] = ()
    coverage: Coverage
    notes: tuple[str, ...] = ()  # e.g. how many files were skipped, and why
    # Informational only; the verdict tier is authoritative.
    score: int | None = Field(default=None, ge=0, le=100)
