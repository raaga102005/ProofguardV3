"""The check registry: closed vocabulary, loaded and validated from YAML."""

from __future__ import annotations

from importlib import resources
from pathlib import Path
from typing import Literal

import yaml
from pydantic import Field, ValidationError

from proofguard.models import DetectorKind, Finding, Severity, StrictModel

Milestone = Literal["v1", "v1.1"]


class RegistryError(ValueError):
    """The registry file is malformed or a finding contradicts it."""


class Check(StrictModel):
    id: str = Field(pattern=r"^[A-Z]{2,8}-\d{3}$")
    title: str = Field(min_length=1)
    severity: Severity
    detector: DetectorKind
    milestone: Milestone
    owasp: tuple[str, ...] = ()
    evidence: str
    explanation: str
    fix: str


class Registry:
    def __init__(self, checks: list[Check]) -> None:
        seen: set[str] = set()
        for check in checks:
            if check.id in seen:
                raise RegistryError(f"duplicate check id: {check.id}")
            seen.add(check.id)
        self._by_id = {c.id: c for c in checks}

    def __contains__(self, check_id: object) -> bool:
        return check_id in self._by_id

    def __len__(self) -> int:
        return len(self._by_id)

    def get(self, check_id: str) -> Check:
        try:
            return self._by_id[check_id]
        except KeyError:
            raise RegistryError(f"unknown check id: {check_id}") from None

    def ids(self) -> tuple[str, ...]:
        return tuple(self._by_id)

    def for_milestone(self, milestone: Milestone) -> tuple[Check, ...]:
        return tuple(c for c in self._by_id.values() if c.milestone == milestone)

    def validate_finding(self, finding: Finding) -> None:
        """Gate-1 style check: the finding must agree with the registry."""
        check = self.get(finding.check_id)
        if finding.severity != check.severity:
            raise RegistryError(
                f"{finding.check_id}: severity {finding.severity!r} != registry {check.severity!r}"
            )
        if finding.detector != check.detector:
            raise RegistryError(
                f"{finding.check_id}: detector {finding.detector!r} != registry {check.detector!r}"
            )
        for template_id in (finding.explanation_template_id, finding.fix_template_id):
            if template_id not in self:
                raise RegistryError(f"{finding.check_id}: unknown template id {template_id}")


def parse_registry(text: str) -> Registry:
    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise RegistryError(f"invalid YAML: {exc}") from exc
    if not isinstance(raw, list):
        raise RegistryError("registry must be a YAML list of checks")
    try:
        return Registry([Check.model_validate(item) for item in raw])
    except ValidationError as exc:
        raise RegistryError(str(exc)) from exc


def load_registry(path: Path | None = None) -> Registry:
    if path is not None:
        return parse_registry(path.read_text(encoding="utf-8"))
    text = resources.files("proofguard.registry").joinpath("checks.yaml").read_text("utf-8")
    return parse_registry(text)
