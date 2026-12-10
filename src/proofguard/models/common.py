"""Shared vocabularies. Closed sets: anything outside them fails validation."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

Severity = Literal["critical", "high", "medium", "low"]
DetectorKind = Literal["deterministic", "llm"]
Confidence = Literal["certain", "high", "medium"]
Gate = Literal["deterministic", "schema", "anchor", "confirm"]

SEVERITY_WEIGHT: dict[str, int] = {"critical": 25, "high": 10, "medium": 4, "low": 1}


class StrictModel(BaseModel):
    """Base for every stage contract: immutable, no unknown fields."""

    model_config = ConfigDict(extra="forbid", frozen=True)
