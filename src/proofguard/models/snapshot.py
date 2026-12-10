"""Stage 1 output: what ingest produced."""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from proofguard.models.common import StrictModel

SkipReason = Literal[
    "too_large",
    "binary",
    "undecodable",
    "excluded_dir",
    "symlink",
    "outside_root",
    "file_cap",
    "unsafe_name",
]


class SourceFile(StrictModel):
    path: str  # POSIX-style, relative to the repo root
    size: int = Field(ge=0)
    sha256: str = Field(min_length=64, max_length=64)


class SkippedFile(StrictModel):
    path: str
    reason: SkipReason


class RepoSnapshot(StrictModel):
    """Text files that survived ingest, plus an auditable skip log."""

    repo_url: str
    commit: str | None = None
    deep_history: bool = False
    files: tuple[SourceFile, ...] = ()
    skipped: tuple[SkippedFile, ...] = ()
