"""Hard caps. A repository is untrusted input, so every dimension is bounded."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class IngestLimits:
    clone_timeout_s: float = 120.0
    read_timeout_s: float = 120.0
    max_clone_bytes: int = 200 * 1024 * 1024
    max_tracked_paths: int = 50_000
    max_files: int = 5_000
    max_file_bytes: int = 1024 * 1024
    max_total_bytes: int = 50 * 1024 * 1024
    max_commits: int = 5_000  # history mode
    max_history_files: int = 300
