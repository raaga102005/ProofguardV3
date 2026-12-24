"""Stage 1: fetch a public GitHub repo without executing or trusting anything in it."""

from proofguard.ingest.core import IngestResult, ingest, snapshot_from_git_dir
from proofguard.ingest.errors import IngestError
from proofguard.ingest.limits import IngestLimits
from proofguard.ingest.safety import parse_github_url, unsafe_path_reason

__all__ = [
    "IngestError",
    "IngestLimits",
    "IngestResult",
    "ingest",
    "parse_github_url",
    "snapshot_from_git_dir",
    "unsafe_path_reason",
]
