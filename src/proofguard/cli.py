"""Command-line entry point: registry inspection and ingest."""

from __future__ import annotations

import argparse
import sys
import tempfile
from collections import Counter
from pathlib import Path

from proofguard import __version__
from proofguard.ingest import IngestError, ingest
from proofguard.registry import RegistryError, load_registry


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="proofguard")
    parser.add_argument("--version", action="version", version=f"proofguard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("checks", help="list the checks in the registry")
    fetch = sub.add_parser("ingest", help="safely fetch a public GitHub repo and summarise it")
    fetch.add_argument("url", help="https://github.com/<owner>/<repo>")
    args = parser.parse_args(argv)

    if args.command == "ingest":
        return _ingest(args.url)

    if args.command == "checks":
        try:
            registry = load_registry()
        except RegistryError as exc:
            print(f"registry error: {exc}", file=sys.stderr)
            return 2
        for check_id in registry.ids():
            check = registry.get(check_id)
            print(f"{check.id}  {check.severity:<8} {check.milestone:<5} {check.title}")
    return 0


def _ingest(url: str) -> int:
    try:
        with tempfile.TemporaryDirectory(prefix="proofguard-") as tmp:
            snapshot = ingest(url, Path(tmp)).snapshot
    except IngestError as exc:
        print(f"ingest error: {exc}", file=sys.stderr)
        return 2
    print(f"{snapshot.repo_url} @ {snapshot.commit}")
    print(f"tracked: {len(snapshot.tracked_paths)}  extracted: {len(snapshot.files)}")
    for reason, count in sorted(Counter(s.reason for s in snapshot.skipped).items()):
        print(f"skipped ({reason}): {count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
