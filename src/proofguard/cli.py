"""Command-line entry point. Step 1 only exposes registry inspection."""

from __future__ import annotations

import argparse
import sys

from proofguard import __version__
from proofguard.registry import RegistryError, load_registry


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="proofguard")
    parser.add_argument("--version", action="version", version=f"proofguard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("checks", help="list the checks in the registry")
    args = parser.parse_args(argv)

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


if __name__ == "__main__":
    raise SystemExit(main())
