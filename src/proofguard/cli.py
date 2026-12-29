"""Command-line entry point: registry inspection, scan, ingest and inventory."""

from __future__ import annotations

import argparse
import sys
import tempfile
from collections import Counter
from pathlib import Path

from proofguard import __version__
from proofguard.ingest import IngestError, ingest
from proofguard.inventory import build_inventory
from proofguard.llm import JudgeError
from proofguard.llm.providers import PROVIDERS, make_judge
from proofguard.models import Inventory
from proofguard.registry import RegistryError, load_registry
from proofguard.report import FORMATS, render
from proofguard.scan import scan


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="proofguard")
    parser.add_argument("--version", action="version", version=f"proofguard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("checks", help="list the checks in the registry")
    fetch = sub.add_parser("ingest", help="safely fetch a public GitHub repo and summarise it")
    fetch.add_argument("url", help="https://github.com/<owner>/<repo>")
    facts = sub.add_parser("inventory", help="show the facts extracted from a public GitHub repo")
    facts.add_argument("url", help="https://github.com/<owner>/<repo>")
    scanner = sub.add_parser("scan", help="scan a public GitHub repo and report a verdict")
    scanner.add_argument("url", help="https://github.com/<owner>/<repo>")
    scanner.add_argument("--format", choices=sorted(FORMATS), default="text")
    scanner.add_argument("--output", type=Path, help="write the report to this file")
    scanner.add_argument(
        "--llm",
        nargs="?",
        const="gemini",
        choices=PROVIDERS,
        help="also review routes with a model (default: gemini). Sends redacted code to the "
        "provider; Google may train on and review what its free tier receives",
    )
    scanner.add_argument(
        "--history",
        action="store_true",
        help="also search every commit for removed secrets (repositories you own or may audit)",
    )
    args = parser.parse_args(argv)

    if args.command == "ingest":
        return _ingest(args.url)
    if args.command == "inventory":
        return _inventory(args.url)
    if args.command == "scan":
        return _scan(args.url, args.format, args.output, args.llm, args.history)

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


def _inventory(url: str) -> int:
    try:
        with tempfile.TemporaryDirectory(prefix="proofguard-") as tmp:
            inventory = build_inventory(ingest(url, Path(tmp)))
    except IngestError as exc:
        print(f"ingest error: {exc}", file=sys.stderr)
        return 2
    _print_inventory(inventory)
    return 0


def _print_inventory(inventory: Inventory) -> None:
    graph = inventory.import_graph
    print(f"imports: {len(graph.edges)}  client-reachable files: {len(graph.client_reachable)}")
    print(f"routes: {len(inventory.routes)}")
    for r in inventory.routes:
        print(
            f"  {r.method:<6} {r.pattern}\n         auth={r.authenticates} id={r.uses_request_id} "
            f"db={r.touches_db} owner={r.compares_owner} role={r.checks_role} "
            f"client={r.db_client} tables={','.join(r.table_names) or '-'}"
        )
    print(f"env references: {len(inventory.env_refs)}")
    for e in inventory.env_refs:
        where = "CLIENT" if e.client_reachable else "server"
        print(f"  {where}  {e.name}  {e.file}:{e.line}")
    sql = inventory.sql
    if not sql.migrations_found:
        print("sql: no migrations found (RLS checks will be 'Not checked')")
    else:
        print(f"sql: {len(sql.tables)} tables, {len(sql.policies)} policies")
        for t in sql.tables:
            print(f"  {t.name}  rls={'on' if t.rls_enabled else 'OFF'}")
    for problem in sql.parse_errors:
        print(f"  not analysed: {problem}")
    if inventory.parse_incomplete:
        print(f"files with incomplete facts: {len(inventory.parse_incomplete)}")


def _scan(url: str, style: str, output: Path | None, llm: str | None, history: bool) -> int:
    """Exit code: 0 not failing, 1 verdict is FAIL, 2 the scan could not run."""
    try:
        registry = load_registry()
        report = scan(url, registry, make_judge(llm) if llm else None, history=history)
        rendered = render(report, registry, style)
        if output is not None:
            output.write_text(rendered + "\n", encoding="utf-8")
            print(f"{report.verdict}: report written to {output}")
        else:
            # A console that cannot show a character must not crash the scan.
            encoding = sys.stdout.encoding or "utf-8"
            print(rendered.encode(encoding, "replace").decode(encoding))
    except (IngestError, JudgeError, RegistryError, OSError) as exc:
        print(f"scan error: {exc}", file=sys.stderr)
        return 2
    return 1 if report.verdict == "FAIL" else 0


if __name__ == "__main__":
    raise SystemExit(main())
