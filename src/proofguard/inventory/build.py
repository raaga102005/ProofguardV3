"""Assemble the Inventory from an ingest result."""

from __future__ import annotations

from proofguard.ingest import IngestResult
from proofguard.inventory.env import env_refs
from proofguard.inventory.graph import build_graph
from proofguard.inventory.project import Resolver
from proofguard.inventory.routes import build_routes
from proofguard.inventory.sql import build_sql_model, is_migration
from proofguard.inventory.symbols import Symbols
from proofguard.inventory.ts import CODE_SUFFIXES, parse_module
from proofguard.models import Inventory
from proofguard.models.inventory import ClientTrust


def load_texts(result: IngestResult) -> dict[str, str]:
    """Only files ingest vetted are read; the folder is never re-scanned."""
    return {
        f.path: result.root.joinpath(*f.path.split("/")).read_text("utf-8-sig", "replace")
        for f in result.snapshot.files
    }


def build_inventory(result: IngestResult, texts: dict[str, str] | None = None) -> Inventory:
    snapshot = result.snapshot
    texts = load_texts(result) if texts is None else texts
    modules = {
        path: parse_module(path, source.encode("utf-8"))
        for path, source in texts.items()
        if path.endswith(CODE_SUFFIXES) and not path.endswith((".d.ts", ".min.js"))
    }
    resolver = Resolver(texts)
    graph = build_graph(modules, resolver)

    missed = [
        s.path
        for s in snapshot.skipped
        if s.reason != "excluded_dir" and s.path.endswith((*CODE_SUFFIXES, ".sql"))
    ]
    broken = [path for path, module in modules.items() if module.has_error]
    missed += [
        s.path
        for s in snapshot.skipped
        if s.reason != "excluded_dir" and s.path.rsplit("/", 1)[-1].startswith(".env")
    ]

    trust: list[ClientTrust] = []
    routes = build_routes(Symbols(modules, resolver), trust)

    return Inventory(
        import_graph=graph,
        routes=tuple(routes),
        client_trust=tuple(sorted(trust, key=lambda t: (t.file, t.line, t.name))),
        env_refs=tuple(env_refs(modules, set(graph.client_reachable))),
        tracked_files=snapshot.tracked_paths,
        sql=build_sql_model(texts, [p for p in missed if is_migration(p)]),
        parse_incomplete=tuple(sorted(set(broken) | set(missed))),
    )
