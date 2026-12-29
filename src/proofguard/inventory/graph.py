"""Import graph and what reaches the browser."""

from __future__ import annotations

import posixpath
from collections import deque

from tree_sitter import Node

from proofguard.inventory.project import Resolver
from proofguard.inventory.ts import FUNCTION_TYPES, Module, text, walk
from proofguard.models import ImportEdge, ImportGraph

_SERVER_DATA_FUNCTIONS = frozenset({"getServerSideProps", "getStaticProps", "getStaticPaths"})


def build_graph(modules: dict[str, Module], resolver: Resolver) -> ImportGraph:
    targets: dict[str, list[tuple[str, bool]]] = {}
    server_only: set[str] = set()
    for path, module in modules.items():
        found: dict[str, bool] = {}
        for ref in module.imports:
            if ref.specifier == "server-only":
                server_only.add(path)
            target = resolver.resolve(path, ref.specifier)
            if target is not None:
                found[target] = found.get(target, True) and ref.dynamic
        targets[path] = sorted(found.items())

    entries: list[str] = []
    stripped: dict[str, set[str]] = {}
    for path, module in modules.items():
        if _is_pages_router_page(path, resolver):
            entries.append(path)
            stripped[path] = _server_only_imports(module, resolver)
        elif "use client" in module.directives:
            entries.append(path)

    reachable: set[str] = set(entries)
    queue = deque(sorted(entries))
    while queue:
        path = queue.popleft()
        for target, _ in targets.get(path, []):
            if target in reachable or target in stripped.get(path, set()):
                continue
            other = modules.get(target)
            # Importing a "use server" module from the client yields an RPC stub only.
            if other is None or "use server" in other.directives:
                continue
            reachable.add(target)
            queue.append(target)

    return ImportGraph(
        edges=tuple(
            ImportEdge(source=source, target=target, dynamic=dynamic)
            for source in sorted(targets)
            for target, dynamic in targets[source]
        ),
        client_entries=tuple(sorted(entries)),
        client_reachable=tuple(sorted(reachable)),
        reachability_uncertain=tuple(sorted(p for p in reachable if modules[p].nonliteral_import)),
        server_only_in_client=tuple(sorted(reachable & server_only)),
    )


def relative_to_root(path: str, resolver: Resolver) -> str:
    root = resolver.project_root(path)
    rest = path[len(root) + 1 :] if root else path
    return rest.removeprefix("src/")


def _is_pages_router_page(path: str, resolver: Resolver) -> bool:
    rest = relative_to_root(path, resolver)
    if not rest.startswith("pages/") or rest.startswith("pages/api/"):
        return False
    return posixpath.splitext(posixpath.basename(rest))[0] != "_document"


def _server_only_imports(module: Module, resolver: Resolver) -> set[str]:
    """Imports a page uses only inside getServerSideProps and friends (Next strips them)."""
    server_spans: list[Node] = []
    for name in _SERVER_DATA_FUNCTIONS & set(module.exports):
        node = module.declarations.get(module.exports[name])
        if node is not None and node.type in FUNCTION_TYPES:
            server_spans.append(node)
    if not server_spans:
        return set()

    def inside(node: Node) -> bool:
        return any(s.start_byte <= node.start_byte < s.end_byte for s in server_spans)

    client_names: set[str] = set()
    server_names: set[str] = set()
    for statement in module.root.named_children:
        if statement.type == "import_statement":
            continue
        for node in walk(statement):
            if node.type in {"identifier", "shorthand_property_identifier", "type_identifier"}:
                (server_names if inside(node) else client_names).add(text(node))

    stripped: set[str] = set()
    kept: set[str] = set()
    for ref in module.imports:
        target = resolver.resolve(module.path, ref.specifier)
        if target is None:
            continue
        names = {local for local, _ in ref.names}
        if names and names <= server_names - client_names:
            stripped.add(target)
        else:
            kept.add(target)
    return stripped - kept
