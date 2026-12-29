"""The route table: Next.js API routes, Pages API handlers and Server Actions."""

from __future__ import annotations

import posixpath
import re
from typing import Literal, cast

from tree_sitter import Node

from proofguard.inventory.graph import relative_to_root
from proofguard.inventory.handler import Facts, analyze
from proofguard.inventory.symbols import Symbols
from proofguard.inventory.trust import client_trust
from proofguard.inventory.ts import (
    FUNCTION_TYPES,
    Module,
    arguments,
    directives,
    line_of,
    string_value,
    text,
    walk,
)
from proofguard.models import RouteFact
from proofguard.models.inventory import ClientTrust, HttpMethod, Tri

_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
_WRAPPER_AUTH = re.compile(r"auth|protect|session|require|secure|guard", re.IGNORECASE)
_AUTH_HINT = re.compile(r"getUser|getSession|getToken|getClaims|\bauth\b|clerkMiddleware|withAuth")

_ADMIN = re.compile(r"admin|role", re.IGNORECASE)

Kind = Literal["api_route", "server_action", "page_api"]


def build_routes(symbols: Symbols, trust: list[ClientTrust] | None = None) -> list[RouteFact]:
    routes: list[RouteFact] = []
    guarded_roots = {
        symbols.resolver.project_root(path)
        for path, module in symbols.modules.items()
        if relative_to_root(path, symbols.resolver)
        in {"middleware.ts", "middleware.js", "proxy.ts", "proxy.js"}
        and _AUTH_HINT.search(text(module.root))
    }

    def add(
        module: Module,
        method: str,
        pattern: str,
        kind: Kind,
        found: tuple[Module, Node] | None,
    ) -> None:
        facts, wrapped, line = Facts(uncertain=True), False, 1
        if found is not None:
            owner, value = found
            line = line_of(value) if owner.path == module.path else 1
            owner, function, wrapped = _unwrap(symbols, owner, value)
            if function is not None:
                action = kind == "server_action"
                facts = analyze(symbols, owner, function, server_action=action)
                if trust is not None and not _admin_wrapper(value):
                    for at, name in client_trust(symbols, owner, function, server_action=action):
                        item = ClientTrust(
                            file=owner.path, line=at, name=name, db_client=facts.db_client
                        )
                        if item not in trust:
                            trust.append(item)
        if "[" in pattern:
            facts.uses_request_id = True
        maybe_guarded = wrapped or symbols.resolver.project_root(module.path) in guarded_roots

        def tri(value: bool, unsure: bool = facts.uncertain) -> Tri:
            return "yes" if value else "unknown" if unsure else "no"

        routes.append(
            RouteFact(
                method=cast(HttpMethod, method),
                pattern=pattern,
                handler_file=module.path,
                line=line,
                kind=kind,
                authenticates=tri(facts.authenticates, facts.uncertain or maybe_guarded),
                uses_request_id=tri(facts.uses_request_id),
                touches_db=tri(facts.touches_db),
                compares_owner=tri(facts.compares_owner),
                checks_role=tri(facts.checks_role),
                db_client=facts.db_client,
                table_names=tuple(sorted(facts.tables)),
            )
        )

    for path in sorted(symbols.modules):
        module = symbols.modules[path]
        rest = relative_to_root(path, symbols.resolver)
        stem = posixpath.splitext(posixpath.basename(rest))[0]
        if rest.startswith("app/") and stem == "route":
            for method in _METHODS:
                if method in module.exports or method in module.reexports:
                    add(
                        module,
                        method,
                        _app_pattern(rest),
                        "api_route",
                        symbols.export_of(module, method),
                    )
        elif rest.startswith("pages/api/"):
            found = symbols.export_of(module, "default")
            if found is not None:
                pattern = "/" + posixpath.splitext(rest[len("pages/") :])[0]
                for method in _request_methods(found[1]) or ["ANY"]:
                    add(module, method, pattern.removesuffix("/index"), "page_api", found)
        if "use server" in module.directives:
            for name in sorted(set(module.exports) | set(module.reexports)):
                found = symbols.export_of(module, name)
                if found is not None and _is_function(found[1]):
                    add(module, "POST", f"action:{path}#{name}", "server_action", found)
        else:
            for node in walk(module.root):
                if node.type in FUNCTION_TYPES:
                    body = node.child_by_field_name("body")
                    if body is not None and "use server" in directives(body):
                        name = text(node.child_by_field_name("name")) or f"L{line_of(node)}"
                        add(
                            module, "POST", f"action:{path}#{name}", "server_action", (module, node)
                        )
    return routes


def _admin_wrapper(node: Node) -> bool:
    """`withAdmin(handler)`: judged by the wrapper's name, never by the handler's own text."""
    if node.type != "call_expression":
        return False
    return bool(_ADMIN.search(text(node.child_by_field_name("function"))))


def _is_function(node: Node) -> bool:
    return node.type in FUNCTION_TYPES or node.type == "call_expression"


def _unwrap(symbols: Symbols, module: Module, node: Node) -> tuple[Module, Node | None, bool]:
    """Look through `withAuth(handler)` to the handler; report if the wrapper may guard it."""
    guarded = False
    for _ in range(5):
        if node.type in FUNCTION_TYPES:
            return module, node, guarded
        if node.type == "call_expression":
            guarded |= bool(_WRAPPER_AUTH.search(text(node.child_by_field_name("function"))))
            inner = next(
                (
                    a
                    for a in arguments(node)
                    if a.type in FUNCTION_TYPES | {"identifier", "call_expression"}
                ),
                None,
            )
            if inner is None:
                break
            node = inner
        elif node.type == "identifier":
            found = symbols.lookup(module, text(node))
            if found is None:
                break
            module, node = found
        else:
            break
    return module, None, guarded


def _request_methods(handler: Node) -> list[str]:
    found: set[str] = set()
    for node in walk(handler):
        if node.type == "binary_expression":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            for side, other in ((left, right), (right, left)):
                if text(side).endswith(".method"):
                    found.add(string_value(other) or "")
        elif node.type == "switch_statement" and ".method" in text(
            node.child_by_field_name("value")
        ):
            found.update(
                string_value(c.child_by_field_name("value")) or ""
                for c in walk(node)
                if c.type == "switch_case"
            )
    return sorted(found & set(_METHODS))


def _app_pattern(rest: str) -> str:
    parts = [
        p
        for p in rest.split("/")[1:-1]
        if not (p.startswith("(") and p.endswith(")")) and not p.startswith("@")
    ]
    return "/" + "/".join(parts)
