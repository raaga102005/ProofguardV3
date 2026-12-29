"""Which database credential does an expression use? It decides whether RLS applies."""

from __future__ import annotations

import re

from tree_sitter import Node

from proofguard.inventory.symbols import Symbols
from proofguard.inventory.ts import Module, arguments, text, walk
from proofguard.models.inventory import ClientKind

_KEYED_FACTORIES = frozenset({"createClient", "createServerClient", "createBrowserClient"})
_COOKIE_FACTORIES = frozenset(
    {
        "createRouteHandlerClient",
        "createServerActionClient",
        "createServerComponentClient",
        "createClientComponentClient",
        "createMiddlewareClient",
        "createPagesServerClient",
        "createPagesBrowserClient",
    }
)
_PRIVILEGED = re.compile(r"SERVICE_?ROLE|SECRET", re.IGNORECASE)
_PUBLIC = re.compile(r"ANON|PUBLISHABLE", re.IGNORECASE)


def merge(kinds: list[ClientKind]) -> ClientKind:
    """Conservative: any privileged use dominates, then any uncertainty."""
    for kind in ("service_role", "unknown", "user_jwt"):
        if kind in kinds:
            return kind
    return "none"


def classify(symbols: Symbols, module: Module, node: Node) -> ClientKind:
    """Follow a client expression back to the factory call(s) that built it."""
    kinds: list[ClientKind] = []
    seen: set[tuple[str, int]] = set()
    stack: list[tuple[Module, Node, int]] = [(module, node, 0)]
    while stack:
        current, expression, depth = stack.pop()
        key = (current.path, expression.start_byte)
        if key in seen or depth > 4:
            continue
        seen.add(key)
        if expression.type == "identifier":
            found = symbols.lookup(current, text(expression))
            if found is not None:
                stack.append((*found, depth + 1))
            continue
        for call in walk(expression):
            if (
                call.type == "new_expression"
                and text(call.child_by_field_name("constructor")) == "PrismaClient"
            ):
                kinds.append("service_role")  # direct DB connection: RLS does not apply
            if call.type != "call_expression":
                continue
            function = call.child_by_field_name("function")
            if function is None or function.type != "identifier":
                continue
            name = text(function)
            if name in _COOKIE_FACTORIES:
                kinds.append("user_jwt")
            elif name in _KEYED_FACTORIES and symbols.lookup(current, name) is None:
                kinds.append(_key_kind(current, call))
            else:
                found = symbols.lookup(current, name)
                if found is not None:
                    stack.append((*found, depth + 1))
    return merge(kinds) if kinds else "unknown"


def _key_kind(module: Module, call: Node) -> ClientKind:
    args = arguments(call)
    if len(args) < 2:
        return "unknown"
    key = args[1]
    for _ in range(4):  # follow `const key = process.env.X`
        if key.type == "non_null_expression" and key.named_children:
            key = key.named_children[0]
        if key.type != "identifier" or text(key) not in module.declarations:
            break
        key = module.declarations[text(key)]
    source = text(key)
    if _PRIVILEGED.search(source):
        return "service_role"
    if _PUBLIC.search(source):
        return "user_jwt"
    return "unknown"
