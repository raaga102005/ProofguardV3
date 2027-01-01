"""Facts about one request handler, following calls into project helpers."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from tree_sitter import Node

from proofguard.inventory.clients import classify, merge
from proofguard.inventory.enforce import enforced
from proofguard.inventory.symbols import Symbols
from proofguard.inventory.ts import (
    FUNCTION_TYPES,
    Module,
    arguments,
    pattern_names,
    root_identifier,
    string_value,
    text,
    walk,
)
from proofguard.models.inventory import ClientKind

_AUTH_CALLS = frozenset(
    {
        "getUser",
        "getSession",
        "getClaims",
        "getServerSession",
        "auth",
        "currentUser",
        "getToken",
        "verifyIdToken",
        "jwtVerify",
        "getAuth",
    }
)
_OWNER = re.compile(
    r"^((user|owner|author|creator|customer|profile|account|member|tenant|org|organization|"
    r"team)(_?id)?|created_?by(_?id)?)$",
    re.IGNORECASE,
)
_ID_NAME = re.compile(r"(^id$|Id$|_id$|^slug$|uuid$)")
_ROLE = re.compile(r"(^|\.)(role|roles|isAdmin|is_admin)\b")
_GUARD_NAME = re.compile(r"(assert|ensure|require|verify|check|is|can)\w*(Own|Access|Permi)")
_PRISMA_OPS = re.compile(r"^(find|create|update|delete|upsert|count|aggregate|groupBy)")
_NOT_CLIENTS = frozenset({"Array", "Buffer", "Object", "Uint8Array", "Readable", "Set", "Map"})
_CLIENT_NAME = re.compile(r"supabase|^db$|client|admin|prisma", re.IGNORECASE)


@dataclass
class Facts:
    authenticates: bool = False
    uses_request_id: bool = False
    touches_db: bool = False
    compares_owner: bool = False
    unguarded_write: bool = False  # changed a record before any ownership check
    checks_role: bool = False
    uncertain: bool = False  # project code we could not follow
    clients: list[ClientKind] = field(default_factory=list)
    tables: set[str] = field(default_factory=set)

    @property
    def db_client(self) -> ClientKind:
        return merge(self.clients) if self.touches_db else "none"


def analyze(symbols: Symbols, module: Module, function: Node, *, server_action: bool) -> Facts:
    facts = Facts()
    visited: set[tuple[str, int]] = set()
    queue: list[tuple[Module, Node, frozenset[str], int]] = [(module, function, frozenset(), 0)]
    while queue:
        current, node, trusted, depth = queue.pop(0)
        if (current.path, node.start_byte) in visited:
            continue
        visited.add((current.path, node.start_byte))
        _scan(
            symbols, current, node, set(trusted), depth, facts, queue, server_action and depth == 0
        )
    if facts.unguarded_write:  # a check that comes too late, or elsewhere, protects nothing
        facts.compares_owner = False
    return facts


def _callee_name(call: Node) -> str:
    function = call.child_by_field_name("function")
    if function is None:
        return ""
    if function.type == "member_expression":
        return text(function.child_by_field_name("property"))
    return text(function) if function.type == "identifier" else ""


def _is_auth_call(node: Node) -> bool:
    return node.type == "call_expression" and _callee_name(node) in _AUTH_CALLS


def _trusted_value(node: Node | None, trusted: set[str]) -> bool:
    """Is this value derived from the authenticated identity?"""
    while node is not None and node.type == "binary_expression":
        # `user?.id || ""`: a literal fallback does not hand control to the client.
        right = node.child_by_field_name("right")
        if text(node.child_by_field_name("operator")) not in {"||", "??"} or right is None:
            return False
        if right.type not in {"string", "number", "null", "undefined"}:
            return False
        node = node.child_by_field_name("left")
    return node is not None and (
        root_identifier(node) in trusted or (node.type == "call_expression" and _is_auth_call(node))
    )


def _destructured(parameter: Node, argument: Node, trusted: set[str]) -> set[str]:
    """Which names of `({ uuid }) => ...` receive a trusted value from `{ uuid: user.id }`."""
    keys: set[str] = set()
    for entry in argument.named_children:
        if entry.type == "pair":
            if _trusted_value(entry.child_by_field_name("value"), trusted):
                keys.add(text(entry.child_by_field_name("key")))
        elif entry.type == "shorthand_property_identifier" and text(entry) in trusted:
            keys.add(text(entry))
    pattern = parameter.child_by_field_name("pattern")
    if pattern is None or pattern.type != "object_pattern":
        return set()
    names: set[str] = set()
    for part in pattern.named_children:
        if part.type == "shorthand_property_identifier_pattern" and text(part) in keys:
            names.add(text(part))
        elif part.type == "pair_pattern" and text(part.child_by_field_name("key")) in keys:
            names.add(text(part.child_by_field_name("value")))
    return names


def _performs_auth(symbols: Symbols, module: Module, call: Node) -> bool:
    if _is_auth_call(call):
        return True
    function = call.child_by_field_name("function")
    if function is None or function.type != "identifier":
        return False
    found = symbols.lookup(module, text(function))
    return found is not None and any(_is_auth_call(n) for n in walk(found[1]))


def _scan(
    symbols: Symbols,
    module: Module,
    function: Node,
    trusted: set[str],  # names derived from the authenticated identity
    depth: int,
    facts: Facts,
    queue: list[tuple[Module, Node, frozenset[str], int]],
    server_action: bool,
) -> None:
    def is_trusted(node: Node | None) -> bool:
        return _trusted_value(node, trusted)

    if server_action:  # every argument of a server action is attacker-controlled
        parameters = function.child_by_field_name("parameters")
        if parameters is not None and any(_ID_NAME.search(n) for n in pattern_names(parameters)):
            facts.uses_request_id = True

    local: dict[str, Node] = {}
    guards: list[Node] = []  # owner filters and comparisons
    writes: list[Node] = []  # whole update/delete query chains
    for node in walk(function):
        kind = node.type
        if kind == "variable_declarator":
            target = node.child_by_field_name("name")
            value = node.child_by_field_name("value")
            if target is None or value is None:
                continue
            if target.type == "identifier":
                local[text(target)] = value
            if (
                any(
                    n.type == "call_expression" and _performs_auth(symbols, module, n)
                    for n in walk(value)
                )
                or root_identifier(value) in trusted
            ):
                trusted.update(pattern_names(target))
            _request_destructure(target, value, facts)
        elif kind == "member_expression":
            owner = node.child_by_field_name("object")
            prop = text(node.child_by_field_name("property"))
            if text(owner) in {"params", "context.params", "ctx.params"}:
                facts.uses_request_id = True
            elif root_identifier(node) in {"body", "query"} or text(owner) == "req.query":
                facts.uses_request_id |= bool(_ID_NAME.search(prop))
        elif kind == "binary_expression":
            if _comparison(node, function, is_trusted, facts):
                guards.append(node)
        elif kind == "pair":
            key = text(node.child_by_field_name("key")).strip("'\"")
            if _OWNER.match(key) and is_trusted(node.child_by_field_name("value")):
                facts.compares_owner = True
                if _in_filter(node):  # an owner value in an update payload guards nothing
                    guards.append(node)
        elif kind == "shorthand_property_identifier":
            if _OWNER.match(text(node)) and text(node) in trusted and _in_filter(node):
                facts.compares_owner = True
                guards.append(node)
        elif kind == "call_expression":
            if _is_write(node):
                writes.append(_chain(node))
            if _call(symbols, module, node, local, is_trusted, trusted, depth, facts, queue):
                guards.append(node)

    for write in writes:
        if not any(
            guard.end_byte <= write.start_byte  # checked beforehand
            or (guard.start_byte >= write.start_byte and guard.end_byte <= write.end_byte)
            for guard in guards
        ):
            facts.unguarded_write = True


def _is_write(call: Node) -> bool:
    """`x.from("t").update(...)` / `.delete()`, or the Prisma equivalents."""
    callee = call.child_by_field_name("function")
    if callee is None or callee.type != "member_expression":
        return False
    receiver = callee.child_by_field_name("object")
    name = _callee_name(call)
    if receiver is None:
        return False
    if receiver.type == "call_expression":
        return name in {"update", "delete"} and _callee_name(receiver) == "from"
    base = root_identifier(receiver) or ""
    return "prisma" in base.lower() and name.startswith(("update", "delete", "upsert"))


def _chain(call: Node) -> Node:
    """The outermost call of a fluent chain, so its filters count as part of the write."""
    current = call
    while (parent := current.parent) is not None and parent.type in {
        "member_expression",
        "call_expression",
    }:
        head = parent.child_by_field_name(
            "object" if parent.type == "member_expression" else "function"
        )
        if head is None or head.start_byte != current.start_byte:
            break
        current = parent
    return current


def _request_destructure(target: Node, value: Node, facts: Facts) -> None:
    source = text(value)
    if target.type == "object_pattern" and re.search(r"\.(json|formData)\(\)|params|query", source):
        if "params" in source or any(_ID_NAME.search(n) for n in pattern_names(target)):
            facts.uses_request_id = True


def _in_filter(node: Node) -> bool:
    """Is this inside `where: {...}` or `.match({...})`?"""
    current = node.parent
    for _ in range(4):
        if current is None:
            return False
        if current.type == "pair" and text(current.child_by_field_name("key")) == "where":
            return True
        if current.type == "call_expression" and _callee_name(current) == "match":
            return True
        current = current.parent
    return False


def _comparison(node: Node, function: Node, is_trusted: object, facts: Facts) -> bool:
    """Record role and owner comparisons. True if this one compares the owner."""
    assert callable(is_trusted)  # noqa: S101
    operator = text(node.child_by_field_name("operator"))
    if operator not in {"==", "===", "!=", "!=="}:
        return False
    compared = False
    sides = (node.child_by_field_name("left"), node.child_by_field_name("right"))
    for side, other in (sides, sides[::-1]):
        if side is None:
            continue
        if _ROLE.search(text(side).replace("?", "")):
            facts.checks_role = True
        if side.type == "member_expression":
            prop = text(side.child_by_field_name("property"))
            if _OWNER.match(prop) and not is_trusted(side) and is_trusted(other):
                if enforced(node, function, root_identifier(side)):
                    facts.compares_owner = compared = True
    return compared


def _call(
    symbols: Symbols,
    module: Module,
    node: Node,
    local: dict[str, Node],
    is_trusted: object,
    trusted: set[str],
    depth: int,
    facts: Facts,
    queue: list[tuple[Module, Node, frozenset[str], int]],
) -> bool:
    """Returns True if the call is an owner filter."""
    assert callable(is_trusted)  # noqa: S101
    callee = node.child_by_field_name("function")
    if callee is None:
        return False
    name = _callee_name(node)
    args = arguments(node)
    if name in _AUTH_CALLS:
        facts.authenticates = True
        return False
    if callee.type == "member_expression":
        owner_filter = False
        receiver = callee.child_by_field_name("object")
        if name in {"eq", "filter"} and len(args) >= 2:
            column = string_value(args[0]) or ""
            column = column.rsplit(".", 1)[-1]
            if (_OWNER.match(column) or column == "id") and is_trusted(args[-1]):
                facts.compares_owner = owner_filter = True
            elif column == "id" or _ID_NAME.search(column):
                facts.uses_request_id = True
        elif name == "get" and args and "searchParams" in text(receiver):
            facts.uses_request_id |= bool(_ID_NAME.search(string_value(args[0]) or ""))
        elif name == "includes" and _ROLE.search(text(receiver).replace("?", "")):
            facts.checks_role = True
        if receiver is not None:
            _database(symbols, module, name, receiver, args, local, facts)
        return owner_filter
    if callee.type != "identifier":
        return False
    found = symbols.lookup(module, name)
    if found is None:
        if symbols.is_unresolved_project_import(module, name) or (
            _GUARD_NAME.search(name) and module.imported(name) is not None
        ):
            facts.uncertain = True
        return False
    target_module, value = found
    if value.type not in FUNCTION_TYPES:
        return False
    if depth >= 2:
        facts.uncertain = True
        return False
    parameters = value.child_by_field_name("parameters")
    passed: set[str] = set()
    if parameters is not None:
        for parameter, argument in zip(parameters.named_children, args, strict=False):
            if is_trusted(argument):
                passed.update(pattern_names(parameter))
            elif argument.type == "object":
                passed.update(_destructured(parameter, argument, trusted))
    queue.append((target_module, value, frozenset(passed), depth + 1))
    return False


def _database(
    symbols: Symbols,
    module: Module,
    name: str,
    receiver: Node,
    args: list[Node],
    local: dict[str, Node],
    facts: Facts,
) -> None:
    base = root_identifier(receiver)
    if base is None or base in _NOT_CLIENTS:
        return
    source = text(receiver)
    prisma = "prisma" in base.lower() and receiver.type == "member_expression"
    if prisma and _PRISMA_OPS.match(name):
        facts.touches_db = True
        facts.tables.add(text(receiver.child_by_field_name("property")))
        facts.clients.append("service_role")  # direct connection bypasses RLS
        return
    if ".auth.admin" in source:
        facts.touches_db = True
        facts.clients.append("service_role")
        return
    if name not in {"from", "rpc"} or ".storage" in source or not args:
        return
    expression = local.get(base)
    if expression is None:
        found = symbols.lookup(module, base)
        expression_module, expression = found if found else (module, None)
    else:
        expression_module = module
    kind: ClientKind = "unknown"
    if expression is not None:
        kind = classify(symbols, expression_module, expression)
    if kind == "unknown" and not _CLIENT_NAME.search(base):
        return  # some unrelated `.from()` such as a date library
    facts.touches_db = True
    facts.clients.append(kind)
    table = string_value(args[0])
    if name == "from" and table:
        facts.tables.add(table)
