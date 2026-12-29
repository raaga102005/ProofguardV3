"""CLI-001 facts: a role or user id sent by the client that the handler acts on.

One function deep, on purpose: a value passed on to a helper is not followed.
"""

from __future__ import annotations

import re

from tree_sitter import Node

from proofguard.inventory.handler import (
    _callee_name,
    _in_filter,
    _performs_auth,
    _trusted_value,
)
from proofguard.inventory.symbols import Symbols
from proofguard.inventory.ts import (
    Module,
    arguments,
    line_of,
    pattern_names,
    root_identifier,
    string_value,
    text,
    walk,
)

_ROLE_KEY = re.compile(r"^(role|roles|is_?admin|is_?staff|permissions?)$", re.IGNORECASE)
_ID_KEY = re.compile(
    r"^((user|owner|author|creator|account|profile)_?id|created_?by)$", re.IGNORECASE
)
_ROLE_TEXT = re.compile(r"(^|\.)(role|roles|isAdmin|is_admin|permissions)\b")
_ROLE_GUARD = re.compile(r"(require|assert|ensure|check|verify|is|has)\w*(Admin|Role|Permi)")
_SIGNATURE = frozenset({"constructEvent", "constructEventAsync", "verifySignature"})
_INPUT = re.compile(r"\.(json|formData)\(\)|\b(req|request)\.(body|query)\b|searchParams")
_WRITES = frozenset({"insert", "update", "upsert", "create", "createMany", "updateMany"})
_EQUALITY = frozenset({"==", "===", "!=", "!=="})
_WRAPPERS = frozenset({"String", "Number", "Boolean"})


class _Taint:
    def __init__(self) -> None:
        self.containers: set[str] = set()  # `body`, `formData`
        self.names: dict[str, str] = {}  # local name -> the key the client sent it as

    def key(self, node: Node | None) -> str | None:
        """The client's name for this value, if it is a client-supplied role or user id."""
        key = self._source(node)
        if key and (_ROLE_KEY.match(key) or _ID_KEY.match(key)):
            return key
        return None

    def _source(self, node: Node | None) -> str | None:
        while node is not None:
            kind = node.type
            if kind in {"identifier", "shorthand_property_identifier"}:
                return self.names.get(text(node))
            if kind == "member_expression":
                base = text(node.child_by_field_name("object")).replace("?", "")
                if root_identifier(node) in self.containers or _INPUT.search(base):
                    return text(node.child_by_field_name("property"))
                return None
            if kind == "call_expression":
                args = arguments(node)
                function = node.child_by_field_name("function")
                if _callee_name(node) == "get" and args and function is not None:
                    receiver = text(function.child_by_field_name("object"))
                    if root_identifier(function) in self.containers or "searchParams" in receiver:
                        return string_value(args[0])
                if function is not None and text(function) in _WRAPPERS and args:
                    node = args[0]
                    continue
                return None
            if kind == "binary_expression":
                if text(node.child_by_field_name("operator")) not in {"||", "??"}:
                    return None
                node = node.child_by_field_name("left")
            elif kind in {"as_expression", "non_null_expression", "parenthesized_expression"}:
                node = node.named_children[0] if node.named_children else None
            else:
                return None
        return None

    def declare(self, target: Node, value: Node) -> None:
        key = self._source(value)
        if target.type == "identifier" and key:
            self.names[text(target)] = key
            return
        source = text(value)
        if not (_INPUT.search(source) or root_identifier(value) in self.containers):
            return
        if target.type == "identifier":
            self.containers.add(text(target))
            return
        for part in target.named_children:
            if part.type == "shorthand_property_identifier_pattern":
                self.names[text(part)] = text(part)
            elif part.type == "pair_pattern":
                bound = pattern_names(part.child_by_field_name("value") or part)
                for name in bound:
                    self.names[name] = text(part.child_by_field_name("key"))

    def parameters(self, function: Node) -> None:
        """Every argument of a server action comes from the client."""
        parameters = function.child_by_field_name("parameters")
        for parameter in parameters.named_children if parameters is not None else ():
            pattern = parameter.child_by_field_name("pattern")
            if pattern is None:
                continue
            if pattern.type == "identifier":
                self.containers.add(text(pattern))
                self.names[text(pattern)] = text(pattern)
            else:
                for name in pattern_names(pattern):
                    self.names[name] = name


def _write_argument(node: Node) -> bool:
    """Is this inside the payload of an insert or update?"""
    current = node.parent
    for _ in range(6):
        if current is None:
            return False
        if current.type == "call_expression" and _callee_name(current) in _WRITES:
            return True
        current = current.parent
    return False


def client_trust(
    symbols: Symbols, module: Module, function: Node, *, server_action: bool
) -> list[tuple[int, str]]:
    """(line, key) for each client-supplied role or user id that the handler relies on."""
    taint = _Taint()
    trusted: set[str] = set()
    if server_action:
        taint.parameters(function)
    used: list[tuple[int, str]] = []
    verified: set[str] = set()  # keys compared with the signed-in identity

    for node in walk(function):
        kind = node.type
        if kind == "variable_declarator":
            target = node.child_by_field_name("name")
            value = node.child_by_field_name("value")
            if target is None or value is None:
                continue
            if any(
                n.type == "call_expression" and _performs_auth(symbols, module, n)
                for n in walk(value)
            ) or (root_identifier(value) in trusted):
                trusted.update(pattern_names(target))
            else:
                taint.declare(target, value)
        elif kind == "binary_expression":
            if text(node.child_by_field_name("operator")) not in _EQUALITY:
                continue
            sides = (node.child_by_field_name("left"), node.child_by_field_name("right"))
            for side, other in (sides, sides[::-1]):
                if side is None or other is None:
                    continue
                key = taint.key(side)
                if key is None:
                    if _ROLE_TEXT.search(text(side).replace("?", "")) and not taint._source(side):
                        return []  # the caller's real role is checked
                elif _trusted_value(other, trusted):
                    verified.add(key)
                elif other.type not in {"null", "undefined"} and text(other) not in {'""', "''"}:
                    used.append((line_of(node), key))
        elif kind == "if_statement":
            condition = node.child_by_field_name("condition")
            test = condition.named_children[0] if condition is not None else None
            if test is not None and test.type == "unary_expression":
                test = test.child_by_field_name("argument")
            key = taint.key(test)
            if key and key.lower().startswith("is"):
                used.append((line_of(node), key))
        elif kind == "call_expression":
            name = _callee_name(node)
            if name in _SIGNATURE or _ROLE_GUARD.search(name):
                return []
            args = arguments(node)
            callee = node.child_by_field_name("function")
            if name == "includes" and callee is not None:
                receiver = text(callee.child_by_field_name("object")).replace("?", "")
                if _ROLE_TEXT.search(receiver) and not (args and taint.key(args[0]) is None):
                    continue
                if _ROLE_TEXT.search(receiver):
                    return []
            elif name in {"eq", "filter"} and len(args) >= 2:
                column = (string_value(args[0]) or "").rsplit(".", 1)[-1]
                key = taint.key(args[-1])
                if key and (column == "id" or _ID_KEY.match(column) or _ROLE_KEY.match(column)):
                    used.append((line_of(node), key))
        elif kind in {"pair", "shorthand_property_identifier"}:
            value = node.child_by_field_name("value") if kind == "pair" else node
            key = taint.key(value)
            if key and (_write_argument(node) or _in_filter(node)):
                used.append((line_of(node), key))

    return sorted({(line, key) for line, key in used if key not in verified})
