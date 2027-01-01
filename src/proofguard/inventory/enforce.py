"""Does an ownership comparison actually stop anything?

A comparison only protects a route if its result decides what happens: it ends the
request, chooses the response, filters records, or is returned to a caller that
may do so. One that is logged, sent back as a field, or only applied when some
unrelated condition holds protects nothing.
"""

from __future__ import annotations

import re

from tree_sitter import Node

from proofguard.inventory.ts import FUNCTION_TYPES, root_identifier, text, walk

_STOPS = re.compile(r"^(notFound|redirect|permanentRedirect|forbidden|unauthorized)$")
_ASSERTS = re.compile(r"^(assert|invariant|ensure)")


def _callee(call: Node) -> str:
    function = call.child_by_field_name("function")
    return "" if function is None else text(function).rsplit(".", 1)[-1]


def _ends_request(branch: Node | None) -> bool:
    if branch is None:
        return False
    return any(
        n.type in {"return_statement", "throw_statement"}
        or (n.type == "call_expression" and bool(_STOPS.match(_callee(n))))
        for n in walk(branch)
    )


def _roots(node: Node) -> set[str]:
    """The variables an expression reads."""
    return {text(n) for n in walk(node) if n.type == "identifier"}


def enforced(comparison: Node, function: Node, record: str | None, depth: int = 0) -> bool:
    """`record` is the variable whose owner is compared, if it is one."""
    current = comparison
    while (parent := current.parent) is not None:
        kind = parent.type
        if kind in {"parenthesized_expression", "unary_expression", "non_null_expression"}:
            current = parent
        elif kind == "binary_expression":
            operator = text(parent.child_by_field_name("operator"))
            if operator == "&&":
                sides = (parent.child_by_field_name("left"), parent.child_by_field_name("right"))
                other = next((s for s in sides if s is not None and s != current), None)
                # `data && data.owner !== id` is fine; `strict && ...` makes it optional.
                if other is None or not _roots(other) <= {record}:
                    return False
            elif operator != "||":
                return False
            current = parent
        elif kind == "if_statement":
            branches = ("consequence", "alternative")
            return any(_ends_request(parent.child_by_field_name(b)) for b in branches)
        elif kind == "ternary_expression":
            return parent.child_by_field_name("condition") == current
        elif kind == "return_statement":
            return True
        elif kind == "arguments":
            call = parent.parent
            return call is not None and bool(_ASSERTS.match(_callee(call)))
        elif kind in FUNCTION_TYPES:
            if parent.child_by_field_name("body") != current:
                return False
            call = parent.parent.parent if parent.parent is not None else None
            if call is not None and call.type == "call_expression":  # a filter or find callback
                if _callee(call) in {"filter", "find", "some", "every"}:
                    return _used(call, function, depth)
            return True  # a predicate: its caller decides
        elif kind == "variable_declarator":
            return _used(current, function, depth)
        else:
            return False
    return False


def _used(value: Node, function: Node, depth: int) -> bool:
    """Is the result of `value` acted on, directly or through the name it is stored in?"""
    parent = value.parent
    if parent is None:
        return False
    if parent.type != "variable_declarator":
        return enforced(value, function, None, depth + 1) if depth < 3 else True
    name = parent.child_by_field_name("name")
    if name is None or name.type != "identifier" or depth >= 3:
        return False
    wanted = text(name)
    for node in walk(function):
        if node.type in {"identifier", "shorthand_property_identifier"} and text(node) == wanted:
            if node != name and _decides(node, function, depth + 1):
                return True
    return False


def _decides(use: Node, function: Node, depth: int) -> bool:
    """A stored result, or something built from it, reaching a decision."""
    current = use
    while (parent := current.parent) is not None and parent.type in {
        "member_expression",
        "subscript_expression",
        "call_expression",
    }:
        current = parent
    if current.parent is not None and current.parent.type == "arguments":
        call = current.parent.parent
        # `Response.json(visible)` sends filtered records; `console.log(x)` decides nothing.
        if call is not None and _callee(call) == "json":
            return root_identifier(use) is not None and _is_filtered(use, function)
    return enforced(current, function, None, depth)


def _is_filtered(use: Node, function: Node) -> bool:
    """Was the name produced by filtering records, not by a yes/no comparison?"""
    for node in walk(function):
        if node.type == "variable_declarator":
            name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
            if name is not None and value is not None and text(name) == text(use):
                return value.type == "call_expression" and _callee(value) in {"filter", "find"}
    return False
